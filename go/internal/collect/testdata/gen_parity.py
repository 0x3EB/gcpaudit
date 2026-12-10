#!/usr/bin/env python3
"""Jeu de parité de la collecte (collect.py, preflight.py) pour le portage Go.

Le Collector Python, list_projects et run_preflight tournent sur le VRAI client http.Client (pagination,
agrégats, classement des erreurs), branché sur un faux serveur déterministe : la réponse est une fonction
de la requête seule (méthode, URL, paramètres, corps), jamais de l'ordre d'arrivée (les fils d'exécution
rendent l'ordre aléatoire). On journalise :

  * chaque requête HTTP (méthode, URL de base, paramètres décodés triés, corps JSON) + la réponse servie,
    avec le nombre d'occurrences ;
  * chaque appel de l'API client (get/post/paged/aggregated et tous leurs arguments : champ, max_pages...) ;
  * le raw produit (meta + calls) et les lignes de journal du collecteur.

Le test Go rejoue les réponses enregistrées (aucune logique de faux serveur dupliquée en Go) et compare les
deux journaux (multiensembles) et le raw.

Sorties : go/internal/collect/testdata/collect_parity.json, go/internal/preflight/testdata/preflight_parity.json

Usage : <venv>/bin/python go/internal/collect/testdata/gen_parity.py   (requests requis)
"""
from __future__ import annotations

import collections
import copy
import json
import os
import sys
import threading
from urllib.parse import parse_qsl, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
ROOT = os.path.dirname(GO)
sys.path.insert(0, ROOT)

import requests  # noqa: E402

from gcpaudit import collect, preflight  # noqa: E402
from gcpaudit.collect import (ACM, AE, AK, AR, BQ, CA, CAN, CB, CB2, CE, CI, CRM1, CRM3, DNS, DP, EC, GCF,  # noqa: E402
                              GCS, GKE, IAM, KMS, LOG, MON, NB, OP2, OSC, PA, PS, REC, RUN1, RUN2, SCC, SM, SQL, SU, AA)
from gcpaudit.http import QUOTA_HEADER, Client  # noqa: E402


# ------------------------------------------------------------------ réponses
class Err:
    def __init__(self, code, msg="Permission denied", reason="", status="PERMISSION_DENIED", legacy=False):
        self.code, self.msg, self.reason, self.status, self.legacy = code, msg, reason, status, legacy

    def render(self, q):
        if self.legacy:  # ancien format « errors[].reason »
            err = {"code": self.code, "message": self.msg, "errors": [{"reason": self.reason or "forbidden"}]}
        else:
            err = {"code": self.code, "message": self.msg, "status": self.status}
            if self.reason:
                err["details"] = [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": self.reason,
                                   "domain": "googleapis.com"}]
        return self.code, json.dumps({"error": err}, ensure_ascii=False)


class Raw:
    def __init__(self, code, text):
        self.code, self.text = code, text

    def render(self, q):
        return self.code, self.text


class Pages:
    """Liste paginée : pages[i] = éléments de la page i ; jeton « tok<i> »."""

    def __init__(self, field, *pages, extra=None):
        self.field, self.pages, self.extra = field, pages or ([],), extra or {}

    def render(self, q):
        tok = q.get("pageToken")
        i = int(tok[3:]) if tok else 0
        body = {self.field: self.pages[i], **(self.extra if i == 0 else {})}
        if i + 1 < len(self.pages):
            body["nextPageToken"] = f"tok{i + 1}"
        return 200, json.dumps(body, ensure_ascii=False)


class Agg:
    """compute aggregatedList paginé : pages[i] = {scope: {kind: [...]}} ; unreachables par page."""

    def __init__(self, *pages, unreachables=None):
        self.pages, self.unr = pages, unreachables or {}

    def render(self, q):
        tok = q.get("pageToken")
        i = int(tok[3:]) if tok else 0
        body = {"kind": "compute#aggregatedList", "items": self.pages[i]}
        if i in self.unr:
            body["unreachables"] = self.unr[i]
        if i + 1 < len(self.pages):
            body["nextPageToken"] = f"tok{i + 1}"
        return 200, json.dumps(body, ensure_ascii=False)


def render(spec, q):
    if hasattr(spec, "render"):
        return spec.render(q)
    if spec is None:
        return 200, ""  # corps vide
    return 200, json.dumps(spec, ensure_ascii=False)


DENIED = Err(403)
NOTFOUND = Err(404, "Requested entity was not found.", status="NOT_FOUND")
INTERNAL = Err(500, "Internal error encountered.", status="INTERNAL")
DISABLED = Err(403, "Service Usage API has not been used in project 333 before or it is disabled.",
               reason="SERVICE_DISABLED")
NEED_QUOTA = Err(403, "Your application is authenticating by using local Application Default Credentials. The "
                 "securitycenter.googleapis.com API requires a quota project, which is not set by default.",
                 reason="SERVICE_DISABLED")
UNAUTH = Err(401, "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or "
             "other valid authentication credential.", status="UNAUTHENTICATED")


class Q:
    """Réponse selon l'en-tête du projet de quota : sans (API « client » : projet de quota exigé) / avec."""

    def __init__(self, without, with_):
        self.without, self.with_ = without, with_


class World:
    def __init__(self, routes, default=None):
        self.routes = routes
        self.default = default if default is not None else (lambda m, b, q, body: {})

    def respond(self, method, base, q, body, quota=None):
        spec = self.routes.get((method, base))
        if spec is None:
            spec = self.default(method, base, q, body) if callable(self.default) else self.default
        while callable(spec) or isinstance(spec, Q):
            spec = (spec.with_ if quota else spec.without) if isinstance(spec, Q) else spec(q, body)
        return render(spec, q)


def G(u):
    return ("GET", u)


def P(u):
    return ("POST", u)


# ------------------------------------------------------------------ faux transport + journaux
class Resp:
    def __init__(self, code, text):
        self.status_code = code
        self.text = text
        self.content = text.encode("utf-8")
        self.headers = {}

    def json(self):
        return json.loads(self.text)


class Session:
    def __init__(self, world):
        self.world = world
        self.reqs = {}
        self.lock = threading.Lock()

    def request(self, method, url, params=None, json=None, timeout=None, headers=None):
        prep = requests.Request(method, url, params=params).prepare()
        sp = urlsplit(prep.url)
        base = f"{sp.scheme}://{sp.netloc}{sp.path}"
        query = sorted(parse_qsl(sp.query, keep_blank_values=True))
        body = copy.deepcopy(json)
        quota = (headers or {}).get(QUOTA_HEADER)
        code, text = self.world.respond(method, base, dict(query), copy.deepcopy(body), quota)
        key = _dumps([method, base, query, body] + ([quota] if quota else []))
        with self.lock:
            e = self.reqs.get(key)
            if e is None:
                self.reqs[key] = {"method": method, "base": base, "query": [list(x) for x in query], "body": body,
                                  "status": code, "response": text, "count": 1, **({"quota": quota} if quota else {})}
            else:
                assert (e["status"], e["response"]) == (code, text), f"réponse non déterministe : {key}"
                e["count"] += 1
        return Resp(code, text)


def _dumps(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=False)


class LoggingAPI:
    """Journal des appels de l'API client (arguments normalisés : params vides -> None, corps None -> {})."""

    def __init__(self, client):
        self.c = client
        self.calls = collections.Counter()
        self.lock = threading.Lock()

    @property
    def stats(self):
        return self.c.stats

    def _rec(self, d):
        k = _dumps(d)
        with self.lock:
            self.calls[k] += 1

    def get(self, url, params=None):
        self._rec({"fn": "get", "url": url, "params": params or None})
        return self.c.get(url, params)

    def post(self, url, body=None, params=None):
        self._rec({"fn": "post", "url": url, "params": params or None, "body": {} if body is None else body})
        return self.c.post(url, body, params)

    def paged(self, url, field, params=None, max_pages=100, token_param="pageToken", token_field="nextPageToken"):
        self._rec({"fn": "paged", "url": url, "field": field, "params": params or None, "max_pages": max_pages,
                   "token_param": token_param, "token_field": token_field})
        return self.c.paged(url, field, params, max_pages=max_pages, token_param=token_param,
                            token_field=token_field)

    def aggregated(self, url, kind, max_pages=100):
        self._rec({"fn": "aggregated", "url": url, "kind": kind, "max_pages": max_pages})
        return self.c.aggregated(url, kind, max_pages=max_pages)

    def dump(self):
        return [{"call": json.loads(k), "count": n} for k, n in sorted(self.calls.items())]


def make_client(world, quota=None):
    sess = Session(world)
    return LoggingAPI(Client(sess, retries=0, quota_project=quota)), sess


def dump_reqs(sess):
    return [sess.reqs[k] for k in sorted(sess.reqs)]


# ------------------------------------------------------------------ mondes
ALL_APIS = ["compute.googleapis.com", "storage-component.googleapis.com", "sqladmin.googleapis.com",
            "bigquery.googleapis.com", "cloudkms.googleapis.com", "secretmanager.googleapis.com",
            "logging.googleapis.com", "dns.googleapis.com", "container.googleapis.com",
            "cloudfunctions.googleapis.com", "run.googleapis.com", "apikeys.googleapis.com", "iam.googleapis.com",
            "cloudasset.googleapis.com", "cloudbuild.googleapis.com", "artifactregistry.googleapis.com",
            "pubsub.googleapis.com", "appengine.googleapis.com", "dataproc.googleapis.com",
            "notebooks.googleapis.com", "osconfig.googleapis.com", "containerscanning.googleapis.com"]


def svc_entries(names, num):
    out = []
    for i, n in enumerate(names):
        if i % 4 == 3:  # seulement « name » (repli rsplit)
            out.append({"name": f"projects/{num}/services/{n}", "state": "ENABLED"})
        else:
            out.append({"name": f"projects/{num}/services/{n}", "config": {"name": n, "title": n}, "state": "ENABLED"})
    return out


def zone_url(p, z):
    return f"https://www.googleapis.com/compute/v1/projects/{p}/zones/{z}"


def org_routes():
    """Dossiers 7 et 8, organisation 9 : partagés entre projets."""
    R = {}
    R[P(f"{CRM3}/folders/7:getIamPolicy")] = {"version": 1, "bindings": [
        {"role": "roles/resourcemanager.folderAdmin", "members": ["group:folder-admins@corp.com",
                                                                  "serviceAccount:deployer@ci-proj.iam.gserviceaccount.com"]}]}
    # politiques IAM des comptes de service d'autres projets (gcpaudit 2.6)
    R[P(f"{IAM}/projects/-/serviceAccounts/deployer@ci-proj.iam.gserviceaccount.com:getIamPolicy")] = DENIED
    R[P(f"{IAM}/projects/-/serviceAccounts/tf@seed-proj.iam.gserviceaccount.com:getIamPolicy")] = {"bindings": [
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:devs@corp.com"]},
        {"role": "organizations/9/roles/saUse", "members": ["user:bob@corp.com"]}]}

    # droits des comptes de service dans toute l'organisation (Cloud Asset), second niveau compris
    def org_asset(q, b):
        e = q.get("query", "")[len('policy:"'):-1]
        if e.startswith("app@"):
            return Pages("results", [
                {"resource": "//iam.googleapis.com/projects/other/serviceAccounts/x@other.iam.gserviceaccount.com",
                 "assetType": "iam.googleapis.com/ServiceAccount", "project": "projects/12",
                 "policy": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                          "members": [f"serviceAccount:{e}"]}]}},
                {"resource": "//iam.googleapis.com/projects/other/serviceAccounts/y@other.iam.gserviceaccount.com",
                 "assetType": "iam.googleapis.com/ServiceAccount",
                 "policy": {"bindings": [{"role": "roles/viewer", "members": ["user:z@corp.com"]}]}}],
                [{"resource": "//cloudresourcemanager.googleapis.com/projects/other",
                  "assetType": "cloudresourcemanager.googleapis.com/Project",
                  "policy": {"bindings": [{"role": "roles/storage.admin", "members": [f"serviceAccount:{e}"]}]}}])
        if e.startswith("x@other"):
            return Pages("results", [
                {"resource": "//cloudresourcemanager.googleapis.com/folders/77",
                 "assetType": "cloudresourcemanager.googleapis.com/Folder",
                 "policy": {"bindings": [{"role": "roles/owner", "members": [f"serviceAccount:{e}"]}]}}])
        if e.startswith("tf@"):
            return DENIED
        return Pages("results", [])
    R[G(f"{CA}/organizations/9:searchAllIamPolicies")] = org_asset
    R[P(f"{CRM3}/folders/8:getIamPolicy")] = DENIED
    R[G(f"{CRM3}/organizations/9")] = {"name": "organizations/9", "displayName": "corp.com",
                                       "directoryCustomerId": "C01abc", "state": "ACTIVE"}
    R[P(f"{CRM3}/organizations/9:getIamPolicy")] = {"bindings": [
        {"role": "roles/resourcemanager.organizationAdmin", "members": ["group:org-admins@corp.com",
                                                                        "user:root@corp.com"]},
        {"role": "roles/iam.securityReviewer", "members": ["group:auditors@corp.com"]}]}
    R[G(f"{ACM}/accessPolicies")] = lambda q, b: (
        Pages("accessPolicies", [{"name": "accessPolicies/111", "title": "corp"}, {"name": "accessPolicies/222"}])
        if q.get("parent") == "organizations/9" else DENIED)
    R[G(f"{ACM}/accessPolicies/111/servicePerimeters")] = Pages(
        "servicePerimeters",
        [{"name": "accessPolicies/111/servicePerimeters/sp1",
          "status": {"resources": ["projects/111"], "restrictedServices": ["storage.googleapis.com"]}}],
        [{"name": "accessPolicies/111/servicePerimeters/sp2", "perimeterType": "PERIMETER_TYPE_BRIDGE"}])
    R[G(f"{ACM}/accessPolicies/222/servicePerimeters")] = Pages("servicePerimeters", [])
    R[G(f"{LOG}/folders/7/sinks")] = Pages("sinks", [{"name": "folder-sink", "includeChildren": True,
                                                      "destination": "logging.googleapis.com/projects/x"}])
    R[G(f"{LOG}/folders/8/sinks")] = DENIED
    R[G(f"{LOG}/organizations/9/sinks")] = Pages("sinks", [{"name": "org-sink", "filter": ""}])

    def lookup(q, b):
        g = q.get("groupKey.id")
        return {"devs@corp.com": {"name": "groups/devs01"}, "auditors@corp.com": {"name": "groups/aud01"},
                "folder-admins@corp.com": DENIED, "org-admins@corp.com": NOTFOUND,
                "sa-users@corp.com": {"name": "groups/sau01"}, "secops@corp.com": {"name": "groups/sec01"},
                "jdoe@corp.com": NOTFOUND}.get(g, NOTFOUND)
    R[G(f"{CI}/groups:lookup")] = lookup
    R[G(f"{CI}/groups/devs01/memberships")] = Pages(
        "memberships", [{"preferredMemberKey": {"id": "u1@corp.com"}, "roles": [{"name": "MEMBER"}]}],
        [{"preferredMemberKey": {"id": "ext@gmail.com"}, "roles": [{"name": "OWNER"}]}])
    R[G(f"{CI}/groups/aud01/memberships")] = Pages("memberships", [{"preferredMemberKey": {"id": "a@corp.com"}}])
    R[G(f"{CI}/groups/sau01/memberships")] = DENIED
    return R


def full_routes(p, num):
    R = {}
    R[G(f"{CRM1}/projects/{p}")] = {"projectId": p, "projectNumber": num, "name": f"Projet {p} — « test »",
                                    "parent": {"type": "folder", "id": "7"}, "lifecycleState": "ACTIVE"}
    R[P(f"{CRM1}/projects/{p}:getAncestry")] = {"ancestor": [
        {"resourceId": {"type": "project", "id": p}},
        {"resourceId": {"type": "folder", "id": "7"}},
        {"resourceId": {"type": "folder", "id": "8"}},
        {"resourceId": {"type": "organization", "id": "9"}}]}
    R[P(f"{CRM1}/projects/{p}:getIamPolicy")] = {"version": 3, "etag": "BwX=", "bindings": [
        {"role": "roles/owner", "members": ["user:alice@corp.com"]},
        {"role": "roles/editor", "members": ["group:devs@corp.com",
                                             f"serviceAccount:{num}-compute@developer.gserviceaccount.com",
                                             "serviceAccount:tf@seed-proj.iam.gserviceaccount.com",
                                             f"serviceAccount:{num}@cloudbuild.gserviceaccount.com",
                                             f"serviceAccount:service-{num}@gcp-sa-cloudbuild.iam.gserviceaccount.com"]},
        {"role": "roles/viewer", "members": ["group:auditors@corp.com", "domain:corp.com"]},
        {"role": f"projects/{p}/roles/custom1", "members": ["user:bob@corp.com"]},
        {"role": "organizations/9/roles/orgCustom", "members": ["group:devs@corp.com"]},
        {"role": "roles/storage.objectViewer", "members": ["allUsers"],
         "condition": {"title": "t", "expression": "true"}},
        # condition qui limite les rôles accordables : définitions des rôles permis lues (nom invalide écarté)
        {"role": "roles/resourcemanager.projectIamAdmin", "members": ["group:delegates@corp.com"],
         "condition": {"title": "limit", "expression": "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', "
                                                       "[]).hasOnly(['roles/bigquery.dataViewer', "
                                                       "'organizations/9/roles/orgCustom', 'not a role'])"}}],
        "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "DATA_READ"}]}]}
    apis = [a for a in ALL_APIS] + ["recommender.googleapis.com"]  # pas monitoring ni policyanalyzer
    svcs = svc_entries(apis, num)
    R[G(f"{SU}/projects/{p}/services")] = Pages("services", svcs[:10], svcs[10:])

    # gouvernance
    for i, c in enumerate(collect.ORG_CONSTRAINTS):
        url = f"{OP2}/projects/{p}/policies/{c}:getEffectivePolicy"
        if i % 5 == 1:
            R[G(url)] = DENIED
        elif i % 5 == 3:
            R[G(url)] = INTERNAL
        else:
            R[G(url)] = {"name": f"projects/{num}/policies/{c}",
                         "spec": {"rules": [{"enforce": True}] if i % 2 else
                                  [{"values": {"allowedValues": ["is:C01abc"]}}]}}

    def v1(q, body):
        c = body["constraint"].split("/", 1)[1]
        i = collect.ORG_CONSTRAINTS.index(c)
        if i % 5 == 1 and i % 2:
            return {"constraint": body["constraint"], "booleanPolicy": {"enforced": True}}
        if i % 5 == 1:
            return {"constraint": body["constraint"], "listPolicy": {"allValues": "ALLOW"}}
        return DENIED
    R[P(f"{CRM1}/projects/{p}:getEffectiveOrgPolicy")] = v1
    R[G(f"{EC}/projects/{p}/contacts")] = Pages("contacts", [
        {"name": f"projects/{num}/contacts/1", "email": "secops@corp.com",
         "notificationCategorySubscriptions": ["SECURITY"], "validationState": "VALID"}])
    R[G(f"{EC}/projects/{p}/contacts:compute")] = Pages(
        "contacts", [{"email": "secops@corp.com"}, {"email": "jdoe@corp.com",
                                                    "notificationCategorySubscriptions": ["ALL"]}],
        [{"name": "sans-email"}])
    R[G(f"{AA}/projects/{p}/accessApprovalSettings")] = None  # 200, corps vide

    # IAM
    sa1, sa2 = f"app@{p}.iam.gserviceaccount.com", f"ci@{p}.iam.gserviceaccount.com"
    R[G(f"{IAM}/projects/{p}/serviceAccounts")] = Pages(
        "accounts", [{"email": sa1, "name": f"projects/{p}/serviceAccounts/{sa1}", "disabled": False}],
        [{"email": sa2, "oauth2ClientId": "1"}])
    R[G(f"{IAM}/projects/{p}/serviceAccounts/{sa1}/keys")] = {"keys": [
        {"name": f"projects/{p}/serviceAccounts/{sa1}/keys/abc", "keyType": "USER_MANAGED",
         "validAfterTime": "2025-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z"}]}
    R[G(f"{IAM}/projects/{p}/serviceAccounts/{sa2}/keys")] = {}
    R[P(f"{IAM}/projects/{p}/serviceAccounts/{sa1}:getIamPolicy")] = {"bindings": [
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:sa-users@corp.com", "user:carol@corp.com"]}]}
    R[P(f"{IAM}/projects/{p}/serviceAccounts/{sa2}:getIamPolicy")] = DENIED
    R[G(f"{IAM}/projects/{p}/roles")] = Pages("roles", [
        {"name": f"projects/{p}/roles/custom1", "includedPermissions": ["iam.serviceAccounts.actAs"], "stage": "GA"}])
    R[G(f"{IAM}/projects/{p}/locations/global/workloadIdentityPools")] = Pages("workloadIdentityPools", [
        {"name": f"projects/{num}/locations/global/workloadIdentityPools/gh", "state": "ACTIVE"}])
    R[G(f"{IAM}/projects/{num}/locations/global/workloadIdentityPools/gh/providers")] = Pages(
        "workloadIdentityPoolProviders", [
            {"name": f"projects/{num}/locations/global/workloadIdentityPools/gh/providers/github",
             "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"}, "attributeCondition": ""}])
    R[G(f"{REC}/projects/{p}/locations/global/recommenders/google.iam.policy.Recommender/recommendations")] = \
        Pages("recommendations", [{"name": "r1", "description": "Remplacer roles/editor"}], [{"name": "r2"}])

    # Compute
    pg = f"{CE}/projects/{p}"
    R[G(pg)] = {"name": p, "commonInstanceMetadata": {"items": [{"key": "enable-oslogin", "value": "TRUE"},
                                                                {"key": "ssh-keys", "value": "alice:ssh-rsa AAAA"}]},
                "defaultServiceAccount": f"{num}-compute@developer.gserviceaccount.com"}
    vm1 = {"name": "vm1", "zone": zone_url(p, "europe-west1-b"), "networkInterfaces": [
        {"name": "nic0", "accessConfigs": [{"natIP": "34.1.2.3"}]}, {"name": "nic1", "accessConfigs": [{"name": "x"}]}]}
    vm2 = {"name": "vm2", "zone": zone_url(p, "europe-west1-b"), "networkInterfaces": [{"name": "nic0"}]}
    vm3 = {"name": "vm3", "zone": zone_url(p, "europe-west1-c"), "_scope": "déjà",
           "networkInterfaces": [{"name": "nic0", "ipv6AccessConfigs": [{"externalIpv6": "2600::1"}]}]}
    vm4 = {"name": "vm4", "zone": zone_url(p, "europe-west1-c"),
           "networkInterfaces": [{"accessConfigs": [{"natIP": "35.0.0.1"}]}]}
    vm5 = {"name": "vm5", "zone": zone_url(p, "europe-west1-c"), "networkInterfaces": [
        {"name": "nic0", "accessConfigs": [{"natIP": "35.0.0.2"}]}, {"name": "nic1", "accessConfigs": [{"natIP": "35.0.0.3"}]}]}
    R[G(f"{pg}/aggregated/instances")] = Agg(
        {"zones/europe-west1-b": {"instances": [vm1, vm2]},
         "zones/us-central1-a": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}},
        {"zones/europe-west1-c": {"instances": [vm3, vm4, vm5]}},
        unreachables={1: ["zones/asia-east1-a"]})
    R[G(f"{pg}/global/firewalls")] = Pages("items", [
        {"name": "allow-ssh", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}], [{"name": "deny-all", "denied": [{"IPProtocol": "all"}]}])
    R[G(f"{pg}/global/networks")] = Pages("items", [{"name": "default", "autoCreateSubnetworks": True}])
    R[G(f"{pg}/aggregated/subnetworks")] = Agg({"regions/europe-west1": {"subnetworks": [
        {"name": "default", "region": f"{pg}/regions/europe-west1", "logConfig": {"enable": True}}]}})
    R[G(f"{pg}/aggregated/disks")] = Agg({"zones/europe-west1-b": {"disks": [{"name": "d1"}]}},
                                         {"zones/europe-west1-c": {"disks": [{"name": "d2"}]}})
    R[G(f"{pg}/aggregated/sslPolicies")] = INTERNAL
    R[G(f"{pg}/global/targetSslProxies")] = DENIED
    R[G(f"{pg}/regions")] = Pages("items", [{"name": "europe-west1"}, {"name": "us-central1"}])
    R[G(f"{pg}/global/images")] = Pages("items", [{"name": "img1"}, {"name": "img-2"}])
    R[G(f"{pg}/global/images/img1/getIamPolicy")] = {"bindings": [{"role": "roles/compute.imageUser",
                                                                   "members": ["allAuthenticatedUsers"]}]}
    R[G(f"{pg}/global/images/img-2/getIamPolicy")] = DENIED

    # Storage
    R[G(f"{GCS}/b")] = Pages("items", [
        {"name": "bk-ubla", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}},
        {"name": "bk-legacy", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}}],
        [{"name": "bk_old.example.com"}])
    R[G(f"{GCS}/b/bk-legacy/iam")] = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}
    R[G(f"{GCS}/b/bk-legacy/defaultObjectAcl")] = {"items": [{"entity": "allUsers", "role": "READER"}]}
    R[G(f"{GCS}/b/bk_old.example.com/defaultObjectAcl")] = DENIED
    R[G(f"{GCS}/projects/{p}/hmacKeys")] = Pages("items", [{"accessId": "GOOG1", "state": "ACTIVE",
                                                            "serviceAccountEmail": sa1}])
    R[G(f"{SQL}/projects/{p}/instances")] = Raw(200, "<html>proxy</html>")  # réponse non JSON

    # BigQuery
    R[G(f"{BQ}/projects/{p}/datasets")] = Pages("datasets", [
        {"datasetReference": {"datasetId": "ds1", "projectId": p}}, {"datasetReference": {"datasetId": "ds2"}}])
    R[G(f"{BQ}/projects/{p}/datasets/ds1")] = {"id": f"{p}:ds1", "access": [
        {"role": "READER", "specialGroup": "allAuthenticatedUsers"}]}
    R[G(f"{BQ}/projects/{p}/datasets/ds2")] = DENIED
    R[G(f"{BQ}/projects/{p}/datasets/ds1/tables")] = Pages("tables", [{"tableReference": {"tableId": "t1"}}],
                                                           [{"tableReference": {"tableId": "t2"}}])
    R[G(f"{BQ}/projects/{p}/datasets/ds2/tables")] = DENIED
    R[G(f"{BQ}/projects/{p}/datasets/ds1/tables/t2")] = {"encryptionConfiguration": {"kmsKeyName": "k"}}

    # KMS
    R[G(f"{KMS}/projects/{p}/locations")] = Pages("locations", [
        {"locationId": "europe-west1"}, {"locationId": "us-central1"}, {"locationId": "global"},
        {"locationId": "asia-east1"}])
    kr = f"projects/{p}/locations/europe-west1/keyRings"
    R[G(f"{KMS}/projects/{p}/locations/europe-west1/keyRings")] = Pages("keyRings", [{"name": f"{kr}/kr1"}],
                                                                        [{"name": f"{kr}/kr2"}])
    R[G(f"{KMS}/projects/{p}/locations/us-central1/keyRings")] = DENIED
    R[G(f"{KMS}/projects/{p}/locations/global/keyRings")] = Pages("keyRings", [])
    R[G(f"{KMS}/projects/{p}/locations/asia-east1/keyRings")] = NOTFOUND
    R[G(f"{KMS}/{kr}/kr1/cryptoKeys")] = Pages("cryptoKeys", [
        {"name": f"{kr}/kr1/cryptoKeys/k1", "rotationPeriod": "7776000s", "purpose": "ENCRYPT_DECRYPT"},
        {"name": f"{kr}/kr1/cryptoKeys/k2"}])
    R[G(f"{KMS}/{kr}/kr2/cryptoKeys")] = DENIED
    R[G(f"{KMS}/{kr}/kr1/cryptoKeys/k2:getIamPolicy")] = DENIED

    # Secret Manager, Logging, DNS, GKE, Functions
    R[G(f"{SM}/projects/{p}/secrets")] = Pages("secrets", [{"name": f"projects/{num}/secrets/s1"}])
    R[G(f"{LOG}/projects/{p}/sinks")] = Pages("sinks", [{"name": "s1", "destination": "storage.googleapis.com/b"}])
    R[G(f"{LOG}/projects/{p}/locations/-/buckets")] = Pages("buckets", [
        {"name": f"projects/{p}/locations/global/buckets/_Default", "retentionDays": 30, "locked": False}])
    R[G(f"{DNS}/projects/{p}/managedZones")] = Pages("managedZones", [
        {"name": "z1", "dnsName": "corp.com.", "dnssecConfig": {"state": "on"}}])
    R[G(f"{DNS}/projects/{p}/policies")] = None
    R[G(f"{GKE}/projects/{p}/locations/-/clusters")] = {"clusters": [{"name": "c1", "nodePools": [{"name": "np"}]}],
                                                        "missingZones": ["asia-east1-a"]}
    R[G(f"{GCF}/projects/{p}/locations/-/functions")] = Pages("functions", [
        {"name": f"projects/{p}/locations/europe-west1/functions/f1", "serviceConfig": {"ingressSettings": "ALLOW_ALL"}}])

    # Cloud Run
    R[G(f"{RUN1}/projects/{p}/locations")] = Pages("locations", [
        {"locationId": "europe-west1"}, {"locationId": "us-central1"}, {"locationId": "asia-east1"}])
    R[G(f"{RUN2}/projects/{p}/locations/europe-west1/services")] = Pages("services", [
        {"name": f"projects/{p}/locations/europe-west1/services/s1", "ingress": "INGRESS_TRAFFIC_ALL"}])
    R[G(f"{RUN2}/projects/{p}/locations/us-central1/services")] = NOTFOUND
    R[G(f"{RUN2}/projects/{p}/locations/asia-east1/services")] = INTERNAL
    R[G(f"{RUN2}/projects/{p}/locations/europe-west1/services/s1:getIamPolicy")] = {"bindings": [
        {"role": "roles/run.invoker", "members": ["allUsers"]}]}

    # App Engine, Cloud Build, Artifact Registry, Pub/Sub, Dataproc, Notebooks
    R[G(f"{AE}/apps/{p}")] = {"id": p, "servingStatus": "SERVING"}
    R[G(f"{AE}/apps/{p}/firewall/ingressRules")] = Pages("ingressRules", [
        {"priority": 2147483647, "action": "ALLOW", "sourceRange": "*"}])
    R[G(f"{AE}/apps/{p}/services")] = Pages("services", [{"id": "default"}, {"id": "api"}])
    R[G(f"{AE}/apps/{p}/services/default/versions")] = Pages("versions", [{"id": "v1", "env": "standard"}],
                                                             [{"id": "v2", "env": "flexible"}])
    R[G(f"{AE}/apps/{p}/services/api/versions")] = DENIED
    R[G(f"{CB}/projects/{p}/locations/global/defaultServiceAccount")] = {
        "serviceAccountEmail": f"projects/{p}/serviceAccounts/{num}@cloudbuild.gserviceaccount.com"}
    R[G(f"{CB}/projects/{p}/locations/global/triggers")] = Pages("triggers", [{"name": "t1", "github": {}}])
    R[G(f"{CB}/projects/{p}/locations/us-central1/triggers")] = NOTFOUND
    R[G(f"{AR}/projects/{p}/locations")] = Pages("locations", [{"locationId": "europe-west1"}, {"locationId": "us"}])
    R[G(f"{AR}/projects/{p}/locations/europe-west1/repositories")] = Pages("repositories", [
        {"name": f"projects/{p}/locations/europe-west1/repositories/r1", "format": "DOCKER"},
        {"name": f"projects/{p}/locations/europe-west1/repositories/v1", "format": "DOCKER",
         "mode": "VIRTUAL_REPOSITORY"},
        {"name": f"projects/{p}/locations/europe-west1/repositories/m1", "format": "MAVEN"}])
    # versions des images (AR-004) : dépôts Docker non virtuels seulement, liste paginée
    R[G(f"{AR}/projects/{p}/locations/europe-west1/repositories/r1/dockerImages")] = Pages("dockerImages", [
        {"uri": f"europe-west1-docker.pkg.dev/{p}/r1/app@sha256:{'1' * 64}", "tags": ["v1"],
         "uploadTime": "2026-10-01T08:00:00Z"}], [
        {"uri": f"europe-west1-docker.pkg.dev/{p}/r1/app@sha256:{'2' * 64}", "tags": ["v2", "latest"],
         "uploadTime": "2026-11-01T08:00:00Z"}])
    R[G(f"{AR}/projects/{p}/locations/us/repositories")] = DENIED
    R[G(f"{CAN}/projects/{p}/occurrences")] = Pages("occurrences", [
        {"kind": "VULNERABILITY", "vulnerability": {"effectiveSeverity": "CRITICAL"}}])
    R[G(f"{PS}/projects/{p}/topics")] = Pages("topics", [{"name": f"projects/{p}/topics/t1"}])
    R[G(f"{PS}/projects/{p}/subscriptions")] = Pages("subscriptions", [{"name": f"projects/{p}/subscriptions/s1"}])
    R[G(f"{PS}/projects/{p}/topics/t1:getIamPolicy")] = {"bindings": [{"role": "roles/pubsub.publisher",
                                                                       "members": ["allAuthenticatedUsers"]}]}
    R[G(f"{DP}/projects/{p}/regions/europe-west1/clusters")] = Pages("clusters", [{"clusterName": "dp1"}])
    R[G(f"{DP}/projects/{p}/regions/us-central1/clusters")] = DENIED
    R[G(f"{NB}/projects/{p}/locations/-/instances")] = Err(400, "Invalid location", status="INVALID_ARGUMENT")
    R[G(f"{NB}/projects/{p}/locations")] = Pages("locations", [{"locationId": "europe-west1-b"},
                                                               {"locationId": "us-central1-a"}])
    R[G(f"{NB}/projects/{p}/locations/europe-west1-b/instances")] = Pages("instances", [{"name": "nb1"}])

    # OS Config, clés d'API, Asset, SCC
    R[G(f"{OSC}/projects/{p}/patchDeployments")] = Pages("patchDeployments", [{"name": "pd1"}])
    R[G(f"{OSC}/projects/{p}/locations/europe-west1-b/instances/-/vulnerabilityReports")] = Pages(
        "vulnerabilityReports", [{"name": "r1"}], [{"name": "r2"}])
    R[G(f"{OSC}/projects/{p}/locations/europe-west1-c/instances/-/vulnerabilityReports")] = DENIED
    R[G(f"{OSC}/projects/{p}/locations/europe-west1-b/instances/-/inventories")] = Pages("inventories", [{"name": "i1"}])
    R[G(f"{AK}/projects/{p}/locations/global/keys")] = Pages("keys", [{"name": "k1", "restrictions": {}}])
    R[G(f"{CA}/projects/{p}:searchAllIamPolicies")] = Pages("results", [
        {"resource": "//storage.googleapis.com/bk-legacy", "policy": {"bindings": [{"role": "r", "members": ["allUsers"]}]}}])
    R[G(f"{CA}/projects/{p}:searchAllResources")] = Pages("results", [{"name": "a"}], [{"name": "b"}], [{"name": "c"}])
    R[G(f"{SCC}/projects/{p}/sources/-/findings")] = Pages("listFindingsResults", [
        {"finding": {"category": "OPEN_FIREWALL", "severity": "HIGH"}}])
    return R


def full_default(m, base, q, body):
    if m == "GET" and (base.startswith(f"{IAM}/roles/") or base.startswith(f"{IAM}/organizations/")):
        rn = base[len(IAM) + 1:]
        if rn == "roles/viewer":
            return NOTFOUND
        return {"name": rn, "title": rn, "includedPermissions": ["resourcemanager.projects.get", "iam.roles.get"]}
    if "getEffectiveFirewalls" in base:
        if "/instances/vm4/" in base:
            return DENIED
        return {"firewalls": [{"name": "allow-ssh", "sourceRanges": ["0.0.0.0/0"],
                               "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}],
                "firewallPolicys": [{"name": "fp", "type": "HIERARCHY", "rules": []}]}
    if base.endswith(":getIamPolicy") or base.endswith("/iam"):
        return {"version": 1, "etag": "e30="}
    return {}


def world_full(*projects):
    R = org_routes()
    for p, num in projects:
        R.update(full_routes(p, num))
    return World(R, full_default)


def world_apioff():
    p, num = "p3-apioff", "333"
    R = org_routes()
    R[G(f"{CRM1}/projects/{p}")] = {"projectId": p, "projectNumber": num}
    R[P(f"{CRM1}/projects/{p}:getAncestry")] = {"ancestor": [{"resourceId": {"type": "project", "id": p}},
                                                             {"resourceId": {"type": "organization", "id": "9"}}]}
    R[P(f"{CRM1}/projects/{p}:getIamPolicy")] = {"bindings": [{"role": "roles/editor", "members": ["group:devs@corp.com"]}]}
    R[P(f"{CRM3}/organizations/9:getIamPolicy")] = DENIED
    R[G(f"{ACM}/accessPolicies/222/servicePerimeters")] = DENIED  # un périmètre illisible -> refus global
    R[G(f"{SU}/projects/{p}/services")] = Pages("services", svc_entries(
        ["compute.googleapis.com", "logging.googleapis.com", "cloudasset.googleapis.com",
         "storage-api.googleapis.com", "dataproc.googleapis.com", "cloudbuild.googleapis.com",
         "osconfig.googleapis.com", "artifactregistry.googleapis.com", "notebooks.googleapis.com",
         "iam.googleapis.com"], num))
    R[G(f"{EC}/projects/{p}/contacts")] = DENIED
    R[G(f"{EC}/projects/{p}/contacts:compute")] = DENIED
    R[G(f"{AA}/projects/{p}/accessApprovalSettings")] = NOTFOUND
    pg = f"{CE}/projects/{p}"
    R[G(f"{pg}/regions")] = Pages("items", [])
    R[G(f"{pg}/aggregated/subnetworks")] = Agg({"regions/europe-west1": {"subnetworks": [
        {"name": "a", "region": f"{pg}/regions/europe-west1"}, {"name": "b", "region": f"{pg}/regions/europe-west1"}]},
        "regions/us-east1": {"subnetworks": [{"name": "c", "region": f"{pg}/regions/us-east1"}]}})
    R[G(f"{GCS}/b")] = Pages("items", [{"name": "bk", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}])
    R[G(f"{DP}/projects/{p}/regions/europe-west1/clusters")] = DENIED
    R[G(f"{DP}/projects/{p}/regions/us-east1/clusters")] = Err(403, "denied", legacy=True)
    R[G(f"{CB}/projects/{p}/locations/global/triggers")] = Err(
        403, "Cloud Build API has not been used in project 333 before or it is disabled. Enable it by visiting x")
    R[G(f"{CB}/projects/{p}/locations/europe-west1/triggers")] = NOTFOUND
    R[G(f"{CB}/projects/{p}/locations/us-east1/triggers")] = NOTFOUND
    R[G(f"{AR}/projects/{p}/locations")] = Pages("locations", [{"locationId": "europe"}])
    R[G(f"{AR}/projects/{p}/locations/europe/repositories")] = DISABLED
    R[G(f"{NB}/projects/{p}/locations/-/instances")] = DENIED
    R[G(f"{NB}/projects/{p}/locations")] = DENIED
    R[G(f"{CA}/projects/{p}:searchAllIamPolicies")] = DISABLED
    R[G(f"{CA}/projects/{p}:searchAllResources")] = Err(403, "Cloud Asset API has not been used in project 333")
    R[G(f"{SCC}/projects/{p}/sources/-/findings")] = Err(403, "API securitycenter: it is disabled", legacy=True,
                                                         reason="accessNotConfigured")
    R[G(f"{OSC}/projects/{p}/patchDeployments")] = DENIED
    return World(R)


def world_nothing():
    p, num = "p4-nothing", "444"
    R = {G(f"{SU}/projects/{p}/services"): Pages("services", []),
         P(f"{CRM1}/projects/{p}:getAncestry"): {"ancestor": [{"resourceId": {"type": "project", "id": p}},
                                                              {"resourceId": {"type": "organization", "id": "10"}}]},
         G(f"{ACM}/accessPolicies"): DENIED}
    return World(R)


def world_noorg():
    p, num = "p5-noorg", "555"
    R = {}
    R[G(f"{CRM1}/projects/{p}")] = {"projectId": p, "projectNumber": 555}  # nombre JSON (str() en Python)
    R[P(f"{CRM1}/projects/{p}:getAncestry")] = {"ancestor": [{"resourceId": {"type": "project", "id": p}}]}
    R[P(f"{CRM1}/projects/{p}:getIamPolicy")] = {"bindings": []}
    R[G(f"{SU}/projects/{p}/services")] = DENIED
    R[G(f"{EC}/projects/{p}/contacts")] = Pages("contacts", [{"email": "ops@corp.com"}, {"email": ""}])
    pg = f"{CE}/projects/{p}"
    R[G(f"{pg}/regions")] = DENIED
    R[G(f"{pg}/aggregated/subnetworks")] = DENIED
    R[G(f"{pg}/aggregated/instances")] = DENIED
    R[G(f"{GKE}/projects/{p}/locations/-/clusters")] = {"clusters": None}
    R[G(f"{KMS}/projects/{p}/locations")] = Pages("locations", [{"locationId": "europe-west1"}, {"locationId": "global"}])
    R[G(f"{KMS}/projects/{p}/locations/europe-west1/keyRings")] = DENIED
    R[G(f"{KMS}/projects/{p}/locations/global/keyRings")] = NOTFOUND
    R[G(f"{BQ}/projects/{p}/datasets")] = Pages("datasets", [{"datasetReference": {"datasetId": "d"}}])
    R[G(f"{BQ}/projects/{p}/datasets/d/tables")] = INTERNAL
    R[G(f"{AE}/apps/{p}")] = NOTFOUND
    R[G(f"{AR}/projects/{p}/locations")] = Pages("locations", [{"locationId": "europe-west1"}])
    R[G(f"{AR}/projects/{p}/locations/europe-west1/repositories")] = NOTFOUND
    R[G(f"{RUN1}/projects/{p}/locations")] = Pages("locations", [{"locationId": "a"}, {"locationId": "b"}])
    R[G(f"{RUN2}/projects/{p}/locations/a/services")] = DENIED
    R[G(f"{RUN2}/projects/{p}/locations/b/services")] = INTERNAL
    return World(R)


def world_crash():
    p, num = "p6-crash", "666"
    R = {}
    R[G(f"{SU}/projects/{p}/services")] = Pages("services", svc_entries(ALL_APIS, num))
    R[P(f"{CRM1}/projects/{p}:getAncestry")] = {"ancestor": [{"resourceId": {"type": "project", "id": p}}]}
    R[P(f"{CRM1}/projects/{p}:getIamPolicy")] = {"bindings": [{"role": "roles/viewer", "members": ["group:g@corp.com"]}]}
    R[G(f"{IAM}/projects/{p}/serviceAccounts")] = Pages("accounts", [{"email": f"a@{p}.iam.gserviceaccount.com"},
                                                                     {"name": "sans-email"}])
    R[G(f"{BQ}/projects/{p}/datasets")] = Pages("datasets", [{"datasetReference": {"datasetId": "ds1"}}, {"id": "x"}])
    R[G(f"{CE}/projects/{p}/aggregated/instances")] = Agg({"zones/z": {"instances": [
        {"name": "vmx", "networkInterfaces": [{"accessConfigs": [{"natIP": "1.1.1.1"}]}]}]}})
    R[G(f"{KMS}/projects/{p}/locations")] = Pages("locations", [{"locationId": "global"}, {"name": "x"}])
    R[G(f"{CI}/groups:lookup")] = {"id": "sans-nom"}
    R[G(f"{RUN1}/projects/{p}/locations")] = Pages("locations", [{"locationId": "a"}])
    R[G(f"{RUN2}/projects/{p}/locations/a/services")] = Pages("services", [{"uid": "sans-nom"}])
    return World(R)


def world_pagination():
    """Toute liste renvoie un jeton jusqu'à la page 25 : vérifie max_pages de chaque appel paginé."""
    p, num = "p7-pages", "777"
    R = {G(f"{SU}/projects/{p}/services"): Pages("services", svc_entries(ALL_APIS + ["monitoring.googleapis.com",
                                                                                     "policyanalyzer.googleapis.com",
                                                                                     "recommender.googleapis.com"], num)),
         P(f"{CRM1}/projects/{p}:getAncestry"): {"ancestor": [{"resourceId": {"type": "project", "id": p}},
                                                              {"resourceId": {"type": "folder", "id": "7"}},
                                                              {"resourceId": {"type": "organization", "id": "9"}}]}}

    def endless(m, base, q, body):
        if m == "POST":
            return {"bindings": []}
        tok = q.get("pageToken")
        i = int(tok[3:]) if tok else 0
        return {"nextPageToken": f"tok{i + 1}"} if i < 25 else {}
    return World(R, endless)


def world_denied():
    return World({}, DENIED)


def world_wif():
    """Identité fédérée (préflights réels du 2026-12-04) : SCC, Recommender et Policy Analyzer exigent un projet
    de quota ; avec « qp » : SCC aboutit, Policy Analyzer n'y est pas activée, droit serviceusage manquant pour
    Recommender. Cloud Identity et App Engine refusent le jeton (401) ; GKE désactivée dans le projet."""
    w = world_full(("p1", "111"))
    R = w.routes
    R[G(f"{SCC}/projects/p1/sources/-/findings")] = Q(NEED_QUOTA, R[G(f"{SCC}/projects/p1/sources/-/findings")])
    rec = G(f"{REC}/projects/p1/locations/global/recommenders/google.iam.policy.Recommender/recommendations")
    R[rec] = Q(NEED_QUOTA, Err(403, "Caller does not have required permission to use project qp. Grant the caller "
                                    "the roles/serviceusage.serviceUsageConsumer role", reason="USER_PROJECT_DENIED"))
    for act in ("serviceAccountKeyLastAuthentication", "serviceAccountLastAuthentication"):
        R[G(f"{PA}/projects/p1/locations/global/activityTypes/{act}/activities:query")] = Q(
            NEED_QUOTA, Err(403, "Policy Analyzer API has not been used in project qp before or it is disabled.",
                            reason="SERVICE_DISABLED"))
    R[G(f"{CI}/groups:lookup")] = UNAUTH
    R[G(f"{AE}/apps/p1")] = UNAUTH
    R[G(f"{GKE}/projects/p1/locations/-/clusters")] = Err(
        403, "Kubernetes Engine API has not been used in project p1 before or it is disabled.", reason="SERVICE_DISABLED")
    return w


def world_wif_serviceusage():
    """Projet de quota où manque serviceusage.services.use, refus au format historique (message seul, sans
    USER_PROJECT_DENIED) : « qdenied » au préflight, y compris quand l'en-tête appris sur l'hôte (Policy Analyzer) est
    refusé puis l'appel rejoué sans lui ; une erreur qui cite ce droit sans être un refus (400) reste « error »."""
    w = world_wif()
    R = w.routes
    su = Err(403, "Caller does not have required permission to use project qp. Grant the caller the "
                  "roles/serviceusage.serviceUsageConsumer role, or a custom role with the serviceusage.services.use "
                  "permission.", reason="forbidden", legacy=True)
    R[G(f"{REC}/projects/p1/locations/global/recommenders/google.iam.policy.Recommender/recommendations")] = \
        Q(NEED_QUOTA, su)
    for act in ("serviceAccountKeyLastAuthentication", "serviceAccountLastAuthentication"):
        R[G(f"{PA}/projects/p1/locations/global/activityTypes/{act}/activities:query")] = Q(NEED_QUOTA, su)
    R[G(f"{SCC}/projects/p1/sources/-/findings")] = Q(NEED_QUOTA, Err(
        400, "Invalid quota project qp: serviceusage.services.use check failed.", status="INVALID_ARGUMENT"))
    return w


def world_cloudbuild_osconfig():
    """Régions Compute inconnues : régions des déclencheurs Cloud Build lues sur /v2/projects/{p}/locations, sinon
    déclencheurs globaux seuls marqués « truncated » ; OS Config sans inventaire des VM lisible : erreur (pas de liste
    vide fabriquée), sauf API Compute désactivée (aucune VM). Tout le reste est refusé.
      p9-cb  : Compute refusé ; emplacements Cloud Build sur deux pages (global, doublon, sans id, id vide, nombre...)
      p10-cb : API Compute non activée ; emplacements Cloud Build refusés -> déclencheurs globaux seuls (truncated)
      p11-cb : VM illisibles (500) ; emplacement Cloud Build qui n'est pas un objet (AttributeError)"""
    R = {}
    p = "p9-cb"
    R[G(f"{SU}/projects/{p}/services")] = Pages("services", svc_entries(
        ["compute.googleapis.com", "cloudbuild.googleapis.com", "osconfig.googleapis.com"], "999"))
    R[G(f"{CB}/projects/{p}/locations/global/defaultServiceAccount")] = {
        "serviceAccountEmail": f"projects/{p}/serviceAccounts/999@cloudbuild.gserviceaccount.com"}
    R[G(f"{CB2}/projects/{p}/locations")] = Pages(
        "locations", [{"name": f"projects/{p}/locations/global", "locationId": "global"},
                      {"locationId": "us-central1"}, {"locationId": "europe-west1"}],
        [{"locationId": "europe-west1"}, {"name": "sans id"}, {"locationId": ""}, {"locationId": None},
         {"locationId": 5}])
    R[G(f"{CB}/projects/{p}/locations/global/triggers")] = Pages("triggers", [{"name": "t-global", "github": {}}])
    R[G(f"{CB}/projects/{p}/locations/europe-west1/triggers")] = Pages(
        "triggers", [{"name": "t-ew1", "serviceAccount": f"projects/{p}/serviceAccounts/ci@{p}.iam.gserviceaccount.com"}])
    R[G(f"{CB}/projects/{p}/locations/us-central1/triggers")] = NOTFOUND
    R[G(f"{OSC}/projects/{p}/patchDeployments")] = Pages("patchDeployments", [{"name": "pd1"}])
    p = "p10-cb"
    R[G(f"{SU}/projects/{p}/services")] = Pages("services", svc_entries(
        ["cloudbuild.googleapis.com", "osconfig.googleapis.com"], "1010"))
    R[G(f"{CB}/projects/{p}/locations/global/triggers")] = Pages("triggers", [{"name": "t1"}], [{"name": "t2"}])
    R[G(f"{OSC}/projects/{p}/patchDeployments")] = Pages("patchDeployments", [])
    p = "p11-cb"
    R[G(f"{SU}/projects/{p}/services")] = Pages("services", svc_entries(
        ["compute.googleapis.com", "cloudbuild.googleapis.com", "osconfig.googleapis.com"], "1111"))
    R[G(f"{CE}/projects/{p}/aggregated/instances")] = INTERNAL
    R[G(f"{CB2}/projects/{p}/locations")] = Pages("locations", [{"locationId": "europe-west1"}, "us-east1"])
    return World(R, DENIED)


# ------------------------------------------------------------------ scénarios
def run_scenario(name, world, projects, threads=4, max_eff=300, only=None, skip=None, shared=True, quota=None):
    api, sess = make_client(world, quota)
    sh = {} if shared else None
    raws, logs = [], []
    for p in projects:
        lines = []
        raw = collect.Collector(api, p, threads=threads, log=lines.append, only=only, skip=skip, shared=sh,
                                max_effective_fw=max_eff).run()
        raws.append(json.loads(json.dumps(raw, ensure_ascii=False)))
        logs.append(lines)
    return {"name": name, "projects": projects, "threads": threads, "max_eff": max_eff,
            "only": sorted(only) if only else None, "skip": sorted(skip or []), "shared": shared, "quota": quota or "",
            "requests": dump_reqs(sess), "api_calls": api.dump(), "raws": raws, "logs": logs}


def list_projects_cases():
    out = []
    v3, v1 = f"{CRM3}/projects:search", f"{CRM1}/projects"
    worlds = {
        "v3": World({G(v3): Pages("projects", [{"projectId": "a-proj", "displayName": "A", "name": "projects/111",
                                                 "parent": "folders/7"}],
                                  [{"projectId": "b-proj", "name": "projects/222"}, {"displayName": "sans id"}])}),
        "v1": World({G(v3): DENIED,
                     G(v1): Pages("projects", [{"projectId": "a", "name": "A", "projectNumber": "111",
                                                "parent": {"type": "folder", "id": "7"}},
                                               {"projectId": "b", "projectNumber": "222", "parent": None},
                                               {"projectId": "c", "parent": {"id": 9, "type": "organization"}}])}),
        "none": World({}, DENIED),
    }
    for n, w in worlds.items():
        api, sess = make_client(w)
        r = collect.list_projects(api)
        out.append({"name": n, "result": json.loads(json.dumps(r, ensure_ascii=False)),
                    "requests": dump_reqs(sess), "api_calls": api.dump()})
    return out


def preflight_display(world, project, quota):
    """Rendu de la commande preflight (cli.cmd_preflight, sans couleurs) : sorties standard et d'erreur."""
    import argparse
    import contextlib
    import io
    from gcpaudit import cli
    api, _ = make_client(world, quota)
    o, e = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        rc = cli.cmd_preflight(argparse.Namespace(project=project, _conn=(api, "auditeur@corp.example", "test")),
                               cli.Out(color=False))
    return {"rc": rc, "stdout": o.getvalue(), "stderr": e.getvalue()}


def preflight_cases():
    novm = World({P(f"{CRM1}/projects/p8:getAncestry"): {"ancestor": [
        {"resourceId": {"type": "project", "id": "p8"}}, {"resourceId": {"type": "folder"}},
        {"resourceId": {"type": "folder", "id": "71"}}, {"resourceId": {"type": "folder", "id": "72"}}]},
        G(f"{CE}/projects/p8/aggregated/instances"): Agg({"zones/z": {"instances": [
            {"name": "v", "zone": "europe-west1-d"}]}}, {"zones/y": {"instances": [{"name": "w"}]}}),
        G(f"{GCS}/b"): Err(500, "x" * 300, status="INTERNAL"),
        G(f"{AE}/apps/p8"): NOTFOUND})
    cases = [("full", world_full(("p1", "111")), "p1", None), ("denied", world_denied(), "p1", None),
             ("apioff", world_apioff(), "p3-apioff", None), ("noorg", world_noorg(), "p5-noorg", None),
             ("novm", novm, "p8", None), ("wif-sans-quota", world_wif(), "p1", None),
             ("wif-avec-quota", world_wif(), "p1", "qp"), ("jeton-refuse-partout", World({}, UNAUTH), "p1", None),
             ("wif-quota-sans-serviceusage", world_wif_serviceusage(), "p1", "qp")]
    out = []
    for n, w, p, quota in cases:
        api, sess = make_client(w, quota)
        res = preflight.run_preflight(api, p)
        out.append({"name": n, "project": p, "quota": quota or "", "result": [list(r) for r in res],
                    "requests": dump_reqs(sess), "api_calls": api.dump(), "display": preflight_display(w, p, quota)})
    return out


SAFE_SAMPLES = ["my-project", "abcd", "abcde", "a" + "b" * 62, "a" + "b" * 63, "1abc5", "My-proj", "proj:sub.x",
                "proj_x1", "projé12", "", "abc-é", "a....", "a-b-c-d-e:f", "p1", "abcde ", " abcde"]
# --project tel que saisi : guillemets de cmd.exe, typographiques, caractères invisibles, majuscules, numéros
PROJECT_SAMPLES = ["'11,22,33'", "'proj-a,proj-b'", "\"proj-a\", 'proj-b'", "\u201cproj-a\u201d, \u00ab proj-b \u00bb",
                   "PROJ-A,\u200bproj-b\ufeff", "BAD_ID", "Prod Data", "123456789012", " , ", "all", "'all'", "ALL",
                   "proj-a,proj-a", "\u00a0proj-a\u202f", "`proj-a`", "'\"proj-a\"'", "proj\u00ada", "Projé-12",
                   "\u0130proj", "12345678901234567890", "123456789012345678901", "-123", "\u0661\u0662\u0663",
                   "a\u2066bcde\u2069", "\u2018proj-a\u2019,\u201aproj-b\u201b", "''", "proj-a,,proj-b", "\x1cproj-a\x1f"]


def main():
    full = world_full(("p1", "111"))
    scen = [
        run_scenario("full", full, ["p1"], threads=4, max_eff=3),
        run_scenario("shared", world_full(("p1", "111"), ("p2", "222")), ["p1", "p2"], threads=3),
        run_scenario("noshare", world_full(("p1", "111"), ("p2", "222")), ["p1", "p2"], threads=2, shared=False),
        run_scenario("denied", world_denied(), ["p1"]),
        run_scenario("denied-noshare", world_denied(), ["p1"], shared=False, threads=1),
        run_scenario("apioff", world_apioff(), ["p3-apioff"]),
        run_scenario("nothing-enabled", world_nothing(), ["p4-nothing"]),
        run_scenario("noorg", world_noorg(), ["p5-noorg"]),
        run_scenario("crash", world_crash(), ["p6-crash"]),
        run_scenario("pagination", world_pagination(), ["p7-pages"], threads=8),
        run_scenario("only-skip", full, ["p1"], threads=1, only={"iam", "groups", "compute", "osconfig", "dns"},
                     skip={"compute", "dns"}),
        run_scenario("skip-many", full, ["p1"], skip={"governance", "iam", "storage", "bigquery", "kms"}),
        run_scenario("maxeff-neg", full, ["p1"], max_eff=-1, only={"compute"}),
        run_scenario("maxeff-zero", full, ["p1"], max_eff=0, only={"compute", "osconfig"}),
        run_scenario("wif-quota", world_wif(), ["p1"], quota="qp"),
        run_scenario("wif-sans-quota", world_wif(), ["p1"], threads=2),
        run_scenario("compute-refuse-cloudbuild-osconfig", world_cloudbuild_osconfig(), ["p9-cb", "p10-cb", "p11-cb"],
                     only={"compute", "cloudbuild", "osconfig"}),
        run_scenario("cloudbuild-osconfig-sans-compute", world_cloudbuild_osconfig(), ["p9-cb"], threads=2,
                     only={"cloudbuild", "osconfig"}),
    ]
    safe = [[s, bool(collect.SAFE_ID.match(s))] for s in SAFE_SAMPLES]
    refs = [[s, collect.split_projects(s), [collect.project_ref(x) for x in s.split(",")],
             [collect.project_ref_ok(x) for x in collect.split_projects(s)]] for s in PROJECT_SAMPLES]
    doc = {"scenarios": scen, "list_projects": list_projects_cases(), "safe_id": safe, "project_ref": refs,
           "services": collect.SERVICES, "org_constraints": collect.ORG_CONSTRAINTS,
           "shared_prefixes": list(collect.SHARED_PREFIXES),
           "api": {k: list(v) if isinstance(v, tuple) else [v] for k, v in collect.API.items()},
           "max": {"bq_tables": collect.MAX_BQ_TABLES, "groups": collect.MAX_GROUPS, "ext_sa": collect.MAX_EXT_SA,
                   "asset_sa": collect.MAX_ASSET_SA, "asset_sa2": collect.MAX_ASSET_SA2}}
    path = os.path.join(HERE, "collect_parity.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=0, sort_keys=False)
    pf = os.path.join(GO, "internal", "preflight", "testdata")
    os.makedirs(pf, exist_ok=True)
    with open(os.path.join(pf, "preflight_parity.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": preflight_cases()}, f, ensure_ascii=False, indent=0)
    n = sum(e["count"] for s in scen for e in s["requests"])
    print(f"{len(scen)} scénarios, {n} requêtes HTTP ; {len(doc['list_projects'])} cas list_projects ; "
          f"préflight écrit")


if __name__ == "__main__":
    main()
