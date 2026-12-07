"""Collecte en lecture seule de la configuration d'un projet GCP.

Toutes les réponses brutes sont conservées dans `calls[clé] = résultat` (voir http.py) :
c'est la preuve, réanalysable hors ligne avec `gcpaudit analyze raw.json`.

Aucun appel ne modifie l'environnement : uniquement GET, et les POST « lecture »
(getIamPolicy, getAncestry, getEffectiveOrgPolicy).
"""
from __future__ import annotations

import datetime as dt
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from . import __version__

CRM1 = "https://cloudresourcemanager.googleapis.com/v1"
CRM3 = "https://cloudresourcemanager.googleapis.com/v3"
IAM = "https://iam.googleapis.com/v1"
CE = "https://compute.googleapis.com/compute/v1"
GCS = "https://storage.googleapis.com/storage/v1"
SQL = "https://sqladmin.googleapis.com/v1"
BQ = "https://bigquery.googleapis.com/bigquery/v2"
KMS = "https://cloudkms.googleapis.com/v1"
SM = "https://secretmanager.googleapis.com/v1"
LOG = "https://logging.googleapis.com/v2"
MON = "https://monitoring.googleapis.com/v3"
DNS = "https://dns.googleapis.com/dns/v1"
GKE = "https://container.googleapis.com/v1"
GCF = "https://cloudfunctions.googleapis.com/v2"
RUN1 = "https://run.googleapis.com/v1"
RUN2 = "https://run.googleapis.com/v2"
SU = "https://serviceusage.googleapis.com/v1"
OP2 = "https://orgpolicy.googleapis.com/v2"
EC = "https://essentialcontacts.googleapis.com/v1"
AK = "https://apikeys.googleapis.com/v2"
AA = "https://accessapproval.googleapis.com/v1"
CA = "https://cloudasset.googleapis.com/v1"
SCC = "https://securitycenter.googleapis.com/v2"  # v1 retirée par Google (« This API is no longer available »)
PA = "https://policyanalyzer.googleapis.com/v1"
REC = "https://recommender.googleapis.com/v1"
CB = "https://cloudbuild.googleapis.com/v1"
CB2 = "https://cloudbuild.googleapis.com/v2"  # emplacements de Cloud Build (régions des déclencheurs)
AR = "https://artifactregistry.googleapis.com/v1"
PS = "https://pubsub.googleapis.com/v1"
AE = "https://appengine.googleapis.com/v1"
DP = "https://dataproc.googleapis.com/v1"
NB = "https://notebooks.googleapis.com/v2"
CI = "https://cloudidentity.googleapis.com/v1"
OSC = "https://osconfig.googleapis.com/v1"
CAN = "https://containeranalysis.googleapis.com/v1"
ACM = "https://accesscontextmanager.googleapis.com/v1"
MAX_BQ_TABLES = 300

# données partagées entre projets d'une même session (collectées une seule fois)
SHARED_PREFIXES = ("crm.iam.folder:", "crm.iam.org:", "crm.org:", "logging.sinks.folder:",
                   "logging.sinks.organization:", "iam.role:roles/", "iam.role:organizations/", "cloudidentity.",
                   "acm.")
MAX_GROUPS = 60

# Contraintes d'organisation dont l'état effectif est lu (gouvernance + état effectif des contrôles)
ORG_CONSTRAINTS = [
    "iam.disableServiceAccountKeyCreation",
    "iam.disableServiceAccountKeyUpload",
    "iam.allowedPolicyMemberDomains",
    "iam.automaticIamGrantsForDefaultServiceAccounts",
    "compute.requireOsLogin",
    "compute.disableSerialPortAccess",
    "compute.vmExternalIpAccess",
    "compute.skipDefaultNetworkCreation",
    "compute.requireShieldedVm",
    "compute.vmCanIpForward",
    "compute.restrictVpcPeering",
    "storage.uniformBucketLevelAccess",
    "storage.publicAccessPrevention",
    "sql.restrictPublicIp",
    "sql.restrictAuthorizedNetworks",
    "essentialcontacts.allowedContactDomains",
    "gcp.resourceLocations",
    "run.allowedIngress",
    "cloudfunctions.allowedIngressSettings",
    "iam.serviceAccountKeyExpiryHours",
    "iam.disableCrossProjectServiceAccountUsage",
    "compute.disableGuestAttributesAccess",
    "compute.disableNestedVirtualization",
    "compute.trustedImageProjects",
    "compute.restrictProtocolForwardingCreationForTypes",
    "compute.disableVpcExternalIpv6",
    "compute.requireOsConfig",
    "storage.secureHttpTransport",
    "appengine.disableCodeDownload",
]

# Services -> nom d'API (si non activée : rien à collecter, contrôles « non applicables »)
API = {
    "compute": "compute.googleapis.com",
    "storage": ("storage.googleapis.com", "storage-api.googleapis.com", "storage-component.googleapis.com"),
    "sql": "sqladmin.googleapis.com",
    "bigquery": "bigquery.googleapis.com",
    "kms": "cloudkms.googleapis.com",
    "secretmanager": "secretmanager.googleapis.com",
    "logging": "logging.googleapis.com",
    "monitoring": "monitoring.googleapis.com",
    "dns": "dns.googleapis.com",
    "gke": "container.googleapis.com",
    "functions": "cloudfunctions.googleapis.com",
    "run": "run.googleapis.com",
    "apikeys": "apikeys.googleapis.com",
    "iam": "iam.googleapis.com",
    "cloudasset": "cloudasset.googleapis.com",
    "policyanalyzer": "policyanalyzer.googleapis.com",
    "recommender": "recommender.googleapis.com",
    "cloudbuild": "cloudbuild.googleapis.com",
    "artifactregistry": "artifactregistry.googleapis.com",
    "pubsub": "pubsub.googleapis.com",
    "appengine": "appengine.googleapis.com",
    "dataproc": "dataproc.googleapis.com",
    "notebooks": "notebooks.googleapis.com",
    "osconfig": "osconfig.googleapis.com",
    "containeranalysis": ("containeranalysis.googleapis.com", "containerscanning.googleapis.com"),
}

SERVICES = ["project", "iam", "groups", "governance", "compute", "storage", "sql", "bigquery", "kms",
            "secretmanager", "logging", "dns", "gke", "functions", "run", "appengine", "cloudbuild",
            "artifactregistry", "pubsub", "dataproc", "notebooks", "osconfig", "apikeys", "asset", "scc"]


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Collector:
    def __init__(self, client, project: str, threads: int = 4, log=print,
                 only: set | None = None, skip: set | None = None, shared: dict | None = None,
                 max_effective_fw: int = 300):
        self.c = client
        self.p = project
        self.threads = max(1, threads)
        self.log = log
        self.only = only
        self.skip = skip or set()
        self.calls: dict[str, dict] = {}
        self.enabled: set | None = None
        self.number = ""
        self.shared = shared
        self.max_eff = max_effective_fw

    # -- enregistrement ------------------------------------------------------
    def put(self, key: str, res: dict) -> dict:
        self.calls[key] = res
        return res

    def once(self, key: str, fn) -> dict:
        """Appel mutualisé entre projets (IAM des ancêtres, rôles prédéfinis, groupes...)."""
        if self.shared is not None and key.startswith(SHARED_PREFIXES):
            if key not in self.shared:
                r = fn()
                if r.get("status") == "error":
                    return self.put(key, r)  # erreur transitoire : retentée pour le projet suivant
                self.shared[key] = r
            return self.put(key, self.shared[key])
        return self.put(key, fn())

    def get(self, key, url, params=None):
        return self.put(key, self.c.get(url, params))

    def post(self, key, url, body=None, params=None):
        return self.put(key, self.c.post(url, body, params))

    def list(self, key, url, field, params=None, **kw):
        return self.put(key, self.c.paged(url, field, params, **kw))

    def agg(self, key, path, kind):
        return self.put(key, self.c.aggregated(f"{CE}/projects/{self.p}/aggregated/{path}", kind))

    def api_on(self, svc: str) -> bool:
        if self.enabled is None:
            return True  # liste des API inconnue -> on tente
        names = API[svc]
        names = names if isinstance(names, tuple) else (names,)
        return any(n in self.enabled for n in names)

    def off(self, keys, svc):
        for k in keys:
            self.put(k, {"status": "api_off", "api": API[svc] if isinstance(API[svc], str) else API[svc][0]})

    def pmap(self, fn, items):
        items = list(items)
        if not items:
            return []
        with ThreadPoolExecutor(self.threads) as ex:
            return list(ex.map(fn, items))

    def want(self, svc: str) -> bool:
        if svc == "project":
            return True
        if self.only and svc not in self.only:
            return False
        return svc not in self.skip

    # -- orchestration -------------------------------------------------------
    def run(self) -> dict:
        started = utcnow()
        base_stats = dict(self.c.stats)
        self._started, self._base_stats = started, base_stats
        steps = [
            ("project", "Projet, hiérarchie, IAM, API activées", self.c_project),
            ("governance", "Politiques d'organisation, contacts, Access Approval", self.c_governance),
            ("iam", "Comptes de service, clés, rôles, Workload Identity", self.c_iam),
            ("groups", "Membres des groupes (Cloud Identity)", self.c_groups),
            ("compute", "Compute Engine & réseau VPC", self.c_compute),
            ("storage", "Cloud Storage", self.c_storage),
            ("sql", "Cloud SQL", self.c_sql),
            ("bigquery", "BigQuery", self.c_bigquery),
            ("kms", "Cloud KMS", self.c_kms),
            ("secretmanager", "Secret Manager", self.c_secrets),
            ("logging", "Cloud Logging & Monitoring", self.c_logging),
            ("dns", "Cloud DNS", self.c_dns),
            ("gke", "GKE", self.c_gke),
            ("functions", "Cloud Functions", self.c_functions),
            ("run", "Cloud Run", self.c_run),
            ("appengine", "App Engine", self.c_appengine),
            ("cloudbuild", "Cloud Build", self.c_cloudbuild),
            ("artifactregistry", "Artifact Registry", self.c_artifact),
            ("pubsub", "Pub/Sub", self.c_pubsub),
            ("dataproc", "Dataproc", self.c_dataproc),
            ("notebooks", "Vertex AI Workbench", self.c_notebooks),
            ("osconfig", "VM Manager (vulnérabilités OS, correctifs)", self.c_osconfig),
            ("apikeys", "Clés d'API", self.c_apikeys),
            ("asset", "Cloud Asset Inventory", self.c_asset),
            ("scc", "Security Command Center", self.c_scc),
        ]
        for svc, label, fn in steps:
            if not self.want(svc):
                continue
            before = len(self.calls)
            try:
                fn()
            except Exception as e:  # un collecteur cassé ne doit pas tuer l'audit
                self.put(f"_collector_error:{svc}", {"status": "error", "error": f"{type(e).__name__}: {e}"})
            new = list(self.calls.values())[before:]
            bad = sum(1 for r in new if r.get("status") not in ("ok", "api_off", "notfound"))
            off = sum(1 for r in new if r.get("status") == "api_off")
            extra = f"  ({bad} erreur(s)/refus)" if bad else ""
            extra += "  (API non activée)" if off and off == len(new) else ""
            self.log(f"  [+] {label:<55} {len(new):>4} appel(s){extra}")
        return self.result()

    def result(self, interrupted: bool = False) -> dict:
        """raw.json : données collectées (aussi en cas d'interruption : collecte partielle)."""
        base_stats = getattr(self, "_base_stats", {})
        delta = {str(k): v - base_stats.get(k, 0) for k, v in list(self.c.stats.items())}
        meta = {
            "tool": "gcpaudit", "version": __version__, "project": self.p,
            "project_number": self.number, "collected_at": utcnow(), "started_at": getattr(self, "_started", ""),
            "http_stats": {k: delta[k] for k in sorted(delta) if delta[k]},
        }
        if interrupted:
            meta["interrupted"] = True
        # ordre des clés indépendant de l'ordre d'achèvement des requêtes parallèles (--threads)
        return {"meta": meta, "calls": dict(sorted(list(self.calls.items())))}

    # -- projet & hiérarchie -------------------------------------------------
    def c_project(self):
        r = self.get("crm.project", f"{CRM1}/projects/{self.p}")
        if r["status"] == "ok":
            self.number = str(r["data"].get("projectNumber", ""))
        anc = self.post("crm.ancestry", f"{CRM1}/projects/{self.p}:getAncestry")
        self.post("crm.iam", f"{CRM1}/projects/{self.p}:getIamPolicy", {"options": {"requestedPolicyVersion": 3}})
        su = self.list("serviceusage.enabled", f"{SU}/projects/{self.p}/services", "services",
                       {"filter": "state:ENABLED", "pageSize": 200})
        if su["status"] == "ok":
            self.enabled = {s.get("config", {}).get("name") or s.get("name", "").rsplit("/", 1)[-1]
                            for s in su["data"]}
        # ancêtres (IAM hérité, sinks agrégés, audit configs)
        if anc["status"] == "ok":
            for a in anc["data"].get("ancestor", [])[1:]:
                rid = a.get("resourceId", {})
                typ, i = rid.get("type"), rid.get("id")
                body = {"options": {"requestedPolicyVersion": 3}}
                if typ == "folder":
                    self.once(f"crm.iam.folder:{i}", lambda i=i: self.c.post(f"{CRM3}/folders/{i}:getIamPolicy", body))
                elif typ == "organization":
                    self.put("crm.org", self.once(f"crm.org:{i}", lambda i=i: self.c.get(f"{CRM3}/organizations/{i}")))
                    self.once(f"crm.iam.org:{i}", lambda i=i: self.c.post(f"{CRM3}/organizations/{i}:getIamPolicy", body))

    # -- gouvernance ---------------------------------------------------------
    def c_governance(self):
        def one(c):
            r = self.c.get(f"{OP2}/projects/{self.p}/policies/{c}:getEffectivePolicy")
            if r["status"] != "ok":  # repli API v1 (legacy)
                r1 = self.c.post(f"{CRM1}/projects/{self.p}:getEffectiveOrgPolicy", {"constraint": f"constraints/{c}"})
                if r1["status"] == "ok":
                    r1["api"] = "v1"
                    r = r1
            else:
                r["api"] = "v2"
            self.put(f"orgpolicy:{c}", r)
        self.pmap(one, ORG_CONSTRAINTS)
        self.list("contacts.project", f"{EC}/projects/{self.p}/contacts", "contacts")
        self.list("contacts.computed", f"{EC}/projects/{self.p}/contacts:compute", "contacts",
                  {"notificationCategories": ["SECURITY", "TECHNICAL", "SUSPENSION", "LEGAL", "TECHNICAL_INCIDENTS"]})
        self.get("accessapproval.settings", f"{AA}/projects/{self.p}/accessApprovalSettings")
        org = None
        anc = self.calls.get("crm.ancestry", {})
        if anc.get("status") == "ok":
            org = next((a["resourceId"]["id"] for a in anc["data"].get("ancestor", [])
                        if a.get("resourceId", {}).get("type") == "organization"), None)
        if org:
            def acm():
                pol = self.c.paged(f"{ACM}/accessPolicies", "accessPolicies", {"parent": f"organizations/{org}"})
                if pol["status"] != "ok":
                    return pol
                out = []
                for ap in pol["data"]:
                    r = self.c.paged(f"{ACM}/{ap['name']}/servicePerimeters", "servicePerimeters")
                    if r["status"] != "ok":
                        return r
                    out += r["data"]
                return {"status": "ok", "data": out}
            self.put("acm.perimeters", self.once(f"acm.perimeters:{org}", acm))

    # -- IAM -----------------------------------------------------------------
    def c_iam(self):
        if not self.api_on("iam"):
            self.off(["iam.service_accounts", "iam.custom_roles", "iam.wif_pools"], "iam")
            return
        sas = self.list("iam.service_accounts", f"{IAM}/projects/{self.p}/serviceAccounts", "accounts",
                        {"pageSize": 100})
        if sas["status"] == "ok":
            def sa(a):
                e = a["email"]
                self.put(f"iam.sa_keys:{e}", self.c.get(f"{IAM}/projects/{self.p}/serviceAccounts/{e}/keys",
                                                        {"keyTypes": "USER_MANAGED"}))
                self.put(f"iam.sa_iam:{e}", self.c.post(f"{IAM}/projects/{self.p}/serviceAccounts/{e}:getIamPolicy",
                                                        params={"options.requestedPolicyVersion": 3}))
            self.pmap(sa, sas["data"])
        self.list("iam.custom_roles", f"{IAM}/projects/{self.p}/roles", "roles", {"view": "FULL", "pageSize": 300})

        pools = self.list("iam.wif_pools", f"{IAM}/projects/{self.p}/locations/global/workloadIdentityPools",
                          "workloadIdentityPools")
        if pools["status"] == "ok":
            self.pmap(lambda pl: self.put(f"iam.wif_providers:{pl['name']}", self.c.paged(
                f"{IAM}/{pl['name']}/providers", "workloadIdentityPoolProviders")), pools["data"])

        # définitions des rôles utilisés (permissions effectives pour l'analyse d'élévation)
        roles = set()
        for k, r in list(self.calls.items()):
            if r.get("status") == "ok" and (k.startswith("crm.iam") or k.startswith("iam.sa_iam:")):
                for b in (r["data"] or {}).get("bindings", []) or []:
                    roles.add(b.get("role", ""))
        custom = {r["name"] for r in (self.calls["iam.custom_roles"].get("data") or [])} \
            if self.calls["iam.custom_roles"]["status"] == "ok" else set()
        todo = sorted(x for x in roles if x and x not in custom)
        self.pmap(lambda rn: self.once(f"iam.role:{rn}", lambda: self.c.get(f"{IAM}/{rn}")), todo)

        if self.api_on("policyanalyzer"):
            for act in ("serviceAccountKeyLastAuthentication", "serviceAccountLastAuthentication"):
                self.list(f"policyanalyzer.{act}",
                          f"{PA}/projects/{self.p}/locations/global/activityTypes/{act}/activities:query",
                          "activities", {"pageSize": 1000}, max_pages=20)
        else:
            self.off(["policyanalyzer.serviceAccountKeyLastAuthentication",
                      "policyanalyzer.serviceAccountLastAuthentication"], "policyanalyzer")
        if self.api_on("recommender"):
            self.list("recommender.iam", f"{REC}/projects/{self.p}/locations/global/recommenders/"
                      "google.iam.policy.Recommender/recommendations", "recommendations", max_pages=20)
        else:
            self.off(["recommender.iam"], "recommender")

    # -- Compute & réseau ----------------------------------------------------
    def c_compute(self):
        keys = ["compute.project", "compute.instances", "compute.firewalls", "compute.networks",
                "compute.subnetworks", "compute.instance_templates", "compute.disks", "compute.backend_services",
                "compute.target_https_proxies", "compute.target_ssl_proxies", "compute.ssl_policies",
                "compute.forwarding_rules", "compute.network_fw_policies"]
        if not self.api_on("compute"):
            self.off(keys, "compute")
            return
        jobs = [
            lambda: self.get("compute.project", f"{CE}/projects/{self.p}"),
            lambda: self.agg("compute.instances", "instances", "instances"),
            lambda: self.list("compute.firewalls", f"{CE}/projects/{self.p}/global/firewalls", "items",
                              {"maxResults": 500}),
            lambda: self.list("compute.networks", f"{CE}/projects/{self.p}/global/networks", "items"),
            lambda: self.agg("compute.subnetworks", "subnetworks", "subnetworks"),
            lambda: self.agg("compute.instance_templates", "instanceTemplates", "instanceTemplates"),
            lambda: self.agg("compute.disks", "disks", "disks"),
            lambda: self.agg("compute.backend_services", "backendServices", "backendServices"),
            lambda: self.agg("compute.target_https_proxies", "targetHttpsProxies", "targetHttpsProxies"),
            lambda: self.list("compute.target_ssl_proxies", f"{CE}/projects/{self.p}/global/targetSslProxies", "items"),
            lambda: self.agg("compute.ssl_policies", "sslPolicies", "sslPolicies"),
            lambda: self.agg("compute.forwarding_rules", "forwardingRules", "forwardingRules"),
            lambda: self.list("compute.network_fw_policies", f"{CE}/projects/{self.p}/global/firewallPolicies",
                              "items"),
            lambda: self.list("compute.regions", f"{CE}/projects/{self.p}/regions", "items"),
            lambda: self.agg("compute.addresses", "addresses", "addresses"),
            lambda: self.agg("compute.routers", "routers", "routers"),
            lambda: self.agg("compute.vpn_tunnels", "vpnTunnels", "vpnTunnels"),
            lambda: self.agg("compute.vpn_gateways", "vpnGateways", "vpnGateways"),
            lambda: self.agg("compute.migs", "instanceGroupManagers", "instanceGroupManagers"),
            lambda: self.list("compute.images", f"{CE}/projects/{self.p}/global/images", "items"),
            lambda: self.list("compute.snapshots", f"{CE}/projects/{self.p}/global/snapshots", "items"),
        ]
        self.pmap(lambda f: f(), jobs)
        self.c_effective_fw()
        imgs = self.calls.get("compute.images", {})
        if imgs.get("status") == "ok":
            self.pmap(lambda im: self.put(f"compute.image_iam:{im['name']}", self.c.get(
                f"{CE}/projects/{self.p}/global/images/{im['name']}/getIamPolicy",
                {"optionsRequestedPolicyVersion": 3})), imgs["data"])

    def c_effective_fw(self):
        """Pare-feu effectif (VPC + politiques hiérarchiques / réseau) des interfaces à IP publique."""
        inst = self.calls.get("compute.instances", {})
        if inst.get("status") != "ok":
            return
        todo = []
        for i in inst["data"]:
            for nic in i.get("networkInterfaces", []) or []:
                ext = any(ac.get("natIP") for ac in nic.get("accessConfigs", []) or []) or \
                    any(ac.get("externalIpv6") for ac in nic.get("ipv6AccessConfigs", []) or [])
                if ext:
                    todo.append((i["zone"].rsplit("/", 1)[-1], i["name"], nic.get("name", "nic0")))
        skipped = todo[self.max_eff:]
        todo = todo[:self.max_eff]
        self.pmap(lambda t: self.put(f"compute.eff_fw:{t[0]}/{t[1]}/{t[2]}", self.c.get(
            f"{CE}/projects/{self.p}/zones/{t[0]}/instances/{t[1]}/getEffectiveFirewalls",
            {"networkInterface": t[2]})), todo)
        self.put("compute.eff_fw_scope", {"status": "ok", "data": {"queried": len(todo), "skipped": len(skipped)}})

    def regions(self):
        r = self.calls.get("compute.regions", {})
        if r.get("status") == "ok" and r["data"]:
            return [x["name"] for x in r["data"]]
        sub = self.calls.get("compute.subnetworks", {})
        if sub.get("status") == "ok" and sub["data"]:
            return sorted({x.get("region", "").rsplit("/", 1)[-1] for x in sub["data"]})
        return None

    # -- Cloud Storage ---------------------------------------------------------
    def c_storage(self):
        if not self.api_on("storage"):
            self.off(["storage.buckets", "storage.hmac_keys"], "storage")
            return
        b = self.list("storage.buckets", f"{GCS}/b", "items", {"project": self.p, "projection": "noAcl",
                                                                "maxResults": 1000})
        if b["status"] == "ok":
            def one(bk):
                n = bk["name"]
                self.put(f"storage.iam:{n}", self.c.get(f"{GCS}/b/{quote(n, safe='')}/iam",
                                                        {"optionsRequestedPolicyVersion": 3}))
                if not (bk.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled")):
                    self.put(f"storage.default_acl:{n}", self.c.get(f"{GCS}/b/{quote(n, safe='')}/defaultObjectAcl"))
            self.pmap(one, b["data"])
        self.list("storage.hmac_keys", f"{GCS}/projects/{self.p}/hmacKeys", "items")

    # -- Cloud SQL -------------------------------------------------------------
    def c_sql(self):
        if not self.api_on("sql"):
            self.off(["sql.instances"], "sql")
            return
        self.list("sql.instances", f"{SQL}/projects/{self.p}/instances", "items")

    # -- BigQuery --------------------------------------------------------------
    def c_bigquery(self):
        if not self.api_on("bigquery"):
            self.off(["bigquery.datasets"], "bigquery")
            return
        d = self.list("bigquery.datasets", f"{BQ}/projects/{self.p}/datasets", "datasets", {"all": "true"})
        if d["status"] == "ok":
            self.pmap(lambda ds: self.put(
                f"bigquery.dataset:{ds['datasetReference']['datasetId']}",
                self.c.get(f"{BQ}/projects/{self.p}/datasets/{ds['datasetReference']['datasetId']}")), d["data"])
            ids = [ds["datasetReference"]["datasetId"] for ds in d["data"]]
            lists = self.pmap(lambda i: (i, self.c.paged(f"{BQ}/projects/{self.p}/datasets/{i}/tables", "tables",
                                                          {"maxResults": 1000}, max_pages=3)), ids)
            tables, bad = [], 0
            for i, r in lists:
                if r["status"] == "ok":
                    tables += [(i, t["tableReference"]["tableId"]) for t in r["data"]]
                else:
                    bad += 1
            todo = tables[:MAX_BQ_TABLES]
            self.pmap(lambda t: self.put(f"bigquery.table:{t[0]}.{t[1]}", self.c.get(
                f"{BQ}/projects/{self.p}/datasets/{t[0]}/tables/{t[1]}", {"view": "BASIC"})), todo)
            self.put("bigquery.tables_scope", {"status": "ok" if not (bad and bad == len(ids)) else "denied",
                                               "data": {"tables": len(tables), "read": len(todo),
                                                        "datasets_unreadable": bad}})

    # -- KMS -------------------------------------------------------------------
    def c_kms(self):
        if not self.api_on("kms"):
            self.off(["kms.locations"], "kms")
            return
        locs = self.list("kms.locations", f"{KMS}/projects/{self.p}/locations", "locations")
        if locs["status"] != "ok":
            return
        rings_by_loc = self.pmap(lambda l: (l["locationId"], self.c.paged(
            f"{KMS}/projects/{self.p}/locations/{l['locationId']}/keyRings", "keyRings")), locs["data"])
        rings, bad = [], []
        for loc, r in rings_by_loc:
            if r["status"] == "ok":
                rings.extend(r["data"])
            else:
                bad.append({"location": loc, **r})
        bad = [{k: v for k, v in b.items() if k != "data"} for b in bad]
        if bad and not rings and len(bad) == len(rings_by_loc):
            self.put("kms.keyrings", {"status": bad[0]["status"], "error": bad[0].get("error"),
                                      "failed_locations": bad})
            return
        self.put("kms.keyrings", {"status": "ok", "data": rings, **({"failed_locations": bad} if bad else {})})

        def ring(kr):
            n = kr["name"]
            self.put(f"kms.ring_iam:{n}", self.c.get(f"{KMS}/{n}:getIamPolicy",
                                                     {"options.requestedPolicyVersion": 3}))
            ks = self.put(f"kms.keys:{n}", self.c.paged(f"{KMS}/{n}/cryptoKeys", "cryptoKeys"))
            if ks["status"] == "ok":
                for k in ks["data"]:
                    self.put(f"kms.key_iam:{k['name']}", self.c.get(f"{KMS}/{k['name']}:getIamPolicy",
                                                                    {"options.requestedPolicyVersion": 3}))
        self.pmap(ring, rings)

    # -- Secret Manager --------------------------------------------------------
    def c_secrets(self):
        if not self.api_on("secretmanager"):
            self.off(["secretmanager.secrets"], "secretmanager")
            return
        s = self.list("secretmanager.secrets", f"{SM}/projects/{self.p}/secrets", "secrets", {"pageSize": 250})
        if s["status"] == "ok":
            self.pmap(lambda x: self.put(f"secretmanager.iam:{x['name']}", self.c.get(
                f"{SM}/{x['name']}:getIamPolicy", {"options.requestedPolicyVersion": 3})), s["data"])

    # -- Logging & Monitoring ---------------------------------------------------
    def c_logging(self):
        if not self.api_on("logging"):
            self.off(["logging.sinks", "logging.buckets", "logging.metrics"], "logging")
        else:
            self.list("logging.sinks", f"{LOG}/projects/{self.p}/sinks", "sinks")
            self.list("logging.buckets", f"{LOG}/projects/{self.p}/locations/-/buckets", "buckets")
            self.list("logging.metrics", f"{LOG}/projects/{self.p}/metrics", "metrics")
            anc = self.calls.get("crm.ancestry", {})
            if anc.get("status") == "ok":
                for a in anc["data"].get("ancestor", [])[1:]:
                    rid = a.get("resourceId", {})
                    kind = {"folder": "folders", "organization": "organizations"}.get(rid.get("type"))
                    if kind:
                        self.once(f"logging.sinks.{rid['type']}:{rid['id']}",
                                  lambda kind=kind, i=rid["id"]: self.c.paged(f"{LOG}/{kind}/{i}/sinks", "sinks"))
        if not self.api_on("monitoring"):
            self.off(["monitoring.alert_policies"], "monitoring")
        else:
            self.list("monitoring.alert_policies", f"{MON}/projects/{self.p}/alertPolicies", "alertPolicies")

    # -- DNS ---------------------------------------------------------------------
    def c_dns(self):
        if not self.api_on("dns"):
            self.off(["dns.zones", "dns.policies"], "dns")
            return
        self.list("dns.zones", f"{DNS}/projects/{self.p}/managedZones", "managedZones")
        self.list("dns.policies", f"{DNS}/projects/{self.p}/policies", "policies")

    # -- GKE ---------------------------------------------------------------------
    def c_gke(self):
        if not self.api_on("gke"):
            self.off(["gke.clusters"], "gke")
            return
        r = self.c.get(f"{GKE}/projects/{self.p}/locations/-/clusters")
        if r["status"] == "ok":
            d = r["data"] or {}
            r = {"status": "ok", "data": d.get("clusters", []) or []}
            if d.get("missingZones"):
                r["missing_zones"] = d["missingZones"]
        self.put("gke.clusters", r)

    # -- Cloud Functions ---------------------------------------------------------
    def c_functions(self):
        if not self.api_on("functions"):
            self.off(["functions.list"], "functions")
            return
        f = self.list("functions.list", f"{GCF}/projects/{self.p}/locations/-/functions", "functions",
                      {"pageSize": 500})
        if f["status"] == "ok":
            self.pmap(lambda fn: self.put(f"functions.iam:{fn['name']}", self.c.get(
                f"{GCF}/{fn['name']}:getIamPolicy", {"options.requestedPolicyVersion": 3})), f["data"])

    # -- Cloud Run ---------------------------------------------------------------
    def c_run(self):
        if not self.api_on("run"):
            self.off(["run.services"], "run")
            return
        locs = self.c.paged(f"{RUN1}/projects/{self.p}/locations", "locations")
        if locs["status"] != "ok":
            self.put("run.services", locs)
            return
        res = self.pmap(lambda l: (l["locationId"], self.c.paged(
            f"{RUN2}/projects/{self.p}/locations/{l['locationId']}/services", "services")), locs["data"])
        svcs, bad = [], []
        for loc, r in res:
            if r["status"] == "ok":
                svcs.extend(r["data"])
            elif r["status"] != "notfound":
                bad.append({"location": loc, **{k: v for k, v in r.items() if k != "data"}})
        out = {"status": "ok", "data": svcs}
        if bad and not svcs and len(bad) == len(res):
            out = {"status": bad[0]["status"], "error": bad[0].get("error"), "failed_locations": bad}
        elif bad:
            out["failed_locations"] = bad
        self.put("run.services", out)
        self.pmap(lambda s: self.put(f"run.iam:{s['name']}", self.c.get(
            f"{RUN2}/{s['name']}:getIamPolicy", {"options.requestedPolicyVersion": 3})), svcs)

    # -- groupes (Cloud Identity) -----------------------------------------------
    def c_groups(self):
        groups = set()
        for k, r in list(self.calls.items()):
            if r.get("status") == "ok" and (k == "crm.iam" or k.startswith("crm.iam.") or k.startswith("iam.sa_iam:")):
                for b in (r["data"] or {}).get("bindings", []) or []:
                    groups |= {m.split(":", 1)[1] for m in b.get("members", []) or [] if m.startswith("group:")}
        groups = sorted(groups)
        self.put("cloudidentity.scope", {"status": "ok", "data": {"groups": len(groups),
                                                                   "queried": min(len(groups), MAX_GROUPS)}})

        def one(g):
            def fetch():
                lk = self.c.get(f"{CI}/groups:lookup", {"groupKey.id": g})
                if lk["status"] != "ok":
                    return lk
                return self.c.paged(f"{CI}/{lk['data']['name']}/memberships", "memberships",
                                    {"pageSize": 500, "view": "FULL"}, max_pages=10)
            self.once(f"cloudidentity.members:{g}", fetch)
        self.pmap(one, groups[:MAX_GROUPS])
        # nature des contacts essentiels (groupe Google ou compte nominatif)
        emails = set()
        for k in ("contacts.computed", "contacts.project"):
            r = self.calls.get(k, {})
            if r.get("status") == "ok":
                emails |= {x.get("email") for x in r["data"] if x.get("email")}
        self.pmap(lambda em: self.once(f"cloudidentity.lookup:{em}", lambda: self.c.get(
            f"{CI}/groups:lookup", {"groupKey.id": em})), sorted(emails))

    # -- App Engine ----------------------------------------------------------------
    def c_appengine(self):
        if not self.api_on("appengine"):
            self.off(["appengine.app"], "appengine")
            return
        app = self.get("appengine.app", f"{AE}/apps/{self.p}")
        if app["status"] != "ok":
            return
        self.list("appengine.firewall", f"{AE}/apps/{self.p}/firewall/ingressRules", "ingressRules")
        svcs = self.list("appengine.services", f"{AE}/apps/{self.p}/services", "services")
        if svcs["status"] == "ok":
            self.pmap(lambda sv: self.put(f"appengine.versions:{sv['id']}", self.c.paged(
                f"{AE}/apps/{self.p}/services/{sv['id']}/versions", "versions", {"view": "FULL", "pageSize": 200},
                max_pages=5)), svcs["data"])

    # -- Cloud Build -----------------------------------------------------------------
    def c_cloudbuild(self):
        if not self.api_on("cloudbuild"):
            self.off(["cloudbuild.triggers"], "cloudbuild")
            return
        self.get("cloudbuild.default_sa", f"{CB}/projects/{self.p}/locations/global/defaultServiceAccount")
        regions = self.regions()
        if regions is None:  # régions Compute inconnues (API désactivée ou illisible) : celles de Cloud Build
            lr = self.c.paged(f"{CB2}/projects/{self.p}/locations", "locations")
            if lr["status"] == "ok":
                regions = sorted({str(x.get("locationId")) for x in lr["data"]
                                  if x.get("locationId") and x.get("locationId") != "global"})
        locs = ["global"] + (regions or [])
        res = self.pmap(lambda l: (l, self.c.paged(f"{CB}/projects/{self.p}/locations/{l}/triggers", "triggers")), locs)
        merged = self._merge_regional(res)
        if regions is None and merged.get("status") == "ok":
            merged["truncated"] = True  # déclencheurs régionaux non listés : données partielles
        self.put("cloudbuild.triggers", merged)

    def _merge_regional(self, res):
        items, bad = [], []
        for loc, r in res:
            if r["status"] == "ok":
                items.extend(r["data"])
            elif r["status"] != "notfound":
                bad.append({"location": loc, **{k: v for k, v in r.items() if k != "data"}})
        if bad and not items and len(bad) == len(res):
            return {"status": bad[0]["status"], "error": bad[0].get("error"), "failed_locations": bad}
        out = {"status": "ok", "data": items}
        if bad:
            out["failed_locations"] = bad
        return out

    # -- Artifact Registry -----------------------------------------------------------
    def c_artifact(self):
        if not self.api_on("artifactregistry"):
            self.off(["artifactregistry.repos"], "artifactregistry")
            return
        locs = self.c.paged(f"{AR}/projects/{self.p}/locations", "locations")
        if locs["status"] != "ok":
            self.put("artifactregistry.repos", locs)
            return
        res = self.pmap(lambda l: (l["locationId"], self.c.paged(
            f"{AR}/projects/{self.p}/locations/{l['locationId']}/repositories", "repositories")), locs["data"])
        repos = self.put("artifactregistry.repos", self._merge_regional(res))
        if self.api_on("containeranalysis"):
            self.list("containeranalysis.vulns", f"{CAN}/projects/{self.p}/occurrences", "occurrences",
                      {"filter": 'kind="VULNERABILITY"', "pageSize": 1000}, max_pages=10)
        else:
            self.off(["containeranalysis.vulns"], "containeranalysis")
        if repos["status"] == "ok":
            self.pmap(lambda rp: self.put(f"artifactregistry.iam:{rp['name']}", self.c.get(
                f"{AR}/{rp['name']}:getIamPolicy", {"options.requestedPolicyVersion": 3})), repos["data"])

    # -- Pub/Sub ---------------------------------------------------------------------
    def c_pubsub(self):
        if not self.api_on("pubsub"):
            self.off(["pubsub.topics", "pubsub.subscriptions"], "pubsub")
            return
        for kind in ("topics", "subscriptions"):
            r = self.list(f"pubsub.{kind}", f"{PS}/projects/{self.p}/{kind}", kind, {"pageSize": 500}, max_pages=10)
            if r["status"] == "ok":
                self.pmap(lambda x, kind=kind: self.put(f"pubsub.iam:{x['name']}", self.c.get(
                    f"{PS}/{quote(x['name'], safe='/:@-._~+')}:getIamPolicy",
                    {"options.requestedPolicyVersion": 3})), r["data"])

    # -- Dataproc --------------------------------------------------------------------
    def c_dataproc(self):
        if not self.api_on("dataproc"):
            self.off(["dataproc.clusters"], "dataproc")
            return
        regs = self.regions()
        if not regs:
            self.put("dataproc.clusters", {"status": "error", "error": "liste des régions indisponible"})
            return
        res = self.pmap(lambda r: (r, self.c.paged(f"{DP}/projects/{self.p}/regions/{r}/clusters", "clusters")), regs)
        self.put("dataproc.clusters", self._merge_regional(res))

    # -- Vertex AI Workbench -----------------------------------------------------------
    def c_notebooks(self):
        if not self.api_on("notebooks"):
            self.off(["notebooks.instances"], "notebooks")
            return
        r = self.c.paged(f"{NB}/projects/{self.p}/locations/-/instances", "instances")
        if r["status"] != "ok":  # repli : zone par zone
            locs = self.c.paged(f"{NB}/projects/{self.p}/locations", "locations", max_pages=10)
            if locs["status"] == "ok":
                res = self.pmap(lambda l: (l["locationId"], self.c.paged(
                    f"{NB}/projects/{self.p}/locations/{l['locationId']}/instances", "instances")), locs["data"])
                r = self._merge_regional(res)
        self.put("notebooks.instances", r)

    # -- VM Manager / OS Config -------------------------------------------------------
    def c_osconfig(self):
        if not self.api_on("osconfig"):
            self.off(["osconfig.vulns", "osconfig.inventories", "osconfig.patch_deployments"], "osconfig")
            return
        self.list("osconfig.patch_deployments", f"{OSC}/projects/{self.p}/patchDeployments", "patchDeployments")
        inst = self.calls.get("compute.instances", {})
        if inst.get("status") not in ("ok", "api_off"):  # VM inconnues : pas de liste vide fabriquée
            for k in ("osconfig.vulns", "osconfig.inventories"):
                self.put(k, {"status": "error", "error": "inventaire des VM (compute.instances) illisible : zones à "
                                                         "interroger inconnues"})
            return
        zones = sorted({i["zone"].rsplit("/", 1)[-1] for i in inst.get("data") or []}) if inst.get("status") == "ok" else []
        if not zones:
            self.put("osconfig.vulns", {"status": "ok", "data": []})
            self.put("osconfig.inventories", {"status": "ok", "data": []})
            return
        for key, path, field, params in (
                ("osconfig.vulns", "vulnerabilityReports", "vulnerabilityReports", {"pageSize": 100}),
                ("osconfig.inventories", "inventories", "inventories", {"pageSize": 100, "view": "BASIC"})):
            res = self.pmap(lambda z: (z, self.c.paged(f"{OSC}/projects/{self.p}/locations/{z}/instances/-/{path}",
                                                       field, params, max_pages=20)), zones)
            self.put(key, self._merge_regional(res))

    # -- API keys ----------------------------------------------------------------
    def c_apikeys(self):
        if not self.api_on("apikeys"):
            self.off(["apikeys.keys"], "apikeys")
            return
        self.list("apikeys.keys", f"{AK}/projects/{self.p}/locations/global/keys", "keys", {"pageSize": 300})

    # -- Cloud Asset -------------------------------------------------------------
    def c_asset(self):
        self.list("asset.public_iam", f"{CA}/projects/{self.p}:searchAllIamPolicies", "results",
                  {"query": "policy:(allUsers OR allAuthenticatedUsers)", "pageSize": 500}, max_pages=20)
        self.list("asset.resources", f"{CA}/projects/{self.p}:searchAllResources", "results",
                  {"pageSize": 500, "readMask": "name,assetType,location,state,labels,displayName,createTime"},
                  max_pages=40)

    # -- Security Command Center -------------------------------------------------
    def c_scc(self):
        self.list("scc.findings", f"{SCC}/projects/{self.p}/sources/-/findings", "listFindingsResults",
                  {"filter": 'state="ACTIVE" AND NOT mute="MUTED"', "pageSize": 1000}, max_pages=5)


# --------------------------------------------------------------------------------------
def list_projects(client) -> dict:
    """Projets visibles par l'identité (Resource Manager v3 search, repli v1)."""
    r = client.paged(f"{CRM3}/projects:search", "projects", {"query": "state:ACTIVE", "pageSize": 500})
    if r["status"] == "ok":
        return {"status": "ok", "data": [{"id": p.get("projectId"), "name": p.get("displayName", ""),
                                          "number": p.get("name", "").split("/")[-1], "parent": p.get("parent", "")}
                                         for p in r["data"]]}
    r1 = client.paged(f"{CRM1}/projects", "projects", {"filter": "lifecycleState:ACTIVE"})
    if r1["status"] == "ok":
        return {"status": "ok", "data": [{"id": p.get("projectId"), "name": p.get("name", ""),
                                          "number": p.get("projectNumber", ""),
                                          "parent": "{type}s/{id}".format(**p["parent"]) if p.get("parent") else ""}
                                         for p in r1["data"]]}
    return r


SAFE_ID = re.compile(r"^[a-z][a-z0-9\-:.]{4,62}$")
PROJECT_NUMBER = re.compile(r"^[0-9]{1,20}$")  # numéro de projet : résolu en ID (cli.resolve_projects)
# caractères invisibles laissés par un copier-coller (Teams, Outlook, Excel) et guillemets transmis tels quels par
# cmd.exe (-p 'proj-a,proj-b') ou typographiques
_INVISIBLE = dict.fromkeys(map(ord, "\u00ad\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
                                     "\u2060\u2066\u2067\u2068\u2069\ufeff"))
_QUOTES = "'\"`\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f\u00ab\u00bb"


def project_ref_ok(s: str) -> bool:
    """ID de projet ou numéro de projet."""
    return bool(SAFE_ID.fullmatch(s) or PROJECT_NUMBER.fullmatch(s))


def project_ref(s: str) -> str:
    """Projet saisi (--project, saisie guidée) nettoyé : caractères invisibles, espaces et guillemets autour ;
    en minuscules s'il devient ainsi un ID valide (un ID de projet n'a pas de majuscule). Sinon laissé tel quel,
    pour le message d'erreur."""
    s = s.translate(_INVISIBLE)
    prev = None
    while s != prev:
        prev, s = s, s.strip().strip(_QUOTES)
    low = s.lower() if s.isascii() else s
    return low if project_ref_ok(low) else s


def split_projects(s) -> list:
    """Liste --project (virgules) nettoyée ; éléments vides retirés."""
    return [x for x in (project_ref(p) for p in (s or "").split(",")) if x]
