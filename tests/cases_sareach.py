"""Collecte de référence des accès aux comptes de service (gcpaudit.sareach : PE-002, PE-004, PE-005, CB-002) :
partagée par tests/test_engine.py et par le jeu de parité Go (go/tools/gen_extra_fixtures.py).

Projet acme-prod (dossier 222, organisation 111), création de clés et usage inter-projets des comptes bloqués :
  * comptes du projet : admin (projectIamAdmin), builder (storage.admin, compte par défaut des builds), app (jeton
    sur admin : chaîne), hop (jeton sur admin ; dan n'a sur hop qu'implicitDelegation), runner (jeton sur un compte
    d'un autre projet propriétaire du dossier 333, lu par Cloud Asset : chaîne), tokenonly (TokenCreator au niveau du
    projet : arêtes, pas de privilège propre), oidc (jeton OIDC seulement, organisation), orgtoken (TokenCreator au
    niveau du dossier : privilège) ;
  * compte Terraform d'un projet d'amorçage (éditeur du dossier, propriétaire du projet d'amorçage) ;
  * ressources : VM (métadonnées, OS Login, script de démarrage dans un bucket du projet ou hors projet, VM Manager,
    scopes limités, compte d'un autre projet), clusters GKE (serveur de métadonnées exposé, Workload Identity,
    Autopilot), Cloud Run, fonctions (1re et 2e génération), Dataproc, App Engine, builds et déclencheurs,
    Deployment Manager.
"""
from __future__ import annotations

import copy

P, N, ORG, FOLDER = "acme-prod", "123456789012", "111", "222"
SEED, SEED_N = "acme-seed", "555555555555"
CP = "https://www.googleapis.com/auth/cloud-platform"
ZONE = f"https://www.googleapis.com/compute/v1/projects/{P}/zones/europe-west1-b"
CRM = "//cloudresourcemanager.googleapis.com"


def sa(name, project=P):
    return f"{name}@{project}.iam.gserviceaccount.com"


ADMIN, APP, RUNNER, BUILDER = sa("admin"), sa("app"), sa("runner"), sa("builder")
TOKENONLY, OIDCSA, ORGTOKEN, HOP = sa("tokenonly"), sa("oidc"), sa("orgtoken"), sa("hop")
DEF_SA = f"{N}-compute@developer.gserviceaccount.com"
AE_SA = f"{P}@appspot.gserviceaccount.com"
LEGACY_CB = f"{N}@cloudbuild.gserviceaccount.com"
APIS_SA = f"{N}@cloudservices.gserviceaccount.com"
TF = sa("terraform", SEED)
X_OTHER = sa("x", "other-proj")
EXT_DENIED = sa("reader", "partner-proj")
EXT_ABSENT = sa("legacy", "old-proj")
EXPIRED = {"title": "old", "expression": "request.time < timestamp('2024-03-01T00:00:00Z')"}
ACTIVE = {"title": "workdays", "expression": "request.time.getDayOfWeek('Europe/Paris') < 5"}
CB_AGENT = f"service-{N}@gcp-sa-cloudbuild.iam.gserviceaccount.com"
WIF_SET = (f"principalSet://iam.googleapis.com/projects/{SEED_N}/locations/global/workloadIdentityPools/github/"
           "attribute.repository/acme/infra")


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def denied():
    return {"status": "denied", "http": 403, "error": "Permission denied"}


def b(role, *members, cond=None):
    x = {"role": role, "members": list(members)}
    if cond:
        x["condition"] = cond
    return x


def role(*perms):
    return ok({"includedPermissions": list(perms)})


def u(name):
    return f"user:{name}@acme.com"


def sam(e):
    return f"serviceAccount:{e}"


def vm(name, vid, email, scopes=(CP,), meta=(), **kw):
    i = {"name": name, "id": vid, "zone": ZONE, "status": "RUNNING",
         "serviceAccounts": [{"email": email, "scopes": list(scopes)}] if email else [],
         "networkInterfaces": [{"name": "nic0", "network": f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks/vpc"}],
         "metadata": {"items": [{"key": k, "value": v} for k, v in meta]}}
    i.update(kw)
    return i


def asset(kind, rid, role_, member, project=None):
    types = {"projects": "cloudresourcemanager.googleapis.com/Project",
             "folders": "cloudresourcemanager.googleapis.com/Folder",
             "organizations": "cloudresourcemanager.googleapis.com/Organization"}
    x = {"resource": f"{CRM}/{kind}/{rid}", "assetType": types[kind],
         "policy": {"bindings": [{"role": role_, "members": [sam(member)]}]}}
    if project:
        x["project"] = f"projects/{project}"
    return x


def sa_asset(owner_project, target, role_, member, project_number="999"):
    return {"resource": f"//iam.googleapis.com/projects/{owner_project}/serviceAccounts/{target}",
            "assetType": "iam.googleapis.com/ServiceAccount", "project": f"projects/{project_number}",
            "policy": {"bindings": [{"role": role_, "members": [sam(member)]}]}}


def orgpol(name, enforce):
    return ok({"name": f"projects/{N}/policies/{name}", "spec": {"rules": [{"enforce": enforce}]}}, api="v2")


def calls() -> dict:
    run_a = f"projects/{P}/locations/europe-west1/services/svc-a"
    run_d = f"projects/{P}/locations/europe-west1/services/svc-default"
    fn1 = f"projects/{P}/locations/europe-west1/functions/fn-gen1"
    fn2 = f"projects/{P}/locations/europe-west1/functions/fn-gen2"
    c = {
        "crm.project": ok({"projectId": P, "projectNumber": N, "name": P, "parent": {"type": "folder", "id": FOLDER}}),
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": P}},
                                         {"resourceId": {"type": "folder", "id": FOLDER}},
                                         {"resourceId": {"type": "organization", "id": ORG}}]}),
        "crm.org": ok({"name": f"organizations/{ORG}", "displayName": "acme.com"}),
        "crm.iam": ok({"bindings": [
            b("roles/owner", u("alice")),
            b("roles/editor", sam(DEF_SA), sam(APIS_SA), sam(LEGACY_CB)),
            b("roles/resourcemanager.projectIamAdmin", sam(ADMIN)),
            b("roles/storage.admin", sam(BUILDER)),
            b("roles/iam.serviceAccountTokenCreator", sam(TOKENONLY)),
            b("roles/compute.instanceAdmin.v1", u("vera"), "group:ops@acme.com"),
            b("roles/compute.instanceAdmin.v1", u("condvm"), cond=ACTIVE),
            b("roles/compute.instanceAdmin.v1", u("old"), cond=EXPIRED),
            b("roles/iam.serviceAccountUser", u("pat"), "group:ops@acme.com", u("fred")),
            b("roles/iam.serviceAccountUser", u("condvm"), cond=ACTIVE),
            b("roles/cloudbuild.builds.editor", u("bob"), u("pat")),
            b("roles/dataproc.editor", u("dora")),
            b("roles/appengine.deployer", u("abe")),
            b("roles/deploymentmanager.editor", u("dmu")),
            b("roles/container.developer", u("kate")),
            b("roles/osconfig.patchJobExecutor", u("otto")),
            b("roles/viewer", sam(EXT_DENIED), sam(EXT_ABSENT), "deleted:user:gone@acme.com?uid=1"),
        ]}),
        f"crm.iam.folder:{FOLDER}": ok({"bindings": [
            b("roles/iam.serviceAccountUser", u("dora")),
            b("roles/iam.serviceAccountTokenCreator", sam(ORGTOKEN)),
            b("roles/editor", sam(TF))]}),
        f"crm.iam.org:{ORG}": ok({"bindings": [b("roles/iam.serviceAccountOpenIdTokenCreator", sam(OIDCSA))]}),
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/{s}", "config": {"name": s}} for s in (
            "compute.googleapis.com", "iam.googleapis.com", "container.googleapis.com", "run.googleapis.com",
            "cloudfunctions.googleapis.com", "dataproc.googleapis.com", "appengine.googleapis.com",
            "cloudbuild.googleapis.com", "deploymentmanager.googleapis.com", "osconfig.googleapis.com",
            "storage.googleapis.com")]),
        "orgpolicy:iam.disableServiceAccountKeyCreation": orgpol("iam.disableServiceAccountKeyCreation", True),
        "orgpolicy:iam.disableCrossProjectServiceAccountUsage": orgpol("iam.disableCrossProjectServiceAccountUsage", True),
        # IAM
        "iam.service_accounts": ok([{"email": e} for e in (ADMIN, APP, RUNNER, BUILDER, TOKENONLY, OIDCSA, ORGTOKEN,
                                                           HOP)]),
        "iam.custom_roles": ok([{"name": f"projects/{P}/roles/delegonly", "title": "Delegation only",
                                 "includedPermissions": ["iam.serviceAccounts.implicitDelegation"]}]),
        f"iam.sa_iam:{ADMIN}": ok({"bindings": [
            b("roles/iam.serviceAccountTokenCreator", sam(APP), sam(HOP)),
            b("roles/iam.serviceAccountKeyAdmin", u("kim")),
            b("roles/iam.serviceAccountUser", u("ulysse"), u("vera"), u("rita"), sam(CB_AGENT)),
            b("roles/iam.serviceAccountOpenIdTokenCreator", u("olga")),
            b("roles/iam.serviceAccountAdmin", u("sam")),
            b("roles/iam.serviceAccountTokenCreator", u("exp"), cond=EXPIRED),
            b("roles/iam.serviceAccountTokenCreator", u("cond"), cond=ACTIVE)]}),
        f"iam.sa_iam:{APP}": denied(),
        f"iam.sa_iam:{RUNNER}": ok({}),
        f"iam.sa_iam:{BUILDER}": ok({"bindings": [b("roles/iam.serviceAccountUser", u("bob"))]}),
        f"iam.sa_iam:{TOKENONLY}": ok({}),
        f"iam.sa_iam:{OIDCSA}": ok({}),
        f"iam.sa_iam:{ORGTOKEN}": ok({}),
        f"iam.sa_iam:{HOP}": ok({"bindings": [b(f"projects/{P}/roles/delegonly", u("dan"))]}),
        "iam.ext_sa_scope": ok({"accounts": 2, "queried": 2}),
        f"iam.ext_sa_iam:{TF}": ok({"bindings": [
            b("roles/iam.serviceAccountTokenCreator", "group:platform@acme.com", cond=ACTIVE),
            b("roles/iam.workloadIdentityUser", WIF_SET),
            b("roles/iam.serviceAccountUser", "group:ops@acme.com", u("ulysse"))]}),
        f"iam.ext_sa_iam:{EXT_DENIED}": denied(),
        "iam.role:roles/owner": role("resourcemanager.projects.setIamPolicy"),
        "iam.role:roles/editor": role("iam.serviceAccounts.actAs", "compute.instances.create",
                                      "compute.instances.setMetadata", "cloudbuild.builds.create",
                                      "container.pods.create"),
        "iam.role:roles/resourcemanager.projectIamAdmin": role("resourcemanager.projects.setIamPolicy"),
        "iam.role:roles/storage.admin": role("storage.buckets.setIamPolicy", "storage.objects.create",
                                             "storage.objects.delete"),
        "iam.role:roles/iam.serviceAccountTokenCreator": role(
            "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken",
            "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt"),
        "iam.role:roles/iam.serviceAccountOpenIdTokenCreator": role("iam.serviceAccounts.getOpenIdToken"),
        "iam.role:roles/iam.serviceAccountKeyAdmin": role("iam.serviceAccountKeys.create"),
        "iam.role:roles/iam.serviceAccountUser": role("iam.serviceAccounts.actAs"),
        "iam.role:roles/iam.serviceAccountAdmin": role("iam.serviceAccounts.setIamPolicy"),
        "iam.role:roles/compute.instanceAdmin.v1": role("compute.instances.setMetadata", "compute.instances.create",
                                                        "compute.instances.osAdminLogin",
                                                        "compute.projects.setCommonInstanceMetadata"),
        "iam.role:roles/cloudbuild.builds.editor": role("cloudbuild.builds.create", "cloudbuild.builds.update"),
        "iam.role:roles/dataproc.editor": role("dataproc.jobs.create", "dataproc.clusters.create"),
        "iam.role:roles/appengine.deployer": role("appengine.versions.create"),
        "iam.role:roles/deploymentmanager.editor": role("deploymentmanager.deployments.create"),
        "iam.role:roles/container.developer": role("container.pods.create", "container.pods.exec"),
        "iam.role:roles/osconfig.patchJobExecutor": role("osconfig.patchJobs.exec"),
        "iam.role:roles/viewer": role("compute.instances.get"),
        # Compute (VM Manager activé au niveau du projet)
        "compute.project": ok({"name": P, "commonInstanceMetadata": {"items": [{"key": "enable-osconfig",
                                                                                "value": "FALSE"}]}}),
        "compute.instances": ok([
            vm("web", "1", RUNNER, meta=[("enable-oslogin", "TRUE")]),
            vm("ops-vm", "2", ADMIN, meta=[("startup-script-url", "gs://acme-scripts/boot.sh"),
                                           ("enable-osconfig", "true")]),
            vm("limited-vm", "3", ADMIN, scopes=("https://www.googleapis.com/auth/devstorage.read_only",)),
            vm("foreign-vm", "4", TF),
            vm("ext-script", "5", DEF_SA, meta=[("startup-script-url",
                                                 "https://storage.googleapis.com/other-bucket/x.sh")]),
            vm("nosa", "6", None),
            vm("gke-c1-p1-node", "7", DEF_SA, labels={"goog-gke-node": ""})]),
        "storage.buckets": ok([{"name": "acme-scripts", "location": "EU"}]),
        "storage.iam:acme-scripts": ok({"bindings": [
            b("roles/storage.objectAdmin", u("ivan")),
            b("roles/storage.legacyBucketOwner", f"projectOwner:{P}"),
            b("roles/storage.objectCreator", u("cara")),
            b("roles/storage.objectAdmin", u("condb"), cond=ACTIVE)]}),
        # GKE
        "gke.clusters": ok([
            {"name": "c1", "location": "europe-west1", "nodePools": [
                {"name": "p1", "config": {"serviceAccount": "default", "oauthScopes": [CP]}},
                {"name": "p2", "config": {"serviceAccount": BUILDER, "oauthScopes": [CP],
                                          "workloadMetadataConfig": {"mode": "GKE_METADATA"}}},
                {"name": "p3", "config": {"serviceAccount": RUNNER,
                                          "oauthScopes": ["https://www.googleapis.com/auth/logging.write"]}}]},
            {"name": "auto", "location": "europe-west1", "autopilot": {"enabled": True},
             "nodePools": [{"name": "default-pool", "config": {"serviceAccount": ADMIN, "oauthScopes": [CP]}}]},
            {"name": "wi", "location": "europe-west1", "workloadIdentityConfig": {"workloadPool": f"{P}.svc.id.goog"},
             "nodePools": [{"name": "np", "config": {"serviceAccount": ADMIN, "oauthScopes": [CP]}}]},
            {"name": "legacy", "location": "europe-west1", "nodePools": [
                {"name": "old", "config": {"serviceAccount": ADMIN, "oauthScopes": [CP],
                                           "workloadMetadataConfig": {"nodeMetadata": "SECURE"}}}]}]),
        # serverless
        "run.services": ok([{"name": run_a, "template": {"serviceAccount": ADMIN}}, {"name": run_d, "template": {}}]),
        f"run.iam:{run_a}": ok({"bindings": [b("roles/run.developer", u("rita"))]}),
        f"run.iam:{run_d}": denied(),
        "functions.list": ok([{"name": fn1, "environment": "GEN_1"},
                              {"name": fn2, "environment": "GEN_2", "serviceConfig": {"serviceAccountEmail": RUNNER}}]),
        f"functions.iam:{fn1}": ok({}),
        f"functions.iam:{fn2}": ok({"bindings": [b("roles/cloudfunctions.developer", u("fred"))]}),
        "dataproc.clusters": ok([{"clusterName": "dp", "config": {"gceClusterConfig": {"serviceAccount": ADMIN}}}]),
        "appengine.app": ok({"id": P, "servingStatus": "SERVING"}),
        "appengine.services": ok([{"id": "api"}, {"id": "default"}]),
        "appengine.versions:default": ok([{"id": "v1"}]),
        "appengine.versions:api": ok([{"id": "v2", "serviceAccount": ADMIN}]),
        # Cloud Build : compte par défaut builder ; déclencheurs avec d'autres comptes
        "cloudbuild.default_sa": ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{BUILDER}"}),
        "cloudbuild.triggers": ok([
            {"name": "t-legacy", "id": "1", "github": {"owner": "acme", "name": "app", "push": {"branch": "^main$"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{LEGACY_CB}"},
            {"name": "t-dis", "id": "2", "disabled": True, "serviceAccount": f"projects/{P}/serviceAccounts/{ADMIN}",
             "github": {"owner": "acme", "name": "app", "pullRequest": {"branch": ".*"}}},
            {"name": "t-pubsub", "id": "3", "pubsubConfig": {"topic": f"projects/{P}/topics/deploy"},
             "serviceAccount": f"projects/{P}/serviceAccounts/{ADMIN}"},
            {"name": "t-webhook", "id": "4", "webhookConfig": {}, "serviceAccount": BUILDER},
            {"name": "t-manual", "id": "5", "sourceToBuild": {"uri": "https://github.com/acme/app", "ref": "main"}},
            {"name": "t-tag", "id": "6", "triggerTemplate": {"repoName": "app", "tagName": "v.*"},
             "serviceAccount": f"projects/{P}/serviceAccounts/{RUNNER}"},
            {"name": "t-gitlab", "id": "7", "gitlabEnterpriseEventsConfig": {"push": {"branch": "main"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{TF}"},
            {"name": "t-pr2", "id": "8", "repositoryEventConfig": {"pullRequest": {"branch": "^main$"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{ADMIN}"}]),
        # droits hors du projet (Cloud Asset)
        "asset.sa_iam_scope": ok({"scope": f"organizations/{ORG}", "accounts": 7, "queried": 7, "second_level": 1,
                                  "second_level_queried": 1}),
        f"asset.sa_iam:{ADMIN}": ok([asset("projects", N, "roles/resourcemanager.projectIamAdmin", ADMIN, N),
                                     asset("folders", FOLDER, "roles/browser", ADMIN)]),
        f"asset.sa_iam:{APP}": ok([]),
        f"asset.sa_iam:{RUNNER}": ok([
            asset("projects", "999", "roles/viewer", RUNNER, "999"),
            sa_asset("other-proj", X_OTHER, "roles/iam.serviceAccountTokenCreator", RUNNER),
            sa_asset("other-proj", "112233445566778899", "roles/iam.serviceAccountTokenCreator", RUNNER)]),
        f"asset.sa_iam:{X_OTHER}": ok([asset("folders", "333", "roles/owner", X_OTHER)]),
        f"asset.sa_iam:{TF}": ok([asset("projects", SEED_N, "roles/owner", TF, SEED_N),
                                  asset("folders", FOLDER, "roles/editor", TF),
                                  asset("organizations", ORG, "roles/orgpolicy.policyAdmin", TF)]),
        f"asset.sa_iam:{BUILDER}": denied(),
        f"asset.sa_iam:{LEGACY_CB}": ok([asset("projects", P, "roles/editor", LEGACY_CB, N)]),
    }
    return c


def build() -> dict:
    return {"meta": {"tool": "gcpaudit", "version": "test", "project": P, "project_number": N,
                     "collected_at": "2026-12-05T10:00:00Z"}, "calls": copy.deepcopy(calls())}


# --------------------------------------------------------------------------- variantes (branches complémentaires)
S1, S2, S3, S4 = sa("s1"), sa("s2"), sa("s3"), sa("s4")


def build_variant() -> dict:
    """Base + liaisons expirées ou conditionnelles (politique de bucket, actAs sur le compte, résultats Cloud Asset),
    chaîne à plusieurs chemins (s1 → s2 → s3 et s1 → s3 → s4, s4 administrateur de la sécurité), compte Cloud Build
    hérité sans rôle d'administration dans le projet mais propriétaire d'un autre projet (PE-004)."""
    raw = build()
    c = raw["calls"]
    pol = c["crm.iam"]["data"]["bindings"]
    for x in pol:
        if x["role"] == "roles/editor":
            x["members"].remove(sam(LEGACY_CB))
    pol += [b("roles/cloudbuild.builds.builder", sam(LEGACY_CB)),
            b("roles/compute.instanceAdmin.v1", u("vic"), u("vic2")),
            b("roles/iam.securityAdmin", sam(S4))]
    c["iam.role:roles/cloudbuild.builds.builder"] = role("cloudbuild.builds.create", "storage.objects.create")
    c["iam.role:roles/iam.securityAdmin"] = role("resourcemanager.projects.setIamPolicy")
    c[f"asset.sa_iam:{LEGACY_CB}"] = ok([asset("projects", "444444444444", "roles/owner", LEGACY_CB, "444444444444")])
    c["storage.iam:acme-scripts"]["data"]["bindings"].append(b("roles/storage.objectAdmin", u("expb"), cond=EXPIRED))
    c[f"iam.sa_iam:{ADMIN}"]["data"]["bindings"] += [b("roles/iam.serviceAccountUser", u("vic"), cond=ACTIVE),
                                                     b("roles/iam.serviceAccountUser", u("vic2"), cond=EXPIRED)]
    c[f"asset.sa_iam:{RUNNER}"]["data"].append(
        {"resource": f"//iam.googleapis.com/projects/other-proj/serviceAccounts/{sa('z', 'other-proj')}",
         "assetType": "iam.googleapis.com/ServiceAccount",
         "policy": {"bindings": [b("roles/iam.serviceAccountTokenCreator", sam(RUNNER), cond=ACTIVE),
                                 b("roles/iam.serviceAccountTokenCreator", u("zed"))]}})
    c[f"asset.sa_iam:{TF}"]["data"].append(
        {"resource": f"{CRM}/projects/777", "assetType": "cloudresourcemanager.googleapis.com/Project",
         "policy": {"bindings": [b("roles/owner", sam(TF), cond=ACTIVE), b("roles/owner", u("someone"))]}})
    c["iam.service_accounts"]["data"] += [{"email": e} for e in (S1, S2, S3, S4)]
    c[f"iam.sa_iam:{S1}"] = ok({"bindings": [b("roles/iam.serviceAccountTokenCreator", u("sid"))]})
    c[f"iam.sa_iam:{S2}"] = ok({"bindings": [b("roles/iam.serviceAccountTokenCreator", sam(S1))]})
    c[f"iam.sa_iam:{S3}"] = ok({"bindings": [b("roles/iam.serviceAccountTokenCreator", sam(S1), sam(S2))]})
    c[f"iam.sa_iam:{S4}"] = ok({"bindings": [b("roles/iam.serviceAccountTokenCreator", sam(S3))]})
    return raw


def build_no_number() -> dict:
    """Base sans numéro de projet connu (méta, crm.project, API activées) : comptes par défaut inconnus."""
    raw = build()
    del raw["meta"]["project_number"]
    c = raw["calls"]
    del c["crm.project"]["data"]["projectNumber"]
    c["serviceusage.enabled"] = denied()
    return raw


def build_cond_only() -> dict:
    """Projet minimal : le seul chemin vers le compte administrateur de la VM passe par une liaison conditionnelle."""
    calls_ = {
        "crm.project": ok({"projectId": P, "projectNumber": N, "name": P}),
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": P}}]}),
        "crm.iam": ok({"bindings": [
            b("roles/resourcemanager.projectIamAdmin", sam(ADMIN)),
            b("roles/compute.instanceAdmin.v1", u("carl"), cond=ACTIVE),
            b("roles/iam.serviceAccountUser", u("carl"))]}),
        "iam.service_accounts": ok([{"email": ADMIN}]),
        f"iam.sa_iam:{ADMIN}": ok({}),
        "iam.custom_roles": ok([]),
        "iam.role:roles/resourcemanager.projectIamAdmin": role("resourcemanager.projects.setIamPolicy"),
        "iam.role:roles/compute.instanceAdmin.v1": role("compute.instances.setMetadata"),
        "iam.role:roles/iam.serviceAccountUser": role("iam.serviceAccounts.actAs"),
        "compute.project": ok({"name": P}),
        "compute.instances": ok([vm("adm", "1", ADMIN)]),
    }
    for k in ("gke.clusters", "run.services", "functions.list", "dataproc.clusters", "cloudbuild.triggers",
              "appengine.app"):
        calls_[k] = {"status": "api_off", "api": "x.googleapis.com"}
    return {"meta": {"tool": "gcpaudit", "version": "test", "project": P, "project_number": N,
                     "collected_at": "2026-12-05T10:00:00Z"}, "calls": calls_}


VARIANTS = {"sareach-b": build_variant, "sareach-sans-numero": build_no_number, "sareach-cond": build_cond_only}
