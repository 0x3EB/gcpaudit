"""Collecte de référence de la fonction des comptes de service (gcpaudit.profiles : PE-006, PE-007, IAM-020 et
retrait des droits attendus dans IAM-006/007/008/014, PE-001/002/005, CB-002) : partagée par tests/test_profiles.py
et par le jeu de parité Go (go/tools/gen_extra_fixtures.py).

Projet app-prod (dossier 222, organisation 111) :
  * sa-iam-org-terraform (projet d'amorçage org-seed) : Terraform de fondation (identité fédérée gitlab restreinte au
    dépôt infra/org), policyAdmin et denyAdmin à l'organisation (attendus : domaine iam), networkAdmin sur le dossier
    (hors domaine, à vérifier) ; un humain peut obtenir un jeton du compte, un pool fédéré entier aussi ;
  * cloudbuild-ui : pipeline applicatif (déclencheurs ui-main et ui-pr, pull request sans approbation), run.developer,
    actAs sur les comptes d'exécution des services Cloud Run qu'il a déployés ; un groupe peut l'utiliser (actAs) ;
  * cloudrun-api-runtime, cloudrun-ui-runtime : comptes d'exécution (lecture des secrets du projet, rôle
    personnalisé d'inventaire et lecture de Privileged Access Manager à l'organisation : non sensibles) ;
  * tf-app : Terraform de projet (déclencheur tf-apply), projectIamAdmin et storage.admin, une clé gérée par
    l'utilisateur ;
  * terraform-runner : nommé Terraform mais attaché à une VM, projectIamAdmin (compte d'exécution : hors profil) ;
  * deploy-app : pipeline applicatif (déclencheur sur tag) doté de policyAdmin à l'organisation (hors profil) ;
  * ci-runner : déclencheur et VM (compte de déploiement attaché à une charge de travail : aucun retrait) ;
  * x-42 : seule une identité fédérée sans autre indice (confiance moyenne), pubsub.admin ;
  * legacy-admin : nom évocateur et droits IAM du projet sans indice d'usage (à qualifier) ;
  * batch (projet app-dev) : lecteur Pub/Sub de la production, non classé (déclaré « runtime » par DECLARED).

Variantes (VARIANTS) : profiles-access (inventaire qui lit aussi les secrets), profiles-approval (garde-fous en place),
profiles-quiet (seuls des comptes à privilèges légitimes : lignes retirées ou « probablement attendues »),
profiles-verify (accès sous condition, définition de rôle non lue), profiles-signals (Workload Identity GKE,
compte usurpé par un pipeline, compte d'urgence, outil de lecture, cas limites de Cloud Asset) et profiles-perimeter
(droits rattachés au projet où ils s'appliquent, données du projet d'un pipeline, comptes hors production sur le
dossier de la production).
"""
from __future__ import annotations

import copy

from cases_sareach import CP, b, ok, role, sam

P, N, ORG, FOLDER = "app-prod", "123456789012", "111", "222"
SEED, SEED_N = "org-seed", "555555555555"
CRM = "//cloudresourcemanager.googleapis.com"
ZONE = f"https://www.googleapis.com/compute/v1/projects/{P}/zones/europe-west1-b"


def sa(name, project=P):
    return f"{name}@{project}.iam.gserviceaccount.com"


TF = sa("sa-iam-org-terraform", SEED)
BUILD, RUNTIME, UI_RT = sa("cloudbuild-ui"), sa("cloudrun-api-runtime"), sa("cloudrun-ui-runtime")
TFPROJ, TFVM, DEPLOY, CONFLICT = sa("tf-app"), sa("terraform-runner"), sa("deploy-app"), sa("ci-runner")
MED, LOW = sa("x-42"), sa("legacy-admin")
DEV = sa("batch", "app-dev")
CUSTOM = f"organizations/{ORG}/roles/secretInventoryReader"
POOL = f"principalSet://iam.googleapis.com/projects/{SEED_N}/locations/global/workloadIdentityPools"
WIF_INFRA = f"{POOL}/gitlab/attribute.project_path/infra/org"
WIF_ALL = f"{POOL}/gh/*"
WIF_EXT = f"{POOL}/ext/attribute.repository/ex/app"
RUN_API = f"projects/{P}/locations/europe-west1/services/api"
RUN_UI = f"projects/{P}/locations/europe-west1/services/ui"

# fiche de mission (identity_profiles) des tests de déclaration et du cas de parité « profiles-declares »
DECLARED = {
    TFVM: {"profile": "iac-projet", "why": "Terraform exécuté depuis la VM d'outillage", "access": ["VM tools-vm"]},
    DEV: {"profile": "runtime", "why": "traitement par lots de recette"},
    f"*@{SEED}.iam.gserviceaccount.com": {"profile": "iac-fondation", "why": "comptes d'amorçage",
                                          "access": [WIF_INFRA]},
    "ghost@nowhere.iam.gserviceaccount.com": {"profile": "cicd-app", "why": "ancien pipeline"},
    sa("pending"): {"profile": "cicd-app", "why": ""},
}


def vm(name, vid, email):
    return {"name": name, "id": vid, "zone": ZONE, "status": "RUNNING",
            "serviceAccounts": [{"email": email, "scopes": [CP]}],
            "networkInterfaces": [{"name": "nic0",
                                   "network": f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks/vpc"}],
            "metadata": {"items": []}}


def org_asset(*binds):
    return {"resource": f"{CRM}/organizations/{ORG}", "assetType": "cloudresourcemanager.googleapis.com/Organization",
            "policy": {"bindings": list(binds)}}


def calls() -> dict:
    return {
        "crm.project": ok({"projectId": P, "projectNumber": N, "name": P, "parent": {"type": "folder", "id": FOLDER},
                           "labels": {"env": "prod"}}),
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": P}},
                                         {"resourceId": {"type": "folder", "id": FOLDER}},
                                         {"resourceId": {"type": "organization", "id": ORG}}]}),
        "crm.org": ok({"name": f"organizations/{ORG}", "displayName": "example.com"}),
        "crm.iam": ok({"bindings": [
            b("roles/owner", "group:gcp-admins@example.com"),
            b("roles/run.developer", sam(BUILD), "group:devops@example.com"),
            b("roles/secretmanager.secretAccessor", sam(RUNTIME)),
            b("roles/resourcemanager.projectIamAdmin", sam(TFPROJ), sam(TFVM)),
            b("roles/storage.admin", sam(TFPROJ)),
            b("roles/compute.admin", sam(CONFLICT)),
            b("roles/pubsub.admin", sam(MED)),
            b("roles/iam.securityReviewer", sam(LOW)),
            b("roles/iam.serviceAccountAdmin", sam(LOW)),
            b("roles/pubsub.subscriber", sam(DEV)),
        ]}),
        f"crm.iam.folder:{FOLDER}": ok({"bindings": [b("roles/compute.networkAdmin", sam(TF))]}),
        f"crm.iam.org:{ORG}": ok({"bindings": [
            b("roles/orgpolicy.policyAdmin", sam(TF), sam(DEPLOY)),
            b("roles/iam.denyAdmin", sam(TF)),
            b(CUSTOM, sam(RUNTIME)),
            b("roles/privilegedaccessmanager.viewer", sam(RUNTIME)),
        ]}),
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/{s}", "config": {"name": s}}
                                    for s in ("iam.googleapis.com", "run.googleapis.com", "cloudbuild.googleapis.com",
                                              "compute.googleapis.com")]),
        "orgpolicy:iam.disableServiceAccountKeyCreation": ok(
            {"name": f"projects/{N}/policies/x", "spec": {"rules": [{"enforce": False}]}}, api="v2"),
        "iam.service_accounts": ok([{"email": e, "displayName": d} for e, d in (
            (BUILD, "Build de l'UI"), (RUNTIME, ""), (UI_RT, ""), (TFPROJ, "Terraform applicatif"), (TFVM, ""),
            (DEPLOY, "Livraison applicative"), (CONFLICT, ""), (MED, ""), (LOW, "Ancien compte d'administration"))]),
        "iam.custom_roles": ok([]),
        f"iam.sa_iam:{BUILD}": ok({"bindings": [b("roles/iam.serviceAccountUser", "group:devops@example.com")]}),
        f"iam.sa_iam:{RUNTIME}": ok({"bindings": [b("roles/iam.serviceAccountUser", sam(BUILD))]}),
        f"iam.sa_iam:{UI_RT}": ok({"bindings": [b("roles/iam.serviceAccountUser", sam(BUILD))]}),
        f"iam.sa_iam:{TFPROJ}": ok({}),
        f"iam.sa_iam:{TFVM}": ok({}),
        f"iam.sa_iam:{DEPLOY}": ok({}),
        f"iam.sa_iam:{CONFLICT}": ok({}),
        f"iam.sa_iam:{MED}": ok({"bindings": [b("roles/iam.workloadIdentityUser", WIF_EXT)]}),
        f"iam.sa_iam:{LOW}": ok({}),
        f"iam.sa_keys:{TFPROJ}": ok({"keys": [{"name": f"projects/{P}/serviceAccounts/{TFPROJ}/keys/7a7a7a7a7a7a7a7a",
                                               "validAfterTime": "2026-06-01T10:00:00Z",
                                               "validBeforeTime": "9999-12-31T23:59:59Z",
                                               "keyOrigin": "GOOGLE_PROVIDED"}]}),
        **{f"iam.sa_keys:{e}": ok({}) for e in (BUILD, RUNTIME, UI_RT, TFVM, DEPLOY, CONFLICT, MED, LOW)},
        "iam.ext_sa_scope": ok({"accounts": 2, "queried": 2}),
        f"iam.ext_sa_iam:{TF}": ok({"bindings": [
            b("roles/iam.workloadIdentityUser", WIF_INFRA, WIF_ALL),
            b("roles/iam.serviceAccountTokenCreator", "user:bob@example.com")]}),
        f"iam.ext_sa_iam:{DEV}": ok({}),
        "iam.role:roles/iam.denyAdmin": role("iam.denypolicies.create", "iam.denypolicies.update",
                                             "iam.denypolicies.delete", "iam.denypolicies.get",
                                             "iam.denypolicies.list"),
        "iam.role:roles/owner": role("resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.actAs",
                                     "iam.serviceAccounts.getAccessToken", "iam.serviceAccountKeys.create"),
        "iam.role:roles/run.developer": role("run.services.create", "run.services.update", "run.services.get"),
        "iam.role:roles/iam.serviceAccountUser": role("iam.serviceAccounts.actAs"),
        "iam.role:roles/iam.workloadIdentityUser": role("iam.serviceAccounts.getAccessToken"),
        "iam.role:roles/iam.serviceAccountTokenCreator": role("iam.serviceAccounts.getAccessToken",
                                                              "iam.serviceAccounts.signBlob"),
        "iam.role:roles/orgpolicy.policyAdmin": role("orgpolicy.policy.set", "orgpolicy.policy.get",
                                                     "orgpolicy.constraints.list"),
        f"iam.role:{CUSTOM}": role("secretmanager.secrets.list", "secretmanager.secrets.get",
                                   "secretmanager.versions.list", "secretmanager.versions.get",
                                   "resourcemanager.projects.get"),
        "iam.role:roles/privilegedaccessmanager.viewer": role(
            "privilegedaccessmanager.entitlements.get", "privilegedaccessmanager.entitlements.list",
            "privilegedaccessmanager.grants.get", "privilegedaccessmanager.grants.list",
            "resourcemanager.projects.get"),
        "iam.role:roles/secretmanager.secretAccessor": role("secretmanager.versions.access"),
        "iam.role:roles/resourcemanager.projectIamAdmin": role("resourcemanager.projects.setIamPolicy",
                                                               "resourcemanager.projects.getIamPolicy"),
        "iam.role:roles/storage.admin": role("storage.buckets.create", "storage.buckets.delete",
                                             "storage.buckets.setIamPolicy", "storage.objects.get",
                                             "storage.objects.create", "storage.objects.delete"),
        "iam.role:roles/compute.admin": role("compute.instances.create", "compute.instances.setMetadata",
                                             "compute.instances.setServiceAccount", "compute.instances.delete",
                                             "iam.serviceAccounts.actAs"),
        "iam.role:roles/compute.networkAdmin": role("compute.networks.create", "compute.networks.delete",
                                                    "compute.firewalls.list"),
        "iam.role:roles/pubsub.admin": role("pubsub.topics.create", "pubsub.topics.delete",
                                            "pubsub.subscriptions.consume", "pubsub.topics.setIamPolicy"),
        "iam.role:roles/pubsub.subscriber": role("pubsub.subscriptions.consume"),
        "iam.role:roles/iam.securityReviewer": role("resourcemanager.projects.getIamPolicy",
                                                    "iam.serviceAccounts.getIamPolicy"),
        "iam.role:roles/iam.serviceAccountAdmin": role("iam.serviceAccounts.create", "iam.serviceAccounts.delete",
                                                       "iam.serviceAccounts.setIamPolicy"),
        "run.services": ok([{"name": RUN_API, "template": {"serviceAccount": RUNTIME}, "lastModifier": BUILD,
                             "creator": "user:alice@example.com"},
                            {"name": RUN_UI, "template": {"serviceAccount": UI_RT}, "lastModifier": BUILD}]),
        f"run.iam:{RUN_API}": ok({}),
        f"run.iam:{RUN_UI}": ok({}),
        "compute.instances": ok([vm("tools-vm", "1001", TFVM), vm("ci-vm", "1002", CONFLICT)]),
        "gke.clusters": ok([]), "functions.list": ok([]), "dataproc.clusters": ok([]),
        "cloudbuild.triggers": ok([
            {"name": "ui-main", "id": "1", "github": {"owner": "ex", "name": "ui", "push": {"branch": "^main$"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{BUILD}"},
            {"name": "ui-pr", "id": "2", "github": {"owner": "ex", "name": "ui", "pullRequest": {"branch": ".*"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{BUILD}"},
            {"name": "tf-apply", "id": "3", "filename": "terraform/cloudbuild.yaml",
             "github": {"owner": "ex", "name": "platform", "push": {"branch": "^main$"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{TFPROJ}"},
            {"name": "app-release", "id": "4", "github": {"owner": "ex", "name": "app", "push": {"tag": "^v.*"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{DEPLOY}"},
            {"name": "ci", "id": "5", "github": {"owner": "ex", "name": "app", "push": {"branch": "main"}},
             "serviceAccount": f"projects/{P}/serviceAccounts/{CONFLICT}"}]),
        "cloudbuild.default_sa": ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{BUILD}"}),
        "asset.sa_iam_scope": ok({"scope": f"organizations/{ORG}", "accounts": 11, "queried": 11}),
        f"asset.sa_iam:{TF}": ok([org_asset(b("roles/orgpolicy.policyAdmin", sam(TF)),
                                            b("roles/iam.denyAdmin", sam(TF)))]),
        f"asset.sa_iam:{RUNTIME}": ok([org_asset(b(CUSTOM, sam(RUNTIME)),
                                                 b("roles/privilegedaccessmanager.viewer", sam(RUNTIME)))]),
        f"asset.sa_iam:{DEPLOY}": ok([org_asset(b("roles/orgpolicy.policyAdmin", sam(DEPLOY)))]),
        **{f"asset.sa_iam:{e}": ok([]) for e in (BUILD, UI_RT, TFPROJ, TFVM, CONFLICT, MED, LOW, DEV)},
    }


def build() -> dict:
    return {"meta": {"tool": "gcpaudit", "version": "test", "project": P, "project_number": N,
                     "collected_at": "2026-12-08T10:00:00Z"}, "calls": copy.deepcopy(calls())}


def build_access() -> dict:
    """Le rôle d'inventaire à l'organisation permet aussi de lire la valeur des secrets : portée excessive pour un
    compte d'exécution, et le pipeline qui le déploie obtient ces droits (cible privilégiée)."""
    raw = build()
    raw["calls"][f"iam.role:{CUSTOM}"]["data"]["includedPermissions"].append("secretmanager.versions.access")
    return raw


def build_approval() -> dict:
    """Pull request soumise à approbation, clé supprimée, pool fédéré entier retiré : les garde-fous sont en place."""
    raw = build()
    c = raw["calls"]
    c["cloudbuild.triggers"]["data"][1]["approvalConfig"] = {"approvalRequired": True}
    c[f"iam.sa_keys:{TFPROJ}"] = ok({})
    c[f"iam.ext_sa_iam:{TF}"]["data"]["bindings"][0]["members"] = [WIF_INFRA]
    return raw


COND = {"title": "temporaire", "expression": 'request.time < timestamp("2099-01-01T00:00:00Z")'}
EXPIRED = {"title": "expirée", "expression": 'request.time < timestamp("2020-01-01T00:00:00Z")'}
QTF, DEPLOYER = sa("terraform-app"), sa("x-77")
WEB_RT, WEB_BUILD = sa("web-runtime"), sa("cloudbuild-web")
RUN_WEB = f"projects/{P}/locations/europe-west1/services/web"


def build_quiet() -> dict:
    """Seuls des comptes à privilèges légitimes : Terraform de fondation aux droits attendus (retirés, IAM-014 sans
    ligne), Terraform de projet sans indice d'usage et déployeur sans autre indice (confiance moyenne : lignes
    « probablement attendues » dans IAM-006/007/008, PE-002, PE-005), pipeline du service web (déclencheur sur main,
    confiance élevée : CB-002 sans ligne)."""
    raw = build()
    c = raw["calls"]
    for k in [k for k in c if k.startswith(("iam.sa_iam:", "iam.sa_keys:", "asset.sa_iam:", "iam.ext_sa_iam:",
                                             "run.iam:"))]:
        del c[k]
    c["crm.iam"] = ok({"bindings": [
        b("roles/owner", "group:gcp-admins@example.com"),
        b("roles/resourcemanager.projectIamAdmin", sam(QTF)),
        b("roles/iam.serviceAccountAdmin", sam(QTF)),
        b("roles/iam.serviceAccountUser", sam(QTF)),
        b("roles/run.developer", sam(WEB_BUILD)),
        b("roles/secretmanager.secretAccessor", sam(WEB_RT)),
    ]})
    c[f"crm.iam.folder:{FOLDER}"] = ok({"bindings": []})
    c[f"crm.iam.org:{ORG}"] = ok({"bindings": [b("roles/orgpolicy.policyAdmin", sam(TF)),
                                               b("roles/iam.denyAdmin", sam(TF))]})
    accts = ((QTF, "Terraform du projet"), (DEPLOYER, ""), (WEB_RT, ""), (WEB_BUILD, "Build du service web"))
    c["iam.service_accounts"] = ok([{"email": e, "displayName": d} for e, d in accts])
    for e, _ in accts:
        c[f"iam.sa_iam:{e}"] = ok({})
        c[f"iam.sa_keys:{e}"] = ok({})
        c[f"asset.sa_iam:{e}"] = ok([])
    c[f"iam.sa_iam:{WEB_RT}"] = ok({"bindings": [b("roles/iam.serviceAccountUser", sam(DEPLOYER), sam(WEB_BUILD))]})
    c["iam.ext_sa_scope"] = ok({"accounts": 1, "queried": 1})
    c[f"iam.ext_sa_iam:{TF}"] = ok({"bindings": [b("roles/iam.workloadIdentityUser", WIF_INFRA)]})
    c["asset.sa_iam_scope"] = ok({"scope": f"organizations/{ORG}", "accounts": 5, "queried": 5})
    c[f"asset.sa_iam:{TF}"] = ok([org_asset(b("roles/orgpolicy.policyAdmin", sam(TF)),
                                            b("roles/iam.denyAdmin", sam(TF)))])
    c["run.services"] = ok([{"name": RUN_WEB, "template": {"serviceAccount": WEB_RT}, "lastModifier": DEPLOYER,
                             "creator": WEB_BUILD}])
    c[f"run.iam:{RUN_WEB}"] = ok({"bindings": [b("roles/run.developer", sam(DEPLOYER))]})
    c["compute.instances"] = ok([])
    c["cloudbuild.triggers"] = ok([
        {"name": "web-main", "id": "1", "github": {"owner": "ex", "name": "web", "push": {"branch": "^main$"}},
         "serviceAccount": f"projects/{P}/serviceAccounts/{WEB_BUILD}"}])
    c["cloudbuild.default_sa"] = ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{WEB_BUILD}"})
    return raw


def build_verify() -> dict:
    """Comme profiles-quiet, avec un jeton du Terraform de projet obtenable sous condition IAM (PE-007 : à vérifier)
    et un rôle personnalisé dont la définition n'est pas lue pour le pipeline (CB-002 : privilèges à confirmer)."""
    raw = build_quiet()
    c = raw["calls"]
    c["crm.iam"]["data"]["bindings"].append(b(f"projects/{P}/roles/deployHelper", sam(WEB_BUILD)))
    c[f"iam.sa_iam:{QTF}"] = ok({"bindings": [b("roles/iam.serviceAccountTokenCreator", "user:carol@example.com",
                                                cond=COND)]})
    return raw


GKE_RT, GKE_CD, GKE_TF = sa("web-gke"), sa("x-91"), sa("x-92")
BREAK, SCAN = sa("breakglass-admin"), sa("asset-inventory")
WI_POOL = f"projects/{N}/locations/global/workloadIdentityPools/{P}.svc.id.goog"
RUN_BATCH = f"projects/{P}/locations/europe-west1/services/batch"


def build_signals() -> dict:
    """Signaux plus rares : Workload Identity GKE (membre serviceAccount:…svc.id.goog[ns/ksa], principal d'un compte
    Kubernetes, ensemble d'un espace de noms), Terraform de projet usurpé par le compte du pipeline de l'UI, compte
    d'urgence et outil d'inventaire sans indice d'usage (confiance moyenne), liaisons en double (avec et sans
    condition), résultats Cloud Asset sans le compte, sur le compte lui-même ou à condition expirée, liaison expirée
    dans la politique d'un compte, service Cloud Run créé et modifié par le même compte, administrateurs du projet
    qui peuvent lancer des builds avec le compte de build par défaut."""
    raw = build()
    c = raw["calls"]
    binds = c["crm.iam"]["data"]["bindings"]
    i = next(k for k, x in enumerate(binds) if x["role"] == "roles/storage.admin")
    binds.insert(i, b("roles/storage.admin", sam(TFPROJ), cond=COND))
    binds += [b("roles/storage.admin", sam(TFPROJ), cond=COND), b("roles/run.developer", sam(GKE_CD)),
              b("roles/resourcemanager.projectIamAdmin", sam(GKE_TF)),
              b("roles/secretmanager.secretAccessor", sam(GKE_RT))]
    c[f"crm.iam.org:{ORG}"]["data"]["bindings"] += [
        b("roles/resourcemanager.organizationAdmin", sam(BREAK)),
        b("roles/cloudasset.viewer", sam(SCAN)), b("roles/iam.securityReviewer", sam(SCAN))]
    news = ((GKE_RT, ""), (GKE_CD, ""), (GKE_TF, ""), (BREAK, "Accès d'urgence"), (SCAN, "Inventaire des actifs"))
    c["iam.service_accounts"]["data"] += [{"email": e, "displayName": d} for e, d in news]
    for e, _ in news:
        c[f"iam.sa_iam:{e}"] = ok({})
        c[f"iam.sa_keys:{e}"] = ok({})
        c[f"asset.sa_iam:{e}"] = ok([])
    c[f"iam.sa_iam:{GKE_RT}"] = ok({"bindings": [
        b("roles/iam.workloadIdentityUser", f"serviceAccount:{P}.svc.id.goog[web/frontend]")]})
    c[f"iam.sa_iam:{GKE_CD}"] = ok({"bindings": [
        b("roles/iam.workloadIdentityUser", f"principal://iam.googleapis.com/{WI_POOL}/subject/ns/argocd/sa/server")]})
    c[f"iam.sa_iam:{GKE_TF}"] = ok({"bindings": [
        b("roles/iam.workloadIdentityUser", f"principalSet://iam.googleapis.com/{WI_POOL}/namespace/terraform")]})
    c[f"iam.sa_iam:{TFPROJ}"] = ok({"bindings": [b("roles/iam.serviceAccountTokenCreator", sam(BUILD))]})
    c[f"iam.sa_iam:{UI_RT}"]["data"]["bindings"].append(
        b("roles/iam.serviceAccountTokenCreator", sam(GKE_CD), cond=EXPIRED))
    c["run.services"]["data"].append({"name": RUN_BATCH, "template": {"serviceAccount": GKE_RT},
                                      "lastModifier": GKE_CD, "creator": GKE_CD})
    c[f"run.iam:{RUN_BATCH}"] = ok({})
    c[f"asset.sa_iam:{TF}"]["data"] += [
        {"resource": f"{CRM}/folders/{FOLDER}", "assetType": "cloudresourcemanager.googleapis.com/Folder",
         "policy": {"bindings": [b("roles/viewer", "group:auditors@example.com")]}},
        {"resource": f"//iam.googleapis.com/projects/{SEED}/serviceAccounts/{TF}",
         "assetType": "iam.googleapis.com/ServiceAccount",
         "policy": {"bindings": [b("roles/iam.serviceAccountTokenCreator", sam(TF))]}},
        {"resource": "//storage.googleapis.com/org-seed-tfstate", "assetType": "storage.googleapis.com/Bucket",
         "project": f"projects/{SEED_N}",
         "policy": {"bindings": [b("roles/storage.admin", sam(TF), cond=EXPIRED)]}}]
    c["iam.role:roles/owner"]["data"]["includedPermissions"].append("cloudbuild.builds.create")
    c["iam.role:roles/resourcemanager.organizationAdmin"] = role("resourcemanager.organizations.setIamPolicy",
                                                                "resourcemanager.folders.setIamPolicy")
    c["iam.role:roles/cloudasset.viewer"] = role("cloudasset.assets.searchAllResources",
                                                 "cloudasset.assets.searchAllIamPolicies")
    c["iam.role:roles/viewer"] = role("resourcemanager.projects.get")
    c["asset.sa_iam_scope"]["data"].update({"accounts": 16, "queried": 16})
    return raw


GITOPS, LEGACY = sa("gitops-web"), f"{N}@cloudbuild.gserviceaccount.com"
WEB_BUILDER, OPS_GRANTER = f"projects/{P}/roles/webBuilder", f"projects/{P}/roles/opsGranter"
APP_OPERATOR = f"projects/{P}/roles/appOperator"
BUILDER_PERMS = ("cloudbuild.builds.create", "cloudbuild.builds.get", "storage.objects.get", "storage.objects.create",
                 "storage.objects.delete", "artifactregistry.repositories.uploadArtifacts", "logging.logEntries.create")


def limit(title, *roles):
    """Condition qui limite les rôles accordables (documentation Google « Set limits on granting roles »)."""
    return {"title": title, "expression": "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', [])"
                                          f".hasOnly([{', '.join(repr(r) for r in roles)}])"}


def build_capabilities() -> dict:
    """PE-001 : chaque droit jugé sur les seules permissions de la technique qu'il donne, et conditions qui limitent
    les rôles accordables. Comme profiles-quiet, avec :
      * gitops-web : pipeline (déclencheur), rôle de build personnalisé au projet qui lit aussi tous les objets du
        projet : lancer des builds est attendu (pas de ligne PE-001), la lecture des objets de son propre projet
        aussi (fondation de référence de Google ; note de PE-006) ;
      * compte Cloud Build hérité, compte par défaut des builds : un build qu'il lance ne lui donne rien de plus ;
      * groupe release : lance des builds (pire cas : privilège du compte par défaut des builds, sans rôle élevé) ;
      * groupes aux droits IAM limités par une condition : rôles sans élévation (data-admins, liste vide pour
        empty-admins, virgule finale pour trailing-admins : aucune capacité), rôle d'élévation (sec-admins), rôle
        non lu (app-admins : sous condition), rôle d'administration de l'IAM (iam-delegates) ou rôle qui modifie des
        politiques IAM (custom-delegates) : contrôle complet ; ops-admins : rôle qui lit aussi les secrets, sans
        condition pour eux ; raw-admins : élément de liste sans guillemets, condition ordinaire (sous condition)."""
    raw = build_quiet()
    c = raw["calls"]
    c["crm.iam"]["data"]["bindings"] += [
        b(WEB_BUILDER, sam(GITOPS)),
        b("roles/cloudbuild.builds.builder", sam(LEGACY)),
        b("roles/cloudbuild.builds.editor", "group:release@example.com"),
        b("roles/resourcemanager.projectIamAdmin", "group:data-admins@example.com",
          cond=limit("data-roles-only", "roles/bigquery.dataViewer", "roles/bigquery.jobUser")),
        b("roles/resourcemanager.projectIamAdmin", "group:sec-admins@example.com",
          cond=limit("sa-users", "roles/iam.serviceAccountUser", "roles/bigquery.dataViewer")),
        b("roles/resourcemanager.projectIamAdmin", "group:app-admins@example.com",
          cond=limit("app-operators", APP_OPERATOR)),
        b("roles/resourcemanager.projectIamAdmin", "group:iam-delegates@example.com",
          cond=limit("iam-delegation", "roles/resourcemanager.projectIamAdmin")),
        b(OPS_GRANTER, "group:ops-admins@example.com", cond=limit("data-viewers", "roles/bigquery.dataViewer")),
        b("roles/resourcemanager.projectIamAdmin", "group:empty-admins@example.com", cond=limit("nothing")),
        b("roles/resourcemanager.projectIamAdmin", "group:trailing-admins@example.com",
          cond={"title": "trailing", "expression": 'api.getAttribute("iam.googleapis.com/modifiedGrantsByRole", [])'
                                                   '.hasOnly(["roles/bigquery.dataViewer",])'}),
        b("roles/resourcemanager.projectIamAdmin", "group:raw-admins@example.com",
          cond={"title": "raw", "expression": "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', [])"
                                              ".hasOnly([roles/bigquery.dataViewer])"}),
        b("roles/resourcemanager.projectIamAdmin", "group:custom-delegates@example.com",
          cond=limit("ops-granters", OPS_GRANTER)),
    ]
    c["iam.custom_roles"] = ok([{"name": WEB_BUILDER, "includedPermissions": list(BUILDER_PERMS)},
                                {"name": OPS_GRANTER, "includedPermissions": [
                                    "resourcemanager.projects.setIamPolicy", "secretmanager.versions.access"]}])
    c["iam.role:roles/cloudbuild.builds.builder"] = role(*BUILDER_PERMS)
    c["iam.role:roles/cloudbuild.builds.editor"] = role("cloudbuild.builds.create", "cloudbuild.builds.get",
                                                        "cloudbuild.builds.update")
    c["iam.role:roles/bigquery.dataViewer"] = role("bigquery.tables.getData", "bigquery.tables.list")
    c["iam.role:roles/bigquery.jobUser"] = role("bigquery.jobs.create")
    c["iam.service_accounts"]["data"].append({"email": GITOPS, "displayName": ""})
    for k in ("iam.sa_iam", "iam.sa_keys"):
        c[f"{k}:{GITOPS}"] = ok({})
    c[f"asset.sa_iam:{GITOPS}"] = ok([])
    c["cloudbuild.triggers"]["data"].append(
        {"name": "gitops", "id": "2", "github": {"owner": "ex", "name": "gitops", "push": {"branch": "^main$"}},
         "serviceAccount": f"projects/{P}/serviceAccounts/{GITOPS}"})
    c["cloudbuild.default_sa"] = ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{LEGACY}"})
    return raw


XHOME = "build-hub-555"
XPIPE, XDEV, XUAT = sa("cloudbuild-catalog", XHOME), sa("cloudbuild-web-dev", "web-front-333"), \
    sa("cloudbuild-deployer", "app-uat")
XRUN, HOMEPIPE = sa("batch-worker", "shared-svc-999"), sa("cloudbuild-api")
XROLE, APIROLE = f"projects/{XHOME}/roles/catalog_build_runner", f"projects/{P}/roles/api_builder"
APIREAD = f"projects/{P}/roles/api_reader"


def project_asset(project, *binds):
    return {"resource": f"{CRM}/projects/{project}", "assetType": "cloudresourcemanager.googleapis.com/Project",
            "policy": {"bindings": list(binds)}}


def build_perimeter() -> dict:
    """Droits rattachés au projet où ils s'appliquent (fondation de référence de Google) :
      * cloudbuild-catalog (projet build-hub, non audité) : simple lecteur du dossier, droits de build dans son
        propre projet : relèvent de l'audit de son projet (note) ;
      * cloudbuild-web-dev (nom hors production) et cloudbuild-deployer (projet app-uat) : run.developer sur le dossier
        de ce projet de production (hors périmètre) ;
      * cloudbuild-api (pipeline du projet, déclencheur api-main) : lecture des objets Cloud Storage de son projet
        (attendue, note), lecture des secrets et des tables BigQuery du projet et des objets d'un autre projet
        (portée excessive) ;
      * compte Cloud Build hérité : rôle cloudbuild.builds.builder accordé d'office par Google (attendu) ;
      * cloudrun-api-runtime (compte d'exécution du projet) : aiplatform.user sur un autre projet (hors profil :
        exécution de code), relevé dans ce projet d'origine ;
      * batch-worker (projet shared-svc, VM de ce projet) : run.developer sur un autre projet, relevé ici (la VM en
        donne le jeton)."""
    raw = build()
    c = raw["calls"]
    c["crm.iam"]["data"]["bindings"] += [
        b("roles/cloudbuild.builds.builder", sam(LEGACY)),
        b(APIROLE, sam(HOMEPIPE)),
        b(APIREAD, sam(HOMEPIPE)),
        b("roles/secretmanager.secretAccessor", sam(HOMEPIPE)),
        b("roles/logging.logWriter", sam(XRUN))]
    c[f"crm.iam.folder:{FOLDER}"]["data"]["bindings"] += [
        b("roles/browser", sam(XPIPE)),
        b("roles/run.developer", sam(XDEV), sam(XUAT))]
    c["iam.service_accounts"]["data"].append({"email": HOMEPIPE, "displayName": "Build de l'API"})
    c["iam.custom_roles"] = ok([
        {"name": APIROLE, "includedPermissions": ["run.services.update", "run.services.get", "storage.objects.get",
                                                  "storage.objects.list"]},
        {"name": APIREAD, "includedPermissions": ["storage.objects.get", "bigquery.tables.getData"]}])
    c[f"iam.sa_iam:{HOMEPIPE}"] = ok({})
    c[f"iam.sa_keys:{HOMEPIPE}"] = ok({})
    c["iam.ext_sa_scope"] = ok({"accounts": 6, "queried": 6})
    for e in (XPIPE, XDEV, XUAT, XRUN):
        c[f"iam.ext_sa_iam:{e}"] = ok({})
    c["compute.instances"]["data"].append(vm("batch-vm", "1003", XRUN))
    c["cloudbuild.triggers"]["data"].append(
        {"name": "api-main", "id": "6", "github": {"owner": "ex", "name": "api", "push": {"branch": "^main$"}},
         "serviceAccount": f"projects/{P}/serviceAccounts/{HOMEPIPE}"})
    c[f"asset.sa_iam:{XPIPE}"] = ok([project_asset(XHOME, b(XROLE, sam(XPIPE)))])
    c[f"asset.sa_iam:{XRUN}"] = ok([project_asset("data-lake-444", b("roles/run.developer", sam(XRUN)))])
    c[f"asset.sa_iam:{HOMEPIPE}"] = ok([project_asset("shared-artifacts-777",
                                                      b("roles/storage.objectViewer", sam(HOMEPIPE)))])
    c[f"asset.sa_iam:{RUNTIME}"]["data"].append(project_asset("ai-models-888",
                                                              b("roles/aiplatform.user", sam(RUNTIME))))
    for e in (XDEV, XUAT, LEGACY):
        c[f"asset.sa_iam:{e}"] = ok([])
    c[f"iam.role:{XROLE}"] = role("run.services.update", "cloudbuild.builds.create", "storage.objects.get",
                                  "storage.objects.list")
    c["iam.role:roles/browser"] = role("resourcemanager.projects.get", "resourcemanager.folders.get")
    c["iam.role:roles/cloudbuild.builds.builder"] = role(
        "cloudbuild.builds.create", "cloudbuild.builds.get", "storage.objects.get", "storage.objects.create",
        "artifactregistry.repositories.uploadArtifacts", "pubsub.topics.publish", "logging.logEntries.create")
    c["iam.role:roles/logging.logWriter"] = role("logging.logEntries.create")
    c["iam.role:roles/storage.objectViewer"] = role("storage.objects.get", "storage.objects.list")
    c["iam.role:roles/aiplatform.user"] = role("aiplatform.customJobs.create", "aiplatform.endpoints.predict")
    c["asset.sa_iam_scope"]["data"].update({"accounts": 16, "queried": 16})
    return raw


def build_perimeter_uat() -> dict:
    """Comme profiles-perimeter, ce projet en recette (label env=uat) : les droits des comptes hors production sur
    son dossier ne sont plus hors périmètre."""
    raw = build_perimeter()
    raw["calls"]["crm.project"]["data"]["labels"] = {"env": "uat"}
    return raw


UK_TF, FR_TF, DE_TF = (sa(f"sa-prod-acme{x}-terraform", SEED) for x in ("uk", "fr", "de"))
ORG_TF, NET_TF, DEV_TF = (sa(f"sa-{x}-terraform", SEED) for x in ("prod-org", "prod-net", "dev-org"))
ENTITY_TFS = (UK_TF, FR_TF, DE_TF, ORG_TF, NET_TF, DEV_TF)
TAG_COND = {"title": "entité acmefr", "expression": "resource.matchTag('111/entity', 'acmefr')"}
WIF_DE = f"{POOL}/gitlab/attribute.project_path/infra/acmede"
# déclarations qui l'emportent sur la classification : entité confirmée, fondation déclarée, droit déclaré
DECLARED_ENTITIES = {
    UK_TF: {"profile": "iac-entite", "why": "Terraform de l'entité acmeuk"},
    FR_TF: {"profile": "iac-fondation", "why": "Terraform de l'organisation, géré par l'entité acmefr"},
    DEV_TF: {"profile": "iac-fondation", "why": "fondation de recette", "roles": ["roles/orgpolicy.policyAdmin"]},
}


def build_entities() -> dict:
    """Comptes Terraform du projet d'amorçage org-seed que seul le nom d'une entité distingue de ceux de
    l'organisation (fondations de référence de Google : à l'organisation, seul le compte de l'étape org a
    roles/orgpolicy.policyAdmin ; un tenant n'y a de droits que sous condition sur le tag de son dossier) :
      * sa-prod-acmeuk-terraform : policyAdmin à l'organisation sans condition (Terraform d'entité, confiance moyenne :
        portée excessive) ;
      * sa-prod-acmede-terraform : même droit, pipeline confirmé par une identité fédérée (confiance élevée : portée
        excessive) ;
      * sa-prod-acmefr-terraform : policyAdmin sur le dossier de ce projet (attendu) et à l'organisation sous condition
        sur le tag de son dossier (à vérifier) ;
      * sa-prod-org-terraform : policyAdmin à l'organisation (Terraform de fondation : attendu) ;
      * sa-prod-net-terraform : « net » désigne un domaine, pas une entité : policyAdmin dans son domaine ;
      * sa-dev-org-terraform : Terraform de fondation hors production d'après son nom, policyAdmin à l'organisation
        au-dessus de ce projet de production (hors périmètre)."""
    raw = build()
    c = raw["calls"]
    org = [b("roles/orgpolicy.policyAdmin", *(sam(e) for e in (UK_TF, DE_TF, ORG_TF, NET_TF, DEV_TF))),
           b("roles/orgpolicy.policyAdmin", sam(FR_TF), cond=TAG_COND)]
    folder = b("roles/orgpolicy.policyAdmin", sam(FR_TF))
    c[f"crm.iam.org:{ORG}"]["data"]["bindings"] += org
    c[f"crm.iam.folder:{FOLDER}"]["data"]["bindings"].append(folder)
    for e in ENTITY_TFS:
        mine = [{**x, "members": [sam(e)]} for x in org if sam(e) in x["members"]]
        assets = [org_asset(*mine)]
        if e == FR_TF:
            assets.append({"resource": f"{CRM}/folders/{FOLDER}",
                           "assetType": "cloudresourcemanager.googleapis.com/Folder", "policy": {"bindings": [folder]}})
        c[f"asset.sa_iam:{e}"] = ok(assets)
        c[f"iam.ext_sa_iam:{e}"] = ok({})
    c[f"iam.ext_sa_iam:{DE_TF}"] = ok({"bindings": [b("roles/iam.workloadIdentityUser", WIF_DE)]})
    c["iam.ext_sa_scope"]["data"].update({"accounts": 8, "queried": 8})
    c["asset.sa_iam_scope"]["data"].update({"accounts": 17, "queried": 17})
    return raw


VARIANTS = {"profiles-access": build_access, "profiles-approval": build_approval, "profiles-quiet": build_quiet,
            "profiles-verify": build_verify, "profiles-signals": build_signals,
            "profiles-capabilities": build_capabilities, "profiles-perimeter": build_perimeter,
            "profiles-perimeter-uat": build_perimeter_uat, "profiles-entities": build_entities}
