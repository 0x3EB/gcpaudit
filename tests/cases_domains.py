"""Collectes de référence du domaine déduit du nom des comptes Terraform (PE-006, gcpaudit.profiles) : comptes d'étape
des fondations de référence de Google, partagées par tests/test_profiles.py et par le jeu de parité Go
(go/tools/gen_extra_fixtures.py). Permissions des rôles : sous-ensembles des définitions de Google (toutes les paires
catégorie × service sensibles, deux permissions au plus par paire, plus les permissions clés).

Fondation de Google (terraform-example-foundation, 0-bootstrap/sa.tf et 1-org) — organisation 700 :
  * sa-terraform-net (projet d'amorçage prj-b-seed-4f2a, dossier fldr-bootstrap 710) : à l'organisation
    accesscontextmanager.policyAdmin, compute.xpnAdmin, serviceUsageConsumer, projectCreator (org_project_creators)
    et les rôles du parent : folderViewer, networkAdmin, securityAdmin, orgSecurityPolicyAdmin,
    orgSecurityResourceAdmin, dns.admin, networkconnectivity.hubAdmin ; storage.objectAdmin sur le projet d'amorçage
    (état Terraform) ; sur le projet hub prj-net-hub-9c1d (dossier fldr-network 720) instanceAdmin,
    serviceAccountAdmin, projectIamAdmin, serviceAccountUser (appliances réseau) ;
  * domain-seed : aucun écart de domaine ; projectIamAdmin à l'organisation attendu (administrateur du VPC partagé,
    avec compute.xpnAdmin) ; sa-terraform-data-hub (BigQuery sur le projet d'amorçage) n'a pas de domaine (« hub »
    n'est pas un mot du réseau) ; sa-terraform-dns, sans compute.xpnAdmin, reste hors domaine avec projectIamAdmin
    sur le dossier d'amorçage ; rôle personnalisé d'organisation networkFirewallAdmin de sa-terraform-net, définition
    illisible (refusée) : catégorie seule (administration), attendu ;
  * domain-hub : projet réseau du compte, ses droits y sont attendus ; sa-terraform-dns y reste hors domaine avec
    projectIamAdmin sur le dossier réseau (ni création de projets ni administration du VPC partagé) ;
  * domain-app (prj-d-app-7e3b, dossier fldr-development 730) : les droits sur les projets d'amorçage et hub (Cloud
    Asset) sont jugés dans ces projets ; restent hors domaine storage.objectAdmin et projectIamAdmin sur ce projet et
    organizationAdmin à l'organisation.

Cloud Foundation Fabric FAST (0-org-setup, jeu « classic ») — organisation 900, projet d'outillage prod-iac-core-0 :
  * iac-networking-rw : orgFirewallPolicyAdmin, orgSecurityPolicyAdmin, orgSecurityResourceAdmin, xpnAdmin à
    l'organisation ; xpnAdmin, logging.admin, owner, folderAdmin, projectCreator, tagUser sur le dossier Networking
    (940) ; storage.admin sur ses buckets d'état et de sorties ;
  * iac-security-rw : orgSecurityPolicyAdmin, orgSecurityResourceAdmin, cloudasset.viewer à l'organisation ;
    logging.admin, owner, folderAdmin, projectCreator, tagUser sur le dossier Security (960) ;
  * domain-landing (prod-net-landing-0, dans Networking) et domain-security (prod-sec-core-0, dans Security) : seul
    owner reste (rôle de base : hors profil) ;
  * domain-teams (prod-app-teamx-0, dossier Teams 950) : droits sur Networking et Security jugés dans leurs
    projets ; reste hors domaine serviceAccountTokenCreator à l'organisation ;
  * domain-iac (prod-iac-core-0) : buckets du projet d'origine attendus ; reste hors domaine secretAccessor sur ce
    projet.
"""
from __future__ import annotations

import copy

from cases_sareach import b, denied, ok, role, sam

CRM = "//cloudresourcemanager.googleapis.com"

PERMS = {
    "roles/accesscontextmanager.policyAdmin": (
        "accesscontextmanager.accessLevels.delete", "accesscontextmanager.accessLevels.replaceAll",
        "accesscontextmanager.authorizedOrgsDescs.delete", "accesscontextmanager.policies.setIamPolicy"),
    "roles/bigquery.admin": (
        "bigquery.capacityCommitments.delete", "bigquery.connections.delete", "bigquery.tables.export",
        "bigquery.tables.getData", "dataform.commentThreads.delete", "dataplex.agentTasks.delete",
        "developerconnect.connections.delete"),
    "roles/cloudasset.viewer": ("cloudasset.assets.analyzeIamPolicy", "cloudasset.assets.searchAllResources"),
    "roles/compute.instanceAdmin": ("compute.autoscalers.delete", "compute.disks.delete", "compute.instances.create",
                                    "compute.instances.osAdminLogin"),
    "roles/compute.networkAdmin": (
        "compute.addresses.delete", "compute.backendBuckets.delete", "networkconnectivity.internalRanges.delete",
        "networkconnectivity.internalRanges.setIamPolicy", "networksecurity.addressGroups.delete",
        "networksecurity.addressGroups.setIamPolicy", "networkservices.agentGateways.delete",
        "servicedirectory.namespaces.delete", "servicedirectory.services.delete"),
    "roles/compute.orgFirewallPolicyAdmin": ("compute.firewallPolicies.delete",
                                            "compute.firewallPolicies.setIamPolicy"),
    "roles/compute.orgSecurityPolicyAdmin": ("compute.firewallPolicies.delete",
                                            "compute.firewallPolicies.setIamPolicy"),
    "roles/compute.orgSecurityResourceAdmin": ("compute.globalOperations.setIamPolicy",),
    "roles/compute.securityAdmin": ("compute.firewallPolicies.delete", "compute.firewalls.delete",
                                    "compute.securityPolicies.setIamPolicy"),
    "roles/compute.xpnAdmin": ("compute.organizations.enableXpnHost", "compute.organizations.enableXpnResource",
                               "compute.subnetworks.setIamPolicy"),
    "roles/dns.admin": ("dns.managedZones.delete", "dns.managedZones.setIamPolicy"),
    "roles/iam.serviceAccountAdmin": ("iam.serviceAccountApiKeyBindings.delete", "iam.serviceAccounts.delete",
                                      "iam.serviceAccounts.setIamPolicy"),
    "roles/iam.serviceAccountTokenCreator": ("iam.serviceAccounts.getAccessToken",
                                             "iam.serviceAccounts.implicitDelegation"),
    "roles/iam.serviceAccountUser": ("iam.serviceAccounts.actAs",),
    "roles/logging.admin": ("logging.buckets.delete", "logging.buckets.update", "logging.exclusions.delete",
                            "logging.privateLogEntries.list"),
    "roles/networkconnectivity.hubAdmin": ("networkconnectivity.gatewayAdvertisedRoutes.delete",
                                           "networkconnectivity.groups.setIamPolicy"),
    "roles/resourcemanager.folderAdmin": ("essentialcontacts.contacts.delete", "resourcemanager.folders.create",
                                          "resourcemanager.folders.delete", "resourcemanager.folders.setIamPolicy",
                                          "resourcemanager.projects.setIamPolicy"),
    "roles/resourcemanager.folderViewer": ("resourcemanager.folders.get", "resourcemanager.folders.list"),
    "roles/resourcemanager.organizationAdmin": (
        "essentialcontacts.contacts.delete", "resourcemanager.folders.setIamPolicy",
        "resourcemanager.organizations.setIamPolicy", "resourcemanager.projects.setIamPolicy"),
    "roles/resourcemanager.projectCreator": ("resourcemanager.projects.create",),
    "roles/resourcemanager.projectIamAdmin": ("resourcemanager.projects.getIamPolicy",
                                              "resourcemanager.projects.setIamPolicy"),
    "roles/resourcemanager.tagUser": ("resourcemanager.tagValueBindings.create",
                                      "resourcemanager.tagValueBindings.delete"),
    "roles/secretmanager.secretAccessor": ("secretmanager.versions.access",),
    "roles/serviceusage.serviceUsageConsumer": ("serviceusage.services.use",),
    "roles/storage.admin": ("storage.buckets.delete", "storage.buckets.setIamPolicy", "storage.objects.get",
                            "storagebatchoperations.jobs.delete"),
    "roles/storage.objectAdmin": ("storage.folders.delete", "storage.managedFolders.delete", "storage.objects.get"),
    "roles/owner": ("resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.actAs"),
}


def sa(name, project):
    return f"{name}@{project}.iam.gserviceaccount.com"


def asset(kind, rid, *binds, project=None, atype=None):
    types = {"projects": "Project", "folders": "Folder", "organizations": "Organization"}
    out = {"resource": f"{CRM}/{kind}/{rid}" if kind in types else f"//storage.googleapis.com/{rid}",
           "assetType": atype or f"cloudresourcemanager.googleapis.com/{types[kind]}",
           "policy": {"bindings": list(binds)}}
    if project:
        out["project"] = f"projects/{project}"
    return out


def collect(project, number, parents, iam, scopes, sas, assets, org_name="example.com", unread=()):
    """Collecte d'un projet : parents [(type, id)] du parent direct à l'organisation, liaisons du projet, politiques
    des ancêtres {« dossier »|« organisation » id: liaisons}, comptes du projet {adresse: nom affiché}, résultats
    Cloud Asset {adresse: résultats}, rôles dont la définition est refusée."""
    org = parents[-1][1]
    calls = {
        "crm.project": ok({"projectId": project, "projectNumber": number, "name": project,
                           "parent": {"type": parents[0][0], "id": parents[0][1]}, "labels": {}}),
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": project}}] +
                           [{"resourceId": {"type": t, "id": i}} for t, i in parents]}),
        "crm.org": ok({"name": f"organizations/{org}", "displayName": org_name}),
        "crm.iam": ok({"bindings": iam}),
        "serviceusage.enabled": ok([{"name": f"projects/{number}/services/{s}", "config": {"name": s}}
                                    for s in ("iam.googleapis.com", "compute.googleapis.com",
                                              "cloudasset.googleapis.com")]),
        "iam.service_accounts": ok([{"email": e, "displayName": d} for e, d in sas.items()]),
        "iam.custom_roles": ok([]),
        **{f"iam.sa_iam:{e}": ok({}) for e in sas},
        **{f"iam.sa_keys:{e}": ok({}) for e in sas},
        "iam.ext_sa_scope": ok({"accounts": 0, "queried": 0}),
        **{f"iam.role:{r}": role(*ps) for r, ps in PERMS.items() if r != "roles/owner"},
        **{f"iam.role:{r}": denied() for r in unread},
        "asset.sa_iam_scope": ok({"scope": f"organizations/{org}", "accounts": len(assets), "queried": len(assets)}),
        **{f"asset.sa_iam:{e}": ok(r) for e, r in assets.items()},
        "compute.instances": ok([]), "gke.clusters": ok([]), "run.services": ok([]), "functions.list": ok([]),
        "dataproc.clusters": ok([]), "cloudbuild.triggers": ok([]),
    }
    for (t, i) in parents:
        key = f"crm.iam.folder:{i}" if t == "folder" else f"crm.iam.org:{i}"
        calls[key] = ok({"bindings": scopes.get(f"{'dossier' if t == 'folder' else 'organisation'} {i}", [])})
    return {"meta": {"tool": "gcpaudit", "version": "test", "project": project, "project_number": number,
                     "project_name": project, "collected_at": "2026-12-09T10:00:00Z"},
            "calls": copy.deepcopy(calls)}


# --------------------------------------------------------------------------- fondation de Google
ORG = "700"
SEED, SEED_N, HUB, HUB_N = "prj-b-seed-4f2a", "800000000001", "prj-net-hub-9c1d", "800000000002"
APP, APP_N = "prj-d-app-7e3b", "800000000003"
BOOT, NETF, ENVF = "710", "720", "730"
NET = sa("sa-terraform-net", SEED)
DATAHUB, DNS = sa("sa-terraform-data-hub", SEED), sa("sa-terraform-dns", SEED)
FWADMIN = f"organizations/{ORG}/roles/networkFirewallAdmin"  # rôle personnalisé, définition illisible
NET_ORG = ("roles/accesscontextmanager.policyAdmin", "roles/compute.xpnAdmin",
           "roles/serviceusage.serviceUsageConsumer", "roles/resourcemanager.projectCreator",
           "roles/resourcemanager.folderViewer", "roles/compute.networkAdmin", "roles/compute.securityAdmin",
           "roles/compute.orgSecurityPolicyAdmin", "roles/compute.orgSecurityResourceAdmin", "roles/dns.admin",
           "roles/networkconnectivity.hubAdmin")
NET_HUB = ("roles/compute.instanceAdmin", "roles/iam.serviceAccountAdmin", "roles/resourcemanager.projectIamAdmin",
           "roles/iam.serviceAccountUser")
FOUNDATION_SAS = {NET: "Foundation Network SA. Managed by Terraform.", DATAHUB: "Terraform data hub",
                  DNS: "Terraform DNS zones"}


def _org_binds(extra=()):
    return [b(r, sam(NET)) for r in NET_ORG + (FWADMIN,) + tuple(extra)] + [b("roles/dns.admin", sam(DNS))]


def _net_assets(org_extra=()):
    """Résultats Cloud Asset des comptes de la fondation (droits sur toute l'organisation)."""
    return {NET: [asset("organizations", ORG, *_org_binds(org_extra)),
                  asset("projects", SEED_N, b("roles/storage.objectAdmin", sam(NET)), project=SEED_N),
                  asset("projects", HUB_N, *[b(r, sam(NET)) for r in NET_HUB], project=HUB_N)],
            DNS: [asset("organizations", ORG, *_org_binds(org_extra)),
                  asset("folders", BOOT, b("roles/resourcemanager.projectIamAdmin", sam(DNS))),
                  asset("folders", NETF, b("roles/resourcemanager.projectIamAdmin", sam(DNS)))],
            DATAHUB: [asset("projects", SEED_N, b("roles/bigquery.admin", sam(DATAHUB)), project=SEED_N)]}


def build_seed() -> dict:
    org = ("roles/resourcemanager.projectIamAdmin",)
    return collect(SEED, SEED_N, [("folder", BOOT), ("organization", ORG)],
                   [b("roles/storage.objectAdmin", sam(NET)), b("roles/bigquery.admin", sam(DATAHUB))],
                   {f"organisation {ORG}": _org_binds(org),
                    f"dossier {BOOT}": [b("roles/resourcemanager.projectIamAdmin", sam(DNS))]},
                   FOUNDATION_SAS, _net_assets(org), unread=(FWADMIN,))


def build_hub() -> dict:
    return collect(HUB, HUB_N, [("folder", NETF), ("organization", ORG)], [b(r, sam(NET)) for r in NET_HUB],
                   {f"organisation {ORG}": _org_binds(),
                    f"dossier {NETF}": [b("roles/resourcemanager.projectIamAdmin", sam(DNS))]}, {}, _net_assets(),
                   unread=(FWADMIN,))


def build_app() -> dict:
    org = ("roles/resourcemanager.organizationAdmin",)
    return collect(APP, APP_N, [("folder", ENVF), ("organization", ORG)],
                   [b("roles/storage.objectAdmin", sam(NET)), b("roles/resourcemanager.projectIamAdmin", sam(NET))],
                   {f"organisation {ORG}": _org_binds(org)}, {}, _net_assets(org), unread=(FWADMIN,))


# --------------------------------------------------------------------------- Cloud Foundation Fabric FAST
FORG, NETFOLDER, TEAMS, SECFOLDER = "900", "940", "950", "960"
IAC, IAC_N = "prod-iac-core-0", "810000000001"
LANDING, LANDING_N = "prod-net-landing-0", "820000000001"
TEAMX, TEAMX_N = "prod-app-teamx-0", "830000000001"
SECP, SECP_N = "prod-sec-core-0", "840000000001"
FNET, FSEC = sa("iac-networking-rw", IAC), sa("iac-security-rw", IAC)
FAST_SAS = {FNET: "IaC service account for networking (read-write).",
            FSEC: "IaC service account for security (read-write)."}
FOLDER_ROLES = ("roles/logging.admin", "roles/owner", "roles/resourcemanager.folderAdmin",
                "roles/resourcemanager.projectCreator", "roles/resourcemanager.tagUser")


def _fast_org(extra=()):
    return ([b(r, sam(FNET)) for r in ("roles/compute.orgFirewallPolicyAdmin", "roles/compute.orgSecurityPolicyAdmin",
                                       "roles/compute.orgSecurityResourceAdmin", "roles/compute.xpnAdmin")]
            + [b(r, sam(FSEC)) for r in ("roles/compute.orgSecurityPolicyAdmin",
                                         "roles/compute.orgSecurityResourceAdmin", "roles/cloudasset.viewer")]
            + list(extra))


def _fast_net():
    return [b(r, sam(FNET)) for r in ("roles/compute.xpnAdmin",) + FOLDER_ROLES]


def _fast_sec():
    return [b(r, sam(FSEC)) for r in FOLDER_ROLES]


def _fast_assets(org_extra=()):
    bucket = "storage.googleapis.com/Bucket"
    state = asset("buckets", "prod-iac-core-0-iac-stage-state", b("roles/storage.admin", sam(FNET), sam(FSEC)),
                  project=IAC_N, atype=bucket)
    outputs = asset("buckets", "prod-iac-core-0-iac-outputs", b("roles/storage.admin", sam(FNET), sam(FSEC)),
                    project=IAC_N, atype=bucket)
    common = [asset("organizations", FORG, *_fast_org(org_extra)), state, outputs]
    return {FNET: common + [asset("folders", NETFOLDER, *_fast_net()),
                            asset("projects", IAC_N, b("roles/serviceusage.serviceUsageConsumer", sam(FNET)),
                                  project=IAC_N)],
            FSEC: common + [asset("folders", SECFOLDER, *_fast_sec())]}


def build_landing() -> dict:
    return collect(LANDING, LANDING_N, [("folder", NETFOLDER), ("organization", FORG)], [],
                   {f"organisation {FORG}": _fast_org(), f"dossier {NETFOLDER}": _fast_net()}, {}, _fast_assets())


def build_security() -> dict:
    return collect(SECP, SECP_N, [("folder", SECFOLDER), ("organization", FORG)], [],
                   {f"organisation {FORG}": _fast_org(), f"dossier {SECFOLDER}": _fast_sec()}, {}, _fast_assets())


def build_teams() -> dict:
    extra = (b("roles/iam.serviceAccountTokenCreator", sam(FNET)),)
    return collect(TEAMX, TEAMX_N, [("folder", TEAMS), ("organization", FORG)], [],
                   {f"organisation {FORG}": _fast_org(extra)}, {}, _fast_assets(extra))


def build_iac() -> dict:
    return collect(IAC, IAC_N, [("organization", FORG)],
                   [b("roles/serviceusage.serviceUsageConsumer", sam(FNET)),
                    b("roles/secretmanager.secretAccessor", sam(FNET))],
                   {f"organisation {FORG}": _fast_org()}, FAST_SAS, _fast_assets())


VARIANTS = {"domain-seed": build_seed, "domain-hub": build_hub, "domain-app": build_app,
            "domain-landing": build_landing, "domain-security": build_security, "domain-teams": build_teams,
            "domain-iac": build_iac}
