"""Collectes minimales des corrections 2.3.2 : une par cas, partagées par tests/test_engine.py et par le jeu de parité
Go (go/tools/gen_extra_fixtures.py). Chaque cas ajoute ou remplace des appels à une base minimale (projet acme-prod,
organisation 111, domaine acme.com)."""
from __future__ import annotations

import copy

P = "acme-prod"
N = "123456789012"
ORG = "111"
NET = f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks/prod-vpc"
ZONE = f"https://www.googleapis.com/compute/v1/projects/{P}/zones/europe-west1-b"
DEF_SA = f"{N}-compute@developer.gserviceaccount.com"
CP = "https://www.googleapis.com/auth/cloud-platform"
POOL = f"projects/{N}/locations/global/workloadIdentityPools"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def denied():
    return {"status": "denied", "http": 403, "error": "Permission denied"}


def owner_only(*extra):
    return ok({"bindings": [{"role": "roles/owner", "members": ["user:alice@acme.com"]}, *extra]})


def base_calls():
    return {
        "crm.project": ok({"projectId": P, "projectNumber": N, "name": P, "parent": {"type": "organization", "id": ORG}}),
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": P}},
                                         {"resourceId": {"type": "organization", "id": ORG}}]}),
        "crm.org": ok({"name": f"organizations/{ORG}", "displayName": "acme.com"}),
        "crm.iam": owner_only(),
        f"crm.iam.org:{ORG}": ok({"bindings": []}),
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/compute.googleapis.com",
                                     "config": {"name": "compute.googleapis.com"}}]),
    }


def vm(name, vid, sa=f"web@{P}.iam.gserviceaccount.com", scopes=(), nat=None, meta=(), **kw) -> dict:
    nic: dict = {"name": "nic0", "network": NET}
    if nat:
        nic["accessConfigs"] = [{"natIP": nat}]
    i: dict = {"name": name, "id": vid, "zone": ZONE, "status": "RUNNING", "networkInterfaces": [nic],
         "serviceAccounts": [{"email": sa, "scopes": list(scopes)}],
         "metadata": {"items": [{"key": k, "value": v} for k, v in meta]},
         "disks": [{"boot": True, "licenses": [
             "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12-bookworm"]}]}
    i.update(kw)
    return i


def eff(policies):
    return ok({"firewalls": [], "firewallPolicys": policies})


def prule(prio, action, ports=None, proto="tcp", name=None) -> dict:
    l4: dict = {"ipProtocol": proto}
    if ports:
        l4["ports"] = list(ports)
    r: dict = {"priority": prio, "direction": "INGRESS", "action": action,
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [l4]}}
    if name:
        r["ruleName"] = name
    return r


def hier(*rules):
    return {"name": ORG, "displayName": "org-baseline", "type": "HIERARCHY", "rules": list(rules)}


def web_vm_with(policies):
    return {"compute.networks": ok([{"name": "prod-vpc", "selfLink": NET}]),
            "compute.firewalls": ok([]),
            "compute.instances": ok([vm("web-1", "1", nat="34.1.2.3")]),
            "compute.eff_fw_scope": ok({"queried": 1, "skipped": 0}),
            "compute.eff_fw:europe-west1-b/web-1/nic0": eff(policies)}


def sql(name, settings, ips=(("PRIMARY", "34.10.10.10"),), **kw):
    return {"name": name, "databaseVersion": "POSTGRES_16", "region": "europe-west1",
            "instanceType": kw.pop("instanceType", "CLOUD_SQL_INSTANCE"),
            "ipAddresses": [{"type": t, "ipAddress": a} for t, a in ips], "settings": settings, **kw}


def gen2(name, svc):
    return {"name": f"projects/{P}/locations/europe-west1/functions/{name}", "environment": "GEN_2",
            "serviceConfig": {"service": svc, "serviceAccountEmail": f"fn@{P}.iam.gserviceaccount.com",
                              "ingressSettings": "ALLOW_ALL", "uri": f"https://{name}.run.app"}}


def orgpols(off=(), unread=()):
    """Les 27 contraintes lues par GOV-002 : socle appliqué, contraintes selon le contexte non appliquées ; off :
    contraintes du socle non appliquées ; unread : contraintes illisibles."""
    from gcpaudit.checks.iam import BASELINE, CONTEXT
    return {f"orgpolicy:{k}": denied() if k in unread else
            ok({"spec": {"rules": [{"enforce": k not in CONTEXT and k not in off}]}}, api="v2") for k, _ in BASELINE}


SVC = f"projects/{P}/locations/europe-west1/services/hook"
RUN = f"projects/{P}/locations/europe-west1/services"
INVOKER_ALL = ok({"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]})


def run_svc(name, ingress):
    return {"name": f"{RUN}/{name}", "ingress": ingress, "uri": f"https://{name}.run.app"}
EXPIRED = {"title": "break-glass-2024", "expression": "request.time < timestamp('2024-03-01T00:00:00Z')"}
ONLY_DB = {"title": "only-db-password", "expression": f"resource.name == 'projects/{N}/secrets/db-password'"}

CASES = {
    # NET-006 : règle « tout trafic » entièrement masquée par un deny prioritaire
    "net006-shadow": {
        "compute.networks": ok([{"name": "prod-vpc", "selfLink": NET}]),
        "compute.firewalls": ok([
            {"name": "legacy-allow-all", "network": NET, "direction": "INGRESS", "priority": 1000,
             "allowed": [{"IPProtocol": "all"}], "sourceRanges": ["0.0.0.0/0"]},
            {"name": "sec-deny-internet", "network": NET, "direction": "INGRESS", "priority": 100,
             "denied": [{"IPProtocol": "all"}], "sourceRanges": ["0.0.0.0/0"]}]),
        "compute.instances": ok([])},
    # NET-013 : 443 seul (web public) ; 22 masqué par un deny prioritaire ; 22 effectif
    "net013-443": web_vm_with([hier(prule(1000, "allow", ["443"]), prule(2147483647, "goto_next", proto="all"))]),
    "net013-shadow": web_vm_with([hier(prule(100, "deny", proto="all"), prule(1000, "allow", ["22"], name="ssh"))]),
    "net013-ssh": web_vm_with([hier(prule(1000, "allow", ["22"], name="ssh"), prule(1100, "allow", ["443"]))]),
    # SQL-002 / SQL-003 : connecteurs imposés ; IP privée seule ; IP publique ouverte
    "sql-connector": {"sql.instances": ok([sql("crm", {
        "connectorEnforcement": "REQUIRED", "backupConfiguration": {"enabled": True},
        "ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0", "name": "any"}],
                            "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"}})])},
    "sql-private": {"sql.instances": ok([sql("erp", {
        "backupConfiguration": {"enabled": True},
        "ipConfiguration": {"ipv4Enabled": False, "authorizedNetworks": [{"value": "0.0.0.0/0", "name": "legacy"}],
                            "sslMode": "ENCRYPTED_ONLY"}}, ips=(("PRIVATE", "10.20.0.5"),)),
        sql("replica-onprem", {"ipConfiguration": {"ipv4Enabled": False}}, ips=(), instanceType="ON_PREMISES_INSTANCE")])},
    "sql-public": {"sql.instances": ok([sql("open", {
        "backupConfiguration": {"enabled": True},
        "ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0", "name": "any"}],
                            "sslMode": "ENCRYPTED_ONLY"}})])},
    # IAM-011 : pool désactivé, fournisseur désactivé, fournisseur restreint ; émetteur propre au client ; illisible
    "iam011-disabled": {
        "iam.wif_pools": ok([{"name": f"{POOL}/gh-old", "state": "ACTIVE", "disabled": True},
                             {"name": f"{POOL}/gh", "state": "ACTIVE"}]),
        f"iam.wif_providers:{POOL}/gh-old": ok([{"name": f"{POOL}/gh-old/providers/github", "state": "ACTIVE",
                                                 "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"}}]),
        f"iam.wif_providers:{POOL}/gh": ok([
            {"name": f"{POOL}/gh/providers/github-legacy", "state": "ACTIVE", "disabled": True,
             "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"}},
            {"name": f"{POOL}/gh/providers/github", "state": "ACTIVE",
             "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"},
             "attributeCondition": "assertion.repository_owner=='acme'"}])},
    "iam011-tenant": {
        "iam.wif_pools": ok([{"name": f"{POOL}/azure", "state": "ACTIVE"}, {"name": f"{POOL}/gitlab", "state": "ACTIVE"}]),
        f"iam.wif_providers:{POOL}/azure": ok([{"name": f"{POOL}/azure/providers/entra", "state": "ACTIVE", "oidc": {
            "issuerUri": "https://sts.windows.net/0f5d7c37-8a9a-4c2b-9a8e-2b6c1d1e1f10/"}}]),
        f"iam.wif_providers:{POOL}/gitlab": denied()},
    "iam011-multi": {
        "iam.wif_pools": ok([{"name": f"{POOL}/ci", "state": "ACTIVE"}]),
        f"iam.wif_providers:{POOL}/ci": ok([
            {"name": f"{POOL}/ci/providers/gitlab", "state": "ACTIVE", "oidc": {"issuerUri": "https://gitlab.com"}},
            {"name": f"{POOL}/ci/providers/common", "state": "ACTIVE",
             "oidc": {"issuerUri": "https://login.microsoftonline.com/common/v2.0"}}])},
    # PE-001 : rôles de déploiement sans actAs
    "pe001-noactas": {
        "crm.iam": owner_only({"role": "roles/run.developer", "members": ["group:devs@acme.com"]},
                              {"role": "roles/cloudscheduler.admin", "members": ["user:ops@acme.com"]},
                              {"role": "roles/cloudfunctions.developer", "members": ["user:dev2@acme.com"]}),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/run.developer": ok({"includedPermissions": ["run.services.create", "run.services.update"]}),
        "iam.role:roles/cloudscheduler.admin": ok({"includedPermissions": ["cloudscheduler.jobs.create"]}),
        "iam.role:roles/cloudfunctions.developer": ok({"includedPermissions": [
            "cloudfunctions.functions.create", "cloudfunctions.functions.update",
            "cloudfunctions.functions.sourceCodeSet"]})},
    # liaisons expirées (aucun droit) et conditionnelles (à vérifier)
    "iam-expired": {"crm.iam": owner_only(
        {"role": "roles/editor", "members": [f"serviceAccount:{DEF_SA}"], "condition": EXPIRED},
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["user:bob@acme.com"], "condition": EXPIRED},
        {"role": "roles/compute.admin", "members": [f"serviceAccount:ci@{P}.iam.gserviceaccount.com"],
         "condition": EXPIRED})},
    "iam-conditional": {"crm.iam": owner_only(
        {"role": "roles/compute.admin", "members": [f"serviceAccount:ci@{P}.iam.gserviceaccount.com"],
         "condition": {"title": "only-vm-x", "expression": "resource.name.endsWith('/instances/x')"}},
        {"role": "roles/iam.serviceAccountUser", "members": ["user:bob@acme.com"],
         "condition": {"title": "only-sa-x", "expression": "resource.name.endsWith('x@acme')"}},
        {"role": "roles/secretmanager.secretAccessor", "members": [f"serviceAccount:app@{P}.iam.gserviceaccount.com"],
         "condition": ONLY_DB})},
    # GOV-007 / CE-015 : une image publique n'est comptée que par CE-015
    "image-public": {
        "compute.images": ok([{"name": "golden-2024"}]),
        "compute.image_iam:golden-2024": ok({"bindings": [{"role": "roles/compute.imageUser",
                                                           "members": ["allAuthenticatedUsers"]}]}),
        "asset.public_iam": ok([{"resource": f"//compute.googleapis.com/projects/{P}/global/images/golden-2024",
                                 "assetType": "compute.googleapis.com/Image",
                                 "policy": {"bindings": [{"role": "roles/compute.imageUser",
                                                          "members": ["allAuthenticatedUsers"]}]}}])},
    # IAM-016 : clé récente jamais utilisée
    "iam016-recent": {
        "iam.service_accounts": ok([{"email": f"app@{P}.iam.gserviceaccount.com", "uniqueId": "111",
                                     "createTime": "2025-01-01T00:00:00Z"}]),
        f"iam.sa_keys:app@{P}.iam.gserviceaccount.com": ok({"keys": [{
            "name": f"projects/{P}/serviceAccounts/app@{P}.iam.gserviceaccount.com/keys/abcdef0123456789",
            "validAfterTime": "2026-12-02T09:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z",
            "keyType": "USER_MANAGED"}]}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([])},
    # IAM-004 / 005 / 016 : clé expirée (contrainte iam.serviceAccountKeyExpiryHours) : inutilisable, ni « active »
    # ni « inutilisée » ; la clé récente reste jugée
    "iam-key-expired": {
        "iam.service_accounts": ok([{"email": f"app@{P}.iam.gserviceaccount.com", "uniqueId": "111",
                                     "createTime": "2025-01-01T00:00:00Z"}]),
        f"iam.sa_keys:app@{P}.iam.gserviceaccount.com": ok({"keys": [
            {"name": f"projects/{P}/serviceAccounts/app@{P}.iam.gserviceaccount.com/keys/0ld0123456789abc",
             "validAfterTime": "2025-06-01T09:00:00Z", "validBeforeTime": "2025-09-01T09:00:00Z",
             "keyType": "USER_MANAGED"},
            {"name": f"projects/{P}/serviceAccounts/app@{P}.iam.gserviceaccount.com/keys/new0123456789abc",
             "validAfterTime": "2026-12-01T09:00:00Z", "validBeforeTime": "2027-03-01T09:00:00Z",
             "keyType": "USER_MANAGED"}]}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([])},
    # CE-019 : Ubuntu Pro 20.04 (maintenance étendue jusqu'en 2030)
    "ce019-pro": {
        "compute.instances": ok([vm("api-1", "9", disks=[{"boot": True, "source": f"{ZONE}/disks/api-1"}])]),
        "compute.disks": ok([{"name": "api-1", "selfLink": f"{ZONE}/disks/api-1", "users": [f"{ZONE}/instances/api-1"],
                              "sourceImage": "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/"
                                             "global/images/ubuntu-pro-2004-focal-v20251015"}])},
    # CE-003 : block-project-ssh-keys au niveau projet (sans effet) ; CE-004 : contrainte + FALSE sur la VM
    "ce003-projectblock": {
        "compute.instances": ok([vm("app-2", "3")]),
        "compute.project": ok({"commonInstanceMetadata": {"items": [
            {"key": "block-project-ssh-keys", "value": "TRUE"}, {"key": "ssh-keys", "value": "bob:ssh-ed25519 AAAA bob"}]}})},
    "ce004-constraint": {
        "orgpolicy:compute.requireOsLogin": ok({"spec": {"rules": [{"enforce": True}]}}, api="v2"),
        "compute.instances": ok([vm("legacy-1", "2", meta=[("enable-oslogin", "FALSE")]),
                                 vm("new-1", "4")]),
        "compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "enable-oslogin", "value": "TRUE"}]}})},
    # CE-002 : SA par défaut sans aucun rôle
    "ce002-noroles": {
        "compute.instances": ok([vm("app-1", "1", sa=DEF_SA, scopes=(CP,))]),
        "compute.project": ok({"commonInstanceMetadata": {"items": []}, "defaultServiceAccount": DEF_SA})},
    # GOV-011 : projet de test (ressources de test attendues)
    "gov011-testproj": {
        "crm.project": ok({"projectId": "acme-test", "projectNumber": N, "name": "acme-test",
                           "parent": {"type": "organization", "id": ORG}}),
        "asset.resources": ok([
            {"name": "//storage.googleapis.com/acme-test_cloudbuild", "assetType": "storage.googleapis.com/Bucket",
             "displayName": "acme-test_cloudbuild"},
            {"name": "//compute.googleapis.com/projects/acme-test/zones/x/instances/web-1",
             "assetType": "compute.googleapis.com/Instance", "displayName": "web-1", "labels": {"env": "test"}}])},
    # IAM-002 : domaine secondaire (avec --domain acme.fr, il s'ajoute au domaine de l'organisation)
    "iam002-secondary": {"crm.iam": owner_only(
        {"role": "roles/viewer", "members": ["user:jean.dupont@acme.fr", "group:ops@acme-group.com"]})},
    # SRV-001 / SRV-004 : politique IAM du service Cloud Run d'une fonction gen2 illisible ; inventaire Run illisible
    "srv-gen2-unread": {
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/cloudfunctions.googleapis.com",
                                     "config": {"name": "cloudfunctions.googleapis.com"}}]),
        "functions.list": ok([gen2("hook", SVC)]),
        f"functions.iam:projects/{P}/locations/europe-west1/functions/hook": ok({"bindings": []}),
        "run.services": denied()},
    # SRV-004 : API Cloud Run désactivée : les fonctions restent évaluées
    "srv004-run-apioff": {
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/cloudfunctions.googleapis.com",
                                     "config": {"name": "cloudfunctions.googleapis.com"}}]),
        "functions.list": ok([{"name": f"projects/{P}/locations/europe-west1/functions/legacy", "environment": "GEN_1",
                               "serviceConfig": {}}]),
        "run.services": {"status": "api_off", "api": "run.googleapis.com"}},
    # GOV-010 : hiérarchie illisible ; hiérarchie lue mais vide (pas d'organisation)
    "gov010-ancestry": {"crm.ancestry": denied(), "acm.perimeters": ok([])},
    "gov010-noancestry": {"crm.ancestry": ok(None), "acm.perimeters": ok([])},
    # GKE-001 : accès par IP au plan de contrôle désactivé (DNS seul)
    "gke001-dnsonly": {"gke.clusters": ok([{"name": "c1", "location": "europe-west1", "endpoint": "",
                                            "controlPlaneEndpointsConfig": {"ipEndpointsConfig": {"enabled": False},
                                                                            "dnsEndpointConfig": {"allowExternalTraffic": True}},
                                            "nodePools": []}])},
    # DP-001 : image 2.2 (internalIpOnly vrai par défaut) et 2.1 (faux)
    "dp001-images": {"dataproc.clusters": ok([
        {"clusterName": "etl", "labels": {"goog-dataproc-location": "europe-west1"},
         "config": {"softwareConfig": {"imageVersion": "2.2.40-debian12"}, "gceClusterConfig": {}}},
        {"clusterName": "old", "labels": {"goog-dataproc-location": "europe-west1"},
         "config": {"softwareConfig": {"imageVersion": "2.1.80-debian11"}, "gceClusterConfig": {}}}])},
    # CE-020 : sévérités RHEL (Important) et score CVSS sans sévérité
    "ce020-rhel": {
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/{s}", "config": {"name": s}}
                                    for s in ("compute.googleapis.com", "osconfig.googleapis.com")]),
        "compute.instances": ok([vm("rhel-1", "21")]),
        "osconfig.vulns": ok([{"name": f"projects/{N}/locations/europe-west1-b/instances/21/vulnerabilityReport",
                               "vulnerabilities": [
                                   {"details": {"cve": "CVE-2024-1", "severity": "Important",
                                                "cvssV3": {"baseScore": 7.5}}},
                                   {"details": {"cve": "CVE-2024-2", "cvssV3": {"baseScore": 9.8}}},
                                   {"details": {"cve": "CVE-2024-3", "severity": "Moderate"}}]}])},
    # KMS-001 : lecture publique de la seule clé publique
    "kms-publickey": {
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/cloudkms.googleapis.com",
                                     "config": {"name": "cloudkms.googleapis.com"}}]),
        "kms.keyrings": ok([{"name": f"projects/{P}/locations/europe-west1/keyRings/sign"}]),
        f"kms.keys:projects/{P}/locations/europe-west1/keyRings/sign": ok([
            {"name": f"projects/{P}/locations/europe-west1/keyRings/sign/cryptoKeys/verify", "purpose": "ASYMMETRIC_SIGN"}]),
        f"kms.ring_iam:projects/{P}/locations/europe-west1/keyRings/sign": ok({"bindings": []}),
        f"kms.key_iam:projects/{P}/locations/europe-west1/keyRings/sign/cryptoKeys/verify": ok({"bindings": [
            {"role": "roles/cloudkms.publicKeyViewer", "members": ["allUsers"]}]})},
    # LOG-007 : exclusion qui épargne les journaux d'audit (terme nié)
    "log007-negated": {"logging.sinks": ok([{"name": "_Default", "destination": "logging.googleapis.com/x",
                                             "exclusions": [{"name": "noise", "filter": 'NOT logName:"projects/acme-prod/'
                                                             'logs/cloudaudit.googleapis.com%2Factivity"'}]}])},
    # CB-003 : déclencheur Bitbucket Server sur pull request avec contrôle des commentaires
    "cb003-bitbucket": {
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/cloudbuild.googleapis.com",
                                     "config": {"name": "cloudbuild.googleapis.com"}}]),
        "cloudbuild.triggers": ok([{"name": "bb-pr", "id": "t1", "bitbucketServerTriggerConfig": {
            "pullRequest": {"branch": "^main$", "commentControl": "COMMENTS_ENABLED"}}}])},
    # GKE-015 : seul le mode de posture est jugé (analyse des vulnérabilités des workloads retirée par Google)
    "gke015-posture": {"gke.clusters": ok([
        {"name": "off", "location": "europe-west1", "securityPostureConfig": {"mode": "DISABLED"}},
        {"name": "basic", "location": "europe-west1",
         "securityPostureConfig": {"mode": "BASIC", "vulnerabilityMode": "VULNERABILITY_DISABLED"}},
        {"name": "legacy", "location": "europe-west1", "securityPostureConfig": {"vulnerabilityMode": "VULNERABILITY_BASIC"}}])},
    # CE-011 : métadonnées d'amorçage d'un nœud GKE (empreintes, versions, YAML du kubelet) : seule la clé privée
    # reste un constat ; sur une VM du client, l'affectation générique reste signalée
    "ce011-gke": {"compute.project": ok({"commonInstanceMetadata": {"items": []}}), "compute.instance_templates": ok([]),
                  "compute.instances": ok([
        vm("app-1", "31", meta=(("startup-script", "#!/bin/bash\nexport DB_PASSWORD=Zx81kLmQ9pT\n"),)),
        vm("gke-prod-pool-1a2b-xyz", "32", labels={"goog-gke-node": ""}, meta=(
            ("kubelet-config", "kind: KubeletConfiguration\nauthentication:\n  anonymous:\n    enabled: false\n"),
            ("configure-sh", "AUTH_PROVIDER_GCP_HASH_LINUX_AMD64=" + "0123456789abcdef" * 8 +
             "\nreadonly AUTH_PROVIDER_GCP_VERSION=v0.0.1-gke.1\n"),
            ("kube-env", "EXEC_AUTH_PLUGIN_HASH: " + "fedcba9876543210" * 8 +
             "\nNODE_TLS_KEY: |\n  -----BEGIN RSA PRIVATE KEY-----\n  MIIBOgIBAAJB\n  -----END RSA PRIVATE KEY-----\n")))])},
    # IAM-003 : principaux supprimés (compte par défaut supprimé, ancien administrateur) : IAM-010, pas IAM-003
    "iam003-deleted": {"crm.iam": owner_only(
        {"role": "roles/editor", "members": [f"deleted:serviceAccount:{DEF_SA}?uid=104829938472910384756"]},
        {"role": "roles/owner", "members": ["deleted:user:bob@acme.com?uid=123456789012345678901"]})},
    # KEY-001 / KEY-002 : restrictions génériques (CIS 1.13 / 1.14) ; clés réellement restreintes
    "key-wildcards": {"apikeys.keys": ok([
        {"name": f"projects/{N}/locations/global/keys/k1", "displayName": "web-any", "createTime": "2026-11-01T00:00:00Z",
         "restrictions": {"browserKeyRestrictions": {"allowedReferrers": ["https://www.acme.com/*", "*"]},
                          "apiTargets": [{"service": "maps-backend.googleapis.com"}]}},
        {"name": f"projects/{N}/locations/global/keys/k2", "displayName": "server-any", "createTime": "2026-11-01T00:00:00Z",
         "restrictions": {"serverKeyRestrictions": {"allowedIps": ["0.0.0.0/0"]},
                          "apiTargets": [{"service": "translate.googleapis.com"}]}},
        {"name": f"projects/{N}/locations/global/keys/k3", "displayName": "web-acme", "createTime": "2026-11-01T00:00:00Z",
         "restrictions": {"browserKeyRestrictions": {"allowedReferrers": ["*.acme.com/*"]},
                          "apiTargets": [{"service": "cloudapis.googleapis.com"}]}},
        {"name": f"projects/{N}/locations/global/keys/k4", "displayName": "android", "createTime": "2026-11-01T00:00:00Z",
         "restrictions": {"androidKeyRestrictions": {"allowedApplications": [
             {"packageName": "com.acme.app", "sha1Fingerprint": "AB:CD"}]},
                          "apiTargets": [{"service": "firebase.googleapis.com"}]}}])},
    # NET-006 : tcp:1-65535 et udp:1-65535 depuis Internet (forme Terraform) = tous les ports
    "net006-1-65535": {
        "compute.networks": ok([{"name": "prod-vpc", "selfLink": NET}]),
        "compute.firewalls": ok([
            {"name": "allow-any-tf", "network": NET, "direction": "INGRESS", "priority": 1000,
             "allowed": [{"IPProtocol": "tcp", "ports": ["1-65535"]}, {"IPProtocol": "udp", "ports": ["1-65535"]}],
             "sourceRanges": ["0.0.0.0/0"]}]),
        "compute.instances": ok([])},
    # PS-002 : jeton partagé dans l'URL push (?token=…) : masqué dans les livrables comme un secret
    "ps002-token": {"pubsub.subscriptions": ok([
        {"name": f"projects/{P}/subscriptions/erp-push",
         "pushConfig": {"pushEndpoint": "https://hook.acme.com/pubsub?token=Zk3pQ9vX7mL2"}},
        {"name": f"projects/{P}/subscriptions/crm-push", "pushConfig": {"pushEndpoint": "https://crm.acme.com/in"}}])},
    # LOG-001 : exactement CIS 2.1 (DATA_READ, DATA_WRITE sur allServices) -> PASS, ADMIN_READ en note
    "log001-cis": {"crm.iam": ok({"bindings": [{"role": "roles/owner", "members": ["user:alice@acme.com"]}],
                                  "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
                                      {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]})},
    # LOG-001 : CIS 2.1 interdit toute exemption, y compris sur un service précis
    "log001-exempt": {"crm.iam": ok({"bindings": [{"role": "roles/owner", "members": ["user:alice@acme.com"]}],
                                     "auditConfigs": [
                                         {"service": "allServices", "auditLogConfigs": [
                                             {"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]},
                                         {"service": "storage.googleapis.com", "auditLogConfigs": [
                                             {"logType": "DATA_READ",
                                              "exemptedMembers": [f"serviceAccount:backup@{P}.iam.gserviceaccount.com"]}]}]})},
    # SQL-009 / BQ-003 / DP-002 : CMEK est un choix de maîtrise des clés (INFO) ; une vue ne stocke rien
    "cmek-info": {
        "sql.instances": ok([sql("crm", {"ipConfiguration": {"ipv4Enabled": False}})]),
        "bigquery.datasets": ok([{"datasetReference": {"datasetId": "analytics", "projectId": P}}]),
        "bigquery.tables_scope": ok({"tables": 2, "read": 2, "datasets_unreadable": 0}),
        "bigquery.table:analytics.events": ok({"tableReference": {"tableId": "events"}, "type": "TABLE"}),
        "bigquery.table:analytics.events_v": ok({"tableReference": {"tableId": "events_v"}, "type": "VIEW"}),
        "dataproc.clusters": ok([{"clusterName": "etl", "labels": {"goog-dataproc-location": "europe-west1"},
                                  "config": {"softwareConfig": {"imageVersion": "2.2.40-debian12"},
                                             "gceClusterConfig": {}}}])},
    # GCS-001 / GCS-003 : site web statique (procédure Google) : lecture publique voulue, PAP impossible
    "gcs-website": {
        "storage.buckets": ok([{"name": "www-acme", "location": "EU", "website": {"mainPageSuffix": "index.html"},
                                "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                     "publicAccessPrevention": "inherited"}}]),
        "storage.iam:www-acme": ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
        "storage.default_acl:www-acme": {"status": "absent"},
        "orgpolicy:storage.publicAccessPrevention": ok({"spec": {"rules": [{"enforce": False}]}}, api="v2")},
    # GCS-001 : même site, mais écriture publique : FAIL
    "gcs-website-write": {
        "storage.buckets": ok([{"name": "www-acme", "location": "EU", "website": {"mainPageSuffix": "index.html"},
                                "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                     "publicAccessPrevention": "inherited"}}]),
        "storage.iam:www-acme": ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]},
                                                 {"role": "roles/storage.objectCreator", "members": ["allUsers"]}]}),
        "storage.default_acl:www-acme": {"status": "absent"},
        "orgpolicy:storage.publicAccessPrevention": ok({"spec": {"rules": [{"enforce": False}]}}, api="v2")},
    # GCS-001 : un site web et un bucket public ordinaire : FAIL sur le second, le site reste « à confirmer »
    "gcs-website-mixed": {
        "storage.buckets": ok([{"name": "www-acme", "location": "EU", "website": {"mainPageSuffix": "index.html"},
                                "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                     "publicAccessPrevention": "inherited"}},
                               {"name": "data-acme", "location": "EU",
                                "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                     "publicAccessPrevention": "inherited"}}]),
        "storage.iam:www-acme": ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
        "storage.iam:data-acme": ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
        "storage.default_acl:www-acme": {"status": "absent"},
        "storage.default_acl:data-acme": {"status": "absent"},
        "orgpolicy:storage.publicAccessPrevention": ok({"spec": {"rules": [{"enforce": False}]}}, api="v2")},
    # SRV-001 / SRV-002 : ingress interne avec allUsers : pas public (INFO)
    "srv-internal": {
        "serviceusage.enabled": ok([{"name": f"projects/{N}/services/{api}", "config": {"name": api}}
                                    for api in ("cloudfunctions.googleapis.com", "run.googleapis.com")]),
        "functions.list": ok([{**gen2("hook", SVC), "serviceConfig": {**gen2("hook", SVC)["serviceConfig"],
                                                                      "ingressSettings": "ALLOW_INTERNAL_ONLY"}}]),
        f"functions.iam:projects/{P}/locations/europe-west1/functions/hook": ok({"bindings": []}),
        f"run.iam:{SVC}": INVOKER_ALL,
        "run.services": ok([run_svc("api", "INGRESS_TRAFFIC_INTERNAL_ONLY")]),
        f"run.iam:{RUN}/api": INVOKER_ALL},
    # SRV-002 : ingress interne et load balancer : joignable depuis Internet par un load balancer externe (FAIL)
    "srv-lb": {
        "run.services": ok([run_svc("api", "INGRESS_TRAFFIC_INTERNAL_ONLY"),
                            run_svc("web", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER")]),
        f"run.iam:{RUN}/api": INVOKER_ALL,
        f"run.iam:{RUN}/web": INVOKER_ALL},
    # GOV-002 : socle appliqué, contraintes selon le contexte non appliquées : PASS ; une du socle manque : FAIL ;
    # une du socle illisible : non évalué
    "gov002-socle": orgpols(),
    "gov002-socle-off": orgpols(off=("compute.requireOsLogin",)),
    "gov002-socle-unread": orgpols(unread=("sql.restrictPublicIp",)),
    # IAM-012 : Recommender non activé -> non évalué (et non « aucune ressource »)
    "iam012-apioff": {"recommender.iam": {"status": "api_off", "api": "recommender.googleapis.com"}},
    # PE-001 : prendre la main sur une VM qui s'exécute avec un compte de service exige actAs sur ce compte (ops : sans
    # actAs, non retenu ; sre : actAs sur le compte de la VM, retenu)
    "pe001-vm-actas": {
        "crm.iam": owner_only({"role": "roles/compute.instanceAdmin.v1",
                               "members": ["group:ops@acme.com", "group:sre@acme.com"]}),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/compute.instanceAdmin.v1": ok({"includedPermissions": [
            "compute.instances.create", "compute.instances.delete", "compute.instances.osAdminLogin",
            "compute.instances.setMetadata", "compute.instances.setServiceAccount", "compute.projects.get"]}),
        "iam.service_accounts": ok([{"email": f"web@{P}.iam.gserviceaccount.com"}]),
        f"iam.sa_iam:web@{P}.iam.gserviceaccount.com": ok({"bindings": [
            {"role": "roles/iam.serviceAccountUser", "members": ["group:sre@acme.com"]}]}),
        "compute.instances": ok([vm("web-1", "1", scopes=[CP])])},
    # PE-001 : build lancé avec le compte par défaut des builds, ici le compte Compute (projets récents) : actAs exigé
    # (erin : sans actAs, non retenu ; frank : actAs sur ce compte, retenu)
    "pe001-build-default": {
        "crm.iam": owner_only({"role": "roles/cloudbuild.builds.editor",
                               "members": ["user:erin@acme.com", "user:frank@acme.com"]},
                              {"role": "roles/storage.admin", "members": [f"serviceAccount:{DEF_SA}"]}),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/cloudbuild.builds.editor": ok({"includedPermissions": [
            "cloudbuild.builds.create", "cloudbuild.builds.get", "cloudbuild.builds.list", "cloudbuild.builds.update"]}),
        "iam.role:roles/storage.admin": ok({"includedPermissions": ["storage.buckets.create", "storage.objects.get"]}),
        "iam.service_accounts": ok([{"email": DEF_SA}]),
        f"iam.sa_iam:{DEF_SA}": ok({"bindings": [
            {"role": "roles/iam.serviceAccountUser", "members": ["user:frank@acme.com"]}]}),
        "cloudbuild.default_sa": ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{DEF_SA}"})},
    # PE-001, IAM-007 : l'agent des API Google (Editor) ne s'usurpe pas par un rôle du projet (support : comptes du
    # projet sans rôle élevé) ; Deployment Manager, API activée, l'atteint (dm)
    "pe001-google-owned": {
        "crm.iam": owner_only({"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:support@acme.com"]},
                              {"role": "roles/deploymentmanager.editor", "members": ["user:dm@acme.com"]},
                              {"role": "roles/editor",
                               "members": [f"serviceAccount:{N}@cloudservices.gserviceaccount.com"]}),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/iam.serviceAccountTokenCreator": ok({"includedPermissions": [
            "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken",
            "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt"]}),
        "iam.role:roles/deploymentmanager.editor": ok({"includedPermissions": [
            "deploymentmanager.deployments.create", "deploymentmanager.deployments.get"]}),
        "iam.role:roles/editor": ok({"includedPermissions": ["compute.instances.create", "iam.serviceAccounts.actAs"]}),
        "iam.service_accounts": ok([{"email": f"app@{P}.iam.gserviceaccount.com"}]),
        "serviceusage.enabled": ok([{"config": {"name": "compute.googleapis.com"}},
                                    {"config": {"name": "deploymentmanager.googleapis.com"}}])},
    # PE-001 : Deployment Manager, API désactivée : sans effet
    "pe001-dm-off": {
        "crm.iam": owner_only({"role": "roles/deploymentmanager.editor", "members": ["user:dm@acme.com"]},
                              {"role": "roles/editor",
                               "members": [f"serviceAccount:{N}@cloudservices.gserviceaccount.com"]}),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/deploymentmanager.editor": ok({"includedPermissions": [
            "deploymentmanager.deployments.create", "deploymentmanager.deployments.get"]}),
        "iam.role:roles/editor": ok({"includedPermissions": ["compute.instances.create", "iam.serviceAccounts.actAs"]}),
        "iam.service_accounts": ok([{"email": f"app@{P}.iam.gserviceaccount.com"}])},
    # PE-001 : jeton OIDC (appel de services, aucun accès aux API Google) et clé HMAC (Cloud Storage) : pires cas propres
    "pe001-oidc-hmac": {
        "crm.iam": owner_only({"role": "roles/iam.serviceAccountOpenIdTokenCreator", "members": ["user:oidc@acme.com"]},
                              {"role": "roles/storage.hmacKeyAdmin", "members": ["group:storage-ops@acme.com"]},
                              {"role": "roles/editor", "members": [f"serviceAccount:app@{P}.iam.gserviceaccount.com"]}),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/iam.serviceAccountOpenIdTokenCreator": ok({"includedPermissions": [
            "iam.serviceAccounts.getOpenIdToken"]}),
        "iam.role:roles/storage.hmacKeyAdmin": ok({"includedPermissions": [
            "storage.hmacKeys.create", "storage.hmacKeys.delete", "storage.hmacKeys.get", "storage.hmacKeys.list",
            "storage.hmacKeys.update"]}),
        "iam.role:roles/editor": ok({"includedPermissions": ["storage.objects.get"]}),
        "iam.service_accounts": ok([{"email": f"app@{P}.iam.gserviceaccount.com"}])},
}

# PE-001 : modifier les garde-fous de l'organisation, seul, n'est pas une élévation (policy : non retenu, en note) ; à
# côté d'une autre technique, la capacité reste au constat sans fixer le pire cas (platform : clés d'API)
CASES["pe001-guard-only"] = {
    "crm.iam": owner_only({"role": "roles/orgpolicy.policyAdmin", "members": ["user:policy@acme.com",
                                                                              "group:platform@acme.com"]},
                          {"role": "roles/serviceusage.apiKeysAdmin", "members": ["group:platform@acme.com"]}),
    "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
    "iam.role:roles/orgpolicy.policyAdmin": ok({"includedPermissions": [
        "orgpolicy.constraints.list", "orgpolicy.policies.list", "orgpolicy.policy.get", "orgpolicy.policy.set"]}),
    "iam.role:roles/serviceusage.apiKeysAdmin": ok({"includedPermissions": [
        "apikeys.keys.create", "apikeys.keys.delete", "apikeys.keys.get", "apikeys.keys.list"]})}

# PE-001 : politique IAM du compte de service de la VM illisible : actAs ne se vérifie pas, la technique est retenue
CASES["pe001-vm-unread"] = {**CASES["pe001-vm-actas"], f"iam.sa_iam:web@{P}.iam.gserviceaccount.com": denied()}

# domaines --domain passés à l'analyse (cas absents : aucun)
DOMAINS = {"iam002-secondary": ["acme.fr"]}
# métadonnées propres à un cas
META = {"gov011-testproj": {"project": "acme-test"}}


def build(name) -> dict:
    calls = base_calls()
    calls.update(copy.deepcopy(CASES[name]))
    return {"meta": {"tool": "gcpaudit", "version": "test", "project": P, "project_number": N,
                     "collected_at": "2026-12-05T10:00:00Z", **META.get(name, {})}, "calls": calls}
