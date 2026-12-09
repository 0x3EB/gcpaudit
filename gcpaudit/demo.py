"""Jeu de données fictif (projet « demo-shop-prod ») pour `gcpaudit demo` et les tests.

Il contient volontairement des mauvaises configurations typiques ET des points conformes,
ainsi que des données refusées / API désactivées pour illustrer la couverture.
"""
from __future__ import annotations

P, N, ORG, FOLDER = "demo-shop-prod", "123456789012", "111111111111", "222222222222"
CE_SA = f"{N}-compute@developer.gserviceaccount.com"
APP_SA = f"app-backend@{P}.iam.gserviceaccount.com"
CI_SA = f"ci-deployer@{P}.iam.gserviceaccount.com"
NET = f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks"
DEV, DEV_N = "demo-shop-dev", "987654321098"
DEV_SA = f"dev-runner@{DEV}.iam.gserviceaccount.com"
# compte Terraform du projet d'amorçage (projet 555555555555) : éditeur du dossier, propriétaire d'un autre dossier
SEED, SEED_N, SHARED = "demo-seed", "555555555555", "333333333333"
TF_SA = f"terraform@{SEED}.iam.gserviceaccount.com"
CRM_ASSET = "//cloudresourcemanager.googleapis.com"


def asset_policy(kind, rid, role, sa, project=None):
    """Résultat Cloud Asset searchAllIamPolicies (liaison filtrée sur le compte recherché)."""
    types = {"projects": "Project", "folders": "Folder", "organizations": "Organization"}
    out = {"resource": f"{CRM_ASSET}/{kind}/{rid}", "assetType": f"cloudresourcemanager.googleapis.com/{types[kind]}",
           "policy": {"bindings": [{"role": role, "members": [f"serviceAccount:{sa}"]}]}}
    if project:
        out["project"] = f"projects/{project}"
    return out


def sa_access_data(c, sas, extra=None):
    """Droits hors du projet des comptes de service (asset.sa_iam) et périmètre de la recherche."""
    for e, results in sas.items():
        c[f"asset.sa_iam:{e}"] = ok(results)
    c["asset.sa_iam_scope"] = ok({"scope": f"organizations/{ORG}", "accounts": len(sas), "queried": len(sas),
                                  "second_level": 0, "second_level_queried": 0, **(extra or {})})


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def off(api):
    return {"status": "api_off", "api": api}


def denied(msg="Permission denied"):
    return {"status": "denied", "http": 403, "error": msg}


def build_demo() -> dict:
    c = {}
    c["crm.project"] = ok({"projectId": P, "projectNumber": N, "name": "Demo Shop Prod",
                           "parent": {"type": "folder", "id": FOLDER}, "lifecycleState": "ACTIVE"})
    c["crm.ancestry"] = ok({"ancestor": [{"resourceId": {"type": "project", "id": P}},
                                         {"resourceId": {"type": "folder", "id": FOLDER}},
                                         {"resourceId": {"type": "organization", "id": ORG}}]})
    c["crm.org"] = ok({"name": f"organizations/{ORG}", "displayName": "example.com"})
    c["crm.iam"] = ok({"version": 1, "bindings": [
        {"role": "roles/owner", "members": ["user:alice@example.com", "user:bob.perso@gmail.com"]},
        {"role": "roles/editor", "members": [f"serviceAccount:{CE_SA}", "group:devs@example.com",
                                             f"serviceAccount:{N}@cloudservices.gserviceaccount.com"]},
        {"role": "roles/iam.serviceAccountUser", "members": ["group:devs@example.com"]},
        {"role": "roles/iam.serviceAccountAdmin", "members": ["group:devs@example.com"]},
        {"role": "roles/storage.admin", "members": [f"serviceAccount:{CI_SA}"]},
        {"role": "roles/compute.instanceAdmin.v1", "members": ["user:carol@partner-agency.fr"]},
        {"role": "roles/secretmanager.secretAccessor", "members": [f"serviceAccount:{APP_SA}"]},
        {"role": "roles/cloudkms.admin", "members": ["user:alice@example.com"]},
        {"role": "roles/cloudkms.cryptoKeyEncrypterDecrypter", "members": ["user:alice@example.com"]},
        {"role": "roles/viewer", "members": ["deleted:user:old.admin@example.com?uid=123"]},
        {"role": f"projects/{P}/roles/deployer", "members": ["user:dave@example.com"]},
        {"role": "roles/editor", "members": [f"serviceAccount:{DEV_SA}", f"serviceAccount:{N}@cloudbuild.gserviceaccount.com"]},
        {"role": "roles/cloudbuild.builds.editor", "members": ["user:erin@example.com"]},
    ], "auditConfigs": [{"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}]})
    c[f"crm.iam.folder:{FOLDER}"] = ok({"bindings": [{"role": "roles/browser", "members": ["group:all-staff@example.com"]},
                                                    {"role": "roles/editor", "members": [f"serviceAccount:{TF_SA}"]}]})
    c[f"crm.iam.org:{ORG}"] = ok({"bindings": [{"role": "roles/resourcemanager.organizationAdmin",
                                                "members": ["group:gcp-admins@example.com"]}],
                                  "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
                                      {"logType": "ADMIN_READ"}, {"logType": "DATA_WRITE"}]}]})
    enabled = ["compute.googleapis.com", "storage.googleapis.com", "sqladmin.googleapis.com", "iam.googleapis.com",
               "cloudkms.googleapis.com", "secretmanager.googleapis.com", "logging.googleapis.com",
               "monitoring.googleapis.com", "dns.googleapis.com", "container.googleapis.com",
               "cloudfunctions.googleapis.com", "run.googleapis.com", "apikeys.googleapis.com",
               "bigquery.googleapis.com", "appengine.googleapis.com", "cloudbuild.googleapis.com",
               "artifactregistry.googleapis.com", "pubsub.googleapis.com", "notebooks.googleapis.com",
               "containerregistry.googleapis.com", "osconfig.googleapis.com", "containeranalysis.googleapis.com",
               "generativelanguage.googleapis.com", "policyanalyzer.googleapis.com"]
    c["serviceusage.enabled"] = ok([{"name": f"projects/{N}/services/{s}", "config": {"name": s}} for s in enabled])

    # gouvernance
    pol = {"iam.disableServiceAccountKeyCreation": False, "iam.allowedPolicyMemberDomains": False,
           "iam.automaticIamGrantsForDefaultServiceAccounts": False, "compute.requireOsLogin": False,
           "compute.disableSerialPortAccess": True, "compute.vmExternalIpAccess": False,
           "compute.skipDefaultNetworkCreation": False, "storage.uniformBucketLevelAccess": False,
           "storage.publicAccessPrevention": False, "sql.restrictPublicIp": True,
           "iam.disableServiceAccountKeyUpload": True, "compute.requireShieldedVm": False,
           "sql.restrictAuthorizedNetworks": False}
    for k, v in pol.items():
        c[f"orgpolicy:{k}"] = ok({"name": f"projects/{N}/policies/{k}", "spec": {"rules": [{"enforce": v}]}}, api="v2")
    c["contacts.project"] = ok([])
    c["contacts.computed"] = ok([{"name": f"organizations/{ORG}/contacts/1", "email": "jean.dupont@example.com",
                                  "notificationCategorySubscriptions": ["SECURITY", "TECHNICAL"]}])
    c["cloudidentity.lookup:jean.dupont@example.com"] = {"status": "notfound", "http": 404, "error": "not found"}
    c["acm.perimeters"] = ok([{"name": "accessPolicies/1/servicePerimeters/data", "title": "data-perimeter",
                               "status": {"resources": ["projects/555555555555"], "restrictedServices": ["storage.googleapis.com"]}}])
    c["accessapproval.settings"] = {"status": "notfound", "http": 404, "error": "not found"}

    # IAM
    c["iam.service_accounts"] = ok([{"email": CE_SA}, {"email": APP_SA}, {"email": CI_SA}])
    c[f"iam.sa_keys:{CE_SA}"] = ok({})
    c[f"iam.sa_keys:{APP_SA}"] = ok({"keys": [{"name": f"projects/{P}/serviceAccounts/{APP_SA}/keys/a1b2c3d4e5f60718",
                                               "validAfterTime": "2024-03-01T10:00:00Z",
                                               "validBeforeTime": "9999-12-31T23:59:59Z", "keyOrigin": "GOOGLE_PROVIDED"}]})
    c[f"iam.sa_keys:{CI_SA}"] = ok({"keys": [{"name": f"projects/{P}/serviceAccounts/{CI_SA}/keys/ffee11223344",
                                              "validAfterTime": "2026-11-01T10:00:00Z",
                                              "validBeforeTime": "9999-12-31T23:59:59Z", "keyOrigin": "GOOGLE_PROVIDED"}]})
    c[f"iam.sa_iam:{CE_SA}"] = ok({"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                                 "members": ["user:carol@partner-agency.fr"]}]})
    c[f"iam.sa_iam:{APP_SA}"] = ok({})
    c[f"iam.sa_iam:{CI_SA}"] = denied()
    c["iam.custom_roles"] = ok([{"name": f"projects/{P}/roles/deployer", "title": "Deployer",
                                 "includedPermissions": ["iam.serviceAccounts.actAs", "cloudfunctions.functions.create",
                                                         "cloudfunctions.functions.get", "run.services.create"]}])
    c["iam.role:roles/owner"] = ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]})
    c["iam.role:roles/editor"] = ok({"includedPermissions": ["iam.serviceAccounts.actAs", "compute.instances.create",
                                                             "compute.instances.setMetadata", "cloudbuild.builds.create"]})
    c["iam.role:roles/iam.serviceAccountUser"] = ok({"includedPermissions": ["iam.serviceAccounts.actAs"]})
    c["iam.role:roles/iam.serviceAccountAdmin"] = ok({"includedPermissions": ["iam.serviceAccounts.setIamPolicy",
                                                                              "iam.serviceAccounts.create"]})
    c["iam.role:roles/storage.admin"] = ok({"includedPermissions": ["storage.buckets.setIamPolicy", "storage.hmacKeys.create"]})
    c["iam.role:roles/compute.instanceAdmin.v1"] = ok({"includedPermissions": ["compute.instances.setMetadata",
                                                                               "compute.instances.create",
                                                                               "compute.instances.osAdminLogin"]})
    c["iam.role:roles/secretmanager.secretAccessor"] = ok({"includedPermissions": ["secretmanager.versions.access"]})
    c["iam.role:roles/viewer"] = ok({"includedPermissions": ["compute.instances.get"]})
    c["iam.role:roles/cloudkms.admin"] = ok({"includedPermissions": ["cloudkms.cryptoKeys.setIamPolicy"]})
    c["iam.role:roles/cloudkms.cryptoKeyEncrypterDecrypter"] = ok({"includedPermissions": ["cloudkms.cryptoKeyVersions.useToDecrypt"]})
    c["iam.role:roles/browser"] = ok({"includedPermissions": ["resourcemanager.projects.get"]})
    c["iam.role:roles/resourcemanager.organizationAdmin"] = ok({"includedPermissions": ["resourcemanager.organizations.setIamPolicy"]})
    c["iam.role:roles/cloudbuild.builds.editor"] = ok({"includedPermissions": ["cloudbuild.builds.create",
                                                                               "cloudbuild.builds.update",
                                                                               "cloudbuild.builds.get"]})
    c["iam.role:roles/iam.serviceAccountTokenCreator"] = ok({"includedPermissions": [
        "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken",
        "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt"]})
    c["iam.role:roles/iam.workloadIdentityUser"] = ok({"includedPermissions": [
        "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken"]})
    # compte Terraform d'un autre projet doté de droits sur le dossier : qui peut l'usurper (iam.ext_sa_iam)
    c["iam.ext_sa_scope"] = ok({"accounts": 2, "queried": 2})
    c[f"iam.ext_sa_iam:{TF_SA}"] = ok({"bindings": [
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:devs@example.com"]},
        {"role": "roles/iam.workloadIdentityUser", "members": [
            f"principalSet://iam.googleapis.com/projects/{SEED_N}/locations/global/workloadIdentityPools/github/"
            "attribute.repository/example/infra"]}]})
    c[f"iam.ext_sa_iam:{DEV_SA}"] = ok({"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                                      "members": ["group:devs@example.com"]}]})
    pool = f"projects/{N}/locations/global/workloadIdentityPools/github"
    c["iam.wif_pools"] = ok([{"name": pool, "state": "ACTIVE"}])
    c[f"iam.wif_providers:{pool}"] = ok([{"name": f"{pool}/providers/gh-actions", "state": "ACTIVE",
                                          "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"},
                                          "attributeMapping": {"google.subject": "assertion.sub",
                                                               "attribute.repository": "assertion.repository"}}])
    c["policyanalyzer.serviceAccountKeyLastAuthentication"] = ok([
        {"activity": {"serviceAccountKey": {"fullResourceName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{APP_SA}/keys/a1b2c3d4e5f60718"},
                      "lastAuthenticatedTime": "2025-03-01T00:00:00Z"}},
        {"activity": {"serviceAccountKey": {"fullResourceName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{CI_SA}/keys/ffee11223344"},
                      "lastAuthenticatedTime": "2026-11-30T00:00:00Z"}}])
    c["policyanalyzer.serviceAccountLastAuthentication"] = ok([
        {"activity": {"serviceAccount": {"fullResourceName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{CE_SA}"},
                      "lastAuthenticatedTime": "2026-12-01T00:00:00Z"}},
        {"activity": {"serviceAccount": {"fullResourceName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{CI_SA}"},
                      "lastAuthenticatedTime": "2026-11-30T00:00:00Z"}}])
    c["recommender.iam"] = off("recommender.googleapis.com")

    # Compute
    c["compute.project"] = ok({"name": P, "commonInstanceMetadata": {"items": [
        {"key": "enable-oslogin", "value": "FALSE"},
        {"key": "ssh-keys", "value": "bob:ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ bob@laptop\n"
                                     "deploy:ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI deploy@ci"},
        {"key": "startup-script", "value": "#!/bin/bash\nexport DB_PASSWORD='S3cr3tPr0d!2024'\n"
                                           "curl -s https://repo.example.com/install.sh | bash\n"}]}})
    zone = f"https://www.googleapis.com/compute/v1/projects/{P}/zones/europe-west1-b"

    def vm(name, sa=CE_SA, scopes=("https://www.googleapis.com/auth/cloud-platform",), ip=None, tags=(), meta=(),
           shielded=True, fwd=False, gke=False, labels=None, status="RUNNING", vid="0"):
        return {"name": name, "id": vid, "zone": zone, "status": status, "canIpForward": fwd,
                "lastStopTimestamp": "2025-06-01T00:00:00Z" if status == "TERMINATED" else None,
                "scheduling": {"automaticRestart": True, "onHostMaintenance": "MIGRATE"},
                "tags": {"items": list(tags)},
                "labels": {"goog-gke-node": ""} if gke else (labels or {}),
                "serviceAccounts": [{"email": sa, "scopes": list(scopes)}] if sa else [],
                "networkInterfaces": [{"name": "nic0", "network": f"{NET}/default",
                                       "subnetwork": f"https://www.googleapis.com/compute/v1/projects/{P}/regions/europe-west1/subnetworks/default",
                                       "accessConfigs": [{"natIP": ip}] if ip else []}],
                "metadata": {"items": [{"key": k, "value": v} for k, v in meta]},
                "shieldedInstanceConfig": {"enableSecureBoot": shielded, "enableVtpm": shielded,
                                           "enableIntegrityMonitoring": shielded},
                "disks": [{"licenses": ["https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12"]}]}

    c["compute.instances"] = ok([
        vm("web-1", ip="34.77.10.11", tags=["http-server"], vid="1001",
           meta=[("startup-script-url", "gs://demo-shop-backups/scripts/web-init.sh")]),
        vm("bastion", sa=APP_SA, ip="34.77.10.12", tags=["ssh"], meta=[("block-project-ssh-keys", "TRUE"),
                                                                       ("enable-oslogin", "TRUE")], vid="1002"),
        vm("db-legacy", sa=None, shielded=False, fwd=True, labels={"env": "test", "owner": "bob"}, status="TERMINATED",
           meta=[("serial-port-enable", "TRUE"), ("app-api-token", "ghp_" "abcdefghijklmnopqrstuvwxyz0123456789")], vid="1003"),
        vm("gke-prod-pool-1-abcd", gke=True, ip="35.205.1.2", vid="1004"),
    ])
    c["compute.firewalls"] = ok([
        {"name": "default-allow-ssh", "network": f"{NET}/default", "direction": "INGRESS", "priority": 65534,
         "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
        {"name": "default-allow-rdp", "network": f"{NET}/default", "direction": "INGRESS", "priority": 65534,
         "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]},
        {"name": "allow-http", "network": f"{NET}/default", "direction": "INGRESS", "priority": 1000,
         "sourceRanges": ["0.0.0.0/0"], "targetTags": ["http-server"], "allowed": [{"IPProtocol": "tcp", "ports": ["80", "443"]}]},
        {"name": "debug-db", "network": f"{NET}/default", "direction": "INGRESS", "priority": 900,
         "sourceRanges": ["0.0.0.0/0"], "targetTags": ["db"], "allowed": [{"IPProtocol": "tcp", "ports": ["5432", "6379"]}]},
        {"name": "temp-any", "network": f"{NET}/default", "direction": "INGRESS", "priority": 1000,
         "sourceRanges": ["0.0.0.0/0"], "targetTags": ["ssh"], "allowed": [{"IPProtocol": "all"}],
         "logConfig": {"enable": True}},
        {"name": "allow-iap", "network": f"{NET}/default", "direction": "INGRESS", "priority": 1000,
         "sourceRanges": ["35.235.240.0/20"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
    ])
    c["compute.networks"] = ok([{"name": "default", "autoCreateSubnetworks": True, "selfLink": f"{NET}/default"},
                                {"name": "legacy-vpc", "autoCreateSubnetworks": False, "selfLink": f"{NET}/legacy-vpc",
                                 "subnetworks": ["old-app"]}])
    c["compute.subnetworks"] = ok([
        {"name": "default", "region": "europe-west1", "network": f"{NET}/default", "ipCidrRange": "10.132.0.0/20",
         "purpose": "PRIVATE"},
        {"name": "default", "region": "europe-west4", "network": f"{NET}/default", "ipCidrRange": "10.164.0.0/20",
         "purpose": "PRIVATE", "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC",
                                             "flowSampling": 1, "metadata": "INCLUDE_ALL_METADATA"}},
        {"name": "old-app", "region": "europe-west1", "network": f"{NET}/legacy-vpc", "ipCidrRange": "172.20.0.0/24",
         "purpose": "PRIVATE", "privateIpGoogleAccess": True}])
    c["compute.instance_templates"] = ok([{"name": "web-tpl", "properties": {"metadata": {"items": [
        {"key": "user-data", "value": "#cloud-config\nruncmd:\n - mysql -u root -pRootPw2023 -e 'select 1'\n"}]}}}])
    img = "https://www.googleapis.com/compute/v1/projects"
    c["compute.disks"] = ok([
        {"name": "web-1", "users": [f"{zone}/instances/web-1"], "sourceImage": f"{img}/debian-cloud/global/images/debian-10-buster-v20240110"},
        {"name": "bastion", "users": [f"{zone}/instances/bastion"], "sourceImage": f"{img}/ubuntu-os-cloud/global/images/ubuntu-2204-jammy-v20251001"},
        {"name": "db-legacy", "users": [f"{zone}/instances/db-legacy"], "diskEncryptionKey": {"kmsKeyName": "projects/x/keys/k"},
         "sourceImage": f"{img}/bitnami-launchpad/global/images/bitnami-postgresql-11-centos-7"},
        {"name": "old-data-2023", "zone": zone, "sizeGb": "500", "lastDetachTimestamp": "2024-02-01T00:00:00Z"}])
    c["compute.addresses"] = ok([{"name": "web-ip", "address": "34.77.10.11", "status": "IN_USE", "region": "europe-west1"},
                                 {"name": "old-lb-ip", "address": "34.77.99.1", "status": "RESERVED", "region": "europe-west1",
                                  "creationTimestamp": "2023-04-02T00:00:00Z"}])
    c["compute.routers"] = ok([{"name": "nat-router", "region": "europe-west1", "nats": [{"name": "nat-eu"}]},
                               {"name": "old-router", "region": "europe-west4"}])
    c["compute.vpn_gateways"] = ok([{"name": "ha-gw", "region": "europe-west1"}, {"name": "unused-gw", "region": "europe-west1"}])
    c["compute.vpn_tunnels"] = ok([{"name": "to-onprem", "region": "europe-west1", "status": "NO_INCOMING_PACKETS",
                                    "vpnGateway": "https://www.googleapis.com/compute/v1/projects/x/regions/europe-west1/vpnGateways/ha-gw"}])
    c["compute.migs"] = ok([{"name": "web-mig", "zone": zone, "instanceGroup": f"{zone}/instanceGroups/web-mig"}])
    c["compute.images"] = ok([{"name": "golden-2023"}])
    c["compute.image_iam:golden-2023"] = ok({"bindings": [{"role": "roles/compute.imageUser", "members": ["allAuthenticatedUsers"]}]})
    c["compute.snapshots"] = ok([{"name": "db-before-upgrade", "sourceDisk": "db-legacy", "creationTimestamp": "2024-05-10T00:00:00Z"}])
    c["osconfig.patch_deployments"] = ok([])
    c["osconfig.inventories"] = ok([{"name": f"projects/{N}/locations/europe-west1-b/instances/1001/inventory"}])
    # rapport VM Manager de web-1 (Debian 10) : paquets installés et correctifs disponibles (identifiants d'inventaire)
    def os_vuln(cve, sev, score, vector, installed, available=None):
        item = {"installedInventoryItemId": f"installedPackage-{installed}"}
        if available:
            item["availableInventoryItemId"] = f"availablePackage-{available}"
        return {"details": {"cve": cve, "severity": sev,
                            "cvssV3": {"baseScore": score, "attackVector": f"ATTACK_VECTOR_{vector}"}},
                "items": [item]}
    c["osconfig.vulns"] = ok([{"name": f"projects/{N}/locations/europe-west1-b/instances/1001/vulnerabilityReport",
                               "updateTime": "2026-12-02T03:00:00Z", "highestUpgradableCveSeverity": "CRITICAL",
                               "vulnerabilities": [
                                   os_vuln("CVE-2023-38408", "CRITICAL", 9.8, "NETWORK",
                                           "openssh-server:amd64:1:7.9p1-10+deb10u2",
                                           "openssh-server:amd64:1:7.9p1-10+deb10u3"),
                                   os_vuln("CVE-2021-4034", "HIGH", 7.8, "LOCAL", "policykit-1:amd64:0.105-25",
                                           "policykit-1:amd64:0.105-25+deb10u1"),
                                   os_vuln("CVE-2021-3156", "HIGH", 7.8, "LOCAL", "sudo:amd64:1.8.27-1+deb10u2",
                                           "sudo:amd64:1.8.27-1+deb10u3"),
                                   # Debian 10 hors support : plus de correctif publié
                                   os_vuln("CVE-2024-45492", "CRITICAL", 9.8, "NETWORK", "libexpat1:amd64:2.2.6-2+deb10u7"),
                                   os_vuln("CVE-2023-27535", "MEDIUM", 5.9, "NETWORK", "curl:amd64:7.64.0-4+deb10u6",
                                           "curl:amd64:7.64.0-4+deb10u7")]}])
    # Artifact Analysis : image front (Debian 12 + Node.js) ; v2.3.1 déployée sur Cloud Run (shop-front), v2.2.0
    # antérieure ; CVE du noyau (linux-libc-dev) sans objet dans un conteneur, CVE sans correctif (zlib, will not fix)
    front = "https://europe-west1-docker.pkg.dev/demo-shop-prod/images/front"
    cur, prev = "sha256:" + "4f2a" * 16, "sha256:" + "9b0c" * 16

    def img_vuln(digest, cve, sev, score, vector, pkg, installed, fixed=None, ptype="OS", created="2026-11-20T10:05:00Z"):
        issue = {"affectedPackage": pkg, "affectedVersion": {"fullName": installed, "kind": "NORMAL"},
                 "fixedVersion": {"fullName": fixed, "kind": "NORMAL"} if fixed else {"kind": "MAXIMUM"},
                 "packageType": ptype}
        v = {"effectiveSeverity": sev, "shortDescription": cve, "packageIssue": [issue],
             "cvssv3": {"baseScore": score, "attackVector": f"ATTACK_VECTOR_{vector}"}}
        if fixed:
            issue["fixAvailable"] = v["fixAvailable"] = True
        return {"resourceUri": f"{front}@{digest}", "kind": "VULNERABILITY", "createTime": created, "vulnerability": v}
    c["containeranalysis.vulns"] = ok([
        img_vuln(cur, "CVE-2024-45492", "CRITICAL", 9.8, "NETWORK", "expat", "2.5.0-1", "2.5.0-1+deb12u1"),
        img_vuln(cur, "CVE-2023-44487", "HIGH", 7.5, "NETWORK", "nghttp2", "1.52.0-1", "1.52.0-1+deb12u1"),
        img_vuln(cur, "CVE-2024-21538", "HIGH", 7.5, "NETWORK", "cross-spawn", "7.0.3", "7.0.5", ptype="NPM"),
        img_vuln(cur, "CVE-2024-1086", "HIGH", 7.8, "LOCAL", "linux-libc-dev", "6.1.76-1", "6.1.82-1"),
        img_vuln(cur, "CVE-2023-45853", "CRITICAL", 9.8, "NETWORK", "zlib", "1:1.2.13.dfsg-1"),
        img_vuln(cur, "CVE-2024-29041", "MEDIUM", 6.1, "NETWORK", "express", "4.18.2", "4.19.2", ptype="NPM"),
        img_vuln(prev, "CVE-2023-38545", "CRITICAL", 9.8, "NETWORK", "curl", "7.88.1-10", "7.88.1-10+deb12u4",
                 created="2026-08-10T14:00:00Z"),
        img_vuln(prev, "CVE-2022-24999", "HIGH", 7.5, "NETWORK", "qs", "6.9.6", "6.9.7", ptype="NPM",
                 created="2026-08-10T14:00:00Z")])
    c["compute.backend_services"] = ok([{"name": "shop-backend", "loadBalancingScheme": "EXTERNAL_MANAGED",
                                         "protocol": "HTTP", "logConfig": {"enable": False}}])
    c["compute.target_https_proxies"] = ok([{"name": "shop-https-proxy"}])
    c["compute.target_ssl_proxies"] = ok([])
    c["compute.ssl_policies"] = ok([])
    c["compute.forwarding_rules"] = ok([])
    c["compute.network_fw_policies"] = ok([])
    c["compute.regions"] = ok([{"name": "europe-west1"}, {"name": "europe-west4"}])
    fw = {r["name"]: r for r in c["compute.firewalls"]["data"]}
    hier = {"name": "1234", "type": "HIERARCHY", "displayName": "org-baseline", "rules": [
        {"priority": 100, "direction": "INGRESS", "action": "deny", "ruleName": "block-rdp",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["3389"]}]}},
        {"priority": 200, "direction": "INGRESS", "action": "allow", "ruleName": "legacy-elastic",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["9200"]}]}},
        {"priority": 2147483645, "direction": "INGRESS", "action": "goto_next",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}}]}
    c["compute.eff_fw:europe-west1-b/web-1/nic0"] = ok({"firewalls": [fw["default-allow-ssh"], fw["default-allow-rdp"],
                                                                       fw["allow-http"], fw["allow-iap"]],
                                                         "firewallPolicys": [hier]})
    c["compute.eff_fw:europe-west1-b/bastion/nic0"] = ok({"firewalls": [fw["default-allow-ssh"], fw["default-allow-rdp"],
                                                                         fw["temp-any"]], "firewallPolicys": [hier]})
    c["compute.eff_fw:europe-west1-b/gke-prod-pool-1-abcd/nic0"] = denied()
    c["compute.eff_fw_scope"] = ok({"queried": 3, "skipped": 0})
    # groupes
    c["cloudidentity.scope"] = ok({"groups": 3, "queried": 3})
    c["cloudidentity.members:devs@example.com"] = ok([
        {"preferredMemberKey": {"id": "dave@example.com"}, "type": "USER"},
        {"preferredMemberKey": {"id": "freelance.dev@gmail.com"}, "type": "USER"}])
    c["cloudidentity.members:gcp-admins@example.com"] = ok([{"preferredMemberKey": {"id": "alice@example.com"}, "type": "USER"}])
    c["cloudidentity.members:all-staff@example.com"] = denied()
    # App Engine
    c["appengine.app"] = ok({"id": P, "servingStatus": "SERVING"})
    c["appengine.firewall"] = ok([{"priority": 2147483647, "action": "ALLOW", "sourceRange": "*", "description": "default"}])
    c["appengine.services"] = ok([{"id": "default"}])
    c["appengine.versions:default"] = ok([{"id": "v12", "servingStatus": "SERVING", "env": "standard",
                                           "handlers": [{"urlRegex": ".*", "securityLevel": "SECURE_OPTIONAL"}],
                                           "envVariables": {"SMTP_PASSWORD": "Mailer#2025pw", "MODE": "prod"}}])
    # Cloud Build / Artifact Registry
    c["cloudbuild.default_sa"] = ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{N}@cloudbuild.gserviceaccount.com"})
    c["cloudbuild.triggers"] = ok([{"name": "deploy-prod", "id": "t1",
                                    "github": {"owner": "example", "name": "shop", "pullRequest": {"branch": ".*"}},
                                    "substitutions": {"_DEPLOY_TOKEN": "glpat-" "AbCdEfGhIjKlMnOpQrSt12", "_REGION": "europe-west1"}},
                                   {"name": "terraform-apply", "id": "t2",
                                    "github": {"owner": "example", "name": "infra", "push": {"branch": "^main$"}},
                                    "serviceAccount": f"projects/{P}/serviceAccounts/{CI_SA}"}])
    repo = f"projects/{P}/locations/europe-west1/repositories/images"
    c["artifactregistry.repos"] = ok([{"name": repo, "format": "DOCKER",
                                       "vulnerabilityScanningConfig": {"enablementState": "SCANNING_DISABLED"}}])
    c[f"artifactregistry.iam:{repo}"] = ok({"bindings": [{"role": "roles/artifactregistry.reader", "members": ["allUsers"]}]})
    c[f"artifactregistry.images:{repo}"] = ok([
        {"name": f"{repo}/dockerImages/front@{cur}", "uri": f"{front[8:]}@{cur}", "tags": ["v2.3.1", "latest"],
         "uploadTime": "2026-11-20T10:02:11Z", "updateTime": "2026-11-20T10:02:11Z"},
        {"name": f"{repo}/dockerImages/front@{prev}", "uri": f"{front[8:]}@{prev}", "tags": ["v2.2.0"],
         "uploadTime": "2026-08-10T13:58:40Z", "updateTime": "2026-11-20T10:02:11Z"}])
    # Pub/Sub
    topic = f"projects/{P}/topics/orders"
    sub = f"projects/{P}/subscriptions/orders-push"
    c["pubsub.topics"] = ok([{"name": topic}])
    c["pubsub.subscriptions"] = ok([{"name": sub, "pushConfig": {"pushEndpoint": "https://erp.partner-agency.fr/hook"}}])
    c[f"pubsub.iam:{topic}"] = ok({"bindings": [{"role": "roles/pubsub.publisher", "members": ["allAuthenticatedUsers"]}]})
    c[f"pubsub.iam:{sub}"] = ok({})
    c["dataproc.clusters"] = off("dataproc.googleapis.com")
    c["notebooks.instances"] = ok([{"name": f"projects/{P}/locations/europe-west1-b/instances/ds-notebook", "state": "ACTIVE",
                                    "gceSetup": {"disablePublicIp": False}}])

    # Storage
    c["storage.buckets"] = ok([
        {"name": "demo-shop-assets", "location": "EU", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                                            "publicAccessPrevention": "inherited"},
         "softDeletePolicy": {"retentionDurationSeconds": "604800"}},
        {"name": "demo-shop-backups", "location": "EU", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}},
         "softDeletePolicy": {"retentionDurationSeconds": "0"}},
        {"name": "demo-shop-test-exports", "location": "EU", "labels": {"env": "test"},
         "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
         "versioning": {"enabled": True}},
        {"name": "demo-shop-logs", "location": "EU", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                                                          "publicAccessPrevention": "enforced"},
         "versioning": {"enabled": True}, "retentionPolicy": {"retentionPeriod": "31536000", "isLocked": False}},
    ])
    c["storage.iam:demo-shop-assets"] = ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]})
    c["storage.iam:demo-shop-backups"] = ok({"bindings": [{"role": "roles/storage.legacyBucketOwner",
                                                           "members": ["projectOwner:demo-shop-prod"]},
                                                          {"role": "roles/storage.objectAdmin",
                                                           "members": ["user:intern@example.com"]}]})
    c["storage.iam:demo-shop-logs"] = ok({"bindings": []})
    c["storage.iam:demo-shop-test-exports"] = ok({"bindings": []})
    c["storage.default_acl:demo-shop-backups"] = ok({"items": [{"entity": "project-owners-123", "role": "OWNER"}]})
    c["storage.hmac_keys"] = ok([{"accessId": "GOOG1EXAMPLE", "serviceAccountEmail": CI_SA, "state": "ACTIVE",
                                  "timeCreated": "2023-05-01T00:00:00Z"}])

    # Cloud SQL
    c["sql.instances"] = ok([
        {"name": "shop-pg", "databaseVersion": "POSTGRES_12", "region": "europe-west1",
         "ipAddresses": [{"type": "PRIMARY", "ipAddress": "34.76.1.1"}],
         "settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0", "name": "all"}],
                                          "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"},
                      "backupConfiguration": {"enabled": True},
                      "databaseFlags": [{"name": "log_connections", "value": "on"}]}},
        {"name": "shop-mysql", "databaseVersion": "MYSQL_8_0", "region": "europe-west1",
         "settings": {"ipConfiguration": {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY"},
                      "backupConfiguration": {"enabled": False},
                      "databaseFlags": [{"name": "skip_show_database", "value": "on"}]}},
    ])
    c["bigquery.datasets"] = ok([{"datasetReference": {"datasetId": "analytics"}}])
    c["bigquery.tables_scope"] = ok({"tables": 1, "read": 1, "datasets_unreadable": 0})
    c["bigquery.table:analytics.events"] = ok({"tableReference": {"tableId": "events"}})
    c["bigquery.dataset:analytics"] = ok({"access": [{"role": "READER", "specialGroup": "allAuthenticatedUsers"},
                                                     {"role": "OWNER", "userByEmail": "alice@example.com"}]})

    # KMS / secrets
    kr = f"projects/{P}/locations/europe-west1/keyRings/shop"
    c["kms.locations"] = ok([{"locationId": "europe-west1"}])
    c["kms.keyrings"] = ok([{"name": kr}])
    c[f"kms.ring_iam:{kr}"] = ok({})
    c[f"kms.keys:{kr}"] = ok([{"name": f"{kr}/cryptoKeys/db", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}},
                              {"name": f"{kr}/cryptoKeys/app", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
                               "rotationPeriod": "7776000s"}])
    c[f"kms.key_iam:{kr}/cryptoKeys/db"] = ok({})
    c[f"kms.key_iam:{kr}/cryptoKeys/app"] = ok({})
    c["secretmanager.secrets"] = ok([{"name": f"projects/{N}/secrets/stripe-key", "createTime": "2025-01-10T00:00:00Z"}])
    c[f"secretmanager.iam:projects/{N}/secrets/stripe-key"] = ok({})

    # Logging
    c["logging.sinks"] = ok([
        {"name": "_Required", "destination": f"logging.googleapis.com/projects/{P}/locations/global/buckets/_Required",
         "filter": "LOG_ID(\"cloudaudit.googleapis.com/activity\")"},
        {"name": "_Default", "destination": f"logging.googleapis.com/projects/{P}/locations/global/buckets/_Default",
         "filter": "NOT LOG_ID(\"cloudaudit.googleapis.com/activity\")",
         "exclusions": [{"name": "drop-gcs-reads", "filter": "logName:\"cloudaudit.googleapis.com%2Fdata_access\" "
                                                             "AND resource.type=\"gcs_bucket\""}]},
        {"name": "to-archive", "destination": "storage.googleapis.com/demo-shop-logs", "filter": ""},
    ])
    c["logging.buckets"] = ok([{"name": f"projects/{P}/locations/global/buckets/_Default", "retentionDays": 30}])
    c["logging.metrics"] = ok([{"name": "fw-changes", "filter": 'resource.type="gce_firewall_rule" AND '
                                                                'protoPayload.methodName:"compute.firewalls.patch"'}])
    c[f"logging.sinks.folder:{FOLDER}"] = denied()
    c[f"logging.sinks.organization:{ORG}"] = denied()
    c["monitoring.alert_policies"] = ok([{"enabled": True, "conditions": [{"conditionThreshold": {
        "filter": 'metric.type="logging.googleapis.com/user/fw-changes"'}}]}])
    c["dns.zones"] = ok([{"name": "shop-public", "dnsName": "shop.example.com.", "visibility": "public",
                          "dnssecConfig": {"state": "off"}}])
    c["dns.policies"] = ok([])

    # GKE
    c["gke.clusters"] = ok([{
        "name": "prod", "location": "europe-west1", "endpoint": "35.240.0.1", "currentMasterVersion": "1.30.5-gke.1",
        "masterAuthorizedNetworksConfig": {"enabled": False}, "legacyAbac": {"enabled": False},
        "masterAuth": {"clientCertificateConfig": {}}, "releaseChannel": {"channel": "REGULAR"},
        "shieldedNodes": {"enabled": True}, "networkPolicy": {}, "binaryAuthorization": {},
        "databaseEncryption": {"state": "DECRYPTED"}, "loggingService": "logging.googleapis.com/kubernetes",
        "nodePools": [{"name": "pool-1", "config": {"serviceAccount": "default", "imageType": "COS_CONTAINERD",
                                                    "oauthScopes": ["https://www.googleapis.com/auth/cloud-platform"],
                                                    "shieldedInstanceConfig": {"enableSecureBoot": False}},
                       "management": {"autoUpgrade": True, "autoRepair": True}}]}])

    # Serverless
    fn = f"projects/{P}/locations/europe-west1/functions/order-webhook"
    run_fn = f"projects/{P}/locations/europe-west1/services/order-webhook"
    c["functions.list"] = ok([{"name": fn, "environment": "GEN_2", "buildConfig": {"runtime": "python38"},
                               "serviceConfig": {"service": run_fn, "ingressSettings": "ALLOW_ALL",
                                                 "uri": "https://order-webhook-xyz.a.run.app",
                                                 "environmentVariables": {"STRIPE_SECRET": "sk_live_" "51HabcdefghijklmnopqrstuVW",
                                                                          "LOG_LEVEL": "info"}}}])
    c[f"functions.iam:{fn}"] = ok({})
    c[f"run.iam:{run_fn}"] = ok({"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]})
    svc = f"projects/{P}/locations/europe-west1/services/shop-front"
    c["run.services"] = ok([
        {"name": run_fn, "labels": {"goog-managed-by": "cloudfunctions"}},
        {"name": svc, "ingress": "INGRESS_TRAFFIC_ALL", "uri": "https://shop-front-xyz.a.run.app",
         "template": {"serviceAccount": APP_SA, "containers": [{
             "image": "europe-west1-docker.pkg.dev/demo-shop-prod/images/front:v2.3.1",
             "env": [{"name": "NODE_ENV", "value": "production"}]}]}}])
    c[f"run.iam:{svc}"] = ok({"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]})

    c["apikeys.keys"] = ok([{"name": f"projects/{N}/locations/global/keys/k1", "displayName": "Maps front",
                             "uid": "1234-5678", "createTime": "2025-02-01T00:00:00Z",
                             "restrictions": {"browserKeyRestrictions": {"allowedReferrers": ["shop.example.com/*"]}}}])
    c["asset.public_iam"] = ok([
        {"resource": f"//pubsub.googleapis.com/projects/{P}/topics/orders", "assetType": "pubsub.googleapis.com/Topic",
         "policy": {"bindings": [{"role": "roles/pubsub.publisher", "members": ["allAuthenticatedUsers"]}]}},
        {"resource": "//storage.googleapis.com/demo-shop-assets", "assetType": "storage.googleapis.com/Bucket",
         "policy": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}}])
    c["asset.resources"] = denied("Cloud Asset API has not been used in quota project")
    # droits des comptes de service hors du projet (recherche Cloud Asset dans l'organisation)
    cb_sa = f"{N}@cloudbuild.gserviceaccount.com"
    sa_access_data(c, {
        CE_SA: [asset_policy("projects", N, "roles/editor", CE_SA, N)],
        APP_SA: [asset_policy("projects", N, "roles/secretmanager.secretAccessor", APP_SA, N)],
        CI_SA: [asset_policy("projects", N, "roles/storage.admin", CI_SA, N),
                asset_policy("projects", "444444444444", "roles/owner", CI_SA, "444444444444")],
        cb_sa: [asset_policy("projects", N, "roles/editor", cb_sa, N)],
        TF_SA: [asset_policy("folders", FOLDER, "roles/editor", TF_SA),
                asset_policy("folders", SHARED, "roles/owner", TF_SA),
                asset_policy("projects", SEED_N, "roles/owner", TF_SA, SEED_N)],
        DEV_SA: [asset_policy("projects", N, "roles/editor", DEV_SA, N),
                 asset_policy("projects", DEV_N, "roles/compute.admin", DEV_SA, DEV_N)]})
    c["scc.findings"] = ok([{"finding": {"severity": "HIGH", "category": "OPEN_FIREWALL", "resourceName":
                                         f"//compute.googleapis.com/projects/{P}/global/firewalls/temp-any",
                                         "findingClass": "MISCONFIGURATION", "eventTime": "2026-11-20T00:00:00Z"}}])
    return {"meta": {"tool": "gcpaudit", "version": "demo", "project": P, "project_number": N,
                     "project_name": "Demo Shop Prod", "collected_at": "2026-12-02T09:00:00Z",
                     "identity": "auditor@example.com", "auth": "démo (données fictives)", "http_stats": {}},
            "calls": c}


def build_demo_dev() -> dict:
    """Second projet fictif : son SA dev-runner a roles/editor sur demo-shop-prod (mouvement latéral)."""
    zone = f"https://www.googleapis.com/compute/v1/projects/{DEV}/zones/europe-west1-b"
    c = {
        "crm.project": ok({"projectId": DEV, "projectNumber": DEV_N, "name": "Demo Shop Dev",
                           "parent": {"type": "folder", "id": FOLDER}}),
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": DEV}},
                                         {"resourceId": {"type": "folder", "id": FOLDER}},
                                         {"resourceId": {"type": "organization", "id": ORG}}]}),
        "crm.org": ok({"displayName": "example.com"}),
        "crm.iam": ok({"bindings": [{"role": "roles/owner", "members": ["group:devs@example.com"]},
                                    {"role": "roles/compute.admin", "members": [f"serviceAccount:{DEV_SA}"]}]}),
        "serviceusage.enabled": ok([{"config": {"name": s}} for s in ("compute.googleapis.com", "iam.googleapis.com")]),
        "iam.service_accounts": ok([{"email": DEV_SA}]),
        f"iam.sa_keys:{DEV_SA}": ok({"keys": [{"name": f"projects/{DEV}/serviceAccounts/{DEV_SA}/keys/0badc0de",
                                               "validAfterTime": "2023-01-15T00:00:00Z"}]}),
        f"iam.sa_iam:{DEV_SA}": ok({"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                                  "members": ["group:devs@example.com"]}]}),
        "iam.custom_roles": ok([]),
        "iam.role:roles/owner": ok({"includedPermissions": ["resourcemanager.projects.setIamPolicy"]}),
        "iam.role:roles/compute.admin": ok({"includedPermissions": ["compute.instances.setMetadata"]}),
        "iam.role:roles/iam.serviceAccountTokenCreator": ok({"includedPermissions": ["iam.serviceAccounts.getAccessToken"]}),
        "compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "enable-oslogin", "value": "TRUE"}]}}),
        "compute.instances": ok([{"name": "dev-ci", "zone": zone, "status": "RUNNING",
                                  "serviceAccounts": [{"email": DEV_SA, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
                                  "networkInterfaces": [{"name": "nic0", "network": f"https://www.googleapis.com/compute/v1/projects/{DEV}/global/networks/dev",
                                                         "accessConfigs": [{"natIP": "34.140.9.9"}]}],
                                  "shieldedInstanceConfig": {"enableSecureBoot": True, "enableVtpm": True,
                                                             "enableIntegrityMonitoring": True}}]),
        "compute.firewalls": ok([{"name": "dev-ssh", "network": f"https://www.googleapis.com/compute/v1/projects/{DEV}/global/networks/dev",
                                  "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                                  "allowed": [{"IPProtocol": "tcp", "ports": ["22", "8080"]}]}]),
        "compute.networks": ok([{"name": "dev", "selfLink": f"https://www.googleapis.com/compute/v1/projects/{DEV}/global/networks/dev"}]),
        "compute.subnetworks": ok([]),
    }
    prod = build_demo()["calls"]
    for k, v in prod.items():  # données d'organisation partagées (même organisation / dossier)
        if k.startswith(("orgpolicy:", "crm.iam.folder:", "crm.iam.org:", "logging.sinks.folder:", "acm.",
                         "logging.sinks.organization:", "contacts.computed", "cloudidentity.members:", "cloudidentity.lookup:",
                         f"iam.ext_sa_iam:{TF_SA}", f"asset.sa_iam:{TF_SA}", f"asset.sa_iam:{DEV_SA}")):
            c[k] = v
    c["contacts.project"] = ok([])
    c["accessapproval.settings"] = {"status": "notfound", "http": 404, "error": "not found"}
    c["compute.eff_fw_scope"] = ok({"queried": 1, "skipped": 0})
    c["compute.eff_fw:europe-west1-b/dev-ci/nic0"] = ok({"firewalls": c["compute.firewalls"]["data"],
                                                         "firewallPolicys": []})
    for k in ("compute.disks", "compute.instance_templates", "compute.backend_services", "compute.target_https_proxies",
              "compute.target_ssl_proxies", "compute.ssl_policies", "compute.network_fw_policies", "compute.forwarding_rules",
              "compute.addresses", "compute.routers", "compute.vpn_tunnels", "compute.vpn_gateways", "compute.migs",
              "compute.images", "compute.snapshots"):
        c[k] = ok([])
    c["iam.wif_pools"] = ok([])
    for k in ("storage.buckets", "storage.hmac_keys", "sql.instances", "bigquery.datasets", "kms.locations",
              "kms.keyrings", "secretmanager.secrets", "logging.sinks", "logging.metrics", "logging.buckets",
              "monitoring.alert_policies", "dns.zones", "dns.policies", "gke.clusters", "functions.list", "run.services",
              "apikeys.keys", "appengine.app", "cloudbuild.triggers", "artifactregistry.repos", "pubsub.topics",
              "pubsub.subscriptions", "dataproc.clusters", "notebooks.instances", "policyanalyzer.serviceAccountKeyLastAuthentication",
              "policyanalyzer.serviceAccountLastAuthentication", "recommender.iam", "osconfig.vulns",
              "osconfig.inventories", "osconfig.patch_deployments", "containeranalysis.vulns"):
        c[k] = off(k.split(".")[0] + ".googleapis.com")
    c["asset.public_iam"] = ok([])
    c["asset.resources"] = ok([{"assetType": "compute.googleapis.com/Instance"}, {"assetType": "iam.googleapis.com/ServiceAccount"}])
    c["iam.ext_sa_scope"] = ok({"accounts": 1, "queried": 1})
    c["asset.sa_iam_scope"] = ok({"scope": f"organizations/{ORG}", "accounts": 2, "queried": 2, "second_level": 0,
                                  "second_level_queried": 0})
    c["scc.findings"] = ok([])
    return {"meta": {"tool": "gcpaudit", "version": "demo", "project": DEV, "project_number": DEV_N,
                     "project_name": "Demo Shop Dev", "collected_at": "2026-12-02T09:05:00Z",
                     "identity": "auditor@example.com", "auth": "démo (données fictives)", "http_stats": {}},
            "calls": c}
