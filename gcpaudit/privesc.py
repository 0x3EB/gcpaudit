"""Permissions IAM permettant une élévation de privilèges dans GCP.

Sources : recherches Rhino Security Labs (GCP IAM privilege escalation), documentation
Google « service account impersonation » et retours d'audits. Une permission listée ici,
détenue au niveau projet, permet d'obtenir les droits d'un autre principal (en général
un compte de service plus privilégié) ou de modifier la politique IAM.
"""

DANGEROUS = {
    "resourcemanager.projects.setIamPolicy": "Modifier la politique IAM du projet (s'octroyer roles/owner)",
    "resourcemanager.folders.setIamPolicy": "Modifier la politique IAM d'un dossier",
    "resourcemanager.organizations.setIamPolicy": "Modifier la politique IAM de l'organisation",
    "iam.serviceAccounts.setIamPolicy": "S'octroyer TokenCreator / ServiceAccountUser sur n'importe quel SA",
    "iam.serviceAccounts.getAccessToken": "Générer un jeton OAuth au nom de n'importe quel SA du projet",
    "iam.serviceAccounts.getOpenIdToken": "Générer un jeton OIDC au nom d'un SA (services protégés par IAP/Run)",
    "iam.serviceAccounts.signBlob": "Signer un JWT au nom d'un SA -> jeton d'accès",
    "iam.serviceAccounts.signJwt": "Signer un JWT au nom d'un SA -> jeton d'accès",
    "iam.serviceAccounts.implicitDelegation": "Chaîne de délégation vers d'autres SA",
    "iam.serviceAccountKeys.create": "Créer une clé JSON persistante pour un SA",
    "iam.roles.update": "Ajouter des permissions à un rôle personnalisé déjà attribué",
    "iam.roles.create": "Créer un rôle personnalisé (combiné à setIamPolicy)",
    "orgpolicy.policy.set": "Désactiver des contraintes d'organisation (clés SA, domaines, IP publiques...)",
    "compute.projects.setCommonInstanceMetadata": "Injecter une clé SSH/startup-script projet -> toutes les VM et leurs SA",
    "compute.instances.setMetadata": "Injecter une clé SSH/startup-script sur une VM -> jeton du SA de la VM",
    "compute.instances.osAdminLogin": "Connexion root OS Login sur les VM -> jeton du SA de la VM",
    "storage.hmacKeys.create": "Créer une clé HMAC Cloud Storage pour un SA",
    "secretmanager.versions.access": "Lire la valeur de tous les secrets du projet",
    "deploymentmanager.deployments.create": "Déployer des ressources avec le SA Google APIs (Editor)",
    "cloudbuild.builds.create": "Lancer un build avec le SA Cloud Build (souvent très privilégié)",
    "container.clusters.getCredentials": "Obtenir un kubeconfig des clusters GKE",
    "apikeys.keys.create": "Créer des clés d'API",
}

# combinaisons iam.serviceAccounts.actAs + permission de création -> exécuter du code avec un SA
ACTAS_COMBOS = {
    "compute.instances.create": "Créer une VM rattachée à un SA privilégié",
    "cloudfunctions.functions.create": "Déployer une fonction avec un SA privilégié",
    "cloudfunctions.functions.update": "Mettre à jour une fonction avec un SA privilégié",
    "run.services.create": "Déployer un service Cloud Run avec un SA privilégié",
    "run.jobs.create": "Créer un job Cloud Run avec un SA privilégié",
    "composer.environments.create": "Créer un environnement Composer avec un SA privilégié",
    "dataproc.clusters.create": "Créer un cluster Dataproc avec un SA privilégié",
    "dataflow.jobs.create": "Lancer un job Dataflow avec un SA privilégié",
    "notebooks.instances.create": "Créer un notebook Vertex AI avec un SA privilégié",
    "aiplatform.customJobs.create": "Lancer un custom job Vertex AI avec un SA privilégié",
    # déployer une révision ou rattacher un SA exige actAs sur ce SA, même sans le changer
    "run.services.update": "Remplacer l'image d'un service Cloud Run -> jeton de son SA",
    "cloudscheduler.jobs.create": "Planifier un appel HTTP authentifié avec un SA privilégié",
    "run.jobs.update": "Remplacer l'image ou le SA d'un job Cloud Run -> jeton de son SA",
    "compute.instances.setServiceAccount": "Rattacher un SA privilégié à une VM existante",
    "cloudbuild.builds.create": "Lancer un build avec un SA choisi (--service-account)",
    "appengine.versions.create": "Déployer une version App Engine avec un SA privilégié",
    "workflows.workflows.create": "Créer un workflow exécuté avec un SA privilégié",
}

# rôles d'impersonation sur un SA (politique IAM du SA lui-même)
IMPERSONATION_ROLES = {
    "roles/iam.serviceAccountTokenCreator": "génération de jetons (impersonation directe)",
    "roles/iam.serviceAccountOpenIdTokenCreator": "génération de jetons OIDC (services protégés par IAM / IAP)",
    "roles/iam.serviceAccountUser": "actAs (rattacher le SA à une ressource)",
    "roles/iam.serviceAccountKeyAdmin": "création de clés",
    "roles/iam.workloadIdentityUser": "impersonation via Workload Identity",
    "roles/iam.serviceAccountAdmin": "modification de la politique IAM du SA",
    "roles/owner": "tous droits",
    "roles/editor": "actAs / clés",
}


# permissions d'impersonation, pour reconnaître un rôle personnalisé posé sur la politique IAM d'un SA
IMPERSONATION_PERMS = (
    "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.actAs",
    "iam.serviceAccountKeys.create", "iam.serviceAccounts.setIamPolicy",
)


def techniques(perms: set) -> list[tuple[str, str]]:
    """[(permission(s), technique)] à partir d'un ensemble de permissions effectives."""
    out = [(p, DANGEROUS[p]) for p in sorted(perms) if p in DANGEROUS]
    if "iam.serviceAccounts.actAs" in perms:
        for p, t in ACTAS_COMBOS.items():
            if p in perms:
                out.append((f"iam.serviceAccounts.actAs + {p}", t))
    return out


# Ce que permet d'atteindre chaque technique (colonne « atteint » de PE-001), de la plus large à la plus étroite :
#   politique IAM            modification d'une politique IAM : administration complète
#   VM                       clé SSH / script de démarrage / connexion root : contrôle des VM et jeton de leur SA
#   autre technique          rôles personnalisés, contraintes d'organisation, identifiants GKE, clés d'API : à examiner
#   secrets                  lecture de tous les secrets du projet
#   comptes de service       droits d'un compte de service du projet (jeton, clé, signature, rattachement à une
#                            ressource, build Cloud Build, déploiement Deployment Manager, clé HMAC)
POLICY_PERMS = ("resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
                "resourcemanager.organizations.setIamPolicy")
VM_PERMS = ("compute.projects.setCommonInstanceMetadata", "compute.instances.setMetadata",
            "compute.instances.osAdminLogin")
SECRET_PERMS = ("secretmanager.versions.access",)
SA_PERMS = ("iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
            "iam.serviceAccounts.implicitDelegation", "iam.serviceAccountKeys.create", "storage.hmacKeys.create",
            "cloudbuild.builds.create", "deploymentmanager.deployments.create")
REACH_POLICY = "politique IAM (administration complète)"
REACH_VM = "VM (root, jeton de leur compte de service)"
REACH_OTHER = "autre technique (à examiner)"
REACH_SECRETS = "secrets du projet"
REACH_SA_PRIV = "compte de service privilégié"
REACH_SA_LOW = "comptes de service sans rôle élevé"
REACH_SA_UNKNOWN = "comptes de service (privilèges non lus)"


def reach(techs, privileged_sas) -> str:
    """Ce que permettent d'atteindre des techniques [(permission(s), libellé)] : la portée la plus large.
    privileged_sas : comptes de service privilégiés du projet ([] : aucun ; None : inconnu)."""
    perms = [p for p, _ in techs]
    if any(p in POLICY_PERMS for p in perms):
        return REACH_POLICY
    if any(p in VM_PERMS for p in perms):
        return REACH_VM
    if any(p not in SA_PERMS and p not in SECRET_PERMS and not p.startswith("iam.serviceAccounts.actAs + ")
           for p in perms):
        return REACH_OTHER
    if any(p in SECRET_PERMS for p in perms):
        return REACH_SECRETS
    if privileged_sas is None:
        return REACH_SA_UNKNOWN
    return REACH_SA_PRIV if privileged_sas else REACH_SA_LOW
