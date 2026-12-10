"""Thèmes du rapport Word : regroupement des contrôles par cause racine.

Un thème touché (au moins un contrôle non conforme) devient une vulnérabilité (VLN) du rapport ; ses contrôles
non conformes en sont les sous-points. Chaque contrôle appartient à exactement un thème (vérifié par les tests).

Le texte d'un thème ne doit rien affirmer qui n'ait été relevé, quel que soit le sous-ensemble de contrôles en écart :
  * title : vrai pour tout sous-ensemble ; strong : titre plus précis, retenu dès que l'un des contrôles listés est
    en écart ;
  * gaps : (contrôle, libellé de l'écart) dans l'ordre d'affichage ; l'observation liste exactement les écarts
    relevés (« Les écarts suivants ont été relevés <where> : … ») ;
  * risk : conséquence au conditionnel, valable pour chacun des écarts du thème.
Dans risk et rec_text, les passages **entre doubles astérisques** sont mis en valeur dans le rapport (Aptos gras,
couleur d'accent).

effort = (complexité, charge, coût) de 1 à 3 ; data : thème portant sur des données (pondéré par la présence de
bases, buckets, datasets ou secrets) ; exposure : thème qui décrit lui-même une exposition (Internet, public) ;
amplify : facteurs de contexte qui aggravent ce thème (« exposure » : une ressource concernée est joignable depuis
Internet ; « chain » : une ressource concernée est liée à un compte de service privilégié ou à un chemin
d'élévation de privilèges).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Theme:
    id: str
    title: str
    where: str
    risk: str
    rec: str
    rec_text: str
    effort: tuple
    gaps: tuple
    strong: tuple = ()
    data: bool = False
    exposure: bool = False
    amplify: tuple = ()

    @property
    def checks(self) -> tuple:
        return tuple(c for c, _ in self.gaps)

    def title_for(self, failed) -> str:
        """Titre adapté aux contrôles en écart."""
        failed = set(failed)
        for ids, title in self.strong:
            if failed & set(ids):
                return title
        return self.title

    def gap_labels(self, failed) -> list[str]:
        failed = set(failed)
        return [lab for c, lab in self.gaps if c in failed]

    def lead(self, n) -> str:
        """« Les écarts suivants ont été relevés <where> » (au singulier pour un seul écart)."""
        base = "L'écart suivant a été relevé" if n == 1 else "Les écarts suivants ont été relevés"
        return base + (f" {self.where}" if self.where else "")


THEMES = [
    Theme("PUBLIC", "Ressources accessibles publiquement",
          where="",
          risk="Une ressource publique est **accessible à tout internaute** (allUsers) ou à tout compte Google "
               "(allAuthenticatedUsers). Selon la ressource, un tiers sans relation avec le client pourrait **lire "
               "des données, utiliser une clé ou un secret**, ou publier des messages.",
          rec="Supprimer les accès publics et les interdire par contrainte d'organisation",
          rec_text="**Retirer les membres allUsers et allAuthenticatedUsers** des politiques IAM concernées, puis "
                   "**imposer les contraintes** iam.allowedPolicyMemberDomains et storage.publicAccessPrevention au "
                   "niveau de l'organisation. Un besoin de publication légitime peut être servi par des URL signées "
                   "ou un service frontal dédié.",
          effort=(1, 1, 1),
          gaps=(("IAM-001", "accès public accordé dans la politique IAM du projet"),
                ("GCS-001", "buckets Cloud Storage publics"),
                ("BQ-001", "datasets BigQuery publics"),
                ("KMS-001", "clés ou trousseaux Cloud KMS publics"),
                ("SM-001", "secrets Secret Manager publics"),
                ("PS-001", "topics ou abonnements Pub/Sub publics"),
                ("AR-001", "dépôts Artifact Registry publics"),
                ("CE-015", "images de VM personnalisées partagées publiquement"),
                ("GOV-007", "autres ressources publiques relevées par Cloud Asset Inventory")),
          data=True, exposure=True),
    Theme("NETEXPO", "Exposition réseau à Internet insuffisamment restreinte",
          strong=((("NET-003", "NET-004", "NET-005", "NET-006", "SQL-002", "GKE-001"),
                   "Services d'administration et bases de données exposés à Internet"),),
          where="dans l'exposition réseau",
          risk="Un service joignable depuis Internet pourrait être la cible d'**attaques par force brute ou de "
               "l'exploitation de vulnérabilités publiques**, et chaque adresse IP publique ou règle ouverte "
               "**élargit la surface d'attaque**.",
          rec="Restreindre l'exposition réseau aux seuls flux nécessaires",
          rec_text="**Limiter les règles ouvertes à 0.0.0.0/0** aux ports applicatifs publiés, faire passer "
                   "l'administration par **Identity-Aware Proxy** (plage 35.235.240.0/20) ou un bastion, **retirer "
                   "les adresses IP publiques inutiles** (contraintes compute.vmExternalIpAccess et "
                   "sql.restrictPublicIp) et placer les services web derrière un load balancer protégé par Cloud "
                   "Armor.",
          effort=(2, 2, 1),
          gaps=(("NET-006", "règles de pare-feu autorisant tous les ports depuis Internet"),
                ("NET-003", "règles de pare-feu ouvrant SSH (22/tcp) à Internet"),
                ("NET-004", "règles de pare-feu ouvrant RDP (3389/tcp) à Internet"),
                ("NET-005", "règles de pare-feu ouvrant des ports d'administration ou de bases de données à Internet"),
                ("NET-013", "politiques de pare-feu autorisant le trafic depuis Internet"),
                ("NET-011", "VM joignables depuis Internet"),
                ("SQL-002", "instances Cloud SQL autorisant les connexions depuis 0.0.0.0/0"),
                ("GKE-001", "plan de contrôle GKE joignable depuis Internet sans restriction"),
                ("CE-008", "VM dotées d'une adresse IP publique"),
                ("SQL-001", "instances Cloud SQL dotées d'une adresse IP publique"),
                ("SQL-012", "instances Cloud SQL sans adresse IP privée"),
                ("GKE-006", "nœuds GKE dotés d'adresses IP publiques"),
                ("DP-001", "clusters Dataproc dotés d'adresses IP publiques"),
                ("NB-001", "instances Vertex AI Workbench dotées d'une adresse IP publique"),
                ("SRV-006", "pare-feu App Engine autorisant tout le trafic Internet"),
                ("NET-012", "services backend exposés sans politique Cloud Armor")),
          exposure=True, amplify=("chain",)),
    Theme("UNAUTH", "Authentification insuffisante des appels vers les services applicatifs",
          strong=((("SRV-001", "SRV-002"),
                   "Services applicatifs invocables sans authentification"),),
          where="sur les services applicatifs",
          risk="Un service qui n'authentifie pas ses appelants pourrait être **invoqué par toute personne "
               "connaissant son URL**, ce qui expose sa logique applicative et **les droits de son compte de "
               "service**.",
          rec="Imposer l'authentification des appels aux services serverless",
          rec_text="**Retirer le rôle d'invocation accordé à allUsers** lorsque le service n'est pas destiné au "
                   "public, **restreindre l'ingress** (internal ou internal-and-cloud-load-balancing) et "
                   "authentifier les abonnements push Pub/Sub par un jeton OIDC.",
          effort=(1, 2, 1),
          gaps=(("SRV-001", "fonctions Cloud Functions invocables sans authentification"),
                ("SRV-002", "services Cloud Run invocables sans authentification"),
                ("PS-002", "abonnements push Pub/Sub sans jeton d'authentification")),
          exposure=True, amplify=("chain",)),
    Theme("EXTID", "Identités externes disposant de droits sur le périmètre",
          where="dans les droits accordés à des identités externes",
          risk="Ces identités ne sont **pas maîtrisées par les processus du périmètre** (MFA, gestion des départs, "
               "revue des accès) ; leur compromission donnerait accès aux ressources concernées.",
          rec="Encadrer les identités externes et inter-projets",
          rec_text="**Supprimer les comptes personnels et ceux des domaines non maîtrisés**, imposer la contrainte "
                   "iam.allowedPolicyMemberDomains, revoir les droits accordés aux comptes de service d'autres "
                   "projets et ajouter une **condition d'attribut** à chaque fournisseur de fédération d'identité.",
          effort=(2, 2, 1),
          gaps=(("IAM-002", "comptes personnels ou de domaines tiers disposant de droits"),
                ("IAM-014", "comptes de service d'autres projets disposant de droits élevés"),
                ("IAM-011", "fournisseurs de fédération d'identité sans condition d'attribut, qui acceptent toute "
                        "identité du fournisseur externe")),
          amplify=("chain",)),
    Theme("PRIV", "Droits IAM trop larges ou difficiles à maîtriser",
          strong=((("IAM-003", "IAM-006", "PE-006"),
                   "Privilèges IAM excessifs"),),
          where="dans l'attribution des droits",
          risk="Des droits plus larges que le besoin, ou dispersés et difficiles à revoir, **augmentent l'impact de "
               "la compromission d'un compte**, puisqu'un attaquant hériterait de l'ensemble des droits de ce "
               "compte.",
          rec="Appliquer le moindre privilège aux rôles IAM",
          rec_text="**Remplacer les rôles primitifs et d'administration** par des rôles prédéfinis ou personnalisés "
                   "limités au besoin, en s'appuyant sur les recommandations IAM, et **attribuer les droits à des "
                   "groupes** plutôt qu'à des utilisateurs nominatifs.",
          effort=(2, 3, 2),
          gaps=(("IAM-003", "rôles primitifs (Owner, Editor) attribués à des utilisateurs ou à des groupes"),
                ("IAM-006", "rôles d'administration attribués à des comptes de service"),
                ("PE-006", "comptes de service (Terraform, CI/CD, exécution) dotés de droits au-delà de leur "
                           "fonction"),
                ("IAM-012", "permissions excédentaires signalées par les recommandations IAM"),
                ("IAM-015", "groupes privilégiés dont la composition est à revoir"),
                ("IAM-018", "droits attribués directement à des utilisateurs plutôt qu'à des groupes"),
                ("GCS-002", "buckets gérés par des ACL d'objets au lieu de l'accès uniforme"),
                ("GKE-016", "clusters GKE sans Google Groups for RBAC"),
                ("IAM-020", "fonction des comptes de service à privilèges à confirmer")),
          amplify=("exposure", "chain")),
    Theme("PRIVESC", "Séparation des tâches insuffisante sur les identités, les clés et les secrets",
          strong=((("PE-001", "PE-002", "PE-003", "PE-005", "PE-007", "IAM-007"),
                   "Chemins d'élévation de privilèges"),),
          where="dans la répartition des droits sensibles",
          risk="Ces droits permettraient à leur titulaire, ou à un attaquant qui compromettrait son compte, "
               "d'**obtenir des droits supérieurs à ceux qui lui sont attribués**, par exemple en usurpant un compte "
               "de service privilégié ou en lisant les secrets d'autres applications.",
          rec="Supprimer les chemins d'élévation de privilèges",
          rec_text="**Retirer les permissions d'usurpation** (actAs, getAccessToken, signBlob, implicitDelegation) "
                   "et de modification des politiques aux principaux qui n'administrent pas le projet, les accorder "
                   "sur le compte de service visé plutôt qu'au niveau du projet, **séparer l'administration et "
                   "l'usage** des comptes de service et des clés KMS, attribuer aux VM des comptes de service "
                   "dédiés au moindre privilège et réserver le contrôle des ressources qui s'exécutent avec un compte "
                   "de service privilégié (métadonnées des VM, builds, pods, déploiements) à ses seuls "
                   "administrateurs ; **n'obtenir les comptes de déploiement que par leur pipeline** (déclencheurs "
                   "sur des branches protégées, identité fédérée restreinte au dépôt, sans clé).",
          effort=(2, 2, 1),
          gaps=(("PE-001", "principaux (hors Owner) disposant de permissions d'élévation de privilèges"),
                ("PE-002", "droits d'usurpation de comptes de service privilégiés"),
                ("PE-003", "VM exécutées avec un compte de service privilégié et le scope cloud-platform"),
                ("PE-005", "comptes de service privilégiés atteignables en contrôlant les ressources qui les "
                           "exécutent (VM, nœuds GKE, builds, services)"),
                ("PE-007", "comptes de déploiement (Terraform, CI/CD) pouvant être obtenus en dehors de leur "
                           "pipeline"),
                ("IAM-007", "rôles Service Account User ou Token Creator accordés au niveau du projet"),
                ("IAM-008", "principaux cumulant l'administration et l'usage des comptes de service"),
                ("KMS-003", "principaux cumulant l'administration et l'usage des clés KMS"),
                ("SM-002", "accès aux secrets accordé au niveau du projet")),
          amplify=("exposure",)),
    Theme("DEFSA", "Comptes de service par défaut utilisés ou trop privilégiés",
          where="sur les comptes de service par défaut",
          risk="Ces comptes sont souvent dotés du rôle Editor. La compromission d'une seule charge de travail qui "
               "les utilise donnerait alors des **droits d'écriture sur la plupart des ressources du projet**.",
          rec="Attribuer des comptes de service dédiés aux charges de travail",
          rec_text="**Créer un compte de service par charge de travail**, limité aux rôles nécessaires, **retirer le "
                   "rôle Editor des comptes de service par défaut** et appliquer la contrainte "
                   "iam.automaticIamGrantsForDefaultServiceAccounts.",
          effort=(2, 2, 1),
          gaps=(("IAM-009", "comptes de service par défaut dotés du rôle Editor"),
                ("CE-002", "VM exécutées avec le compte de service par défaut et le scope cloud-platform"),
                ("CE-001", "VM exécutées avec le compte de service Compute par défaut"),
                ("GKE-005", "nœuds GKE exécutés avec le compte de service Compute par défaut"),
                ("SRV-004", "fonctions ou services exécutés avec un compte de service par défaut"),
                ("DP-003", "clusters Dataproc exécutés avec le compte de service par défaut"),
                ("NB-002", "instances Workbench exécutées avec le compte de service par défaut ou un accès root")),
          amplify=("exposure", "chain")),
    Theme("KEYS", "Gestion des clés d'authentification des comptes de service à renforcer",
          where="sur les clés de comptes de service",
          risk="Une clé est un **secret permanent, utilisable depuis n'importe où**. Si elle fuitait (dépôt de code, "
               "poste, journal), elle donnerait les droits du compte associé jusqu'à sa révocation.",
          rec="Réduire l'usage des clés de comptes de service",
          rec_text="**Supprimer les clés inutilisées**, **privilégier l'usurpation de compte de service, la "
                   "fédération d'identité ou les identités attachées**, et imposer les contraintes "
                   "iam.disableServiceAccountKeyCreation et iam.serviceAccountKeyExpiryHours. À défaut, appliquer "
                   "une rotation inférieure à 90 jours.",
          effort=(2, 2, 1),
          gaps=(("IAM-004", "clés gérées par l'utilisateur"),
                ("IAM-005", "clés de plus de 90 jours"),
                ("IAM-016", "clés inutilisées"),
                ("IAM-013", "clés HMAC Cloud Storage actives")),
          amplify=("chain",)),
    Theme("APIKEYS", "Clés d'API insuffisamment maîtrisées",
          strong=((("KEY-001", "KEY-002", "KEY-005"),
                   "Clés d'API insuffisamment restreintes"),),
          where="sur les clés d'API",
          risk="Une clé intégrée à une application web ou mobile est facile à récupérer. Mal restreinte, elle "
               "pourrait servir à appeler d'autres API **aux frais du client**, y compris des API d'IA générative.",
          rec="Restreindre et réduire les clés d'API",
          rec_text="**Limiter chaque clé à ses applications** (référents HTTP, adresses IP, applications mobiles) et "
                   "**aux seules API utilisées**, supprimer les clés inutilisées, appliquer une rotation régulière "
                   "et préférer les comptes de service ou OAuth pour les appels entre serveurs.",
          effort=(1, 1, 1),
          gaps=(("KEY-001", "clés non restreintes à des applications (référents, adresses IP, applications)"),
                ("KEY-002", "clés non restreintes à des API précises"),
                ("KEY-005", "clés autorisant l'API Gemini"),
                ("KEY-003", "clés de plus de 90 jours"),
                ("KEY-004", "usage de clés d'API, moins sûres qu'un compte de service ou OAuth"))),
    Theme("SECRETS", "Secrets en clair dans la configuration",
          where="dans la configuration",
          risk="Ces mots de passe, jetons ou clés sont **lisibles avec un simple droit de lecture** sur les "
               "ressources concernées et se retrouvent souvent dans les exports et les journaux.",
          rec="Déplacer les secrets vers Secret Manager",
          rec_text="**Révoquer et renouveler les secrets concernés**, les stocker dans **Secret Manager** avec un "
                   "accès limité au compte de service qui les utilise, et les référencer depuis la configuration au "
                   "lieu de les y recopier.",
          effort=(1, 2, 1),
          gaps=(("CE-011", "secrets en clair dans les métadonnées de projet, de VM ou de modèles d'instance"),
                ("SRV-003", "secrets en clair dans les variables d'environnement des services serverless"),
                ("CB-001", "secrets en clair dans les déclencheurs Cloud Build")),
          amplify=("exposure", "chain")),
    Theme("VMHARD", "Durcissement insuffisant des machines virtuelles",
          where="sur les machines virtuelles",
          risk="Ces mesures limitent l'accès aux VM et la persistance d'un attaquant ; leur absence **faciliterait "
               "la compromission des instances** et son maintien dans la durée.",
          rec="Appliquer une configuration de référence aux VM",
          rec_text="**Activer OS Login** (avec validation en deux étapes pour les administrateurs), **bloquer les "
                   "clés SSH du projet**, **désactiver le port série** et l'IP forwarding non nécessaire, et "
                   "utiliser des images Shielded VM. Les contraintes compute.requireOsLogin, "
                   "compute.disableSerialPortAccess et compute.requireShieldedVm permettent de l'imposer.",
          effort=(1, 2, 1),
          gaps=(("CE-004", "OS Login non activé"),
                ("CE-021", "OS Login sans validation en deux étapes"),
                ("CE-003", "clés SSH du projet non bloquées"),
                ("CE-012", "clés SSH déclarées au niveau du projet"),
                ("CE-005", "accès au port série activé"),
                ("CE-006", "IP forwarding activé"),
                ("CE-007", "Shielded VM incomplet (vTPM, surveillance d'intégrité ou Secure Boot)"),
                ("CE-009", "Confidential Computing non utilisé"),
                ("CE-014", "VM à plusieurs interfaces réseau"),
                ("CE-018", "VM démarrées sur des images d'origine non maîtrisée"),
                ("NB-003", "instances Workbench non durcies (mises à jour, téléchargement, terminal)")),
          amplify=("exposure", "chain")),
    Theme("PATCH", "Gestion des correctifs et des versions insuffisante",
          strong=((("CE-019", "CE-020", "SQL-008", "SRV-005", "SRV-009", "AR-004"),
                   "Vulnérabilités connues et versions en fin de support"),),
          where="dans la gestion des correctifs et des versions",
          risk="Des **vulnérabilités connues** non corrigées ou des composants **en fin de support** pourraient être "
               "exploités au moyen d'outils publics, en particulier sur une ressource exposée. Sans analyse ni mise "
               "à jour automatique, ces vulnérabilités **ne seraient pas détectées à temps**.",
          rec="Appliquer les correctifs et industrialiser leur gestion",
          rec_text="**Appliquer les correctifs disponibles**, **migrer les composants en fin de support** vers une "
                   "version maintenue, déployer l'agent VM Manager avec des déploiements de correctifs planifiés, et "
                   "activer l'analyse de vulnérabilités des images ainsi que les mises à jour automatiques des "
                   "clusters GKE.",
          effort=(2, 3, 2),
          gaps=(("CE-020", "VM présentant des vulnérabilités critiques ou élevées"),
                ("AR-004", "images de conteneurs présentant des vulnérabilités critiques ou élevées"),
                ("CE-019", "systèmes d'exploitation en fin de support"),
                ("SQL-008", "moteurs Cloud SQL en fin de support"),
                ("SRV-005", "runtimes Cloud Functions en fin de support"),
                ("SRV-009", "runtimes App Engine en fin de support"),
                ("CE-022", "gestion des correctifs VM Manager absente ou incomplète"),
                ("GKE-009", "mises à jour automatiques des clusters GKE désactivées"),
                ("GKE-014", "nœuds GKE hors image Container-Optimized OS"),
                ("GKE-015", "audit de posture des workloads GKE désactivé"),
                ("GKE-017", "versions de clusters GKE à suivre"),
                ("AR-002", "analyse de vulnérabilités des images désactivée"),
                ("AR-003", "Container Registry (gcr.io) legacy encore actif"),
                ("SRV-008", "fonctions Cloud Functions de 1re génération")),
          amplify=("exposure", "chain")),
    Theme("GKE", "Durcissement insuffisant des clusters GKE",
          where="sur les clusters GKE",
          risk="Ces mécanismes limitent ce qu'un attaquant peut faire après la compromission d'un pod ; leur absence "
               "l'aiderait à atteindre le **serveur de métadonnées, les autres charges du cluster ou le plan de "
               "contrôle**.",
          rec="Durcir la configuration des clusters GKE",
          rec_text="**Désactiver ABAC legacy et l'authentification basique**, **activer Workload Identity** et le "
                   "serveur de métadonnées GKE, déployer des Network Policies (Dataplane V2), activer Shielded GKE "
                   "Nodes et Secure Boot, et évaluer Binary Authorization pour les images déployées.",
          effort=(2, 2, 1),
          gaps=(("GKE-002", "ABAC legacy activé"),
                ("GKE-003", "authentification basique ou certificats client activés"),
                ("GKE-004", "Workload Identity ou protection du serveur de métadonnées absents"),
                ("GKE-010", "dashboard Kubernetes ou fonctionnalités alpha activés"),
                ("GKE-007", "Network Policies non déployées"),
                ("GKE-008", "Shielded GKE Nodes ou Secure Boot désactivés"),
                ("GKE-011", "Binary Authorization non activé")),
          amplify=("exposure", "chain")),
    Theme("GOV", "Garde-fous d'organisation incomplets",
          where="dans les garde-fous de gouvernance",
          risk="Sans ces garde-fous, la sécurité repose sur la rigueur de chaque équipe projet, et une erreur de "
               "configuration n'est **ni empêchée ni signalée**.",
          rec="Imposer les garde-fous au niveau de l'organisation",
          rec_text="**Appliquer au niveau de l'organisation ou des dossiers les contraintes de sécurité "
                   "recommandées** (domaines autorisés, clés de compte de service, IP publiques, accès public au "
                   "stockage, OS Login), activer Cloud Asset Inventory et évaluer VPC Service Controls pour les "
                   "projets qui hébergent des données sensibles.",
          effort=(2, 2, 1),
          gaps=(("GOV-002", "contraintes d'organisation de sécurité non appliquées"),
                ("GCS-003", "prévention de l'accès public au stockage non imposée"),
                ("GOV-005", "projet non rattaché à une organisation"),
                ("GOV-010", "projet hors de tout périmètre VPC Service Controls effectif"),
                ("GOV-003", "Cloud Asset Inventory non activé"),
                ("GOV-004", "Access Approval non activé"),
                ("GOV-013", "API d'IA générative (Gemini) activées"),
                ("GOV-006", "findings actifs de Security Command Center"),
                ("GOV-008", "inventaire des ressources à examiner"))),
    Theme("CONTACTS", "Contacts de sécurité absents ou nominatifs",
          where="sur les contacts essentiels, qui reçoivent les notifications de sécurité et les avis de suspension "
                "de Google",
          risk="Une alerte de Google pourrait alors **ne parvenir à personne**, par exemple après le départ de la "
               "personne désignée.",
          rec="Déclarer des contacts essentiels génériques",
          rec_text="Déclarer au niveau de l'organisation des **listes de diffusion génériques** pour toutes les "
                   "catégories de notification (sécurité, technique, juridique, suspension), avec au moins deux "
                   "destinataires.",
          effort=(1, 1, 1),
          gaps=(("GOV-001", "contacts essentiels absents ou incomplets"),
                ("GOV-009", "contacts essentiels uniques ou nominatifs"))),
    Theme("LOG", "Journalisation et détection incomplètes",
          where="dans la journalisation et la détection",
          risk="En cas d'incident, il serait **plus difficile de détecter une action malveillante** puis d'en "
               "reconstituer le déroulement.",
          rec="Compléter la journalisation et les alertes",
          rec_text="**Activer les journaux d'audit Data Access** sur les services sensibles, les VPC Flow Logs et la "
                   "journalisation DNS, exporter l'ensemble des journaux vers une destination à **rétention "
                   "verrouillée**, et définir des **métriques et alertes** sur les événements d'administration "
                   "sensibles (IAM, pare-feu, routes, audit).",
          effort=(2, 2, 2),
          gaps=(("LOG-001", "journaux d'audit Data Access non activés pour tous les services"),
                ("LOG-007", "bucket de journaux _Default désactivé ou excluant des journaux d'audit"),
                ("LOG-002", "aucun export de l'ensemble des journaux"),
                ("LOG-003", "rétention non verrouillée sur les destinations d'export"),
                ("LOG-008", "rétention des journaux inférieure à 90 jours"),
                ("LOG-004", "alertes absentes sur les événements d'administration sensibles"),
                ("LOG-009", "politiques d'alerte sans canal de notification"),
                ("NET-007", "VPC Flow Logs désactivés"),
                ("LOG-005", "journalisation Cloud DNS désactivée"),
                ("NET-021", "journalisation absente sur les règles de pare-feu ouvertes à Internet"),
                ("NET-022", "journalisation Cloud NAT désactivée"),
                ("LOG-006", "journalisation des load balancers externes désactivée"),
                ("GCS-005", "journaux d'utilisation des buckets désactivés"),
                ("SQL-006", "journalisation PostgreSQL incomplète"),
                ("GKE-013", "journalisation ou supervision des clusters GKE désactivée"))),
    Theme("CRYPTO", "Maîtrise des clés de chiffrement à renforcer",
          strong=((("CE-010", "BQ-002", "BQ-003", "GCS-007", "SQL-009", "DP-002", "GKE-012"),
                   "Chiffrement sans clés gérées par le client"),),
          where="sur le chiffrement des données",
          risk="Les données restent chiffrées par Google ; ces écarts réduisent toutefois la **maîtrise du client "
               "sur ses clés** (révocation, rotation, cycle de vie).",
          rec="Utiliser des clés gérées par le client pour les données sensibles",
          rec_text="**Utiliser des clés Cloud KMS (CMEK) pour les données sensibles** (disques, buckets, BigQuery, "
                   "Cloud SQL, Dataproc, Secrets Kubernetes), appliquer une **rotation automatique d'au plus 90 "
                   "jours** et planifier la rotation des secrets.",
          effort=(2, 2, 2),
          gaps=(("CE-010", "disques chiffrés par des clés gérées par Google"),
                ("GCS-007", "buckets sans clé gérée par le client (CMEK)"),
                ("BQ-002", "datasets BigQuery sans CMEK par défaut"),
                ("BQ-003", "tables BigQuery sans CMEK"),
                ("SQL-009", "instances Cloud SQL sans CMEK"),
                ("DP-002", "clusters Dataproc sans CMEK"),
                ("GKE-012", "secrets Kubernetes sans chiffrement applicatif"),
                ("KMS-002", "clés KMS sans rotation automatique d'au plus 90 jours"),
                ("SM-003", "secrets sans rotation planifiée")),
          data=True),
    Theme("TRANSIT", "Chiffrement des flux insuffisant",
          where="sur le chiffrement des flux",
          risk="Une personne en position d'interception pourrait **lire ou modifier les échanges** non chiffrés ou "
               "protégés par une version obsolète de TLS.",
          rec="Imposer TLS 1.2 au minimum sur tous les flux",
          rec_text="Appliquer une politique SSL MODERN ou RESTRICTED avec **TLS 1.2 au minimum** sur les load "
                   "balancers, imposer les **connexions chiffrées sur Cloud SQL** et le HTTPS sur les handlers App "
                   "Engine.",
          effort=(1, 1, 1),
          gaps=(("NET-008", "load balancers acceptant des versions de TLS obsolètes ou des suites faibles"),
                ("SQL-003", "instances Cloud SQL acceptant des connexions non chiffrées"),
                ("SRV-007", "handlers App Engine acceptant HTTP")),
          amplify=("exposure",)),
    Theme("NETARCH", "Architecture et segmentation réseau à renforcer",
          where="dans l'architecture réseau",
          risk="Ces réglages par défaut ou permissifs **facilitent les déplacements d'un attaquant** à l'intérieur "
               "du réseau, ou affaiblissent la protection des flux (DNS, sortie vers Internet).",
          rec="Rationaliser les réseaux VPC et segmenter les flux internes",
          rec_text="**Supprimer le réseau default et les réseaux legacy**, utiliser des réseaux en mode "
                   "personnalisé, **limiter les règles internes aux flux nécessaires**, activer Private Google "
                   "Access, rattacher les fonctions à un VPC et activer DNSSEC avec un algorithme robuste sur les "
                   "zones publiques.",
          effort=(2, 2, 1),
          gaps=(("NET-020", "règles internes « tout trafic » sur de larges plages"),
                ("NET-001", "réseau VPC « default » présent"),
                ("NET-002", "réseaux legacy présents"),
                ("NET-014", "réseaux en mode automatique"),
                ("NET-019", "Private Google Access désactivé sur des sous-réseaux"),
                ("SRV-010", "fonctions sans connecteur VPC (sortie non contrôlée)"),
                ("NET-009", "DNSSEC désactivé sur des zones publiques"),
                ("NET-010", "DNSSEC avec l'algorithme RSASHA1"))),
    Theme("RESIL", "Protection des données et continuité à renforcer",
          where="dans la protection des données et la continuité",
          risk="Une erreur de manipulation, une panne ou une action malveillante pourrait entraîner une **perte de "
               "données ou une indisponibilité difficile à rattraper**.",
          rec="Protéger les données contre la perte et la suppression",
          rec_text="Activer les **sauvegardes automatiques** et la **protection contre la suppression** des "
                   "instances Cloud SQL et des VM critiques, le versioning et un **soft delete d'au moins 7 jours** "
                   "sur les buckets, et la haute disponibilité pour les bases de production.",
          effort=(1, 2, 2),
          gaps=(("SQL-004", "instances Cloud SQL sans sauvegardes automatiques"),
                ("SQL-010", "instances Cloud SQL sans protection contre la suppression"),
                ("SQL-011", "instances Cloud SQL sans haute disponibilité"),
                ("GCS-004", "buckets sans versioning"),
                ("GCS-008", "buckets sans soft delete d'au moins 7 jours"),
                ("GCS-006", "buckets sans règles de cycle de vie"),
                ("CE-013", "VM ou disques sans protection contre la suppression"),
                ("CE-016", "VM sans politique de redémarrage et de maintenance adaptée"),
                ("CE-017", "groupes d'instances gérés peu résilients (autohealing, multi-zones)")),
          data=True),
    Theme("DBHARD", "Paramètres de sécurité des bases Cloud SQL à durcir",
          where="sur les instances Cloud SQL",
          risk="Ces paramètres **faciliteraient l'exploitation d'un accès à la base**.",
          rec="Durcir les paramètres des instances Cloud SQL",
          rec_text="Appliquer les **paramètres recommandés par le CIS Benchmark** pour chaque moteur et activer une "
                   "politique de mot de passe ou l'**authentification IAM des bases**.",
          effort=(1, 1, 1),
          gaps=(("SQL-013", "instances sans politique de mot de passe ni authentification IAM"),
                ("SQL-005", "paramètres MySQL à risque"),
                ("SQL-007", "paramètres SQL Server à risque")),
          data=True, amplify=("exposure",)),
    Theme("CICD", "Sécurité de la chaîne de build à renforcer",
          where="dans la chaîne de build",
          risk="Une contribution malveillante au code source ou la compromission d'un déclencheur pourrait alors "
               "**exécuter des commandes avec les droits du build**.",
          rec="Isoler les builds et soumettre les déclencheurs à approbation",
          rec_text="Attribuer à chaque déclencheur un **compte de service dédié au moindre privilège**, retirer les "
                   "droits du compte Cloud Build hérité et **exiger une approbation** pour les builds déclenchés par "
                   "des pull requests.",
          effort=(1, 2, 1),
          gaps=(("CB-002", "déclencheurs exécutés avec un compte de service privilégié"),
                ("PE-004", "compte de service Cloud Build hérité doté de droits élevés"),
                ("CB-003", "builds de pull request exécutés sans approbation")),
          amplify=("chain",)),
    Theme("HYGIENE", "Ressources inutilisées, orphelines ou de test",
          where="dans l'hygiène du périmètre",
          risk="Ces éléments sont rarement maintenus et **augmentent la surface d'attaque** sans apporter de valeur.",
          rec="Supprimer les ressources inutilisées et étiqueter les ressources",
          rec_text="**Supprimer les ressources sans usage** après validation des équipes propriétaires, déplacer les "
                   "ressources de test vers des projets hors production et **imposer des labels** (environnement, "
                   "propriétaire, application) pour faciliter les revues.",
          effort=(1, 2, 1),
          gaps=(("GOV-011", "ressources de test ou temporaires"),
                ("IAM-010", "principaux supprimés encore présents dans les politiques IAM"),
                ("IAM-019", "comptes de service désactivés conservant des rôles ou des clés"),
                ("IAM-017", "comptes de service inutilisés"),
                ("NET-016", "règles de pare-feu orphelines ou inactives"),
                ("NET-015", "adresses IP réservées inutilisées"),
                ("NET-017", "réseaux ou sous-réseaux sans ressource"),
                ("NET-018", "routeurs, VPN ou passerelles inutilisés ou en échec"),
                ("CE-024", "VM arrêtées depuis plus de 90 jours"),
                ("CE-023", "disques non attachés"),
                ("CE-025", "instantanés de plus de 90 jours"),
                ("GOV-012", "ressources sans labels")),
          amplify=("exposure",)),
]

THEME_BY_ID = {t.id: t for t in THEMES}
THEME_OF = {cid: t.id for t in THEMES for cid in t.checks}
GAP = {cid: lab for t in THEMES for cid, lab in t.gaps}

# Points forts : (contrôles, formulation pour la synthèse), ordre = importance. Un point fort n'est cité que si
# chacun de ses contrôles est conforme (ou sans objet) sur tout le périmètre, et a pu être évalué partout.
STRENGTHS = [
    (("IAM-001", "GCS-001", "BQ-001", "KMS-001", "SM-001", "PS-001", "AR-001", "CE-015", "GOV-007"),
     "aucune ressource n'est accessible publiquement"),
    (("NET-006", "NET-003", "NET-004", "NET-005", "NET-013"),
     "les services d'administration ne sont pas exposés à Internet"),
    (("PE-001", "PE-002", "PE-003", "PE-005", "IAM-007"), "aucun chemin d'élévation de privilèges n'a été relevé"),
    (("PE-006", "PE-007"), "les comptes de déploiement n'ont que les droits de leur fonction et ne s'obtiennent que "
                           "par leur pipeline"),
    (("IAM-002",), "aucune identité extérieure à l'organisation ne dispose de droits"),
    (("CE-011", "SRV-003", "CB-001"), "aucun secret en clair n'a été relevé dans la configuration"),
    (("IAM-004",), "les comptes de service n'utilisent pas de clés gérées par l'utilisateur"),
    (("IAM-003", "IAM-006"), "les rôles Owner, Editor et d'administration sont attribués avec parcimonie"),
    (("SQL-002", "SQL-001"), "les instances Cloud SQL ne sont pas exposées à Internet"),
    (("SRV-001", "SRV-002"), "les services serverless exigent une authentification"),
    (("IAM-009", "CE-001", "CE-002", "GKE-005", "SRV-004"),
     "les charges de travail n'utilisent pas les comptes de service par défaut"),
    (("GOV-002",), "les contraintes d'organisation de sécurité sont appliquées"),
    (("GOV-010",), "les projets sont protégés par un périmètre VPC Service Controls"),
    (("LOG-001",), "les journaux d'audit d'accès aux données sont activés"),
    (("LOG-002", "LOG-003"), "les journaux sont exportés vers une destination à rétention verrouillée"),
    (("CE-020", "CE-019"), "les systèmes d'exploitation des VM sont supportés et sans vulnérabilité critique connue"),
    (("CE-004", "CE-003"), "l'accès SSH aux VM passe par OS Login"),
    (("GKE-001", "GKE-002"), "le plan de contrôle des clusters GKE est protégé"),
    (("SQL-004",), "les sauvegardes automatiques Cloud SQL sont activées"),
    (("KEY-001", "KEY-002"), "les clés d'API sont restreintes"),
    (("NET-001", "NET-002", "NET-014"), "les réseaux VPC sont en mode personnalisé, sans réseau default"),
    (("GOV-001", "GOV-009"), "les contacts de sécurité sont déclarés"),
]

# Titre d'un contrôle conforme, pour la liste « Conformes : » des observations par domaine, quand le titre du
# contrôle décrit l'écart (« Droits d'impersonation sur des comptes de service privilégiés »).
PASS_TITLES = {
    "GOV-007": "Aucune autre ressource accessible publiquement (Cloud Asset)",
    "PE-001": "Aucun principal (hors Owner) disposant de permissions d'élévation de privilèges",
    "PE-002": "Aucun droit d'impersonation sur des comptes de service privilégiés",
    "PE-003": "Aucune VM exécutée avec un compte de service privilégié et le scope cloud-platform",
    "PE-005": "Aucun compte de service privilégié atteignable en contrôlant les ressources qui l'exécutent",
    "SM-002": "Aucun accès aux secrets accordé au niveau projet",
    "SRV-001": "Aucune Cloud Function invocable sans authentification",
    "SRV-002": "Aucun service Cloud Run invocable sans authentification",
    "IAM-014": "Aucune identité d'un autre projet disposant de droits élevés sur ce projet",
    "NET-013": "Aucune politique de pare-feu exposant des services d'administration ou de données à Internet",
    "AR-003": "Container Registry (gcr.io) legacy non utilisé",
    "CE-018": "Images de démarrage d'origine maîtrisée",
    "SRV-008": "Aucune Cloud Function de 1re génération",
    "CE-020": "Aucune vulnérabilité critique ou élevée corrigeable sur les systèmes (rapports VM Manager)",
    "AR-004": "Aucune vulnérabilité critique ou élevée corrigeable sur les images de conteneurs déployées ou "
              "récentes (Artifact Analysis)",
}

# Message clé d'une vulnérabilité (encadré « À retenir » en tête de l'observation) : la conclusion, en une phrase
# lisible par un décideur ; les chiffres et les comptes viennent des constats.
MESSAGES = {
    "PUBLIC": "Des ressources sont **ouvertes à tout Internet** : n'importe qui peut y accéder, sans compte ni "
              "autorisation.",
    "NETEXPO": "Des services sont **joignables directement depuis Internet** au-delà de ce que leur fonction exige, "
               "ce qui offre autant de points d'entrée à un attaquant.",
    "UNAUTH": "Des services applicatifs **acceptent les appels de n'importe qui**, sans vérifier l'identité de "
              "l'appelant.",
    "EXTID": "Des **identités que l'organisation ne maîtrise pas** (comptes personnels, domaines tiers, comptes "
             "d'autres projets, fédération ouverte) détiennent des droits sur le périmètre.",
    "PRIV": "Des comptes détiennent **plus de droits que leur fonction n'en exige** : leur compromission aurait un "
            "impact bien supérieur au nécessaire.",
    "PRIVESC": "Des identités peuvent **obtenir des droits qui ne leur ont pas été attribués**, en passant par des "
               "comptes de service privilégiés, les ressources qui les exécutent ou des secrets : la séparation des "
               "tâches n'est pas garantie.",
    "DEFSA": "Des charges de travail s'exécutent avec les **comptes de service par défaut**, partagés et souvent trop "
             "privilégiés, au lieu d'un compte dédié.",
    "KEYS": "Des comptes de service s'authentifient par des **clés téléchargées** : des secrets permanents qui "
            "donnent leurs droits à quiconque les détient.",
    "APIKEYS": "Des **clés d'API sont utilisables bien au-delà de l'application** à laquelle elles sont destinées.",
    "SECRETS": "Des **secrets sont écrits en clair** dans la configuration, lisibles par toute personne autorisée à "
               "la consulter.",
    "VMHARD": "Des machines virtuelles n'appliquent pas les **mesures de durcissement standard** de Compute Engine "
              "(accès, démarrage, réseau).",
    "PATCH": "Des composants présentent des **vulnérabilités connues ou ne sont plus maintenus**, ou leur mise à jour "
             "n'est pas organisée.",
    "GKE": "Des clusters GKE n'appliquent pas les **protections qui cloisonnent les pods** entre eux et vis-à-vis du "
           "cluster.",
    "GOV": "Les **garde-fous de l'organisation ne sont pas tous en place** : la sécurité dépend de la rigueur de "
           "chaque projet.",
    "CONTACTS": "Les **contacts de sécurité** déclarés auprès de Google sont absents ou reposent sur une seule "
                "personne.",
    "LOG": "La **journalisation et la détection ne couvrent pas tout le périmètre** : certaines actions ne "
           "laisseraient pas de trace ou ne déclencheraient pas d'alerte.",
    "CRYPTO": "Le chiffrement repose sur des **clés gérées par Google ou sans rotation**, ce qui limite la maîtrise "
              "du client sur ses données.",
    "TRANSIT": "Des flux peuvent circuler **sans chiffrement ou avec une version obsolète de TLS**.",
    "NETARCH": "Le réseau conserve des **réglages par défaut ou permissifs** qui ne cloisonnent pas les ressources.",
    "RESIL": "Des données et des services ne sont **pas protégés contre la perte ou la suppression**.",
    "DBHARD": "Des bases Cloud SQL conservent des **paramètres de sécurité par défaut ou à risque**.",
    "CICD": "La **chaîne de build peut exécuter du code non revu avec des droits élevés**.",
    "HYGIENE": "Des **ressources inutilisées, orphelines ou de test** subsistent dans le périmètre.",
}

# Fonctionnement attendu d'un thème (réponse à « quel est le fonctionnement normal ? ») : (texte de base,
# ((contrôles, phrase ajoutée quand l'un d'eux est en écart), ...)). Calé sur les références de Google (fondation de
# référence, CIS Benchmark, recommandations de sécurité des produits).
NORMALS = {
    "PUBLIC": ("Une ressource n'est accessible qu'aux identités de l'organisation qui en ont besoin : allUsers et "
               "allAuthenticatedUsers n'apparaissent dans aucune politique IAM, ce que les contraintes "
               "iam.allowedPolicyMemberDomains et storage.publicAccessPrevention imposent à toute l'organisation dans "
               "la fondation de référence de Google. Un contenu destiné au public passe par un service conçu pour cela "
               "(URL signées, CDN, load balancer).", ()),
    "NETEXPO": ("Seuls les services destinés au public sont joignables depuis Internet, sur leurs ports applicatifs, "
                "derrière un load balancer protégé par Cloud Armor. L'administration (SSH, RDP, consoles) passe par "
                "Identity-Aware Proxy ou un bastion, les bases de données n'ont qu'une adresse privée et les VM n'ont "
                "pas d'adresse IP publique (contraintes compute.vmExternalIpAccess et sql.restrictPublicIp).", ()),
    "UNAUTH": ("Un service Cloud Run ou une fonction n'accepte que les appels authentifiés de ses clients prévus "
               "(comptes de service, utilisateurs passant par Identity-Aware Proxy) : le rôle d'invocation n'est "
               "accordé qu'à eux et l'ingress est limité au trafic interne ou au load balancer. Un service public par "
               "nature (site web) est publié derrière un load balancer et Cloud Armor ; un abonnement push Pub/Sub "
               "présente un jeton OIDC que le service vérifie.", ()),
    "EXTID": ("Seules des identités gérées par l'organisation (son annuaire Cloud Identity, ses groupes, ses comptes de "
              "service) reçoivent des droits, ce que la contrainte iam.allowedPolicyMemberDomains impose. Un compte de "
              "service d'un autre projet n'a que les droits d'un échange prévu et documenté, et chaque fournisseur de "
              "fédération d'identité restreint par une condition d'attribut les identités externes acceptées (dépôt, "
              "organisation, tenant).", ()),
    "PRIV": ("Chaque compte ne détient que les droits de sa fonction, sur la portée la plus étroite possible : des "
             "rôles prédéfinis ou personnalisés plutôt qu'Owner, Editor ou des rôles d'administration, attribués à des "
             "groupes plutôt qu'à des personnes et revus régulièrement à l'aide des recommandations IAM. Un droit "
             "élevé et ponctuel s'obtient à la demande, pour une durée limitée, par Privileged Access Manager.",
             ((("PE-006",), "Un compte de service a le profil de sa fonction : un compte Terraform ou de pipeline "
                            "administre ce qu'il déploie, dans le périmètre de son environnement ; un compte "
                            "d'exécution n'a que les droits de son application ; un compte hors production n'a aucun "
                            "droit sur la production."),
              (("GCS-002",), "Les droits sur les buckets passent tous par IAM (accès uniforme), sans ACL d'objets."),
              (("GKE-016",), "Dans GKE, les droits Kubernetes sont eux aussi attribués à des groupes (Google Groups "
                             "for RBAC)."))),
    "PRIVESC": ("Une identité n'obtient jamais plus de droits que ceux qui lui ont été attribués. Les droits qui "
                "donnent accès à ceux d'un autre compte (usurper un compte de service, créer sa clé, modifier une "
                "politique IAM, lire les secrets) sont réservés aux administrateurs de ce compte, accordés sur la "
                "ressource visée plutôt qu'au niveau du projet, et distincts de son usage.",
                ((("PE-007",), "**Un compte de déploiement (Terraform, CI/CD) n'est utilisé que par son pipeline** : "
                               "un déclencheur Cloud Build sur une branche protégée, ou une fédération d'identité "
                               "restreinte au dépôt et à la branche. Aucune personne ne détient en permanence le droit "
                               "de l'endosser (Service Account Token Creator, Service Account User, création de clé), "
                               "aucune clé ne lui est associée et aucune autre charge ne s'exécute avec lui. L'accès "
                               "d'urgence passe par Privileged Access Manager : demandé, approuvé, limité dans le temps "
                               "et journalisé. C'est le modèle des fondations de référence de Google, où les "
                               "modifications passent par le pipeline."),
                 (("PE-003", "PE-005"), "Une ressource qui s'exécute avec un compte de service privilégié (VM, nœud "
                                        "GKE, build, service) n'est modifiable que par les administrateurs de ce "
                                        "compte, et une VM utilise un compte de service dédié, limité à ses besoins."),
                 (("KMS-003",), "De même, l'administrateur d'une clé Cloud KMS ne s'en sert pas pour chiffrer ou "
                                "déchiffrer, et inversement."),
                 (("SM-002",), "L'accès à un secret est accordé secret par secret, au seul compte qui l'utilise."))),
    "DEFSA": ("Chaque charge de travail (VM, nœud GKE, fonction, service, cluster Dataproc) s'exécute avec un compte "
              "de service dédié, créé pour elle et limité aux rôles dont elle a besoin. Les comptes de service par "
              "défaut ne sont pas utilisés et n'ont pas le rôle Editor : la contrainte "
              "iam.automaticIamGrantsForDefaultServiceAccounts empêche Google de le leur accorder à la création du "
              "projet.", ()),
    "KEYS": ("Un compte de service ne s'authentifie pas par une clé téléchargée : une charge de travail sur Google "
             "Cloud utilise le compte qui lui est attaché, un pipeline externe la fédération d'identité de charge de "
             "travail, un administrateur l'usurpation de compte de service, à jetons de courte durée. La contrainte "
             "iam.disableServiceAccountKeyCreation bloque la création de clés ; une clé indispensable est justifiée, "
             "a une durée de vie limitée (iam.serviceAccountKeyExpiryHours) et est renouvelée.",
             ((("IAM-013",), "Les clés HMAC Cloud Storage, utilisées pour la compatibilité avec S3, suivent les mêmes "
                             "règles."),)),
    "APIKEYS": ("Une clé d'API est limitée à l'application qui l'utilise (référents HTTP, adresses IP, applications "
                "mobiles) et aux seules API dont elle a besoin, et elle est renouvelée régulièrement. Les échanges "
                "entre serveurs utilisent des comptes de service ou OAuth, et les API d'IA générative ne sont "
                "accessibles qu'aux clés qui en ont l'usage.", ()),
    "SECRETS": ("Un secret (mot de passe, jeton, clé) n'est jamais écrit dans la configuration : il est stocké dans "
                "Secret Manager, lisible par le seul compte de service qui l'utilise, et la ressource y fait "
                "référence. Lire la configuration d'une ressource ne donne alors accès à aucun secret.", ()),
    "VMHARD": ("Les VM appliquent le socle de durcissement de Compute Engine : connexion par OS Login (avec validation "
               "en deux étapes pour les administrateurs) plutôt que par des clés SSH déposées dans les métadonnées, "
               "port série et IP forwarding désactivés sauf besoin, Shielded VM (Secure Boot, vTPM, surveillance "
               "d'intégrité) et images d'origine maîtrisée. Les contraintes compute.requireOsLogin, "
               "compute.disableSerialPortAccess et compute.requireShieldedVm l'imposent.", ()),
    "PATCH": ("Les correctifs de sécurité sont appliqués selon un calendrier défini (VM Manager pour les VM, mises à "
              "jour automatiques pour GKE), les images de conteneurs sont analysées et les composants proches de leur "
              "fin de support sont migrés avant cette date. Une vulnérabilité critique sur une ressource exposée est "
              "corrigée en priorité.", ()),
    "GKE": ("Un cluster GKE applique le durcissement recommandé par Google : authentification par IAM (ni ABAC legacy, "
            "ni authentification basique, ni certificat client), Workload Identity pour que les pods n'accèdent pas "
            "au serveur de métadonnées du nœud, Network Policies pour cloisonner les pods, nœuds Shielded avec Secure "
            "Boot et Binary Authorization pour n'exécuter que des images approuvées.", ()),
    "GOV": ("Les règles de sécurité communes sont imposées au niveau de l'organisation par des contraintes (domaines "
            "autorisés, clés de compte de service, IP publiques, accès public au stockage, OS Login), comme dans la "
            "fondation de référence de Google : chaque projet en hérite sans pouvoir les contourner. Cloud Asset "
            "Inventory et Security Command Center donnent une vue d'ensemble des ressources et des écarts, traités "
            "au fil de l'eau, et VPC Service Controls entoure les projets qui hébergent des données sensibles.",
            ((("GOV-013",), "Les API d'IA générative ne sont activées que dans les projets qui en ont l'usage."),
             (("GOV-004",), "Access Approval soumet à l'approbation du client les accès du personnel de Google à ses "
                            "données."))),
    "CONTACTS": ("L'organisation déclare des contacts essentiels pour chaque catégorie de notification (sécurité, "
                 "technique, juridique, suspension) : des listes de diffusion d'équipe, avec au moins deux "
                 "destinataires, afin qu'une alerte de Google parvienne toujours à quelqu'un.", ()),
    "LOG": ("Les journaux d'audit (Data Access compris sur les services sensibles), les journaux réseau (VPC Flow "
            "Logs, DNS, pare-feu, load balancers) et ceux des services sont activés, exportés vers une destination "
            "centrale à rétention verrouillée, et des alertes signalent les changements sensibles (IAM, pare-feu, "
            "routes, configuration de l'audit) à une équipe qui les traite.", ()),
    "CRYPTO": ("Les données sensibles sont chiffrées avec des clés Cloud KMS gérées par le client (CMEK), à rotation "
               "automatique de 90 jours au plus, et les secrets ont une rotation planifiée. Pour les autres données, "
               "le chiffrement par défaut de Google suffit : le choix relève de la classification des données.", ()),
    "TRANSIT": ("Tous les flux sont chiffrés avec TLS 1.2 au minimum : les load balancers appliquent une politique SSL "
                "MODERN ou RESTRICTED, Cloud SQL n'accepte que les connexions chiffrées et App Engine impose HTTPS.",
                ()),
    "NETARCH": ("Le réseau est conçu pour l'usage : réseaux VPC en mode personnalisé (sans réseau default ni legacy), "
                "règles de pare-feu internes limitées aux flux nécessaires, accès aux API Google par Private Google "
                "Access, sortie des fonctions par un connecteur VPC et zones DNS publiques signées par DNSSEC avec un "
                "algorithme robuste.", ()),
    "RESIL": ("Les données et les services critiques peuvent être restaurés : sauvegardes automatiques et haute "
              "disponibilité des bases de production, protection contre la suppression des instances et des VM "
              "critiques, versioning et soft delete d'au moins 7 jours sur les buckets, groupes d'instances répartis "
              "sur plusieurs zones avec autohealing.", ()),
    "DBHARD": ("Les instances Cloud SQL appliquent les paramètres de sécurité recommandés par le CIS Benchmark de leur "
               "moteur, et les utilisateurs s'authentifient par IAM ou selon une politique de mot de passe.", ()),
    "CICD": ("Chaque déclencheur s'exécute avec un compte de service dédié, limité à ce que son pipeline déploie ; le "
             "compte Cloud Build hérité n'a pas de droits élevés ; un build déclenché par une pull request, dont le "
             "code n'a pas encore été revu, attend l'approbation d'un mainteneur avant de s'exécuter.", ()),
    "HYGIENE": ("Le périmètre ne contient que des ressources utiles et identifiées : chaque ressource porte des labels "
                "(environnement, propriétaire, application), les ressources de test vivent dans des projets hors "
                "production, et les comptes, règles, adresses et disques sans usage sont supprimés lors de revues "
                "régulières.", ()),
}

# Situation attendue d'un point de contrôle (ligne « Attendu : » de son constat détaillé) quand son titre n'est pas
# une norme lisible seule ; sinon le titre du contrôle conforme (PASS_TITLES, puis titre du contrôle).
EXPECTED = {
    "NET-011": "Aucune VM n'est joignable directement depuis Internet : les services publiés passent par un load "
               "balancer, l'administration par Identity-Aware Proxy",
    "NET-012": "Chaque service backend exposé à Internet est protégé par une politique Cloud Armor",
    "SRV-006": "Le pare-feu App Engine n'autorise que les sources prévues",
    "IAM-012": "Les permissions inutilisées signalées par les recommandations IAM sont retirées",
    "IAM-015": "Les groupes qui détiennent des rôles élevés ne comptent que des membres identifiés, revus "
               "régulièrement",
    "GCS-002": "Les buckets utilisent l'accès uniforme : leurs droits passent tous par IAM, sans ACL d'objets",
    "GKE-016": "Les droits Kubernetes sont attribués à des groupes Google (Google Groups for RBAC)",
    "IAM-020": "La fonction de chaque compte de service à privilèges (Terraform, CI/CD, exécution…) est connue, pour "
               "juger ses droits",
    "PE-006": "Un compte de service n'a que les droits de sa fonction : un compte Terraform ou de pipeline administre ce "
              "qu'il déploie dans son environnement, un compte d'exécution n'a que les droits de son application",
    "PE-007": "Un compte de déploiement n'est obtenu que par son pipeline (déclencheur sur une branche protégée, "
              "identité fédérée restreinte au dépôt et à la branche) ; aucune personne ni autre charge ne peut "
              "l'endosser, et l'accès d'urgence passe par Privileged Access Manager",
    "IAM-008": "Les identités qui administrent les comptes de service ne s'en servent pas, et inversement",
    "KMS-003": "Les identités qui administrent les clés Cloud KMS ne s'en servent pas pour chiffrer ou déchiffrer, et "
               "inversement",
    "CE-009": "Les VM qui traitent des données sensibles utilisent Confidential Computing (mémoire chiffrée)",
    "CE-022": "Les VM reçoivent leurs correctifs par VM Manager (agent installé, déploiements planifiés)",
    "GKE-004": "Les pods n'accèdent pas au serveur de métadonnées du nœud : Workload Identity leur donne leur propre "
               "identité",
    "GKE-007": "Des Network Policies (ou Dataplane V2) cloisonnent les pods",
    "GKE-011": "Binary Authorization n'autorise que des images approuvées",
    "GKE-014": "Les nœuds utilisent l'image Container-Optimized OS, durcie et maintenue par Google",
    "GKE-015": "L'audit de posture des workloads GKE est activé",
    "GKE-017": "Les clusters GKE suivent une version maintenue de leur canal de publication",
    "NB-003": "Les instances Workbench sont durcies : mises à jour automatiques, téléchargement et terminal désactivés "
              "sauf besoin",
    "GOV-006": "Les findings actifs de Security Command Center sont traités : corrigés, ou acceptés et documentés",
    "GOV-008": "L'inventaire des ressources du projet est connu et revu",
    "NET-022": "Cloud NAT journalise ses traductions et ses erreurs",
    "GCS-005": "Les accès aux buckets sont journalisés",
    "SQL-006": "Les paramètres de journalisation PostgreSQL recommandés par le CIS Benchmark sont appliqués",
    "CE-010": "Les disques des données sensibles sont chiffrés avec des clés gérées par le client (CMEK ou CSEK)",
    "GCS-004": "Le versioning des objets est activé sur les buckets de données",
    "GCS-006": "Des règles de cycle de vie encadrent la conservation des objets",
    "CE-016": "Les VM ont une politique de redémarrage et de maintenance adaptée à leur rôle",
    "CE-017": "Les groupes d'instances gérés sont résilients : autohealing, plusieurs zones, load balancer",
    "SQL-005": "Les paramètres de sécurité MySQL recommandés par le CIS Benchmark sont appliqués",
    "SQL-007": "Les paramètres de sécurité SQL Server recommandés par le CIS Benchmark sont appliqués",
    "GOV-012": "Les ressources portent des labels (environnement, propriétaire, application)",
}
