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

# Message d'une vulnérabilité : sa première phrase, en gras, lisible par un décideur ; les écarts, les exemples et
# le risque suivent dans le même paragraphe.
MESSAGES = {
    "PUBLIC": "Des ressources sont ouvertes à tout Internet, si bien que n'importe qui peut y accéder sans compte ni "
              "autorisation.",
    "NETEXPO": "Des services sont joignables directement depuis Internet au-delà de ce que leur fonction exige, ce "
               "qui offre autant de points d'entrée à un attaquant.",
    "UNAUTH": "Des services applicatifs acceptent les appels de n'importe qui, sans vérifier l'identité de l'appelant.",
    "EXTID": "Des identités que l'organisation ne maîtrise pas, comme des comptes personnels, des domaines tiers, des "
             "comptes d'autres projets ou une fédération ouverte, détiennent des droits sur le périmètre.",
    "PRIV": "Des comptes détiennent plus de droits que leur fonction n'en exige, si bien que leur compromission "
            "aurait un impact bien supérieur au nécessaire.",
    "PRIVESC": "Des identités peuvent obtenir des droits qui ne leur ont pas été attribués, en passant par des "
               "comptes de service privilégiés, par les ressources qui les exécutent ou par des secrets.",
    "DEFSA": "Des charges de travail s'exécutent avec les comptes de service par défaut, partagés et souvent trop "
             "privilégiés, au lieu d'un compte dédié.",
    "KEYS": "Des comptes de service s'authentifient par des clés téléchargées, c'est-à-dire des secrets permanents "
            "qui donnent leurs droits à quiconque les détient.",
    "APIKEYS": "Des clés d'API sont utilisables bien au-delà de l'application à laquelle elles sont destinées.",
    "SECRETS": "Des secrets sont écrits en clair dans la configuration, lisibles par toute personne autorisée à la "
               "consulter.",
    "VMHARD": "Des machines virtuelles n'appliquent pas les mesures de durcissement standard de Compute Engine en "
              "matière d'accès, de démarrage et de réseau.",
    "PATCH": "Des composants présentent des vulnérabilités connues ou ne sont plus maintenus, ou leur mise à jour "
             "n'est pas organisée.",
    "GKE": "Des clusters GKE n'appliquent pas les protections qui cloisonnent les pods entre eux et vis-à-vis du "
           "cluster.",
    "GOV": "Les garde-fous de l'organisation ne sont pas tous en place, si bien que la sécurité dépend de la rigueur "
           "de chaque projet.",
    "CONTACTS": "Les contacts de sécurité déclarés auprès de Google sont absents ou reposent sur une seule personne.",
    "LOG": "La journalisation et la détection ne couvrent pas tout le périmètre, si bien que certaines actions ne "
           "laisseraient pas de trace ou ne déclencheraient pas d'alerte.",
    "CRYPTO": "Le chiffrement repose sur des clés gérées par Google ou sans rotation, ce qui limite la maîtrise du "
              "client sur ses données.",
    "TRANSIT": "Des flux peuvent circuler sans chiffrement ou avec une version obsolète de TLS.",
    "NETARCH": "Le réseau conserve des réglages par défaut ou permissifs qui ne cloisonnent pas les ressources.",
    "RESIL": "Des données et des services ne sont pas protégés contre la perte ou la suppression.",
    "DBHARD": "Des bases Cloud SQL conservent des paramètres de sécurité par défaut ou à risque.",
    "CICD": "La chaîne de build peut exécuter du code non revu avec des droits élevés.",
    "HYGIENE": "Des ressources inutilisées, orphelines ou de test subsistent dans le périmètre.",
}

# Fonctionnement normal d'un thème (réponse à « quel est le fonctionnement normal ? ») : (texte de base,
# ((contrôles, phrase ajoutée quand l'un d'eux est en écart), ...)). Calé sur les références de Google (fondation de
# référence, CIS Benchmark, recommandations de sécurité des produits).
NORMALS = {
    "PUBLIC": ("En fonctionnement normal, une ressource n'est accessible qu'aux identités de l'organisation qui en "
               "ont besoin. Les membres allUsers et allAuthenticatedUsers n'apparaissent dans aucune politique IAM, "
               "ce que les contraintes iam.allowedPolicyMemberDomains et storage.publicAccessPrevention imposent à "
               "toute l'organisation dans la fondation de référence de Google. Un contenu destiné au public passe par "
               "un service conçu pour cela (URL signées, CDN, load balancer).", ()),
    "NETEXPO": ("En fonctionnement normal, seuls les services destinés au public sont joignables depuis Internet, sur "
                "leurs ports applicatifs, derrière un load balancer protégé par Cloud Armor. L'administration (SSH, "
                "RDP, consoles) passe par Identity-Aware Proxy ou par un bastion, les bases de données n'ont qu'une "
                "adresse privée et les VM n'ont pas d'adresse IP publique, ce qu'imposent les contraintes "
                "compute.vmExternalIpAccess et sql.restrictPublicIp.", ()),
    "UNAUTH": ("En fonctionnement normal, un service Cloud Run ou une fonction n'accepte que les appels authentifiés "
               "de ses clients prévus, c'est-à-dire des comptes de service ou des utilisateurs passant par "
               "Identity-Aware Proxy. Le rôle d'invocation n'est accordé qu'à eux et l'ingress est limité au trafic "
               "interne ou au load balancer. Un service public par nature, comme un site web, est publié derrière un "
               "load balancer et Cloud Armor, et un abonnement push Pub/Sub présente un jeton OIDC que le service "
               "vérifie.", ()),
    "EXTID": ("En fonctionnement normal, seules des identités gérées par l'organisation (son annuaire Cloud Identity, "
              "ses groupes, ses comptes de service) reçoivent des droits, ce que la contrainte "
              "iam.allowedPolicyMemberDomains impose. Un compte de service d'un autre projet n'a que les droits d'un "
              "échange prévu et documenté, et chaque fournisseur de fédération d'identité restreint par une condition "
              "d'attribut les identités externes acceptées (dépôt, organisation, tenant).", ()),
    "PRIV": ("En fonctionnement normal, chaque compte ne détient que les droits de sa fonction, sur la portée la plus "
             "étroite possible. Il reçoit des rôles prédéfinis ou personnalisés plutôt qu'Owner, Editor ou des rôles "
             "d'administration, de préférence par l'intermédiaire de groupes, et ces droits sont revus régulièrement "
             "à l'aide des recommandations IAM. Un droit élevé et ponctuel s'obtient à la demande, pour une durée "
             "limitée, par Privileged Access Manager.",
              ((("PE-006",), "Un compte de service a le profil de sa fonction. Un compte Terraform ou de pipeline "
                             "administre ce qu'il déploie, dans le périmètre de son environnement, un compte "
                             "d'exécution n'a que les droits de son application, et un compte hors production n'a "
                             "aucun droit sur la production."),
              (("GCS-002",), "Les droits sur les buckets passent tous par IAM (accès uniforme), sans ACL d'objets."),
              (("GKE-016",), "Dans GKE, les droits Kubernetes sont eux aussi attribués à des groupes (Google Groups "
                             "for RBAC)."))),
    "PRIVESC": ("En fonctionnement normal, une identité n'obtient jamais plus de droits que ceux qui lui ont été "
                "attribués. Les droits qui donnent accès à ceux d'un autre compte (usurper un compte de service, "
                "créer sa clé, modifier une politique IAM, lire les secrets) sont réservés aux administrateurs de ce "
                "compte, accordés sur la ressource visée plutôt qu'au niveau du projet, et distincts de son usage.",
                 ((("PE-007",), "Un compte de déploiement (Terraform, CI/CD) n'est utilisé que par son pipeline, "
                                "c'est-à-dire par un déclencheur Cloud Build sur une branche protégée ou par une "
                                "fédération d'identité restreinte au dépôt et à la branche. Personne ne détient en "
                                "permanence le droit de l'endosser (Service Account Token Creator, Service Account "
                                "User, création de clé), aucune clé ne lui est associée et aucune autre charge de "
                                "travail ne s'exécute avec lui. En cas d'urgence, l'accès passe par Privileged Access "
                                "Manager, qui le soumet à demande et à approbation, le limite dans le temps et le "
                                "journalise. C'est le modèle des fondations de référence de Google, où toute "
                                "modification passe par le pipeline."),
                 (("PE-003", "PE-005"), "Une ressource qui s'exécute avec un compte de service privilégié (VM, nœud "
                                        "GKE, build, service) n'est modifiable que par les administrateurs de ce "
                                        "compte, et une VM utilise un compte de service dédié, limité à ses besoins."),
                 (("KMS-003",), "De même, l'administrateur d'une clé Cloud KMS ne s'en sert pas pour chiffrer ou "
                                "déchiffrer, et inversement."),
                 (("SM-002",), "L'accès à un secret est accordé secret par secret, au seul compte qui l'utilise."))),
    "DEFSA": ("En fonctionnement normal, chaque charge de travail (VM, nœud GKE, fonction, service, cluster Dataproc) "
              "s'exécute avec un compte de service dédié, créé pour elle et limité aux rôles dont elle a besoin. Les "
              "comptes de service par défaut ne sont pas utilisés et n'ont pas le rôle Editor, car la contrainte "
              "iam.automaticIamGrantsForDefaultServiceAccounts empêche Google de le leur accorder à la création du "
              "projet.", ()),
    "KEYS": ("En fonctionnement normal, un compte de service ne s'authentifie pas par une clé téléchargée. Une charge "
             "de travail sur Google Cloud utilise le compte qui lui est attaché, un pipeline externe passe par la "
             "fédération d'identité de charge de travail et un administrateur usurpe le compte de service, toujours "
             "avec des jetons de courte durée. La contrainte iam.disableServiceAccountKeyCreation bloque la création "
             "de clés, et une clé indispensable est justifiée, limitée dans sa durée de vie "
             "(iam.serviceAccountKeyExpiryHours) et renouvelée.",
              ((("IAM-013",), "Les clés HMAC Cloud Storage, utilisées pour la compatibilité avec S3, suivent les "
                              "mêmes règles."),)),
    "APIKEYS": ("En fonctionnement normal, une clé d'API est limitée à l'application qui l'utilise (référents HTTP, "
                "adresses IP, applications mobiles) et aux seules API dont elle a besoin, et elle est renouvelée "
                "régulièrement. Les échanges entre serveurs utilisent des comptes de service ou OAuth, et les API "
                "d'IA générative ne sont accessibles qu'aux clés qui en ont l'usage.", ()),
    "SECRETS": ("En fonctionnement normal, un secret (mot de passe, jeton, clé) n'est jamais écrit dans la "
                "configuration. Il est stocké dans Secret Manager, lisible par le seul compte de service qui "
                "l'utilise, et la ressource y fait référence, si bien que lire la configuration d'une ressource ne "
                "donne accès à aucun secret.", ()),
    "VMHARD": ("En fonctionnement normal, les VM appliquent le socle de durcissement de Compute Engine. La connexion "
               "se fait par OS Login, avec validation en deux étapes pour les administrateurs, plutôt que par des "
               "clés SSH déposées dans les métadonnées, le port série et l'IP forwarding sont désactivés sauf besoin, "
               "et les VM utilisent Shielded VM (Secure Boot, vTPM, surveillance d'intégrité) ainsi que des images "
               "d'origine maîtrisée. Les contraintes compute.requireOsLogin, compute.disableSerialPortAccess et "
               "compute.requireShieldedVm l'imposent.", ()),
    "PATCH": ("En fonctionnement normal, les correctifs de sécurité sont appliqués selon un calendrier défini (VM "
              "Manager pour les VM, mises à jour automatiques pour GKE), les images de conteneurs sont analysées et "
              "les composants proches de leur fin de support sont migrés avant cette date. Une vulnérabilité critique "
              "sur une ressource exposée est corrigée en priorité.", ()),
    "GKE": ("En fonctionnement normal, un cluster GKE applique le durcissement recommandé par Google. "
            "L'authentification passe par IAM, sans ABAC legacy, authentification basique ni certificat client, "
            "Workload Identity empêche les pods d'accéder au serveur de métadonnées du nœud, des Network Policies "
            "cloisonnent les pods, les nœuds sont Shielded avec Secure Boot, et Binary Authorization n'autorise que "
            "des images approuvées.", ()),
    "GOV": ("En fonctionnement normal, les règles de sécurité communes sont imposées au niveau de l'organisation par "
            "des contraintes (domaines autorisés, clés de compte de service, IP publiques, accès public au stockage, "
            "OS Login), comme dans la fondation de référence de Google, si bien que chaque projet en hérite sans "
            "pouvoir les contourner. Cloud Asset Inventory et Security Command Center donnent une vue d'ensemble des "
            "ressources et des écarts, traités au fil de l'eau, et VPC Service Controls entoure les projets qui "
            "hébergent des données sensibles.",
             ((("GOV-013",), "Les API d'IA générative ne sont activées que dans les projets qui en ont l'usage."),
             (("GOV-004",), "Access Approval soumet à l'approbation du client les accès du personnel de Google à ses "
                            "données."))),
    "CONTACTS": ("En fonctionnement normal, l'organisation déclare des contacts essentiels pour chaque catégorie de "
                 "notification (sécurité, technique, juridique, suspension). Ce sont des listes de diffusion "
                 "d'équipe, avec au moins deux destinataires, afin qu'une alerte de Google parvienne toujours à "
                 "quelqu'un.", ()),
    "LOG": ("En fonctionnement normal, les journaux d'audit (Data Access compris sur les services sensibles), les "
            "journaux réseau (VPC Flow Logs, DNS, pare-feu, load balancers) et ceux des services sont activés, puis "
            "exportés vers une destination centrale à rétention verrouillée. Des alertes signalent les changements "
            "sensibles (IAM, pare-feu, routes, configuration de l'audit) à une équipe qui les traite.", ()),
    "CRYPTO": ("En fonctionnement normal, les données sensibles sont chiffrées avec des clés Cloud KMS gérées par le "
               "client (CMEK), à rotation automatique de 90 jours au plus, et les secrets ont une rotation planifiée. "
               "Pour les autres données, le chiffrement par défaut de Google suffit, le choix relevant de la "
               "classification des données.", ()),
    "TRANSIT": ("En fonctionnement normal, tous les flux sont chiffrés avec TLS 1.2 au minimum. Les load balancers "
                "appliquent une politique SSL MODERN ou RESTRICTED, Cloud SQL n'accepte que les connexions chiffrées "
                "et App Engine impose HTTPS.", ()),
    "NETARCH": ("En fonctionnement normal, le réseau est conçu pour l'usage. Les réseaux VPC sont en mode "
                "personnalisé, sans réseau default ni legacy, les règles de pare-feu internes sont limitées aux flux "
                "nécessaires, les API Google sont jointes par Private Google Access, les fonctions sortent par un "
                "connecteur VPC et les zones DNS publiques sont signées par DNSSEC avec un algorithme robuste.", ()),
    "RESIL": ("En fonctionnement normal, les données et les services critiques peuvent être restaurés. Les bases de "
              "production disposent de sauvegardes automatiques et de la haute disponibilité, les instances et les VM "
              "critiques sont protégées contre la suppression, les buckets ont le versioning et un soft delete d'au "
              "moins 7 jours, et les groupes d'instances sont répartis sur plusieurs zones avec autohealing.", ()),
    "DBHARD": ("En fonctionnement normal, les instances Cloud SQL appliquent les paramètres de sécurité recommandés "
               "par le CIS Benchmark de leur moteur, et les utilisateurs s'authentifient par IAM ou selon une "
               "politique de mot de passe.", ()),
    "CICD": ("En fonctionnement normal, chaque déclencheur s'exécute avec un compte de service dédié, limité à ce que "
             "son pipeline déploie, et le compte Cloud Build hérité n'a pas de droits élevés. Un build déclenché par "
             "une pull request, dont le code n'a pas encore été revu, attend l'approbation d'un mainteneur avant de "
             "s'exécuter.", ()),
    "HYGIENE": ("En fonctionnement normal, le périmètre ne contient que des ressources utiles et identifiées. Chaque "
                "ressource porte des labels (environnement, propriétaire, application), les ressources de test vivent "
                "dans des projets hors production, et les comptes, règles, adresses et disques sans usage sont "
                "supprimés lors de revues régulières.", ()),
}

# Chaque point de contrôle d'un thème rédigé en phrases, pour le rapport Word : (écart, en proposition placée après un
# mot de liaison — « Or, dans le projet p, {écart} (constat). » ; situation attendue, en phrase ; mesure, en
# proposition infinitive — « Il est recommandé en priorité de {mesure}, en commençant par … »).
PROSE = {
    "IAM-001": ("des rôles sont accordés sur l'ensemble du projet à allUsers ou à allAuthenticatedUsers, c'est-à-dire "
                "à tout internaute ou à tout compte Google",
                "Aucun rôle n'est accordé sur le projet à allUsers ni à allAuthenticatedUsers. La contrainte "
                "d'organisation iam.allowedPolicyMemberDomains n'autorise que les identités des domaines de "
                "l'entreprise à recevoir des droits.",
                "retirer les rôles accordés à allUsers et à allAuthenticatedUsers sur le projet, puis appliquer la "
                "contrainte iam.allowedPolicyMemberDomains pour que seules les identités de l'entreprise puissent "
                "recevoir des droits"),
    "GCS-001": ("des buckets Cloud Storage sont accessibles publiquement",
                "Un bucket Cloud Storage n'est accessible qu'aux identités qui en ont besoin, jamais à allUsers ni à "
                "allAuthenticatedUsers. La protection contre l'accès public y est activée pour empêcher toute "
                "ouverture par erreur.",
                "retirer des buckets concernés les accès accordés à allUsers et à allAuthenticatedUsers, puis y "
                "activer la protection contre l'accès public"),
    "BQ-001": ("des datasets BigQuery sont accessibles publiquement",
               "Un dataset BigQuery n'est partagé qu'avec les identités qui en ont besoin, jamais avec allUsers ni "
               "avec allAuthenticatedUsers. La contrainte iam.allowedPolicyMemberDomains empêche d'accorder des "
               "droits en dehors de l'entreprise.",
               "retirer des datasets concernés les entrées d'accès accordées à allUsers et à allAuthenticatedUsers, "
               "puis appliquer la contrainte iam.allowedPolicyMemberDomains"),
    "KMS-001": ("des clés ou des trousseaux Cloud KMS sont accessibles publiquement",
                "Une clé Cloud KMS et son trousseau ne sont accessibles qu'aux comptes qui s'en servent pour chiffrer "
                "ou déchiffrer et à ceux qui les administrent, jamais à allUsers ni à allAuthenticatedUsers.",
                "retirer des clés et des trousseaux concernés les accès accordés à allUsers et à allAuthenticatedUsers"),
    "SM-001": ("des secrets Secret Manager sont accessibles publiquement",
               "Un secret n'est lisible que par les comptes des applications qui l'utilisent, désignés secret par "
               "secret, jamais par allUsers ni par allAuthenticatedUsers.",
               "retirer des secrets concernés les accès accordés à allUsers et à allAuthenticatedUsers, puis "
               "renouveler la valeur de ceux dont le contenu était lisible"),
    "PS-001": ("des topics ou des abonnements Pub/Sub sont accessibles publiquement",
               "Seules les applications prévues publient dans un topic Pub/Sub ou lisent un abonnement, jamais "
               "allUsers ni allAuthenticatedUsers, ce qui empêche des tiers d'injecter de faux messages ou de lire le "
               "flux de données.",
               "retirer des topics et des abonnements concernés les accès accordés à allUsers et à "
               "allAuthenticatedUsers, puis n'accorder la publication ou la lecture qu'aux comptes des applications "
               "qui en ont besoin"),
    "AR-001": ("des dépôts Artifact Registry sont accessibles publiquement",
               "Un dépôt Artifact Registry n'est accessible qu'aux identités qui en ont besoin, jamais à allUsers ni "
               "à allAuthenticatedUsers.",
               "retirer des dépôts concernés les accès accordés à allUsers et à allAuthenticatedUsers, puis accorder "
               "la lecture aux seuls comptes qui en ont besoin"),
    "CE-015": ("des images de VM personnalisées sont partagées publiquement",
               "Une image de VM personnalisée n'est partagée qu'avec les projets ou les comptes qui en ont besoin, "
               "jamais avec allUsers ni avec allAuthenticatedUsers, car elle peut contenir du code, de la "
               "configuration, des clés SSH ou des secrets.",
               "retirer des images concernées les accès accordés à allUsers et à allAuthenticatedUsers, puis "
               "renouveler les éventuels clés SSH et secrets qu'elles contiennent"),
    "GOV-007": ("des ressources d'autres types, relevées par Cloud Asset Inventory, sont accessibles publiquement",
                "Aucune ressource du projet, quel que soit son type, n'accorde de droits à allUsers ni à "
                "allAuthenticatedUsers, et la contrainte iam.allowedPolicyMemberDomains empêche d'en ajouter.",
                "retirer des ressources concernées les accès accordés à allUsers et à allAuthenticatedUsers, puis "
                "appliquer la contrainte iam.allowedPolicyMemberDomains"),
    "NET-006": ("des règles de pare-feu autorisent depuis Internet tous les ports et tous les protocoles",
                "Une règle de pare-feu n'ouvre depuis Internet que les ports des services publiés, comme HTTPS. "
                "L'administration passe par Identity-Aware Proxy (IAP), dont la plage est 35.235.240.0/20, ou "
                "provient de plages d'adresses de l'entreprise.",
                "supprimer les règles concernées devenues inutiles et restreindre les autres aux ports nécessaires et "
                "à des sources précises, comme les plages d'administration ou la plage d'Identity-Aware Proxy "
                "35.235.240.0/20"),
    "NET-003": ("des règles de pare-feu ouvrent SSH à tout Internet",
                "SSH n'est pas ouvert à tout Internet. Les connexions d'administration passent par Identity-Aware "
                "Proxy (IAP), dont la plage 35.235.240.0/20 est autorisée sur le port 22, ou proviennent de plages "
                "d'adresses de l'entreprise.",
                "supprimer les règles concernées devenues inutiles et restreindre la source des autres à la plage "
                "d'Identity-Aware Proxy 35.235.240.0/20 ou aux plages d'administration de l'entreprise"),
    "NET-004": ("des règles de pare-feu ouvrent RDP à tout Internet",
                "Le bureau à distance Windows (RDP) n'est pas ouvert à tout Internet. Les connexions d'administration "
                "passent par Identity-Aware Proxy (IAP), dont la plage 35.235.240.0/20 est autorisée sur le port "
                "3389, ou proviennent de plages d'adresses de l'entreprise.",
                "supprimer les règles concernées devenues inutiles et restreindre la source des autres à la plage "
                "d'Identity-Aware Proxy 35.235.240.0/20 ou aux plages d'administration de l'entreprise"),
    "NET-005": ("des règles de pare-feu ouvrent à Internet des ports d'administration ou de bases de données",
                "Les services d'administration et de données, comme les bases de données, SMB, WinRM, Docker, "
                "Kubelet, Redis ou Elasticsearch, ne sont jamais joignables depuis Internet. Ils ne le sont que "
                "depuis le réseau interne, par Identity-Aware Proxy ou depuis des plages d'administration précises.",
                "supprimer les règles concernées devenues inutiles et restreindre la source des autres au réseau "
                "interne, aux plages d'administration de l'entreprise ou à la plage d'Identity-Aware Proxy "
                "35.235.240.0/20"),
    "NET-013": ("des politiques de pare-feu de l'organisation, d'un dossier ou du réseau autorisent le trafic entrant "
                "depuis tout Internet",
                "Les politiques de pare-feu définies au niveau de l'organisation, des dossiers ou du réseau "
                "n'autorisent pas le trafic venant de tout Internet. Elles le bloquent, délèguent la décision aux "
                "règles VPC du projet (action goto_next) ou n'autorisent que des sources précises.",
                "remplacer, dans les règles concernées, l'autorisation par une délégation aux règles suivantes "
                "(action goto_next) ou restreindre leurs plages sources aux seules adresses nécessaires"),
    "NET-011": ("des VM sont joignables depuis Internet",
                "Aucune VM n'est joignable directement depuis Internet. Les services publiés passent par un load "
                "balancer et l'administration par Identity-Aware Proxy (IAP).",
                "supprimer les adresses IP publiques dont les VM concernées n'ont pas besoin et restreindre les "
                "règles de pare-feu qui les rendent joignables depuis Internet"),
    "SQL-002": ("des instances Cloud SQL acceptent les connexions depuis toute adresse Internet",
                "Une instance Cloud SQL n'accepte de connexions que par son adresse IP privée ou depuis des plages "
                "précises déclarées comme réseaux autorisés, jamais depuis 0.0.0.0/0, c'est-à-dire tout Internet.",
                "remplacer la plage 0.0.0.0/0 des réseaux autorisés des instances concernées par les seules plages "
                "nécessaires, ou vider cette liste si aucun accès direct depuis Internet n'est requis"),
    "GKE-001": ("des clusters GKE exposent leur plan de contrôle à Internet sans restriction d'adresses",
                "Le plan de contrôle d'un cluster GKE, c'est-à-dire l'API Kubernetes, n'est joignable que par un "
                "point de terminaison privé ou depuis des réseaux autorisés précis, sans accès ouvert à tout Internet "
                "ni à toutes les adresses Google Cloud.",
                "activer sur les clusters concernés les réseaux autorisés du plan de contrôle, en les limitant aux "
                "plages d'administration et en désactivant l'accès depuis toutes les adresses IP publiques de Google "
                "Cloud, ou, de préférence, passer à un point de terminaison privé"),
    "CE-008": ("des VM disposent d'une adresse IP publique",
               "Les VM n'ont qu'une adresse IP interne. Les services publiés passent par un load balancer, "
               "l'administration par Identity-Aware Proxy et les accès sortants par Cloud NAT. La contrainte "
               "compute.vmExternalIpAccess empêche d'attribuer des adresses publiques.",
               "retirer l'adresse IP publique des VM concernées en faisant passer les services publiés par un load "
               "balancer, l'administration par Identity-Aware Proxy et les accès sortants par Cloud NAT, puis "
               "appliquer la contrainte compute.vmExternalIpAccess"),
    "SQL-001": ("des instances Cloud SQL disposent d'une adresse IP publique",
                "Une instance Cloud SQL n'a qu'une adresse IP privée, joignable depuis le réseau VPC. La contrainte "
                "sql.restrictPublicIp empêche de lui attribuer une adresse IP publique.",
                "attribuer si besoin aux instances concernées une adresse IP privée dans le réseau VPC, ce qui les "
                "redémarre, y connecter les applications, puis retirer leur adresse IP publique et appliquer la "
                "contrainte sql.restrictPublicIp"),
    "SQL-012": ("des instances Cloud SQL n'ont pas d'adresse IP privée",
                "Une instance Cloud SQL dispose d'une adresse IP privée, obtenue par l'accès aux services privés, "
                "pour que les applications s'y connectent sans quitter le réseau VPC et que son adresse IP publique "
                "puisse être retirée.",
                "attribuer aux instances concernées une adresse IP privée dans le réseau VPC, ce qui les redémarre, "
                "puis y connecter les applications avant de retirer l'adresse IP publique"),
    "GKE-006": ("des clusters GKE comportent des nœuds dotés d'adresses IP publiques",
                "Les nœuds d'un cluster GKE sont privés, c'est-à-dire sans adresse IP publique, si bien que le "
                "kubelet, les NodePorts et les services exposés sur le réseau des nœuds ne sont pas joignables depuis "
                "Internet.",
                "prévoir Cloud NAT pour les accès sortants, puis activer les nœuds privés sur les clusters concernés "
                "ou sur leurs pools de nœuds, ce qui recrée les nœuds"),
    "DP-001": ("des clusters Dataproc disposent d'adresses IP publiques",
               "Les nœuds d'un cluster Dataproc n'ont que des adresses IP internes et joignent les API Google par "
               "l'accès privé à Google. Leurs interfaces, comme YARN, HDFS, Jupyter ou Spark, ne sont pas joignables "
               "depuis Internet.",
               "recréer les clusters concernés avec des adresses IP internes uniquement, après avoir activé l'accès "
               "privé à Google sur leur sous-réseau"),
    "NB-001": ("des instances Vertex AI Workbench disposent d'une adresse IP publique",
               "Une instance Vertex AI Workbench n'a pas d'adresse IP publique, car son environnement Jupyter exécute "
               "du code avec les droits du compte de service de l'instance. Elle n'est joignable que depuis le réseau "
               "interne ou par l'accès authentifié de la console Google Cloud.",
               "recréer les instances concernées sans adresse IP publique, après avoir sauvegardé leurs notebooks et "
               "leurs données"),
    "SRV-006": ("le pare-feu App Engine autorise tout le trafic Internet",
                "Le pare-feu App Engine refuse le trafic par défaut et n'autorise que les plages d'adresses prévues, "
                "sauf pour une application destinée au public.",
                "configurer la règle par défaut du pare-feu App Engine pour refuser le trafic et n'autoriser que les "
                "plages d'adresses nécessaires, à moins que l'application ne soit destinée au public"),
    "NET-012": ("des services backend exposés à Internet ne sont pas protégés par une politique Cloud Armor",
                "Chaque service backend d'un load balancer HTTP(S) externe est protégé par une politique de sécurité "
                "Cloud Armor, qui filtre les attaques web courantes, limite le débit et peut bloquer des adresses ou "
                "des pays.",
                "associer aux services backend concernés une politique de sécurité Cloud Armor adaptée à "
                "l'application, avec filtrage des attaques web courantes et limitation de débit"),
    "SRV-001": ("des fonctions Cloud Functions peuvent être appelées sans authentification",
                "Une fonction Cloud Functions ne peut être appelée que par les comptes autorisés, sauf si elle doit "
                "être publique, comme un webhook. Une fonction réservée à un usage interne n'accepte en outre que le "
                "trafic interne.",
                "retirer à allUsers et à allAuthenticatedUsers le rôle d'appel des fonctions concernées, "
                "roles/cloudfunctions.invoker ou, en deuxième génération, roles/run.invoker, hormis pour les webhooks "
                "qui doivent rester publics, puis limiter leur trafic entrant au trafic interne lorsque c'est possible"),
    "SRV-002": ("des services Cloud Run peuvent être appelés sans authentification",
                "Un service Cloud Run exige une authentification IAM, sauf s'il est destiné au public, comme un site "
                "web. Un service réservé aux réseaux internes n'accepte que le trafic interne, et un service publié "
                "par un load balancer externe est protégé par IAP ou Cloud Armor.",
                "retirer à allUsers et à allAuthenticatedUsers le rôle roles/run.invoker sur les services concernés "
                "et réactiver le contrôle IAM des appels, hormis pour les sites publics légitimes, puis réserver au "
                "trafic interne les services destinés aux seuls réseaux internes"),
    "PS-002": ("des abonnements push Pub/Sub envoient leurs messages sans jeton d'authentification",
               "Un abonnement push joint à chaque message un jeton OIDC signé au nom d'un compte de service dédié. Le "
               "point de terminaison vérifie ce jeton pour s'assurer que le message vient bien de Pub/Sub.",
               "activer sur les abonnements push concernés l'authentification par jeton OIDC avec un compte de "
               "service dédié, puis vérifier ce jeton dans l'application qui reçoit les messages"),
    "IAM-002": ("des comptes personnels ou de domaines tiers disposent de droits",
                "Seules des identités gérées dans l'annuaire de l'entreprise, avec leur cycle de vie, leur "
                "authentification multifacteur et leur journalisation, reçoivent des droits. La contrainte "
                "iam.allowedPolicyMemberDomains bloque les comptes Gmail personnels et les domaines tiers.",
                "remplacer les comptes concernés par des identités du domaine de l'entreprise, puis appliquer la "
                "contrainte iam.allowedPolicyMemberDomains, qui limite les droits aux domaines autorisés"),
    "IAM-014": ("des comptes de service d'autres projets disposent de droits élevés",
                "Un projet n'accorde de droits élevés qu'à ses propres comptes de service. Un compte venant d'un "
                "autre projet, par exemple d'un projet de développement ou d'un bac à sable souvent moins protégé, ne "
                "reçoit que des droits limités et justifiés.",
                "vérifier la légitimité des droits accordés aux comptes concernés, les réduire au strict nécessaire "
                "et, si un accès reste utile, le faire passer par l'emprunt d'identité contrôlé d'un compte de "
                "service du projet"),
    "IAM-011": ("des fournisseurs de fédération d'identité acceptent toute identité du fournisseur externe, faute de "
                "condition d'attribut",
                "Chaque fournisseur de fédération d'identité de charge de travail porte une condition d'attribut qui "
                "n'accepte que les identités prévues, par exemple une organisation, un dépôt ou une branche, et non "
                "toute identité de l'émetteur externe, notamment sur un service partagé comme GitHub Actions.",
                "ajouter aux fournisseurs concernés une condition d'attribut qui limite les jetons acceptés à "
                "l'organisation, au dépôt et à la branche prévus"),
    "IAM-003": ("des utilisateurs ou des groupes détiennent les rôles de base Owner ou Editor",
                "Les personnes reçoivent des rôles prédéfinis ou personnalisés limités à leurs tâches. Le rôle Editor "
                "n'est attribué à aucun utilisateur ni groupe, et le rôle Owner est réservé à deux ou trois comptes "
                "d'administration ou à un groupe d'accès d'urgence.",
                "remplacer le rôle roles/editor des utilisateurs et des groupes concernés par des rôles prédéfinis "
                "ciblés et limiter roles/owner à deux ou trois comptes d'administration ou à un groupe d'accès "
                "d'urgence"),
    "IAM-006": ("des comptes de service détiennent des rôles d'administration",
                "Un compte de service ne détient que les rôles prédéfinis minimaux dont sa charge de travail a "
                "besoin. Owner, Editor et les rôles d'administration sont réservés aux comptes dont c'est la "
                "fonction, comme un compte de déploiement Terraform.",
                "remplacer les rôles d'administration des comptes concernés par des rôles prédéfinis minimaux, en "
                "s'appuyant sur les recommandations IAM pour retirer les permissions inutilisées"),
    "PE-006": ("des comptes de service Terraform, CI/CD ou d'exécution disposent de droits au-delà de leur fonction",
               "Un compte de service n'a que les droits de sa fonction. Un compte Terraform ou de pipeline administre "
               "ce qu'il déploie dans son environnement, et un compte d'exécution ne dispose que des droits de son "
               "application.",
               "retirer aux comptes concernés les droits étrangers à leur fonction, restreindre au projet ou à la "
               "ressource ceux dont la portée est trop large, et ne leur accorder l'usage d'autres comptes de service "
               "(actAs) que pour les comptes d'exécution qu'ils déploient"),
    "IAM-012": ("les recommandations IAM signalent des permissions excédentaires",
                "Les permissions qu'un compte n'a pas utilisées depuis 90 jours, signalées par les recommandations "
                "IAM, sont retirées ou remplacées par un rôle plus restreint après validation par les équipes "
                "concernées.",
                "appliquer les recommandations IAM actives après validation par les équipes métier, c'est-à-dire "
                "retirer les rôles dont les permissions ne sont pas utilisées ou les remplacer par des rôles plus "
                "restreints"),
    "IAM-015": ("des groupes détenant des rôles élevés ont une composition à revoir",
                "Les groupes qui détiennent des rôles élevés ne comptent que des membres identifiés, revus "
                "régulièrement, avec peu de groupes imbriqués, car ce sont ces membres qui exercent réellement les "
                "droits.",
                "revoir périodiquement les membres des groupes concernés, retirer ceux qui n'ont plus besoin de ces "
                "droits et limiter l'imbrication de groupes"),
    "IAM-018": ("des droits sont attribués directement à des utilisateurs plutôt qu'à des groupes",
                "Les droits sont attribués à des groupes correspondant à des fonctions, auxquels les utilisateurs "
                "sont rattachés. Un changement de poste se traduit alors par un changement de groupe, et les revues "
                "d'accès portent sur ces groupes.",
                "créer des groupes par fonction, y rattacher les utilisateurs concernés, puis retirer les rôles qui "
                "leur sont attribués directement"),
    "GCS-002": ("des buckets sont gérés par des ACL d'objets au lieu de l'accès uniforme au niveau du bucket",
                "Les buckets utilisent l'accès uniforme au niveau du bucket. Leurs droits passent tous par IAM, sans "
                "ACL d'objets, et la contrainte storage.uniformBucketLevelAccess l'impose aux nouveaux buckets.",
                "activer l'accès uniforme au niveau du bucket sur les buckets concernés, après avoir reporté dans IAM "
                "les accès accordés par les ACL d'objets, puis appliquer la contrainte "
                "storage.uniformBucketLevelAccess"),
    "GKE-016": ("des clusters GKE n'utilisent pas Google Groups for RBAC",
                "Les droits Kubernetes d'un cluster GKE sont attribués à des groupes Google, grâce à Google Groups "
                "for RBAC, plutôt que compte par compte.",
                "activer Google Groups for RBAC sur les clusters concernés avec le groupe gke-security-groups du "
                "domaine, puis attribuer les rôles Kubernetes à des groupes plutôt qu'à des comptes individuels"),
    "IAM-020": ("la fonction des comptes de service à privilèges reste à confirmer",
                "La fonction de chaque compte de service à privilèges, par exemple Terraform, CI/CD ou exécution "
                "d'une application, est connue et documentée, ce qui permet de juger si ses droits sont justifiés.",
                "confirmer ou corriger auprès des équipes la fonction déduite de chaque compte concerné, afin que ses "
                "droits soient jugés au regard de sa fonction réelle"),
    "PE-001": ("des identités sans rôle Owner disposent de permissions d'élévation de privilèges",
               "Les permissions qui donnent plus que le rôle attribué, comme modifier des droits d'accès, obtenir "
               "ceux d'un compte de service, prendre la main sur des VM ou lire des secrets, sont réservées aux "
               "administrateurs et aux comptes dont c'est la fonction.",
               "retirer aux identités concernées les rôles qui portent ces permissions ou les limiter à des "
               "ressources précises, par exemple un seul compte de service, avec des conditions IAM si besoin, et "
               "surveiller leur usage dans les journaux d'audit"),
    "PE-002": ("des identités peuvent se faire passer pour des comptes de service privilégiés",
               "Seules les personnes et les charges de travail prévues peuvent obtenir les droits d'un compte de "
               "service privilégié, par un jeton, une clé ou son rattachement à une ressource. Les rôles qui le "
               "permettent, comme Service Account Token Creator, ne sont accordés qu'à elles.",
               "restreindre la politique IAM des comptes de service concernés à leurs seuls usages prévus et retirer "
               "les rôles résiduels qui permettent de se faire passer pour eux, comme Service Account Token Creator "
               "ou Service Account User"),
    "PE-003": ("des VM s'exécutent avec un compte de service privilégié et le scope cloud-platform",
               "Chaque VM s'exécute avec un compte de service dédié, limité aux droits de son application, car tout "
               "processus de la VM peut lire le jeton de ce compte auprès du serveur de métadonnées. Prendre la main "
               "sur une VM ne donne alors aucun droit étendu.",
               "attacher aux VM concernées un compte de service dédié au moindre privilège ou, à défaut, restreindre "
               "leurs scopes, ce qui impose d'arrêter chaque VM le temps du changement, et isoler du réseau celles "
               "qui sont exposées à Internet"),
    "PE-005": ("des comptes de service privilégiés peuvent être obtenus en prenant le contrôle des ressources qui les "
               "exécutent",
               "Seules les personnes et les charges de travail prévues peuvent contrôler une ressource qui s'exécute "
               "avec un compte de service privilégié, comme une VM, un nœud GKE, un build ou un service Cloud Run. "
               "Ces ressources utilisent de préférence des comptes dédiés au moindre privilège.",
               "retirer aux identités concernées les droits de contrôle de ces ressources ou y rattacher un compte de "
               "service dédié au moindre privilège, activer Workload Identity sur GKE, utiliser un compte de build "
               "dédié et protéger en écriture les buckets des scripts de démarrage"),
    "PE-007": ("des comptes de déploiement Terraform ou CI/CD peuvent être obtenus en dehors de leur pipeline",
               "Un compte de déploiement n'est utilisé que par son pipeline, c'est-à-dire par un déclencheur sur une "
               "branche protégée ou par une identité fédérée restreinte au dépôt et à la branche. Personne ne peut "
               "l'endosser en dehors d'un accès d'urgence approuvé et journalisé.",
               "retirer aux personnes et aux autres charges de travail le droit d'endosser ces comptes, restreindre "
               "les déclencheurs aux branches protégées et l'identité fédérée au dépôt et à la branche, supprimer "
               "leurs clés et faire passer l'accès d'urgence par Privileged Access Manager"),
    "IAM-007": ("des identités détiennent les rôles Service Account User ou Service Account Token Creator sur "
                "l'ensemble du projet",
                "Les rôles Service Account User et Service Account Token Creator sont accordés compte de service par "
                "compte de service, et non sur tout le projet, où ils permettent d'agir en tant que n'importe quel "
                "compte, y compris les plus privilégiés.",
                "retirer les liaisons concernées au niveau du projet et accorder ces rôles uniquement sur les comptes "
                "de service dont chaque identité a besoin"),
    "IAM-008": ("des identités cumulent l'administration et l'usage des comptes de service",
                "Les identités qui administrent les comptes de service, avec le rôle Service Account Admin, ne "
                "peuvent pas s'en servir avec le rôle Service Account User, et inversement, pour qu'aucune ne puisse "
                "seule créer puis exploiter un compte privilégié.",
                "ne plus attribuer à une même identité les rôles roles/iam.serviceAccountAdmin et "
                "roles/iam.serviceAccountUser, en retirant aux identités concernées l'un des deux selon leur fonction"),
    "KMS-003": ("des identités cumulent l'administration et l'usage des clés Cloud KMS",
                "Les identités qui administrent les clés Cloud KMS ne s'en servent pas pour chiffrer ou déchiffrer, "
                "et inversement, afin qu'aucune ne puisse seule détourner ou détruire la protection des données.",
                "ne plus attribuer à une même identité le rôle roles/cloudkms.admin et un rôle d'usage des clés comme "
                "roles/cloudkms.cryptoKeyEncrypterDecrypter, en retirant aux identités concernées l'un des deux selon "
                "leur fonction"),
    "SM-002": ("des identités peuvent lire tous les secrets, leur rôle étant accordé sur l'ensemble du projet",
               "L'accès à un secret, par le rôle Secret Manager Secret Accessor, est accordé secret par secret aux "
               "seules applications qui l'utilisent, et non sur tout le projet, où il donne la lecture de tous les "
               "secrets.",
               "retirer les rôles Secret Manager accordés aux identités concernées sur l'ensemble du projet et "
               "accorder roles/secretmanager.secretAccessor secret par secret aux seuls comptes qui en ont besoin"),
    "IAM-009": ("des comptes de service par défaut sont dotés du rôle Editor ou d'un rôle d'administration",
                "Les comptes de service par défaut de Compute Engine et d'App Engine n'ont ni le rôle Editor ni aucun "
                "rôle d'administration. La contrainte iam.automaticIamGrantsForDefaultServiceAccounts empêche que le "
                "rôle Editor leur soit accordé automatiquement à leur création.",
                "retirer aux comptes de service par défaut le rôle Editor et les rôles d'administration, après avoir "
                "vérifié les charges de travail qui les utilisent, puis appliquer la contrainte "
                "iam.automaticIamGrantsForDefaultServiceAccounts"),
    "CE-002": ("des VM s'exécutent avec le compte de service Compute Engine par défaut et le niveau d'accès complet "
               "cloud-platform",
               "Chaque VM s'exécute avec un compte de service dédié et limité ou, à défaut, avec des niveaux d'accès "
               "restreints aux API dont elle a besoin. Le compte par défaut, souvent doté du rôle Editor, n'est "
               "jamais associé à l'accès complet cloud-platform.",
               "attacher à chaque VM concernée un compte de service dédié ou, à défaut, restreindre ses niveaux "
               "d'accès aux API dont elle a besoin, ce qui impose d'arrêter la VM le temps du changement"),
    "CE-001": ("des VM s'exécutent avec le compte de service Compute Engine par défaut",
               "Chaque VM s'exécute avec un compte de service dédié, limité aux droits dont son application a besoin. "
               "Le compte Compute Engine par défaut, partagé par toutes les VM du projet et souvent doté du rôle "
               "Editor, n'est pas utilisé.",
               "attacher à chaque VM concernée un compte de service dédié, limité à ses besoins, ce qui impose "
               "d'arrêter la VM le temps du changement"),
    "GKE-005": ("des nœuds GKE s'exécutent avec le compte de service Compute Engine par défaut",
                "Les nœuds GKE s'exécutent avec un compte de service dédié, doté du seul rôle "
                "roles/container.defaultNodeServiceAccount. Le compte Compute Engine par défaut, souvent doté du rôle "
                "Editor et accessible aux pods sans Workload Identity, n'est pas utilisé.",
                "créer de nouveaux pools de nœuds avec un compte de service dédié doté du seul rôle "
                "roles/container.defaultNodeServiceAccount, y déplacer les charges de travail, puis supprimer les "
                "anciens pools"),
    "SRV-004": ("des fonctions ou services Cloud Run s'exécutent avec un compte de service par défaut",
                "Chaque fonction ou service Cloud Run s'exécute avec un compte de service dédié, limité aux droits "
                "dont son code a besoin. Les comptes par défaut de Compute Engine et d'App Engine, souvent dotés du "
                "rôle Editor, ne sont pas utilisés.",
                "redéployer chaque fonction ou service concerné avec un compte de service dédié, limité aux droits "
                "dont son code a besoin"),
    "DP-003": ("des clusters Dataproc s'exécutent avec le compte de service Compute Engine par défaut",
               "Chaque cluster Dataproc s'exécute avec un compte de service dédié, limité aux droits dont ses "
               "traitements ont besoin. Le compte Compute Engine par défaut, souvent doté du rôle Editor, n'est pas "
               "utilisé.",
               "recréer les clusters concernés avec un compte de service dédié, limité aux besoins de leurs "
               "traitements, le compte d'un cluster existant ne pouvant pas être changé"),
    "NB-002": ("des instances Workbench s'exécutent avec le compte de service par défaut ou laissent l'accès root "
               "ouvert",
               "Chaque instance Vertex AI Workbench s'exécute avec un compte de service dédié, limité aux besoins de "
               "ses utilisateurs, et l'accès root y est désactivé. Les utilisateurs du notebook n'obtiennent ainsi ni "
               "les droits du compte Compute Engine par défaut ni le contrôle de l'instance.",
               "recréer les instances concernées avec un compte de service dédié, limité aux besoins de leurs "
               "utilisateurs, et l'accès root désactivé"),
    "IAM-004": ("des comptes de service disposent de clés gérées par l'utilisateur",
                "Les comptes de service n'ont pas de clé gérée par l'utilisateur, identifiant de longue durée facile "
                "à copier. Les charges de travail utilisent un compte de service attaché, l'emprunt d'identité ou "
                "Workload Identity Federation, et la contrainte iam.disableServiceAccountKeyCreation bloque la "
                "création de clés.",
                "remplacer les clés concernées par un compte de service attaché, l'emprunt d'identité ou Workload "
                "Identity Federation, puis les supprimer et appliquer la contrainte "
                "iam.disableServiceAccountKeyCreation"),
    "IAM-005": ("des clés de compte de service actives dépassent la durée de vie maximale recommandée",
                "Une clé de compte de service, lorsqu'elle ne peut pas être évitée, est remplacée au moins tous les "
                "90 jours. Le mieux reste de s'en passer au profit d'un compte de service attaché ou de Workload "
                "Identity Federation.",
                "renouveler les clés concernées, c'est-à-dire créer une nouvelle clé, la déployer puis supprimer "
                "l'ancienne, ou, mieux, supprimer les clés au profit d'un compte de service attaché ou de Workload "
                "Identity Federation"),
    "IAM-016": ("des clés de compte de service restent actives sans être utilisées",
                "Une clé de compte de service qui ne s'est pas authentifiée depuis 90 jours est désactivée, puis "
                "supprimée. Aucun identifiant dormant, dont l'usage par un attaquant passerait inaperçu, ne reste "
                "ainsi actif.",
                "désactiver les clés concernées, puis les supprimer une fois vérifié qu'aucune application n'en dépend"),
    "IAM-013": ("des clés HMAC Cloud Storage sont actives",
                "Aucune clé HMAC Cloud Storage, identifiant de longue durée rattaché à un compte de service pour "
                "l'interopérabilité avec les outils compatibles S3, ne reste active. L'accès aux buckets passe par "
                "des identités IAM.",
                "désactiver puis supprimer les clés HMAC concernées, en faisant passer à une authentification IAM les "
                "applications qui en dépendent encore"),
    "KEY-001": ("des clés d'API ne sont restreintes ni à des sites web, ni à des adresses IP, ni à des applications",
                "Chaque clé d'API est restreinte aux applications qui l'utilisent, c'est-à-dire à des sites web "
                "désignés par leur référent HTTP, à des adresses IP ou à des applications Android ou iOS. Une clé "
                "divulguée ne peut ainsi pas servir ailleurs.",
                "restreindre chaque clé concernée aux sites web, adresses IP ou applications mobiles qui l'utilisent"),
    "KEY-002": ("des clés d'API ne sont pas restreintes à des API précises",
                "Chaque clé d'API est restreinte aux seules API dont son application a besoin. Elle ne peut pas "
                "appeler les autres API activées dans le projet.",
                "restreindre chaque clé concernée aux seules API dont son application a besoin"),
    "KEY-005": ("des clés d'API permettent d'appeler l'API Gemini",
                "Les clés d'API, souvent intégrées à des pages web ou à des applications mobiles, n'autorisent pas "
                "l'API Gemini, c'est-à-dire generativelanguage.googleapis.com. Quiconque récupère une clé ne peut "
                "ainsi ni utiliser Gemini aux frais du projet ni accéder à ses fichiers Gemini.",
                "restreindre les clés concernées aux seules API nécessaires, en excluant l'API Gemini, c'est-à-dire "
                "generativelanguage.googleapis.com"),
    "KEY-003": ("des clés d'API dépassent la durée de vie maximale recommandée",
                "Une clé d'API est remplacée au moins tous les 90 jours, ce qui limite la durée pendant laquelle une "
                "clé divulguée reste utilisable.",
                "renouveler les clés concernées, c'est-à-dire créer une nouvelle clé, la reporter dans les "
                "applications qui utilisent l'ancienne, puis supprimer cette dernière"),
    "KEY-004": ("des clés d'API sont définies, alors qu'elles sont moins sûres qu'un compte de service ou qu'une "
                "authentification OAuth",
                "Les API Google Cloud sont appelées sous l'identité d'un compte de service ou d'un utilisateur "
                "authentifié par OAuth. Les clés d'API, secrets statiques non liés à une identité et non révocables "
                "par utilisateur, sont réservées aux API qui les exigent.",
                "supprimer les clés inutiles et remplacer les autres par un compte de service ou par OAuth lorsque "
                "l'API le permet"),
    "CE-011": ("des métadonnées de projet, de VM ou de modèles d'instance contiennent des secrets en clair",
               "Aucun secret n'est écrit dans les métadonnées, lisibles par tout processus de la VM et par quiconque "
               "peut consulter l'instance. Les secrets sont conservés dans Secret Manager et lus au démarrage par le "
               "compte de service de la VM.",
               "déplacer les secrets concernés vers Secret Manager pour qu'ils soient lus au démarrage par le compte "
               "de service de la VM, puis les retirer des métadonnées et les renouveler, car ils sont exposés"),
    "SRV-003": ("des fonctions ou services Cloud Run conservent des secrets en clair dans leurs variables "
                "d'environnement",
                "Les fonctions et services Cloud Run obtiennent leurs secrets depuis Secret Manager. Leurs variables "
                "d'environnement, lisibles par quiconque peut consulter leur configuration et conservées dans chaque "
                "révision, n'en contiennent aucun.",
                "déplacer les secrets concernés vers Secret Manager, les référencer dans la configuration des "
                "fonctions et services concernés, puis les renouveler, car ils sont exposés"),
    "CB-001": ("des déclencheurs Cloud Build contiennent des secrets en clair",
               "Les builds obtiennent leurs secrets depuis Secret Manager au moment de leur exécution. Les "
               "substitutions et la configuration intégrée des déclencheurs, lisibles par quiconque peut consulter "
               "les builds et recopiées dans chaque build, n'en contiennent aucun.",
               "déplacer les secrets concernés vers Secret Manager et les faire lire par les builds au moyen des "
               "champs availableSecrets et secretEnv, puis les renouveler, car ils sont exposés"),
    "CE-004": ("des VM Linux n'ont pas OS Login activé",
               "OS Login est activé sur toutes les VM Linux, sans exception, et la contrainte compute.requireOsLogin "
               "l'impose. L'accès SSH dépend alors des droits IAM de chaque personne, révocables immédiatement, et "
               "non de clés statiques, et chaque connexion est journalisée.",
               "activer OS Login dans les métadonnées du projet, supprimer les exceptions définies sur les VM "
               "concernées et appliquer la contrainte compute.requireOsLogin"),
    "CE-021": ("des VM Linux n'imposent pas la validation en deux étapes d'OS Login",
               "Les connexions SSH aux VM Linux passent par OS Login avec validation en deux étapes, qui exige un "
               "second facteur en plus de la clé SSH à chaque connexion.",
               "activer la validation en deux étapes d'OS Login dans les métadonnées du projet, après avoir vérifié "
               "que les utilisateurs concernés ont activé la validation en deux étapes sur leur compte"),
    "CE-003": ("des VM Linux sans OS Login acceptent les clés SSH du projet",
               "Les VM Linux sans OS Login bloquent les clés SSH déclarées au niveau du projet, un réglage qui se "
               "fait VM par VM. Une clé ajoutée aux métadonnées du projet ne donne ainsi pas accès à toutes les VM.",
               "activer le blocage des clés SSH du projet sur chaque VM concernée ou, mieux, y activer OS Login"),
    "CE-012": ("des clés SSH sont déclarées au niveau du projet",
               "Aucune clé SSH n'est déclarée dans les métadonnées du projet. L'accès SSH passe par OS Login, "
               "rattaché aux identités IAM, plutôt que par des clés valables sur de nombreuses VM et rarement revues.",
               "supprimer les clés SSH des métadonnées du projet et passer à OS Login"),
    "CE-005": ("des VM autorisent l'accès interactif au port série",
               "L'accès interactif au port série, joignable sans passer par le pare-feu du VPC, est désactivé sur "
               "toutes les VM. La contrainte compute.disableSerialPortAccess empêche de le réactiver.",
               "désactiver l'accès au port série sur les VM concernées et appliquer la contrainte "
               "compute.disableSerialPortAccess"),
    "CE-006": ("des VM ont l'IP forwarding activé",
               "L'IP forwarding n'est activé que sur les appliances réseau qui en ont besoin, comme une passerelle "
               "NAT ou un pare-feu, et la contrainte compute.vmCanIpForward limite les VM autorisées. Les autres VM "
               "ne peuvent ni router ni usurper le trafic d'autres adresses.",
               "recréer sans IP forwarding les VM concernées qui ne sont pas des appliances réseau, ce réglage ne se "
               "modifiant pas sur une VM en marche, puis appliquer la contrainte compute.vmCanIpForward"),
    "CE-007": ("des VM n'activent pas toutes les protections Shielded VM",
               "Chaque VM active les protections Shielded VM, c'est-à-dire le vTPM, la surveillance d'intégrité et, "
               "lorsque son système le permet, le démarrage sécurisé (Secure Boot). Elles détectent ou bloquent les "
               "rootkits et bootkits logés dans la chaîne de démarrage.",
               "activer le vTPM, la surveillance d'intégrité et Secure Boot sur les VM concernées, ce qui impose de "
               "les arrêter, puis appliquer la contrainte compute.requireShieldedVm"),
    "CE-009": ("des VM n'utilisent pas Confidential Computing",
               "Les VM qui traitent des données sensibles utilisent Confidential Computing, qui chiffre leur mémoire "
               "pendant son utilisation.",
               "recréer en Confidential VM les VM qui traitent des données sensibles, sur un type de machine "
               "compatible comme N2D, C2D ou C3"),
    "CE-014": ("des VM disposent de plusieurs interfaces réseau",
               "Une VM n'a qu'une interface réseau, dans un seul réseau VPC. Seules des appliances réseau identifiées "
               "et durcies, comme un pare-feu ou une passerelle NAT, relient plusieurs réseaux VPC.",
               "réserver les interfaces réseau multiples aux appliances réseau identifiées et durcies, et ramener les "
               "autres VM concernées à une seule interface"),
    "CE-018": ("des VM démarrent sur des images d'origine non maîtrisée",
               "Les VM démarrent sur des images publiques fournies par Google ou sur des images durcies d'un "
               "catalogue interne. La contrainte compute.trustedImageProjects limite les projets dont les images "
               "peuvent être utilisées.",
               "vérifier l'origine des images utilisées par les VM concernées, puis s'en tenir aux images Google ou à "
               "un catalogue interne d'images durcies et imposer ces sources par la contrainte "
               "compute.trustedImageProjects"),
    "NB-003": ("des instances Workbench ne sont pas entièrement durcies",
               "Les instances Vertex AI Workbench se mettent à jour automatiquement selon un calendrier, et le "
               "téléchargement de fichiers comme l'accès au terminal y sont désactivés lorsque leurs utilisateurs "
               "n'en ont pas besoin.",
               "planifier les mises à jour automatiques des instances concernées et y désactiver le téléchargement de "
               "fichiers et l'accès au terminal lorsque leurs utilisateurs n'en ont pas besoin"),
    "CE-020": ("des VM présentent des vulnérabilités critiques ou élevées",
               "Les VM en marche ne présentent aucune vulnérabilité critique ou élevée qui soit corrigeable ou "
               "activement exploitée. Les correctifs sont appliqués régulièrement, en priorité sur les VM exposées.",
               "appliquer avec VM Manager les correctifs disponibles sur les VM concernées, ceux des vulnérabilités "
               "activement exploitées et des VM exposées passant en premier"),
    "AR-004": ("des images de conteneurs présentent des vulnérabilités critiques ou élevées",
               "Les images de conteneurs déployées ne présentent aucune vulnérabilité critique ou élevée qui soit "
               "corrigeable ou activement exploitée. Elles sont reconstruites régulièrement sur des images de base à "
               "jour, et Binary Authorization bloque le déploiement d'images présentant des vulnérabilités critiques.",
               "reconstruire les images concernées sur des images de base à jour et corriger leurs dépendances, puis "
               "supprimer leurs anciennes versions du registre et bloquer avec Binary Authorization le déploiement "
               "d'images présentant des vulnérabilités critiques"),
    "CE-019": ("des VM utilisent un système d'exploitation en fin de support",
               "Chaque VM utilise une version de système d'exploitation encore supportée par son éditeur, qui reçoit "
               "les correctifs de sécurité. La migration vers une version plus récente est planifiée avant la fin du "
               "support.",
               "migrer les VM concernées vers une version supportée de leur système d'exploitation, ce qui passe par "
               "une nouvelle image et un redéploiement"),
    "SQL-008": ("des instances Cloud SQL utilisent une version de moteur en fin de support",
                "Chaque instance Cloud SQL utilise une version de moteur couverte par le support standard, qui reçoit "
                "les correctifs de sécurité. La mise à niveau majeure est planifiée avant que l'instance ne passe au "
                "support étendu payant.",
                "planifier la mise à niveau majeure des instances concernées vers une version de moteur supportée, en "
                "prévoyant une interruption de service pendant l'opération"),
    "SRV-005": ("des fonctions Cloud Functions utilisent un runtime en fin de support",
                "Chaque fonction utilise un runtime encore supporté, qui reçoit les correctifs de sécurité du langage "
                "et de l'image de base. Le passage à une version plus récente est planifié avant sa dépréciation.",
                "redéployer les fonctions concernées avec un runtime supporté, après avoir adapté et testé leur code "
                "si nécessaire"),
    "SRV-009": ("des versions App Engine en service utilisent un runtime en fin de support",
                "Chaque application App Engine utilise un runtime encore supporté, qui reçoit les correctifs du "
                "langage. Le passage à une version plus récente est planifié avant sa dépréciation.",
                "faire passer les applications concernées à un runtime supporté dans leur fichier app.yaml, en "
                "adaptant leur code si nécessaire, puis les redéployer"),
    "CE-022": ("la gestion des correctifs des VM par VM Manager est absente ou incomplète",
               "Les correctifs des VM sont gérés par VM Manager ou un outil équivalent, c'est-à-dire un agent présent "
               "sur chaque VM qui en remonte l'inventaire et des déploiements de correctifs planifiés à intervalles "
               "réguliers.",
               "activer VM Manager dans le projet, activer l'agent OS Config sur chaque VM et planifier des "
               "déploiements réguliers de correctifs, sauf si un outil équivalent est déjà utilisé"),
    "GKE-009": ("des clusters GKE ne bénéficient pas de mises à jour automatiques complètes",
                "Chaque cluster GKE est inscrit dans un canal de publication, et ses pools de nœuds se mettent à jour "
                "et se réparent automatiquement. Les correctifs de sécurité de Kubernetes et du système des nœuds "
                "s'appliquent ainsi sans intervention.",
                "inscrire les clusters concernés dans un canal de publication, par exemple Regular, et activer la "
                "mise à niveau et la réparation automatiques de leurs pools de nœuds"),
    "GKE-014": ("des nœuds GKE n'utilisent pas l'image Container-Optimized OS",
                "Les nœuds GKE utilisent l'image Container-Optimized OS, durcie et maintenue par Google, avec un "
                "système de fichiers en lecture seule, une surface d'attaque minimale et des mises à jour "
                "automatiques.",
                "passer les pools de nœuds concernés à l'image Container-Optimized OS avec containerd, ce qui recrée "
                "progressivement leurs nœuds"),
    "GKE-015": ("des clusters GKE ont l'audit de posture des workloads désactivé",
                "L'audit de posture de sécurité de GKE, au niveau standard, est actif sur chaque cluster. Il signale "
                "les workloads mal configurés, par exemple privilégiés, dotés de capacités étendues ou montant des "
                "répertoires de l'hôte.",
                "réactiver l'audit de posture de sécurité au niveau standard sur les clusters concernés"),
    "GKE-017": ("des clusters GKE ont des versions à suivre au regard du calendrier de support de GKE",
                "Chaque cluster GKE suit un canal de publication, qui maintient son plan de contrôle et ses nœuds "
                "dans une version prise en charge selon le calendrier de support de GKE.",
                "inscrire les clusters dans un canal de publication et comparer régulièrement leurs versions au "
                "calendrier de support de GKE"),
    "AR-002": ("l'analyse automatique des vulnérabilités des images de conteneurs est désactivée",
               "L'analyse automatique d'Artifact Analysis est active sur les dépôts Docker d'Artifact Registry. "
               "Chaque image envoyée est analysée, ce qui permet de détecter ses vulnérabilités critiques avant "
               "qu'elle ne soit déployée.",
               "activer l'API Container Scanning dans le projet et l'analyse automatique sur chaque dépôt Docker "
               "d'Artifact Registry"),
    "AR-003": ("l'ancien Container Registry, c'est-à-dire gcr.io, est encore actif",
               "Les images de conteneurs sont stockées dans Artifact Registry, qui remplace Container Registry, "
               "désormais obsolète. Leurs droits d'accès se gèrent sur chaque dépôt et non sur les buckets Cloud "
               "Storage qui stockaient les images de Container Registry.",
               "migrer vers Artifact Registry les images et le trafic de gcr.io à l'aide de l'outil de migration "
               "automatique fourni par Google"),
    "SRV-008": ("des fonctions Cloud Functions sont de première génération",
                "Les fonctions sont déployées en Cloud Run functions, c'est-à-dire en deuxième génération. Elles "
                "bénéficient ainsi des contrôles de Cloud Run, comme les révisions, un contrôle fin du trafic entrant "
                "et Binary Authorization.",
                "migrer les fonctions concernées vers Cloud Run functions, c'est-à-dire la deuxième génération"),
    "GKE-002": ("des clusters GKE ont encore l'ABAC legacy activé",
                "Les droits dans un cluster GKE sont accordés uniquement par RBAC, c'est-à-dire par des rôles "
                "Kubernetes précis attribués à chaque utilisateur ou compte, en complément d'IAM. L'ancien mécanisme "
                "ABAC, qui accorde des droits très larges en contournant RBAC, est désactivé.",
                "désactiver l'ABAC legacy sur les clusters concernés, après avoir vérifié que les droits nécessaires "
                "sont accordés par des rôles RBAC"),
    "GKE-003": ("des clusters GKE acceptent une authentification par mot de passe statique ou par certificat client",
                "L'accès à un cluster GKE se fait avec des identités Google authentifiées par IAM, révocables à tout "
                "moment. Aucun mot de passe statique ni certificat client, équivalents à des identifiants "
                "d'administration permanents, n'est émis.",
                "recréer les clusters concernés sans certificat client ni mot de passe statique, puis y migrer les "
                "charges de travail"),
    "GKE-004": ("des clusters GKE laissent leurs pods obtenir le jeton du compte de service du nœud, faute de "
                "Workload Identity sur tous leurs pools de nœuds",
                "Workload Identity est activé sur chaque cluster et chaque pool de nœuds, si bien que chaque pod "
                "utilise sa propre identité, limitée à ses besoins. Les pods n'atteignent pas le serveur de "
                "métadonnées du nœud ni le jeton de son compte de service.",
                "activer Workload Identity, puis le mode GKE_METADATA sur les pools de nœuds, ce qui recrée les "
                "nœuds, et associer un compte de service dédié à chaque charge de travail des clusters concernés"),
    "GKE-010": ("des clusters GKE ont le Kubernetes Dashboard ou les fonctionnalités alpha activés",
                "Un cluster de production n'utilise ni le Kubernetes Dashboard, module obsolète remplacé par la "
                "console Google Cloud, ni les fonctionnalités alpha, réservées à des clusters de test sans support ni "
                "mises à jour automatiques.",
                "désactiver le module Kubernetes Dashboard sur les clusters concernés et recréer les clusters alpha "
                "sous forme de clusters standard, ce qui impose d'y migrer les charges de travail"),
    "GKE-007": ("des clusters GKE n'appliquent pas les Network Policies, si bien que chaque pod peut joindre tous les "
                "autres",
                "Chaque cluster applique des Network Policies, c'est-à-dire des règles qui limitent les "
                "communications entre pods aux seuls flux nécessaires, grâce à Dataplane V2 ou à l'option Network "
                "Policy de GKE. Un pod compromis ne peut donc pas joindre librement le reste du cluster.",
                "activer sur les clusters concernés l'application des Network Policies, qui recrée les nœuds, ou "
                "Dataplane V2, qui impose de recréer le cluster, puis déployer des règles n'autorisant entre pods que "
                "les flux nécessaires"),
    "GKE-008": ("des clusters GKE n'utilisent pas Shielded GKE Nodes ou Secure Boot sur tous leurs nœuds",
                "Chaque cluster utilise Shielded GKE Nodes, qui garantit l'identité et l'intégrité de ses nœuds, avec "
                "Secure Boot sur chaque pool de nœuds. Un attaquant ne peut ainsi ni se faire passer pour un nœud du "
                "cluster ni altérer le démarrage d'un nœud.",
                "activer Shielded GKE Nodes sur les clusters concernés et Secure Boot sur leurs pools de nœuds, ce "
                "qui entraîne le remplacement des nœuds"),
    "GKE-011": ("des clusters GKE n'activent pas Binary Authorization",
                "Binary Authorization est activé sur chaque cluster et n'autorise le déploiement que d'images signées "
                "ou issues de registres approuvés. Une image inconnue ou modifiée ne peut donc pas être lancée dans "
                "le cluster.",
                "activer Binary Authorization sur les clusters concernés, avec une politique de projet qui n'autorise "
                "que les images signées ou issues des registres approuvés"),
    "GOV-002": ("des contraintes d'organisation du socle de sécurité recommandé par Google ne sont pas appliquées",
                "Le socle de contraintes d'organisation recommandé par Google, qui bloque notamment la création de "
                "clés de compte de service et restreint les IP publiques de VM et le partage IAM hors domaine, est en "
                "vigueur. Ces garde-fous s'imposent même aux administrateurs du projet.",
                "appliquer au niveau de l'organisation ou d'un dossier les contraintes du socle qui ne le sont pas "
                "encore"),
    "GCS-003": ("la prévention de l'accès public n'est pas imposée à tous les buckets Cloud Storage par une "
                "contrainte d'organisation",
                "La contrainte d'organisation storage.publicAccessPrevention est appliquée, si bien qu'aucun bucket, "
                "présent ou futur, ne peut être rendu public, même par erreur. Seul un projet qui héberge un site web "
                "statique public peut en être exempté.",
                "vérifier qu'aucun bucket ne doit rester public, puis imposer la prévention de l'accès public par la "
                "contrainte storage.publicAccessPrevention au niveau de l'organisation ou du projet, ou à défaut "
                "l'activer sur chaque bucket concerné"),
    "GOV-005": ("les ressources ne sont rattachées à aucune organisation Google Cloud",
                "Chaque projet est placé sous l'organisation Google Cloud de l'entreprise, directement ou dans un "
                "dossier. Il hérite ainsi de ses politiques d'organisation et de ses exports agrégés de journaux, et "
                "sa propriété ne dépend pas de comptes individuels.",
                "migrer le projet sous l'organisation de l'entreprise, dans le dossier adapté, afin qu'il hérite de "
                "ses politiques et de sa journalisation"),
    "GOV-010": ("aucun périmètre VPC Service Controls appliqué ne protège les données",
                "Les projets qui hébergent des données sensibles sont inclus dans un périmètre VPC Service Controls "
                "qui restreint les services Google portant ces données et qui est appliqué, pas seulement simulé. "
                "Même avec des identifiants volés, ces données ne peuvent alors pas être copiées vers un projet hors "
                "du périmètre.",
                "ajouter le projet à un périmètre de service qui restreint les services portant des données, d'abord "
                "en mode simulation pour repérer les accès légitimes qui seraient bloqués, puis en mode appliqué"),
    "GOV-003": ("Cloud Asset Inventory n'est pas activé",
                "L'API Cloud Asset Inventory est activée, ce qui permet de consulter l'historique des ressources et "
                "des politiques IAM sur cinq semaines. Cet historique sert aux investigations après incident et à la "
                "détection des changements non prévus.",
                "activer l'API Cloud Asset Inventory dans le projet"),
    "GOV-004": ("Access Approval n'est pas activé",
                "Access Approval est activé pour tous les services pris en charge, si bien que le support Google ne "
                "peut accéder aux données qu'après une approbation explicite de l'entreprise. Les demandes "
                "d'approbation sont adressées à une équipe sécurité.",
                "activer Access Approval pour tous les services pris en charge, avec l'adresse d'une équipe sécurité "
                "pour les notifications, ce qui suppose Access Transparency et un niveau de support Google adapté"),
    "GOV-013": ("des API d'IA générative Gemini sont activées",
                "Les API d'IA générative ne sont activées que dans les projets dont l'usage est validé, et cet usage "
                "est encadré par des clés d'API restreintes ou un accès par Vertex AI, ainsi que par VPC Service "
                "Controls.",
                "désactiver les API d'IA générative inutilisées et, pour celles qui servent, encadrer leur usage par "
                "Vertex AI, des clés d'API restreintes et VPC Service Controls"),
    "GOV-006": ("des constats actifs de Security Command Center restent ouverts",
                "Les constats actifs de Security Command Center sont traités au fil de l'eau, c'est-à-dire corrigés "
                "ou, s'ils sont acceptés, masqués avec une justification documentée.",
                "traiter les constats actifs de Security Command Center en les corrigeant ou en les masquant avec une "
                "justification, et activer le niveau Premium ou Enterprise si seul le niveau Standard est disponible"),
    "GOV-008": ("l'inventaire des ressources est à revoir afin de confirmer le périmètre audité",
                "L'inventaire des ressources de chaque projet, par type et par volume, est connu de ses responsables "
                "et revu régulièrement, ce qui permet de cadrer le périmètre à protéger et à auditer.",
                "revoir avec les responsables du projet l'inventaire des ressources par type, afin de confirmer le "
                "périmètre audité"),
    "GOV-001": ("les contacts essentiels sont absents ou ne couvrent pas toutes les catégories de notification "
                "critiques",
                "Des contacts essentiels sont définis, de préférence au niveau de l'organisation, pour les catégories "
                "sécurité, technique, juridique et suspension. Les notifications importantes de Google parviennent "
                "ainsi à une équipe en place plutôt qu'aux propriétaires individuels du projet.",
                "définir, de préférence au niveau de l'organisation pour que tous les projets en héritent, des "
                "contacts essentiels d'équipe pour les catégories sécurité, technique, juridique et suspension"),
    "GOV-009": ("les contacts essentiels comptent un seul destinataire pour la sécurité ou des adresses nominatives",
                "Les contacts essentiels sont des listes de diffusion ou des groupes d'équipe, avec au moins deux "
                "destinataires par catégorie critique. Une absence ou un départ ne fait ainsi perdre aucune "
                "notification de sécurité, de suspension ou d'incident.",
                "prévoir au moins deux contacts pour la catégorie sécurité, de préférence au niveau de "
                "l'organisation, et remplacer par des groupes ou des listes de diffusion d'équipe les contacts "
                "nominatifs"),
    "LOG-001": ("les journaux d'audit Data Access ne sont pas activés pour tous les services ou exemptent certains "
                "comptes",
                "Les journaux d'audit Data Access sont activés pour tous les services, en lecture comme en écriture, "
                "sans compte exempté, de préférence au niveau de l'organisation. Chaque lecture d'un secret, "
                "téléchargement d'objet ou requête BigQuery laisse ainsi une trace.",
                "activer pour tous les services, au niveau de l'organisation ou à défaut du projet, les journaux "
                "d'audit Data Access en lecture et en écriture ainsi que les lectures d'administration, et retirer "
                "les comptes exemptés"),
    "LOG-007": ("le récepteur _Default est absent, désactivé ou exclut des journaux d'audit",
                "Le récepteur _Default, qui achemine les journaux du projet vers le bucket de journaux _Default, est "
                "actif et n'exclut aucun journal d'audit. S'il doit être modifié, un export équivalent conserve la "
                "même visibilité sur l'activité du projet.",
                "maintenir actif le récepteur _Default, ou ne le désactiver qu'au profit d'un export équivalent, et "
                "en retirer les exclusions qui visent des journaux d'audit"),
    "LOG-002": ("aucun récepteur n'exporte l'ensemble des journaux",
                "Un récepteur sans filtre, de préférence agrégé au niveau de l'organisation, exporte l'ensemble des "
                "journaux vers un stockage maîtrisé, c'est-à-dire un bucket, BigQuery ou un SIEM. Les journaux sont "
                "ainsi conservés longtemps, indépendamment du projet.",
                "créer un récepteur sans filtre qui exporte l'ensemble des journaux vers un bucket, BigQuery ou le "
                "SIEM, de préférence un récepteur agrégé au niveau de l'organisation qui couvre tous les projets"),
    "LOG-003": ("des destinations d'export des journaux n'ont pas de rétention verrouillée",
                "Les buckets qui reçoivent les journaux exportés ont une durée de rétention verrouillée, par Bucket "
                "Lock pour Cloud Storage ou par le verrouillage du bucket de journaux. Même un administrateur ne peut "
                "alors pas effacer ces traces avant leur échéance.",
                "définir puis verrouiller, de façon définitive, une durée de rétention adaptée sur les destinations "
                "concernées"),
    "LOG-008": ("la durée de conservation des journaux est trop courte et aucun export complet ne la compense",
                "Les journaux sont conservés au moins 90 jours, en allongeant la rétention du bucket _Default, fixée "
                "à 30 jours par défaut, ou par un export complet. Une compromission découverte tardivement peut ainsi "
                "encore faire l'objet d'une investigation.",
                "fixer la rétention du bucket de journaux _Default à 90 jours au minimum, par exemple 365 jours, ou "
                "mettre en place un export complet des journaux"),
    "LOG-004": ("des événements d'administration sensibles ne déclenchent aucune alerte",
                "Les changements sensibles, par exemple des propriétaires du projet, de la configuration d'audit, du "
                "pare-feu, des routes ou de Cloud SQL, alimentent chacun une métrique de journal reliée à une "
                "politique d'alerte Cloud Monitoring. Une compromission ou une erreur est ainsi vite détectée.",
                "créer une métrique de journal fondée sur le filtre du CIS Benchmark et une politique d'alerte Cloud "
                "Monitoring reliée à un canal de notification pour chaque événement sensible non couvert"),
    "LOG-009": ("des politiques d'alerte ne sont rattachées à aucun canal de notification",
                "Chaque politique d'alerte Cloud Monitoring est reliée à au moins un canal de notification, par "
                "exemple l'adresse d'une équipe ou un outil d'astreinte, afin qu'une alerte déclenchée prévienne "
                "effectivement quelqu'un.",
                "rattacher à un canal de notification suivi par une équipe chaque politique d'alerte concernée"),
    "NET-007": ("des sous-réseaux n'ont pas les VPC Flow Logs activés",
                "Les VPC Flow Logs sont activés sur chaque sous-réseau, idéalement avec un intervalle de 5 secondes, "
                "un échantillonnage complet et toutes les métadonnées. Ils fournissent la seule trace réseau "
                "permettant de détecter un mouvement latéral ou une exfiltration.",
                "activer, avec un intervalle d'agrégation de 5 secondes, un échantillonnage complet et toutes les "
                "métadonnées, les VPC Flow Logs des sous-réseaux concernés"),
    "LOG-005": ("des réseaux VPC ne journalisent pas leurs requêtes DNS",
                "Une politique de serveur Cloud DNS active la journalisation des requêtes sur chaque réseau VPC. Ces "
                "journaux révèlent les échanges avec un serveur de commande et de contrôle, l'exfiltration par DNS et "
                "la résolution de domaines malveillants.",
                "activer la journalisation DNS au moyen d'une politique de serveur Cloud DNS sur les réseaux concernés"),
    "NET-021": ("des règles de pare-feu ouvertes à Internet ne journalisent pas les connexions qu'elles autorisent",
                "Firewall Rules Logging est activé sur chaque règle de pare-feu qui autorise des connexions depuis "
                "Internet. Chaque connexion entrante ainsi autorisée laisse une trace exploitable lors d'une "
                "investigation.",
                "activer Firewall Rules Logging sur les règles concernées"),
    "NET-022": ("des passerelles Cloud NAT ne journalisent pas les connexions sortantes",
                "Chaque passerelle Cloud NAT journalise ses traductions d'adresses et ses erreurs. Ces journaux sont "
                "la seule trace des connexions sortantes des VM sans IP publique, utile pour repérer un serveur de "
                "commande et de contrôle ou une exfiltration.",
                "activer la journalisation des traductions et des erreurs sur les passerelles Cloud NAT concernées"),
    "LOG-006": ("des équilibreurs de charge HTTP ou HTTPS externes ne journalisent pas les requêtes qu'ils reçoivent",
                "La journalisation est activée sur chaque service de backend des équilibreurs de charge HTTP ou HTTPS "
                "externes, idéalement pour toutes les requêtes. Ces journaux sont la première source d'investigation "
                "d'une attaque applicative.",
                "activer la journalisation de toutes les requêtes sur les services de backend concernés"),
    "GCS-005": ("des buckets Cloud Storage ne produisent pas de journaux d'utilisation",
                "Les accès aux buckets sont journalisés par les journaux d'audit Data Access de Cloud Storage ou par "
                "les journaux d'utilisation, ces derniers traçant aussi les accès anonymes aux buckets publics.",
                "activer les journaux d'utilisation, écrits dans un bucket dédié aux journaux, ou à défaut les "
                "journaux d'audit Data Access de Cloud Storage, pour les buckets concernés"),
    "SQL-006": ("des instances Cloud SQL pour PostgreSQL ont des paramètres de journalisation non conformes au CIS "
                "Benchmark",
                "Les instances PostgreSQL appliquent les paramètres de journalisation recommandés par le CIS "
                "Benchmark, c'est-à-dire la trace des connexions, des déconnexions, des modifications de structure et "
                "des erreurs, ainsi que l'extension pgAudit. Ces traces sont indispensables à toute investigation.",
                "appliquer aux instances concernées les paramètres de journalisation du CIS Benchmark, dont "
                "log_connections, log_disconnections, log_statement et cloudsql.enable_pgaudit, en conservant les "
                "paramètres déjà définis"),
    "GKE-013": ("des clusters GKE n'envoient pas leurs journaux à Cloud Logging ou leurs métriques à Cloud Monitoring",
                "Chaque cluster envoie à Cloud Logging ses journaux système, ceux des charges de travail et ceux du "
                "serveur d'API, et à Cloud Monitoring ses métriques système. Les journaux des composants du cluster "
                "et des applications sont ainsi conservés pour les investigations.",
                "activer sur les clusters concernés la journalisation des composants système, des charges de travail "
                "et du serveur d'API, ainsi que la supervision système"),
    "CE-010": ("des disques sont chiffrés par des clés gérées par Google",
               "Tous les disques sont chiffrés par défaut par Google. Ceux qui portent des données sensibles le sont "
               "avec une clé gérée par le client, CMEK ou CSEK, ce qui permet à l'entreprise de la révoquer, d'en "
               "maîtriser la rotation et d'en journaliser l'usage.",
               "recréer avec une clé gérée par le client, CMEK ou CSEK, par exemple à partir d'un instantané, les "
               "disques qui portent des données sensibles"),
    "GCS-007": ("des buckets Cloud Storage n'ont pas de clé de chiffrement gérée par le client",
                "Google chiffre par défaut le contenu de chaque bucket. Les buckets qui portent des données dont "
                "l'entreprise veut maîtriser les clés ont une clé CMEK par défaut, que l'entreprise peut révoquer et "
                "dont l'usage est journalisé.",
                "définir une clé CMEK par défaut, valable pour les nouveaux objets, sur les buckets dont les données "
                "le justifient"),
    "BQ-002": ("des datasets BigQuery n'ont pas de clé CMEK par défaut",
               "Google chiffre par défaut toutes les données BigQuery. Les datasets dont l'entreprise veut maîtriser "
               "les clés ont une clé CMEK par défaut, appliquée automatiquement aux nouvelles tables.",
               "définir une clé CMEK par défaut, valable pour les nouvelles tables, sur les datasets dont les données "
               "le justifient"),
    "BQ-003": ("des tables BigQuery ne sont pas chiffrées par une clé CMEK",
               "Google chiffre par défaut toutes les tables BigQuery. Les tables dont l'entreprise veut maîtriser les "
               "clés sont chiffrées par une clé CMEK, que l'entreprise peut révoquer.",
               "rechiffrer avec une clé CMEK, en copiant chaque table sur elle-même avec cette clé, les tables dont "
               "les données le justifient"),
    "SQL-009": ("des instances Cloud SQL ne sont pas chiffrées par une clé CMEK",
                "Google chiffre par défaut les données et les sauvegardes de chaque instance Cloud SQL. Les instances "
                "dont l'entreprise veut maîtriser les clés sont créées avec une clé CMEK, ce réglage ne pouvant être "
                "défini qu'à la création.",
                "recréer ou cloner avec une clé CMEK, qui ne peut pas être ajoutée à une instance existante, les "
                "instances dont les données le justifient"),
    "DP-002": ("des clusters Dataproc ne sont pas chiffrés par une clé CMEK",
               "Google chiffre par défaut les disques des clusters Dataproc. Les clusters qui traitent des données "
               "dont l'entreprise veut maîtriser les clés sont créés avec une clé CMEK pour leurs disques, ce réglage "
               "ne pouvant être défini qu'à la création.",
               "recréer, avec une clé CMEK pour leurs disques, les clusters dont les données le justifient"),
    "GKE-012": ("des clusters GKE stockent les Secrets Kubernetes sans chiffrement applicatif par une clé gérée par "
                "le client",
                "Chaque cluster chiffre les Secrets Kubernetes au niveau applicatif avec une clé Cloud KMS gérée par "
                "l'entreprise, en plus du chiffrement par défaut de Google. Un accès aux sauvegardes de la base etcd "
                "ne révèle alors pas ces secrets.",
                "activer sur les clusters concernés le chiffrement des Secrets au niveau applicatif avec une clé "
                "Cloud KMS dédiée, en accordant à l'agent de service GKE le droit de l'utiliser"),
    "KMS-002": ("des clés Cloud KMS symétriques ont une rotation automatique absente ou trop espacée",
                "Chaque clé symétrique Cloud KMS active change automatiquement de version au moins tous les 90 jours, "
                "ce qui limite le volume de données protégé par une même version de clé.",
                "définir une rotation automatique tous les 90 jours au plus sur les clés concernées"),
    "SM-003": ("des secrets Secret Manager n'ont pas de rotation planifiée",
               "Chaque secret de Secret Manager a une rotation planifiée, à l'échéance de laquelle une notification "
               "Pub/Sub déclenche le processus chargé de le renouveler. Un secret volé ne reste ainsi valable que peu "
               "de temps.",
               "planifier, par exemple tous les 90 jours, la rotation des secrets concernés, avec un sujet Pub/Sub "
               "qui notifie le processus chargé de les renouveler"),
    "NET-008": ("des load balancers acceptent des versions obsolètes de TLS ou des suites de chiffrement faibles",
                "Chaque load balancer HTTPS ou SSL applique une politique SSL, par exemple le profil MODERN, qui "
                "exige au minimum TLS 1.2 et n'accepte que des suites de chiffrement robustes.",
                "créer une politique SSL qui exige au minimum TLS 1.2 avec le profil MODERN et l'associer aux proxys "
                "cibles HTTPS et SSL des load balancers concernés"),
    "SQL-003": ("des instances Cloud SQL acceptent des connexions non chiffrées",
                "Une instance Cloud SQL n'accepte que des connexions chiffrées par TLS, directement ou au travers des "
                "connecteurs Cloud SQL, si bien que les identifiants et les données ne circulent jamais en clair "
                "entre les applications et la base.",
                "imposer le chiffrement des connexions sur les instances concernées avec le mode SSL ENCRYPTED_ONLY, "
                "ou TRUSTED_CLIENT_CERTIFICATE_REQUIRED pour exiger en plus un certificat client"),
    "SRV-007": ("des handlers App Engine acceptent des requêtes HTTP en clair",
                "Chaque gestionnaire d'URL, ou handler, d'une application App Engine impose HTTPS, avec le paramètre "
                "secure fixé à always dans app.yaml, si bien qu'aucune page n'est servie en HTTP en clair.",
                "fixer le paramètre secure à always sur tous les handlers des versions concernées dans app.yaml, puis "
                "redéployer les services correspondants"),
    "NET-020": ("des règles de pare-feu internes ouvrent tous les ports à de larges plages d'adresses privées",
                "Le trafic interne est segmenté, c'est-à-dire que chaque règle de pare-feu n'ouvre que les ports "
                "nécessaires, entre des groupes de VM identifiés par tag réseau ou par compte de service. Aucune "
                "règle n'ouvre tous les ports à une large plage interne.",
                "remplacer les règles concernées par des règles par rôle, qui ciblent des tags réseau ou des comptes "
                "de service et n'ouvrent que les ports nécessaires"),
    "NET-001": ("le réseau VPC « default » est présent",
                "Un projet ne contient que des réseaux VPC conçus pour ses besoins. Le réseau « default », créé "
                "automatiquement avec des sous-réseaux dans toutes les régions et des règles qui ouvrent SSH, RDP et "
                "ICMP à Internet, n'existe pas.",
                "migrer les ressources du réseau « default » vers un réseau dédié, supprimer ce réseau, puis "
                "appliquer la contrainte compute.skipDefaultNetworkCreation pour qu'il ne soit plus créé dans les "
                "nouveaux projets"),
    "NET-002": ("des réseaux legacy, sans sous-réseaux, sont présents",
                "Les réseaux VPC sont découpés en sous-réseaux régionaux, ce qui permet de segmenter les charges et "
                "d'activer les journaux de flux VPC et Private Google Access. L'ancien modèle de réseau legacy, une "
                "plage unique sans sous-réseaux, n'est plus utilisé.",
                "recréer les réseaux concernés en mode personnalisé, avec des sous-réseaux, et y migrer les ressources"),
    "NET-014": ("des réseaux VPC sont en mode automatique et créent un sous-réseau dans chaque région",
                "Les réseaux VPC sont en mode personnalisé, c'est-à-dire que seuls les sous-réseaux nécessaires sont "
                "créés, dans les régions utilisées et avec des plages d'adresses choisies. Aucun sous-réseau n'existe "
                "là où rien n'est déployé.",
                "passer les réseaux concernés en mode personnalisé, puis supprimer les sous-réseaux inutiles"),
    "NET-019": ("Private Google Access est désactivé sur des sous-réseaux",
                "Private Google Access est activé sur les sous-réseaux, ce qui permet aux VM dépourvues d'adresse IP "
                "publique d'atteindre les API Google. Aucune adresse IP publique n'est donc ajoutée pour ce seul "
                "besoin.",
                "activer Private Google Access sur les sous-réseaux concernés"),
    "SRV-010": ("des Cloud Functions ne passent par aucun connecteur VPC et sortent directement sur Internet",
                "Chaque fonction est rattachée à un réseau VPC par un connecteur d'accès au VPC sans serveur, et tout "
                "son trafic sortant passe par ce réseau, où il est filtré par les règles de pare-feu et peut joindre "
                "les ressources privées.",
                "rattacher les fonctions concernées à un connecteur d'accès au VPC sans serveur et y faire passer "
                "tout leur trafic sortant, ce qui impose de les redéployer"),
    "NET-009": ("DNSSEC est désactivé sur des zones DNS publiques",
                "DNSSEC est activé sur chaque zone Cloud DNS publique, si bien que les réponses DNS sont signées et "
                "que les résolveurs peuvent détecter une falsification, comme l'empoisonnement de cache ou le "
                "détournement du domaine.",
                "activer DNSSEC sur les zones publiques concernées, puis publier l'enregistrement DS correspondant "
                "auprès du registraire du domaine"),
    "NET-010": ("des zones DNS sont signées avec l'algorithme RSASHA1, déprécié",
                "Les clés DNSSEC, de signature de clés comme de signature de zone, utilisent un algorithme robuste "
                "tel que RSASHA256 ou ECDSAP256SHA256. RSASHA1, déprécié et exposé aux collisions SHA-1, n'est plus "
                "utilisé.",
                "retirer l'enregistrement DS auprès du registraire, désactiver DNSSEC sur les zones concernées, "
                "remplacer RSASHA1 par RSASHA256 ou ECDSAP256SHA256 dans leurs spécifications de clés, puis réactiver "
                "DNSSEC et publier le nouvel enregistrement DS"),
    "SQL-004": ("des instances Cloud SQL n'ont pas de sauvegardes automatiques",
                "Chaque instance Cloud SQL principale est sauvegardée automatiquement chaque jour, avec la "
                "récupération à un moment précis activée, si bien qu'une suppression ou un chiffrement malveillant "
                "des données peut être annulé par une restauration.",
                "activer les sauvegardes automatiques quotidiennes et la récupération à un moment précis sur les "
                "instances concernées"),
    "SQL-010": ("des instances Cloud SQL ne sont pas protégées contre la suppression",
                "La protection contre la suppression est activée sur chaque instance Cloud SQL, si bien qu'une "
                "instance et ses sauvegardes automatiques ne peuvent être supprimées qu'après la désactivation "
                "explicite de cette protection.",
                "activer la protection contre la suppression sur les instances concernées"),
    "SQL-011": ("des instances Cloud SQL sont zonales, sans haute disponibilité",
                "Une instance Cloud SQL qui porte une application critique est configurée en haute disponibilité, "
                "c'est-à-dire régionale, avec une instance de secours dans une autre zone qui prend le relais "
                "automatiquement en cas de panne de zone.",
                "passer en haute disponibilité régionale les instances concernées qui portent des applications "
                "critiques, ce qui entraîne un redémarrage et un surcoût"),
    "GCS-004": ("le versioning des objets n'est pas activé sur des buckets Cloud Storage",
                "Le versioning des objets est activé sur les buckets de données, si bien que les versions écrasées ou "
                "supprimées, par erreur ou par un rançongiciel, restent récupérables. Une règle de cycle de vie "
                "limite la durée de conservation des versions anciennes.",
                "activer le versioning des objets sur les buckets de données concernés, avec une règle de cycle de "
                "vie qui supprime les versions non courantes au-delà d'une durée définie"),
    "GCS-008": ("des buckets Cloud Storage ont une suppression réversible désactivée ou d'une durée trop courte",
                "La suppression réversible (soft delete) est active sur chaque bucket avec une durée de conservation "
                "d'au moins sept jours, valeur par défaut de Cloud Storage, si bien qu'un objet supprimé par erreur "
                "ou par un rançongiciel peut être restauré pendant cette période.",
                "activer la suppression réversible sur les buckets concernés, ou en allonger la durée, avec une "
                "conservation d'au moins sept jours"),
    "GCS-006": ("des buckets Cloud Storage n'ont pas de règles de cycle de vie",
                "Des règles de cycle de vie encadrent la conservation des objets, c'est-à-dire qu'elles suppriment ou "
                "déplacent automatiquement les données au-delà de leur durée utile, ce qui limite les données "
                "conservées inutilement et les coûts.",
                "définir sur les buckets concernés des règles de cycle de vie adaptées à la durée de conservation de "
                "leurs données"),
    "CE-013": ("des VM ou leurs disques ne sont pas protégés contre la suppression",
               "Une VM qui porte des données ou un service durable est protégée contre la suppression, et ses disques "
               "ne sont pas supprimés automatiquement avec elle. Une erreur ou un attaquant ne peut donc pas effacer "
               "la VM et ses données en une seule commande.",
               "activer la protection contre la suppression sur les VM concernées et désactiver la suppression "
               "automatique de leurs disques, sauf pour les VM éphémères d'un groupe d'instances géré"),
    "CE-016": ("des VM ne redémarrent pas automatiquement, s'arrêtent lors des maintenances ou sont préemptibles",
               "Les VM ont une politique de redémarrage et de maintenance adaptée à leur rôle. Une VM qui porte un "
               "service durable redémarre automatiquement après une panne, est migrée à chaud lors des maintenances "
               "de l'hôte et n'est ni Spot ni préemptible.",
               "activer le redémarrage automatique et la migration à chaud lors des maintenances sur les VM "
               "concernées qui portent un service durable, sauf là où l'arrêt est imposé comme pour les VM à GPU, et "
               "réserver les VM Spot ou préemptibles aux traitements interruptibles"),
    "CE-017": ("des groupes d'instances gérés n'ont pas d'autoréparation, sont limités à une zone ou ne sont "
               "rattachés à aucun load balancer",
               "Un groupe d'instances géré recrée automatiquement les VM défaillantes grâce à une vérification d'état "
               "pour l'autoréparation, répartit ses VM sur plusieurs zones et sert de backend à un load balancer, si "
               "bien qu'une panne de VM ou de zone n'interrompt pas le service.",
               "associer aux groupes concernés une vérification d'état pour l'autoréparation, les recréer en groupes "
               "régionaux répartis sur plusieurs zones et les rattacher à un load balancer"),
    "SQL-013": ("des instances Cloud SQL n'ont ni politique de mot de passe ni authentification IAM",
                "Les utilisateurs des bases Cloud SQL s'authentifient avec leur identité IAM ou, à défaut, une "
                "politique de mot de passe impose aux comptes de base des mots de passe longs et complexes.",
                "activer l'authentification IAM des bases sur les instances concernées ou, à défaut, une politique de "
                "mot de passe qui impose au moins quatorze caractères et de la complexité"),
    "SQL-005": ("des instances Cloud SQL pour MySQL n'appliquent pas les paramètres de sécurité recommandés",
                "Les paramètres de sécurité MySQL recommandés par le CIS Benchmark sont appliqués, c'est-à-dire "
                "skip_show_database activé, pour limiter l'énumération des bases, et local_infile désactivé, pour "
                "empêcher la lecture de fichiers du client par LOAD DATA LOCAL.",
                "activer skip_show_database et désactiver local_infile sur les instances concernées, en reprenant "
                "leurs autres paramètres de base de données, car la mise à jour remplace la liste entière"),
    "SQL-007": ("des instances Cloud SQL pour SQL Server n'appliquent pas les paramètres de sécurité recommandés",
                "Les paramètres de sécurité SQL Server recommandés par le CIS Benchmark sont appliqués. Les options "
                "external scripts enabled, cross db ownership chaining, remote access et contained database "
                "authentication sont désactivées, et l'indicateur de trace 3625 masque le détail des erreurs.",
                "désactiver les options external scripts enabled, cross db ownership chaining, remote access et "
                "contained database authentication, et activer l'indicateur de trace 3625 sur les instances "
                "concernées, en reprenant leurs autres paramètres, car la mise à jour remplace la liste entière"),
    "CB-002": ("des déclencheurs Cloud Build exécutent leurs builds avec un compte de service privilégié",
               "Chaque déclencheur Cloud Build utilise un compte de service dédié, limité aux droits dont son build a "
               "besoin. Quiconque peut pousser du code sur la branche qui le déclenche n'obtient ainsi aucun "
               "privilège supplémentaire.",
               "attribuer à chaque déclencheur concerné un compte de service dédié, limité aux droits dont son build "
               "a besoin, à la place du compte privilégié actuel"),
    "PE-004": ("le compte de service Cloud Build hérité dispose de droits élevés",
               "Les builds s'exécutent avec un compte de service dédié, limité aux droits dont chaque build a besoin. "
               "Le compte Cloud Build hérité, dont les droits reviennent à quiconque peut lancer un build, ne détient "
               "aucun rôle élevé.",
               "faire exécuter les builds par un compte de service dédié à privilèges minimaux, puis retirer les "
               "rôles élevés du compte Cloud Build hérité"),
    "CB-003": ("des builds de pull request s'exécutent sans approbation ni contrôle par commentaire",
               "Un build de pull request n'exécute le code d'un contributeur externe qu'après l'accord d'une personne "
               "habilitée, par une approbation dans Cloud Build ou un commentaire sur la pull request. Le code d'un "
               "fork inconnu ne s'exécute jamais d'emblée avec le compte du build.",
               "exiger, sur les déclencheurs de pull request concernés, un commentaire d'autorisation pour les "
               "contributeurs externes ou une approbation avant chaque build"),
    "GOV-011": ("des ressources de test ou temporaires sont présentes",
                "Un projet de production ne contient que des ressources de production. Les essais, preuves de concept "
                "et ressources temporaires sont placés dans des projets hors production, et un label d'environnement "
                "cohérent avec le projet est imposé.",
                "supprimer les ressources concernées ou les déplacer dans un projet hors production, ce qui impose le "
                "plus souvent de les recréer, puis imposer un label d'environnement cohérent avec le projet"),
    "IAM-010": ("des principaux supprimés figurent encore dans les politiques IAM",
                "Une revue régulière des accès retire des politiques IAM les liaisons des comptes et groupes "
                "supprimés, si bien que ces politiques ne contiennent que des principaux existants.",
                "retirer des politiques IAM les liaisons des principaux supprimés et instaurer une revue périodique "
                "des accès"),
    "IAM-019": ("des comptes de service désactivés conservent des rôles ou des clés",
                "Un compte de service désactivé ne conserve ni rôle ni clé, car quiconque détient la permission "
                "iam.serviceAccounts.enable peut le réactiver. Il est supprimé dès qu'il n'est plus nécessaire.",
                "retirer les rôles et supprimer les clés des comptes de service désactivés concernés, ou supprimer "
                "ces comptes s'ils ne sont plus nécessaires"),
    "IAM-017": ("des comptes de service restent actifs alors qu'ils ne sont plus utilisés",
                "Un compte de service qui ne s'est pas authentifié depuis plus de 90 jours est désactivé, puis "
                "supprimé après une période d'observation, si bien qu'aucune identité dormante ne reste exploitable "
                "par une clé ou par emprunt d'identité.",
                "désactiver les comptes de service concernés, puis les supprimer à l'issue d'une période "
                "d'observation si aucun usage légitime n'apparaît"),
    "NET-016": ("des règles de pare-feu sont désactivées ou ne s'appliquent à aucune instance existante",
                "Chaque règle de pare-feu est active et s'applique à des ressources existantes. Une règle désactivée "
                "ou qui vise des tags ou des comptes de service sans instance est supprimée, car elle prendrait effet "
                "dès sa réactivation ou dès qu'une VM recevrait le tag.",
                "supprimer les règles concernées après avoir vérifié qu'elles ne répondent à aucun besoin"),
    "NET-015": ("des adresses IP réservées ne sont attachées à aucune ressource",
                "Une adresse IP réservée est soit attachée à une ressource en service, soit libérée. Aucune adresse "
                "orpheline, susceptible d'être réattribuée à une ressource non durcie ou de rester visée par un "
                "enregistrement DNS oublié, ne subsiste.",
                "libérer les adresses IP réservées concernées après avoir vérifié qu'aucun enregistrement DNS ni "
                "aucune règle ne les référence encore"),
    "NET-017": ("des réseaux ou des sous-réseaux ne portent aucune ressource",
                "Chaque réseau et sous-réseau VPC porte des ressources en service. Les réseaux et sous-réseaux vides, "
                "qui élargissent la surface d'attaque par leurs règles, routes et appairages sans aucun usage, sont "
                "supprimés.",
                "supprimer les sous-réseaux et réseaux concernés après avoir confirmé qu'aucun connecteur serverless, "
                "point de terminaison Private Service Connect, Memorystore, Filestore ni appairage ne les utilise"),
    "NET-018": ("des routeurs Cloud Router, passerelles VPN ou tunnels VPN sont inutilisés ou en échec",
                "Chaque Cloud Router, passerelle VPN et tunnel VPN sert une connexion active. Les composants "
                "abandonnés, qui conservent parfois des secrets partagés IKE oubliés, sont supprimés et les tunnels "
                "en échec sont réparés.",
                "supprimer les routeurs, passerelles et tunnels inutilisés, puis réparer ou supprimer les tunnels en "
                "échec"),
    "CE-024": ("des VM sont arrêtées ou suspendues de longue date",
               "Une VM arrêtée depuis plus de 90 jours est supprimée, après un instantané si ses données doivent être "
               "conservées, ou remise en conformité avant tout redémarrage, car elle ne reçoit plus de correctifs et "
               "ses disques et son compte de service restent exploitables.",
               "supprimer les VM concernées, après un instantané de leurs disques si nécessaire, ou les mettre à jour "
               "et les remettre en conformité avant de les redémarrer"),
    "CE-023": ("des disques persistants ne sont attachés à aucune VM",
               "Chaque disque persistant est attaché à une VM. Un disque détaché, qui conserve souvent les données "
               "d'une ancienne VM sans propriétaire ni surveillance, est supprimé après un instantané si ses données "
               "doivent être conservées.",
               "supprimer les disques concernés, après un instantané si leurs données doivent être conservées"),
    "CE-025": ("des instantanés de disque anciens sont conservés",
               "Les instantanés de disque sont créés par des planifications d'instantanés qui fixent leur durée de "
               "conservation et les suppriment automatiquement. Aucun instantané manuel ancien ne conserve des "
               "données ou des secrets historiques hors de tout cycle de vie.",
               "confier la sauvegarde des disques à des planifications d'instantanés dotées d'une durée de "
               "conservation, puis supprimer les instantanés obsolètes qui ne sont plus nécessaires"),
    "GOV-012": ("des ressources ne portent aucun label",
                "Les ressources portent des labels qui indiquent au moins leur environnement, leur propriétaire et "
                "leur application, ce qui facilite l'inventaire, la revue des accès et la réponse aux incidents.",
                "définir une politique de labels obligatoires, au moins environnement, propriétaire et application, "
                "et l'appliquer par l'infrastructure en tant que code"),
}
