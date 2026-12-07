"""Score CVSS (3.1 et 4.0) de chaque non-conformité : vecteur de base par contrôle + ajustements selon les preuves.

Doctrine (rappelée dans l'annexe D du rapport) :
  * seuls les constats « non conforme » reçoivent un score ; seules les métriques de base sont utilisées
    (ni temporelles / menace, ni environnementales) ;
  * le vecteur décrit le scénario d'attaque type du contrôle, à partir de la position de l'attaquant :
      - Internet anonyme (AV:N/PR:N), avec AC:H quand l'attaque suppose une faiblesse hors de son contrôle
        (identifiant faible ou fuité, service vulnérable) ;
      - identité disposant d'un droit ordinaire sur le projet (PR:L) ;
      - compromission préalable d'une identité, d'une clé ou d'une charge de travail : l'attaquant agit avec ce
        qu'il a compromis (PR:L ; AV:L pour du code exécuté sur une VM, un pod ou une fonction, dont le jeton ne
        se lit que de l'intérieur), la compromission restant une condition préalable (AC:H en 3.1, AT:P en 4.0) ;
      - identité qui détient déjà des privilèges élevés (administration des VM, de l'IAM) : PR:H ;
  * une exposition sans faiblesse démontrée garde un impact limité (C:L/I:L/A:L) : port d'administration à
    authentification forte, API authentifiée, CVE dont l'exploitabilité n'est pas vérifiée ; l'impact complet est
    réservé aux services à mot de passe ou sans authentification et aux preuves qui le justifient ;
  * l'impact est celui du pire cas réaliste pour le projet audité ; la portée est « modifiée » quand l'attaque
    atteint d'autres systèmes (secret donnant accès à une base, VM compromise donnant un jeton sur le projet) ;
  * les défauts de détection, de gouvernance, de résilience et les mesures de conformité ou de défense en
    profondeur sans scénario d'exploitation directe ne sont pas scorés (motif indiqué) ;
  * un ajustement modifie une ou plusieurs métriques quand la preuve collectée change l'impact (rôle public en
    écriture, CVE critique, VM sans IP publique...) ; chaque ajustement appliqué est indiqué avec sa raison. Un
    ajustement qui abaisse le score n'est appliqué que si toutes les ressources concernées le justifient (every).

Correspondance 3.1 -> 4.0 (avant surcharges propres au contrôle) : AV et PR identiques ; AC:L -> AC:L/AT:N,
AC:H -> AC:L/AT:P (nos AC:H décrivent des conditions préalables, pas le contournement d'une protection) ;
UI:R -> UI:P ; VC/VI/VA = C/I/A ; SC/SI/SA = C/I/A si la portée est modifiée, N sinon.

Les expressions des règles sont compatibles RE2 (portage Go) : ASCII, sans référence arrière ni assertion.
"""
from __future__ import annotations

import re

from . import cvss as C

# --------------------------------------------------------------------------- motifs de non-score
NA_DETECT = ("Défaut de détection, de journalisation ou de supervision : il ne permet pas d'attaque à lui seul, il "
             "réduit la capacité à détecter et à investiguer.")
NA_GOV = "Défaut de gouvernance ou d'hygiène : pas de scénario d'exploitation directe."
NA_RES = ("Défaut de résilience (sauvegarde, haute disponibilité, protection contre la suppression) : il aggrave "
          "l'impact d'un incident sans en permettre un.")
NA_CONF = ("Mesure de conformité ou de défense en profondeur (chiffrement par clé client, rotation, durcissement de "
           "base) sans scénario d'exploitation directe.")
NA_OBS = "Observation de synthèse ou d'inventaire : pas de vulnérabilité unitaire à scorer."


def na(reason):
    return {"na": reason}


def sp(v31, scenario, v40="", adj=()):
    return {"v31": v31, "v40": v40, "scenario": scenario, "adj": list(adj)}


def rule(col=None, rx=None, set31="", why="", set40="", where=None, obs=None, every=False):
    return {"col": col, "re": rx, "set31": set31, "set40": set40, "why": why, "where": where, "obs": obs,
            "every": every}


# --------------------------------------------------------------------------- vecteurs types
PUB_READ = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"          # lecture anonyme depuis Internet
EXPO = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"              # service à mot de passe ou sans authentification exposé
EXPO_LOW = "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"          # exposition sans faiblesse démontrée
VULN = EXPO_LOW                                            # vulnérabilités publiées, exploitabilité non vérifiée
PRIVESC = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"           # élévation de privilèges par une identité du projet
IDENT = "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"             # identité ou clé compromise disposant de droits étendus
CRED_LOW = "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N"          # identifiant compromis dormant / peu privilégié
WORKLOAD = "AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H"          # code exécuté sur une charge de travail -> jeton sur le projet
WORKLOAD_LOW = "AV:L/AC:H/PR:L/UI:N/S:C/C:L/I:L/A:N"
SECRET = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N"            # secret lisible avec un droit de lecture
HIGH_PRIV = "AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H"         # abus de privilèges déjà élevés (VM, IAM)

ADMIN_ROLE = r"(?i)(roles/(owner|editor)|admin)"
WRITE_ROLE = r"(?i)(admin|owner|editor|writer|creator|publisher|objectUser|setIamPolicy)"
PRIV_SA = r"\S"

SPECS = {
    # ===================================================================== gouvernance
    "GOV-001": na(NA_GOV),
    "GOV-002": na("Garde-fous d'organisation absents : chaque exposition qu'ils auraient bloquée est scorée par le "
                  "contrôle correspondant (clés de SA, IP publiques, partage public...)."),
    "GOV-003": na(NA_DETECT),
    "GOV-004": na(NA_GOV),
    "GOV-005": na(NA_GOV),
    "GOV-006": na("Findings Security Command Center : chacun porte sa propre sévérité dans SCC."),
    "GOV-007": sp("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                  "Une ressource partagée avec allUsers / allAuthenticatedUsers est accessible depuis Internet sans "
                  "aucun droit sur le projet ; l'impact dépend du rôle accordé (métadonnées, contenu, écriture).",
                  adj=[rule("rôle", r"(?i)(viewer|reader|accessor|imageUser|getter|invoker|subscriber|dataViewer)",
                            "C:H", "le rôle public donne accès au contenu de la ressource"),
                       rule("rôle", WRITE_ROLE, "C:H/I:H", "le rôle public permet aussi la modification")]),
    "GOV-008": na(NA_OBS),
    "GOV-009": na(NA_GOV),
    "GOV-010": na("Défense en profondeur contre l'exfiltration (VPC Service Controls) : elle limite l'impact d'un vol "
                  "d'identifiants sans constituer en soi un vecteur d'attaque."),
    "GOV-011": na(NA_GOV),
    "GOV-012": na(NA_GOV),
    "GOV-013": na(NA_GOV),
    # ===================================================================== IAM
    "IAM-001": sp(PUB_READ,
                  "Une liaison allUsers / allAuthenticatedUsers au niveau du projet donne le rôle à n'importe qui sur "
                  "Internet (tout compte Google suffit) : lecture de la configuration et des données couvertes par "
                  "le rôle, sans aucun privilège préalable.",
                  adj=[rule("rôle", ADMIN_ROLE, "C:H/I:H/A:H",
                            "rôle d'administration ou primitif : contrôle complet du projet")]),
    "IAM-002": sp("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
                  "Un compte personnel ou d'un domaine tiers échappe aux politiques de l'organisation (MFA, "
                  "départ, journalisation) : sa compromission, hors du contrôle du client, donne ses droits sur le "
                  "projet (condition préalable : prise de contrôle de ce compte, avec lequel l'attaquant agit).",
                  adj=[rule("rôle", r"(?i)(viewer|reader|accessor|browser|getter)", "C:H",
                            "rôle de lecture : accès aux données du projet"),
                       rule("rôle", ADMIN_ROLE, "C:H/I:H/A:H", "rôle d'administration ou primitif")]),
    "IAM-003": sp("AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
                  "Excès de privilèges : un compte humain Owner / Editor dont la session ou les identifiants sont "
                  "compromis (hameçonnage, vol de jeton) donne le contrôle complet du projet ; chaque détenteur "
                  "supplémentaire élargit la surface d'attaque (privilèges élevés requis : ceux du compte visé)."),
    "IAM-004": sp(CRED_LOW,
                  "Une clé JSON de compte de service est un secret longue durée, utilisable depuis n'importe où "
                  "sans MFA ; sa fuite (dépôt de code, poste, sauvegarde) donne les droits du compte de service.",
                  adj=[rule("SA privilégié", PRIV_SA, "C:H/I:H/A:H",
                            "une clé active appartient à un compte de service privilégié",
                            where=("désactivée", r"^non$"))]),
    "IAM-005": sp(CRED_LOW,
                  "Une clé ancienne a eu plus d'occasions de fuiter et reste valide : sa découverte donne les droits "
                  "du compte de service sans MFA."),
    "IAM-006": sp(IDENT,
                  "Un compte de service administrateur est un identifiant non humain exposé (clés, charges de "
                  "travail, pipelines) : la compromission de ce qui l'utilise donne l'administration du service ou du "
                  "projet (condition préalable : cette compromission)."),
    "IAM-007": sp(PRIVESC,
                  "Le rôle ServiceAccountUser / TokenCreator accordé au niveau du projet permet d'agir en tant que "
                  "n'importe quel compte de service du projet, y compris les plus privilégiés : élévation de "
                  "privilèges par une identité qui ne détient que ce rôle."),
    "IAM-008": sp(HIGH_PRIV,
                  "Un même principal administre les comptes de service et peut les utiliser : s'il est compromis ou "
                  "malveillant, il peut créer des clés ou s'accorder l'usage du compte le plus privilégié, sans "
                  "contrôle d'un tiers (privilèges d'administration déjà requis)."),
    "IAM-009": sp(IDENT,
                  "Le compte de service par défaut (Compute / App Engine) est rattaché automatiquement aux "
                  "charges de travail : la compromission de n'importe laquelle d'entre elles donne le rôle Editor "
                  "sur tout le projet."),
    "IAM-010": na(NA_GOV),
    "IAM-011": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",  # tout compte de l'émetteur : attaquant anonyme
                  "Un fournisseur Workload Identity sans condition d'attribut accepte les jetons de tout locataire de "
                  "l'émetteur (tout dépôt GitHub / GitLab, tout compte) : un attaquant obtient les droits accordés "
                  "aux identités du pool (condition : liaisons IAM sur ces identités)."),
    "IAM-012": na(NA_OBS),
    "IAM-013": sp("AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N",
                  "Une clé HMAC est un secret longue durée donnant accès à Cloud Storage (API XML) avec les droits du "
                  "compte de service ; sa fuite permet de lire et modifier les objets accessibles."),
    "IAM-014": sp(CRED_LOW,
                  "Un compte de service d'un autre projet (souvent moins protégé) dispose de droits ici : sa "
                  "compromission dans son projet d'origine ouvre un mouvement latéral vers ce projet.",
                  adj=[rule("niveau", r"(?i)(administration|possible)", "C:H/I:H/A:H",
                            "droits d'administration ou d'élévation dans ce projet")]),
    "IAM-015": na(NA_OBS),
    "IAM-016": sp(CRED_LOW,
                  "Une clé inutilisée reste un secret valide sans usage légitime : sa fuite passerait inaperçue et "
                  "donnerait les droits du compte de service."),
    "IAM-017": sp(CRED_LOW,
                  "Un compte de service inutilisé qui conserve des rôles est une identité dormante : sa prise de "
                  "contrôle (clé, impersonation) passe inaperçue.",
                  adj=[rule("rôles projet", ADMIN_ROLE, "C:H/I:H/A:H",
                            "le compte de service détient un rôle d'administration")]),
    "IAM-018": na(NA_GOV),
    "IAM-019": na(NA_GOV),
    # ===================================================================== élévation de privilèges
    "PE-001": sp(PRIVESC,
                  "Le principal détient des permissions permettant de s'octroyer des droits supérieurs (setIamPolicy, "
                  "jetons de comptes de service, création de ressources agissant en tant qu'un SA, métadonnées de "
                  "VM...) : élévation jusqu'à l'administration du projet. Une permission héritée d'un dossier ou de "
                  "l'organisation vaut aussi pour les autres projets, évalués dans leur propre audit et dans la "
                  "synthèse multi-projets.",
                  adj=[rule("rôles", ADMIN_ROLE, "PR:H",
                            "tous les principaux concernés détiennent déjà un rôle d'administration ou primitif : "
                            "l'élévation part de privilèges élevés", every=True)]),
    "PE-002": sp(PRIVESC,
                  "Le principal peut obtenir des jetons d'un compte de service plus privilégié que lui "
                  "(impersonation) : élévation directe aux droits de ce compte de service."),
    "PE-003": sp(WORKLOAD,
                  "Une VM exécutée avec un compte de service privilégié et le scope cloud-platform : un attaquant qui "
                  "exécute du code sur la VM (après compromission d'une application ou d'un accès SSH) obtient, via "
                  "le serveur de métadonnées, un jeton permettant d'administrer le projet (portée modifiée : de la VM "
                  "au projet)."),
    "PE-004": sp(PRIVESC,
                  "Toute identité autorisée à lancer un build s'exécute en tant que compte de service Cloud Build "
                  "hérité (Editor) : élévation de privilèges par simple soumission d'un build."),
    # ===================================================================== réseau
    "NET-001": na("Réseau par défaut : les expositions qu'il porte sont scorées par NET-003 à NET-006."),
    "NET-002": na(NA_GOV),
    "NET-003": sp(EXPO_LOW,
                  "SSH ouvert depuis Internet : surface de force brute et d'exploitation du démon. Les images Google "
                  "n'acceptent que l'authentification par clé : un accès suppose une clé volée ou un démon "
                  "vulnérable, d'où un impact limité à l'exposition (RDP et les services à mot de passe sont scorés "
                  "plus haut)."),
    "NET-004": sp(EXPO,
                  "RDP ouvert depuis Internet : authentification par mot de passe, cible classique de force brute et "
                  "d'exploitation (BlueKeep...) ; un accès donne le contrôle complet de la machine."),
    "NET-005": sp(EXPO,
                  "Ports d'administration ou de bases de données ouverts depuis Internet : accès direct aux "
                  "services sensibles, sous réserve d'identifiants faibles ou d'une vulnérabilité du service."),
    "NET-006": sp(EXPO,
                  "Tous les ports sont ouverts depuis Internet : tout service à l'écoute (y compris non prévu pour "
                  "être exposé) devient une porte d'entrée."),
    "NET-007": na(NA_DETECT),
    "NET-008": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                  "Une politique TLS faible (TLS 1.0/1.1, suites faibles) permet à un attaquant en position "
                  "d'interception de dégrader ou déchiffrer partiellement les échanges."),
    "NET-009": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                  "Sans DNSSEC, des réponses DNS falsifiées (empoisonnement de cache) peuvent rediriger les "
                  "utilisateurs du domaine (condition : position sur le chemin de résolution)."),
    "NET-010": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                  "RSASHA1 est un algorithme de signature DNSSEC déprécié (SHA-1) : la falsification des signatures "
                  "devient envisageable pour un attaquant disposant de moyens importants."),
    "NET-011": na(NA_OBS),
    "NET-012": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
                  "Sans Cloud Armor, les attaques applicatives et les dénis de service de couche 7 atteignent "
                  "directement le service exposé."),
    "NET-013": sp(EXPO,
                  "Une règle de politique de pare-feu (hiérarchique ou réseau) autorise Internet : elle s'applique à "
                  "toutes les VM concernées et peut prévaloir sur les règles VPC du projet."),
    "NET-014": na(NA_GOV),
    "NET-015": na(NA_GOV),
    "NET-016": na(NA_GOV),
    "NET-017": na(NA_GOV),
    "NET-018": na(NA_GOV),
    "NET-019": na(NA_CONF),
    "NET-020": sp("AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
                  "Une règle interne « tout trafic » sur une large plage facilite le mouvement latéral : une VM "
                  "compromise atteint tous les ports des autres (condition : point d'appui interne)."),
    "NET-021": na(NA_DETECT),
    "NET-022": na(NA_DETECT),
    # ===================================================================== Compute Engine
    "CE-001": sp(WORKLOAD_LOW,
                 "Toutes les VM partagent le compte de service Compute par défaut : la compromission d'une VM donne "
                 "un jeton de ce compte, valable sur les ressources de toutes les autres."),
    "CE-002": sp(WORKLOAD,
                 "Compte de service par défaut avec le scope cloud-platform : un attaquant qui exécute du code sur la "
                 "VM obtient un jeton utilisable sur toutes les API, avec les droits du compte par défaut (Editor si "
                 "non restreint).",
                 adj=[rule("rôles du SA", r"^aucun$", "C:L/I:L/A:N",
                           "le compte de service par défaut n'a aucun rôle : son jeton ne donne pas de droits étendus",
                           every=True)]),
    "CE-003": sp(CRED_LOW,
                 "Ces VM acceptent les clés SSH du projet : une clé projet oubliée ou fuitée (CE-012) ouvre une session "
                 "sur chacune d'elles si elle est joignable en SSH (NET-003). Impact propre limité : il dépend de ces "
                 "autres contrôles, pris en compte dans le contexte de la vulnérabilité."),
    "CE-004": sp(HIGH_PRIV,
                 "Sans OS Login, l'accès SSH repose sur des clés posées dans les métadonnées, hors IAM, sans MFA ni "
                 "traçabilité nominative : une identité autorisée à modifier les métadonnées (administration des VM, "
                 "privilèges élevés) s'ouvre un accès."),
    "CE-005": sp(HIGH_PRIV,
                 "Le port série interactif est joignable par ssh-serialport.googleapis.com en contournant le "
                 "pare-feu VPC : un accès console à la VM pour qui détient déjà une clé SSH acceptée par la VM "
                 "(privilèges élevés) et un compte local à mot de passe."),
    "CE-006": sp("AV:A/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N",
                 "L'IP forwarding permet à une VM compromise de relayer ou d'usurper du trafic (adresses source) "
                 "vers d'autres réseaux."),
    "CE-007": sp("AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:H/A:N",
                 "Sans Shielded VM, un attaquant ayant compromis la VM peut installer un bootkit ou un rootkit "
                 "persistant, non détecté par la surveillance d'intégrité."),
    "CE-008": sp(EXPO_LOW,
                 "Une IP publique rend la VM joignable depuis Internet (sous réserve du pare-feu) : chaque service à "
                 "l'écoute devient une surface d'attaque."),
    "CE-009": na(NA_CONF),
    "CE-010": na(NA_CONF),
    "CE-011": sp(SECRET,
                 "Un secret en clair dans les métadonnées est lisible par toute identité ayant un droit de lecture "
                 "sur les VM (rôle Viewer, journaux, agents) : il donne accès au système qu'il protège (portée "
                 "modifiée).", v40="VI:N"),
    "CE-012": sp(CRED_LOW,
                 "Des clés SSH au niveau du projet, hors IAM et rarement revues : une clé oubliée ou fuitée ouvre une "
                 "session sur les VM qui l'acceptent (CE-003) et sont joignables en SSH (NET-003). Impact propre "
                 "limité : il dépend de ces autres contrôles, pris en compte dans le contexte de la vulnérabilité."),
    "CE-013": na(NA_RES),
    "CE-014": sp("AV:A/AC:H/PR:H/UI:N/S:C/C:L/I:L/A:N",
                 "Une VM multi-interfaces relie plusieurs réseaux : sa compromission ouvre un pont entre des VPC "
                 "censés être isolés."),
    "CE-015": sp(PUB_READ,
                 "Une image partagée publiquement peut être utilisée par n'importe qui pour démarrer une VM et lire "
                 "son contenu (code, configurations, secrets embarqués)."),
    "CE-016": na(NA_RES),
    "CE-017": na(NA_RES),
    "CE-018": na(NA_OBS),
    "CE-019": sp(VULN,
                 "Un système en fin de vie ne reçoit plus de correctifs de sécurité : les vulnérabilités publiées "
                 "restent exploitables si un service vulnérable est joignable. Constat déduit du nom de l'image "
                 "source (l'OS a pu être mis à niveau) et exploitabilité non vérifiée : impact limité ; les CVE "
                 "effectivement présentes sont scorées par CE-020."),
    "CE-020": sp(VULN,
                 "Des CVE critiques ou élevées non corrigées sont présentes sur les VM (score CVSS propre de chaque "
                 "CVE dans les preuves). Leur exploitabilité n'est pas vérifiée (service vulnérable joignable, "
                 "composant effectivement utilisé) : impact limité, complet lorsqu'une CVE critique est présente ; "
                 "une seule CVE critique ne rend pas l'exploitation triviale (AC reste élevé).",
                 adj=[rule("critiques", r"^[1-9]", "C:H/I:H/A:H", "au moins une VM présente une CVE critique"),
                      rule("IP publique", r"(?i)^non$", "AV:A",
                           "aucune VM porteuse d'une CVE critique n'a d'IP publique : attaquant déjà dans le réseau",
                           where=("critiques", r"^[1-9]"), every=True)]),
    "CE-021": na(NA_CONF),
    "CE-022": na("Gestion des correctifs (inventaire, déploiements) : les vulnérabilités effectives sont scorées par "
                 "CE-019 et CE-020."),
    "CE-023": na(NA_GOV),
    "CE-024": na(NA_GOV),
    "CE-025": na(NA_GOV),
    # ===================================================================== Cloud Storage
    "GCS-001": sp(PUB_READ,
                  "Un bucket lisible par allUsers / allAuthenticatedUsers expose son contenu à Internet sans aucun "
                  "droit préalable (énumération et téléchargement des objets).",
                  adj=[rule("rôle", r"(?i)(objectAdmin|objectCreator|objectUser|storage\.admin|legacyBucketWriter|"
                                    r"legacyBucketOwner|legacyObjectOwner|OWNER|WRITER)",
                            "I:H", "le rôle public permet aussi l'écriture (dépôt ou remplacement d'objets)",
                            where=("effectif", r"^(PUBLIC|nouveaux objets publics)$"))]),
    "GCS-002": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                  "Avec les ACL fines, un objet peut être rendu public individuellement sans que la politique IAM du "
                  "bucket ne le montre (condition : objet partagé par ACL)."),
    "GCS-003": na("Garde-fou d'organisation : les buckets effectivement publics sont scorés par GCS-001."),
    "GCS-004": na(NA_RES),
    "GCS-005": na(NA_DETECT),
    "GCS-006": na(NA_GOV),
    "GCS-007": na(NA_CONF),
    "GCS-008": na(NA_RES),
    # ===================================================================== Cloud SQL
    "SQL-001": sp(EXPO_LOW,
                  "Une IP publique rend l'instance joignable depuis Internet (sous réserve des réseaux autorisés et "
                  "du proxy) : surface d'attaque pour la force brute et les vulnérabilités du moteur."),
    "SQL-002": sp(EXPO,
                  "Réseau autorisé 0.0.0.0/0 : la base est joignable depuis tout Internet ; des identifiants faibles "
                  "ou une vulnérabilité du moteur donnent l'accès aux données."),
    "SQL-003": sp("AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                  "Des connexions non chiffrées sont acceptées : un attaquant en position d'interception lit les "
                  "requêtes, les résultats et parfois les identifiants."),
    "SQL-004": na(NA_RES),
    "SQL-005": sp("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
                  "Paramètres MySQL permissifs (local_infile, skip_show_database...) : un utilisateur authentifié "
                  "peut lire des fichiers ou énumérer des bases au-delà de ses droits."),
    "SQL-006": na(NA_DETECT),
    "SQL-007": sp("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
                  "Paramètres SQL Server permissifs (scripts externes, chaînage de propriétaires, bases contenues...) : "
                  "un utilisateur authentifié peut contourner des cloisonnements ou exécuter du code."),
    "SQL-008": sp("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
                  "Une version de moteur hors support ne reçoit plus de correctifs : un utilisateur de la base "
                  "pourrait exploiter une vulnérabilité publiée. Exploitabilité non vérifiée : impact limité."),
    "SQL-009": na(NA_CONF),
    "SQL-010": na(NA_RES),
    "SQL-011": na(NA_RES),
    "SQL-012": na("Architecture réseau : l'exposition effective est scorée par SQL-001 et SQL-002."),
    "SQL-013": sp("AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                  "Sans politique de mot de passe ni authentification IAM, des comptes de base à mot de passe faible "
                  "peuvent être devinés par qui atteint l'instance."),
    # ===================================================================== BigQuery
    "BQ-001": sp(PUB_READ,
                 "Un dataset partagé avec allUsers / allAuthenticatedUsers expose ses tables à Internet (lecture des "
                 "données sans aucun droit sur le projet).",
                 adj=[rule("rôle", r"(?i)(WRITER|OWNER|dataEditor|dataOwner|admin)", "I:H",
                           "le rôle public permet aussi la modification des tables")]),
    "BQ-002": na(NA_CONF),
    "BQ-003": na(NA_CONF),
    # ===================================================================== KMS / Secret Manager
    "KMS-001": sp("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                  "Une clé ou un trousseau KMS accessible publiquement : selon le rôle, n'importe qui peut lire ses "
                  "métadonnées, déchiffrer des données protégées ou signer / chiffrer en son nom.",
                  adj=[rule("rôle", r"(?i)decrypt", "C:H", "le rôle public permet de déchiffrer"),
                       rule("rôle", r"(?i)(encrypt|signer|admin|cryptoKeyVersions)", "I:H",
                            "le rôle public permet de chiffrer, signer ou administrer la clé")]),
    "KMS-002": na(NA_CONF),
    "KMS-003": sp("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
                  "Un même principal administre les clés et peut les utiliser : il peut déchiffrer les données "
                  "protégées sans contrôle d'un tiers."),
    "SM-001": sp("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                 "Un secret Secret Manager lisible publiquement : n'importe qui obtient sa valeur et accède au système "
                 "qu'il protège (portée modifiée).",
                 adj=[rule("rôle", r"(?i)(admin|versionAdder|versionManager)", "I:H",
                           "le rôle public permet aussi de remplacer la valeur du secret")]),
    "SM-002": sp("AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N",
                 "Un accès aux secrets accordé au niveau du projet couvre tous les secrets, présents et futurs : la "
                 "compromission du principal (souvent le compte de service d'une application) expose les identifiants "
                 "de systèmes qui ne le concernent pas (portée modifiée)."),
    "SM-003": na(NA_CONF),
    # ===================================================================== journalisation
    "LOG-001": na(NA_DETECT), "LOG-002": na(NA_DETECT), "LOG-003": na(NA_DETECT), "LOG-004": na(NA_DETECT),
    "LOG-005": na(NA_DETECT), "LOG-006": na(NA_DETECT), "LOG-007": na(NA_DETECT), "LOG-008": na(NA_DETECT),
    "LOG-009": na(NA_DETECT),
    # ===================================================================== GKE
    "GKE-001": sp(EXPO_LOW,
                  "L'API Kubernetes est joignable depuis Internet sans liste d'adresses restrictive. Toute requête "
                  "doit être authentifiée (jeton Google, certificat) : l'exposition facilite l'usage d'identifiants "
                  "fuités et l'exploitation d'une vulnérabilité du plan de contrôle, d'où un impact limité à "
                  "l'exposition."),
    "GKE-002": sp(PRIVESC,
                  "L'ABAC legacy accorde des droits étendus à des identités du cluster (comptes de service des pods "
                  "compris) : élévation de privilèges sans passer par RBAC."),
    "GKE-003": sp(CRED_LOW,
                  "Certificat client émis : un identifiant statique, non révocable, avec les droits RBAC qui lui sont "
                  "accordés ; l'authentification basique est un mot de passe d'administration statique. Condition "
                  "préalable : fuite de l'identifiant.",
                  adj=[rule("détail", r"(?i)basique", "C:H/I:H/A:H",
                            "authentification basique : mot de passe d'administration du cluster")]),
    "GKE-004": sp(WORKLOAD_LOW,
                  "Sans Workload Identity, un pod compromis lit le jeton du compte de service du nœud sur le serveur "
                  "de métadonnées : il sort du cluster avec les droits GCP du nœud (portée modifiée), en général "
                  "limités par les scopes du pool ; le compte par défaut des nœuds est traité par GKE-005."),
    "GKE-005": sp(WORKLOAD_LOW,
                  "Nœuds sur le compte de service Compute par défaut : un pod compromis obtient un jeton de ce compte, "
                  "partagé avec les VM du projet."),
    "GKE-006": sp(EXPO_LOW,
                  "Nœuds avec IP publique : les services exposés par les nœuds (NodePort, kubelet mal filtré) sont "
                  "joignables depuis Internet."),
    "GKE-007": sp("AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
                  "Sans Network Policy, tout pod joint tous les autres : un pod compromis se déplace latéralement "
                  "dans le cluster."),
    "GKE-008": sp("AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:H/A:N",
                  "Sans Shielded Nodes / Secure Boot, un attaquant ayant compromis un nœud peut y installer un "
                  "composant de démarrage persistant et usurper l'identité du nœud."),
    "GKE-009": na("Maintenance automatique : les versions vulnérables effectives sont signalées par GKE-017."),
    "GKE-010": sp(EXPO_LOW,
                  "Le dashboard Kubernetes (souvent lié à un compte privilégié) et les fonctionnalités alpha (sans "
                  "support ni mises à jour) élargissent la surface d'attaque du cluster, sans scénario d'exploitation "
                  "direct : impact limité."),
    "GKE-011": na(NA_CONF),
    "GKE-012": na(NA_CONF),
    "GKE-013": na(NA_DETECT),
    "GKE-014": na(NA_CONF),
    "GKE-015": na(NA_DETECT),
    "GKE-016": na(NA_GOV),
    "GKE-017": na(NA_OBS),
    # ===================================================================== serverless
    "SRV-001": sp("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                  "La fonction est invocable par n'importe qui sur Internet : sa logique (données renvoyées, "
                  "actions déclenchées) est exposée sans authentification ; impact selon la fonction."),
    "SRV-002": sp("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                  "Le service Cloud Run est invocable par n'importe qui : sa logique est exposée sans "
                  "authentification ; impact selon le service."),
    "SRV-003": sp(SECRET,
                  "Un secret en clair dans les variables d'environnement est lisible par toute identité ayant un droit "
                  "de lecture sur la fonction ou le service : il donne accès au système qu'il protège (portée "
                  "modifiée).", v40="VI:N"),
    "SRV-004": sp(WORKLOAD_LOW,
                  "Le compte de service par défaut (souvent Editor) est utilisé par la fonction ou le service : une "
                  "injection de code dans l'application donne un jeton de ce compte."),
    "SRV-005": sp(EXPO_LOW,
                  "Un runtime déprécié ne reçoit plus de correctifs de sécurité : les vulnérabilités du langage et de "
                  "ses bibliothèques restent exploitables."),
    "SRV-006": sp(EXPO_LOW,
                  "Le pare-feu App Engine laisse passer tout Internet : l'application est exposée sans filtrage "
                  "d'origine."),
    "SRV-007": sp("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                  "Des handlers acceptent HTTP : un attaquant en position d'interception lit ou modifie les échanges "
                  "d'un utilisateur qui suit un lien non chiffré."),
    "SRV-008": na(NA_CONF),
    "SRV-009": sp(EXPO_LOW,
                  "Un runtime App Engine déprécié ne reçoit plus de correctifs de sécurité."),
    "SRV-010": na(NA_CONF),
    # ===================================================================== clés d'API
    "KEY-001": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:L",
                  "Une clé d'API sans restriction d'application est utilisable depuis n'importe où dès qu'elle est "
                  "récupérée (application mobile, page web, dépôt) : usage frauduleux aux frais du client."),
    "KEY-002": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
                  "Une clé d'API sans restriction d'API ouvre toutes les API qui acceptent les clés : une clé publique "
                  "(Maps...) donne aussi accès à d'autres services du projet."),
    "KEY-003": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                  "Une clé ancienne a eu plus d'occasions de fuiter et reste valide."),
    "KEY-004": na(NA_GOV),
    "KEY-005": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:L",
                  "Une clé utilisable pour Gemini permet à quiconque la récupère d'utiliser l'API aux frais du client "
                  "et d'accéder aux fichiers et caches Gemini du projet."),
    # ===================================================================== CI/CD
    "CB-001": sp(SECRET,
                 "Un secret en clair dans un déclencheur Cloud Build est lisible par toute identité qui consulte les "
                 "déclencheurs ou les journaux de build : il donne accès au système qu'il protège (portée modifiée).",
                 v40="VI:N"),
    "CB-002": sp("AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
                 "Quiconque peut faire exécuter du code par le déclencheur (push sur la branche, selon les protections "
                 "du dépôt) l'exécute en tant que compte de service privilégié : du dépôt de code à l'administration "
                 "du projet."),
    "CB-003": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N",
                 "Un build déclenché par une pull request non approuvée exécute le code d'un contributeur externe "
                 "avec le compte de service du build (« poisoned pipeline ») : publication d'artefacts piégés, lecture "
                 "des secrets du build ; condition : dépôt acceptant des contributions externes. Un compte de service "
                 "de build privilégié est scoré par CB-002."),
    "AR-001": sp(PUB_READ,
                 "Un dépôt Artifact Registry public expose ses images et paquets (code, configurations, secrets "
                 "embarqués) à Internet.",
                 adj=[rule("rôle", r"(?i)(writer|admin|repoAdmin|createOnPush)", "I:H",
                           "le rôle public permet de publier des artefacts (empoisonnement de la chaîne d'approvisionnement)")]),
    "AR-002": na(NA_DETECT),
    "AR-003": na(NA_OBS),
    "AR-004": sp(VULN,
                 "Des CVE critiques ou élevées sont présentes dans des images du registre (score CVSS propre de "
                 "chaque CVE dans Artifact Analysis). Une image stockée n'est pas forcément déployée ni exposée, et "
                 "l'exploitabilité n'est pas vérifiée : impact limité, complet lorsqu'une CVE critique est présente.",
                 adj=[rule("critiques", r"^[1-9]", "C:H/I:H/A:H", "au moins une image présente une CVE critique")]),
    # ===================================================================== Pub/Sub
    "PS-001": sp("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                 "Un topic ou un abonnement public : selon le rôle, n'importe qui lit les messages ou en injecte.",
                 adj=[rule("rôle", r"(?i)(subscriber|viewer)", "C:H", "lecture des messages par n'importe qui"),
                      rule("rôle", r"(?i)(publisher|editor|admin)", "I:H", "injection de messages par n'importe qui")]),
    "PS-002": sp("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                 "Sans jeton OIDC, le point de terminaison push ne peut pas authentifier Pub/Sub : un attaquant lui "
                 "envoie de faux messages s'il en connaît l'URL."),
    # ===================================================================== Dataproc / Workbench
    "DP-001": sp(EXPO_LOW,
                 "Des nœuds Dataproc avec IP publique exposent leurs interfaces (YARN, HDFS, Jupyter...) à Internet, "
                 "sous réserve du pare-feu."),
    "DP-002": na(NA_CONF),
    "DP-003": sp(WORKLOAD_LOW,
                 "Les nœuds Dataproc utilisent le compte de service par défaut : un job ou un nœud compromis obtient "
                 "un jeton de ce compte."),
    "NB-001": sp(EXPO_LOW,
                 "Une instance Workbench avec IP publique est joignable depuis Internet (sous réserve du pare-feu)."),
    "NB-002": sp(WORKLOAD_LOW,
                 "Compte de service par défaut ou accès root : un utilisateur du notebook obtient un jeton du compte "
                 "par défaut et la maîtrise complète de la VM."),
    "NB-003": na(NA_CONF),
}


def _s(v) -> str:
    if v is None:
        return ""
    if v is True:
        return "True"
    if v is False:
        return "False"
    return str(v)


def _match(rl, result) -> bool:
    if rl["obs"] is not None and not re.search(rl["obs"], result.get("observed") or ""):
        return False
    if rl["col"] is None:
        return rl["obs"] is not None
    rows = [x for x in result.get("evidence") or [] if isinstance(x, dict)]
    if rl["where"]:
        wc, wr = rl["where"]
        rows = [x for x in rows if re.search(wr, _s(x.get(wc)))]
    hits = [x for x in rows if re.search(rl["re"], _s(x.get(rl["col"])))]
    if rl["every"]:
        return bool(rows) and len(hits) == len(rows)
    return bool(hits)


def _apply(m: dict, changes: str) -> None:
    for k, v in C.parse(changes).items():
        m[k] = v


def to40(m31: dict) -> dict:
    m = {"AV": m31["AV"], "AC": "L", "AT": "P" if m31["AC"] == "H" else "N", "PR": m31["PR"],
         "UI": "N" if m31["UI"] == "N" else "P",
         "VC": m31["C"], "VI": m31["I"], "VA": m31["A"]}
    if m31["S"] == "C":
        m.update({"SC": m31["C"], "SI": m31["I"], "SA": m31["A"]})
    else:
        m.update({"SC": "N", "SI": "N", "SA": "N"})
    return m


def assess(check_id: str, result: dict):
    """Bloc « cvss » d'un constat non conforme (None si le contrôle n'a pas de spécification)."""
    spec = SPECS.get(check_id)
    if spec is None:
        return None
    if "na" in spec:
        return {"applicable": False, "reason": spec["na"]}
    m31 = C.parse(spec["v31"])
    applied = []
    for rl in spec["adj"]:
        if not rl["set31"] and not rl["set40"]:
            continue
        if _match(rl, result):
            _apply(m31, rl["set31"])
            applied.append(rl)
    m40 = to40(m31)
    _apply(m40, spec["v40"])
    for rl in applied:
        _apply(m40, rl["set40"])
    v31, v40 = C.fmt(m31, "3.1"), C.fmt(m40, "4.0")
    s31, s40 = C.score31(m31), C.score40(m40)
    adjustments = []
    for rl in applied:
        what = " ; ".join(x for x in (rl["set31"] and f"3.1 {rl['set31']}", rl["set40"] and f"4.0 {rl['set40']}") if x)
        adjustments.append(f"{what} : {rl['why']}")
    return {"applicable": True,
            "v3.1": {"vector": v31, "score": s31, "rating": C.rating(s31)},
            "v4.0": {"vector": v40, "score": s40, "rating": C.rating(s40)},
            "scenario": spec["scenario"], "adjustments": adjustments}


def check_specs(ids) -> list:
    """Cohérence de la table : un contrôle sans spécification, une spécification sans contrôle, un vecteur invalide."""
    errs = []
    ids = list(ids)
    for i in ids:
        if i not in SPECS:
            errs.append(f"{i} : aucune spécification CVSS")
    for i, spec in SPECS.items():
        if i not in ids:
            errs.append(f"{i} : spécification sans contrôle")
        if "na" in spec:
            continue
        m31 = C.parse(spec["v31"])
        if not C.valid(m31, "3.1"):
            errs.append(f"{i} : vecteur 3.1 invalide {spec['v31']}")
            continue
        m40 = to40(m31)
        _apply(m40, spec["v40"])
        if not C.valid(m40, "4.0"):
            errs.append(f"{i} : vecteur 4.0 invalide")
        for rl in spec["adj"]:
            for pat in (rl["re"], rl["obs"], rl["where"] and rl["where"][1]):
                if pat:
                    re.compile(pat)
    return errs
