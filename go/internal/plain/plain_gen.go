// Code généré par tools/gen_from_python.py à partir du gcpaudit Python. NE PAS MODIFIER.

package plain

// Colonnes de liste : colonne -> séparateur des éléments (hors parenthèses).
var lists = map[string]string{
	"SA privilégiés atteignables":   ", ",
	"règles associées":              ", ",
	"ports ouverts depuis Internet": " ; ",
	"droits attendus":               ", ",
	"indices":                       " ; ",
	"voie d'accès":                  " | ",
	"exploitation":                  " | ",
	"rôles":                         ", ",
	"rôles projet":                  ", ",
	"rôles du SA":                   ", ",
	"rôles élevés":                  ", ",
	"autres rôles élevés":           ", ",
	"types de rôle":                 ", ",
	"type de rôle":                  ", ",
	"principales CVE":               " ; ",
	"ressources":                    ", ",
	"VM exposées":                   ", ",
	"services":                      ", ",
	"régions":                       ", ",
	"problèmes":                     ", ",
	"handlers non forcés":           ", ",
	"mapping":                       ", ",
}

// Colonnes de liste propres à un point de contrôle.
var checkLists = map[[2]string]string{
	{"IAM-015", "détail"}: ", ",
	{"GKE-009", "détail"}: ", ",
}

// Valeurs codées : colonne -> {valeur exacte : texte affiché}.
var values = map[string]map[string]string{
	"état": {
		"RUNNING":           "en marche",
		"TERMINATED":        "arrêtée",
		"STOPPED":           "arrêtée",
		"STOPPING":          "en cours d'arrêt",
		"SUSPENDED":         "suspendue",
		"SUSPENDING":        "en cours de suspension",
		"PROVISIONING":      "en démarrage",
		"STAGING":           "en démarrage",
		"REPAIRING":         "en réparation",
		"ACTIVE":            "active",
		"INACTIVE":          "inactive",
		"DELETED":           "supprimée",
		"SCANNING_ACTIVE":   "analyse activée",
		"SCANNING_DISABLED": "analyse désactivée",
	},
	"sévérité": {
		"CRITICAL": "critique",
		"HIGH":     "élevée",
		"MEDIUM":   "moyenne",
		"LOW":      "faible",
	},
	"classe": {
		"THREAT":            "menace",
		"VULNERABILITY":     "vulnérabilité",
		"MISCONFIGURATION":  "mauvaise configuration",
		"OBSERVATION":       "observation",
		"SCC_ERROR":         "erreur de Security Command Center",
		"POSTURE_VIOLATION": "écart à la posture de sécurité",
		"TOXIC_COMBINATION": "combinaison de risques",
	},
	"sslMode": {
		"ALLOW_UNENCRYPTED_AND_ENCRYPTED":     "connexions non chiffrées acceptées (ALLOW_UNENCRYPTED_AND_ENCRYPTED)",
		"ENCRYPTED_ONLY":                      "connexions chiffrées uniquement (ENCRYPTED_ONLY)",
		"TRUSTED_CLIENT_CERTIFICATE_REQUIRED": "certificat client exigé (TRUSTED_CLIENT_CERTIFICATE_REQUIRED)",
	},
	"ingress": {
		"ALLOW_ALL":                              "tout Internet (ALLOW_ALL)",
		"ALLOW_INTERNAL_ONLY":                    "réseau interne uniquement (ALLOW_INTERNAL_ONLY)",
		"ALLOW_INTERNAL_AND_GCLB":                "réseau interne et load balancer (ALLOW_INTERNAL_AND_GCLB)",
		"INGRESS_TRAFFIC_ALL":                    "tout Internet (INGRESS_TRAFFIC_ALL)",
		"INGRESS_TRAFFIC_INTERNAL_ONLY":          "réseau interne uniquement (INGRESS_TRAFFIC_INTERNAL_ONLY)",
		"INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER": "réseau interne et load balancer (INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER)",
	},
	"génération": {
		"GEN_1": "1re génération (GEN_1)",
		"GEN_2": "2e génération (GEN_2)",
	},
	"origine": {
		"USER_PROVIDED":   "importée par un utilisateur (USER_PROVIDED)",
		"GOOGLE_PROVIDED": "générée par Google (GOOGLE_PROVIDED)",
	},
	"schéma": {
		"EXTERNAL":              "externe, classique (EXTERNAL)",
		"EXTERNAL_MANAGED":      "externe, géré (EXTERNAL_MANAGED)",
		"INTERNAL":              "interne (INTERNAL)",
		"INTERNAL_MANAGED":      "interne, géré (INTERNAL_MANAGED)",
		"INTERNAL_SELF_MANAGED": "interne, autogéré (INTERNAL_SELF_MANAGED)",
	},
	"action": {
		"ALLOW": "autoriser (ALLOW)",
		"DENY":  "refuser (DENY)",
	},
	"sous-type": {
		"REMOVE_ROLE":               "retirer le rôle (REMOVE_ROLE)",
		"REPLACE_ROLE":              "remplacer le rôle (REPLACE_ROLE)",
		"REPLACE_ROLE_CUSTOMIZABLE": "remplacer par un rôle personnalisé (REPLACE_ROLE_CUSTOMIZABLE)",
	},
	"commentControl": {
		"COMMENTS_DISABLED": "aucune validation par commentaire (COMMENTS_DISABLED)",
		"COMMENTS_ENABLED":  "validation par commentaire pour tous (COMMENTS_ENABLED)",
		"COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY": "validation par commentaire des contributeurs externes seulement (COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY)",
	},
	"type": {
		"HIERARCHY": "hiérarchique (HIERARCHY)",
		"NETWORK":   "réseau (NETWORK)",
		"INTERNAL":  "interne (INTERNAL)",
		"EXTERNAL":  "externe (EXTERNAL)",
	},
	"planification": {
		"DAILY":   "quotidienne",
		"WEEKLY":  "hebdomadaire",
		"MONTHLY": "mensuelle",
	},
	"publicAccessPrevention (bucket)": {
		"enforced":    "imposée (enforced)",
		"inherited":   "héritée (inherited)",
		"unspecified": "non définie (unspecified)",
	},
	"posture": {
		"DISABLED":   "désactivée (DISABLED)",
		"BASIC":      "standard (BASIC)",
		"ENTERPRISE": "avancée (ENTERPRISE)",
	},
	"vulnérabilités": {
		"VULNERABILITY_DISABLED":         "analyse désactivée (VULNERABILITY_DISABLED)",
		"VULNERABILITY_BASIC":            "analyse standard (VULNERABILITY_BASIC)",
		"VULNERABILITY_ENTERPRISE":       "analyse avancée (VULNERABILITY_ENTERPRISE)",
		"VULNERABILITY_MODE_UNSPECIFIED": "non définie (VULNERABILITY_MODE_UNSPECIFIED)",
	},
}

// En-têtes en clair des colonnes au nom technique.
var headers = map[string]string{
	"block-project-ssh-keys":          "clés SSH du projet bloquées (block-project-ssh-keys)",
	"enable-oslogin":                  "OS Login (enable-oslogin)",
	"enable-oslogin-2fa":              "OS Login avec validation en deux étapes (enable-oslogin-2fa)",
	"serial-port-enable":              "port série activé (serial-port-enable)",
	"deletionProtection":              "protection contre la suppression (deletionProtection)",
	"disques autoDelete":              "disques supprimés avec la VM (autoDelete)",
	"publicAccessPrevention (bucket)": "prévention de l'accès public (publicAccessPrevention du bucket)",
	"public access prevention":        "prévention de l'accès public (public access prevention)",
	"sslMode":                         "chiffrement des connexions (sslMode)",
	"commentControl":                  "validation par commentaire (commentControl)",
	"ingress":                         "trafic entrant accepté (ingress)",
	"mapping":                         "correspondance des attributs (mapping)",
	"uid":                             "identifiant (uid)",
	"access id":                       "identifiant d'accès (access id)",
	"schéma":                          "type de load balancer (schéma)",
	"actAs":                           "droit d'utiliser le compte (actAs)",
	"scopes":                          "accès aux API (scopes)",
	"politique mdp":                   "politique de mot de passe",
	"auth IAM":                        "authentification IAM",
}

// Colonnes techniques : (point de contrôle, colonne), dans le classeur annexe seulement.
var technical = map[[2]string]bool{
	{"IAM-011", "mapping"}:    true,
	{"KEY-001", "uid"}:        true,
	{"KEY-002", "uid"}:        true,
	{"KEY-003", "uid"}:        true,
	{"PE-001", "permissions"}: true,
	{"PE-001", "rôles"}:       true,
}
