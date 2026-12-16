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
	{"AR-004", "principales CVE"}:           true,
	{"CB-002", "déclenchement"}:             true,
	{"CB-002", "désactivé"}:                 true,
	{"CB-002", "fonction du compte"}:        true,
	{"CE-020", "principales CVE"}:           true,
	{"CE-025", "créé"}:                      true,
	{"GCS-001", "public access prevention"}: true,
	{"GCS-001", "site web"}:                 true,
	{"GOV-006", "classe"}:                   true,
	{"IAM-002", "type de rôle"}:             true,
	{"IAM-004", "clé"}:                      true,
	{"IAM-004", "désactivée"}:               true,
	{"IAM-004", "expire"}:                   true,
	{"IAM-004", "origine"}:                  true,
	{"IAM-006", "condition"}:                true,
	{"IAM-006", "type de rôle"}:             true,
	{"IAM-007", "condition"}:                true,
	{"IAM-009", "condition"}:                true,
	{"IAM-011", "mapping"}:                  true,
	{"IAM-011", "émetteur"}:                 true,
	{"IAM-014", "niveau"}:                   true,
	{"IAM-014", "types de rôle"}:            true,
	{"KEY-001", "uid"}:                      true,
	{"KEY-002", "uid"}:                      true,
	{"KEY-003", "uid"}:                      true,
	{"LOG-002", "désactivé"}:                true,
	{"NET-003", "cibles"}:                   true,
	{"NET-003", "journalisation"}:           true,
	{"NET-003", "priorité"}:                 true,
	{"NET-003", "réseau"}:                   true,
	{"NET-004", "cibles"}:                   true,
	{"NET-004", "journalisation"}:           true,
	{"NET-004", "priorité"}:                 true,
	{"NET-004", "réseau"}:                   true,
	{"NET-005", "cibles"}:                   true,
	{"NET-005", "journalisation"}:           true,
	{"NET-005", "priorité"}:                 true,
	{"NET-005", "réseau"}:                   true,
	{"NET-005", "services"}:                 true,
	{"NET-006", "cibles"}:                   true,
	{"NET-006", "journalisation"}:           true,
	{"NET-006", "priorité"}:                 true,
	{"NET-006", "réseau"}:                   true,
	{"NET-013", "priorité"}:                 true,
	{"NET-013", "type"}:                     true,
	{"PE-001", "accordé par"}:               true,
	{"PE-001", "attendu pour sa fonction"}:  true,
	{"PE-001", "permissions"}:               true,
	{"PE-001", "rôles"}:                     true,
	{"PE-002", "exploitation"}:              true,
	{"PE-002", "privilège du SA"}:           true,
	{"PE-002", "rôle"}:                      true,
	{"PE-003", "fonction du compte"}:        true,
	{"PE-005", "actAs"}:                     true,
	{"PE-005", "portée du jeton"}:           true,
	{"PE-005", "privilège du SA"}:           true,
	{"PE-005", "ressources"}:                true,
	{"PE-006", "motif"}:                     true,
	{"PE-007", "exploitation"}:              true,
	{"SQL-002", "nom"}:                      true,
	{"SQL-005", "moteur"}:                   true,
	{"SQL-005", "réf"}:                      true,
	{"SQL-006", "moteur"}:                   true,
	{"SQL-006", "réf"}:                      true,
	{"SQL-007", "moteur"}:                   true,
	{"SQL-007", "réf"}:                      true,
	{"SRV-001", "URL"}:                      true,
	{"SRV-001", "génération"}:               true,
	{"SRV-002", "URL"}:                      true,
}

// Attributs d'un compte : classeur annexe seulement, sauf (point de contrôle, attribut) de keptAttrs.
var accountAttrs = map[string]bool{
	"fonction du compte":       true,
	"fonction du compte cible": true,
	"privilège du SA":          true,
	"rôles élevés":             true,
	"autres rôles élevés":      true,
	"projet d'origine":         true,
}

// accountAttrOrder : attributs d'un compte, dans l'ordre des notes du rapport.
var accountAttrOrder = []string{"fonction du compte", "fonction du compte cible", "privilège du SA", "rôles élevés", "autres rôles élevés", "projet d'origine"}

var keptAttrs = map[[2]string]bool{
	{"PE-006", "fonction du compte"}: true,
}

// Fonction d'un compte : écrite seulement pour les (point de contrôle, attribut) de keptAttrs.
var functionAttrs = map[string]bool{
	"fonction du compte":       true,
	"fonction du compte cible": true,
}
