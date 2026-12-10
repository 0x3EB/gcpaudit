"""Détection de secrets sur le seul nom (décision 7 de l'audit du 10 décembre 2026) : on qualifie le nom et la
valeur au lieu de signaler tout nom qui contient auth, token, secret ou pass."""
import unittest

from gcpaudit.secrets import designates_secret, scan_kv, scan_text


class NameOnly(unittest.TestCase):
    def test_not_the_secret(self):
        """Référence Secret Manager, domaine, identifiant public, attribut du secret, sous-chaîne d'un autre mot."""
        for name, value in [("DB_PASSWORD_SECRET", "db-password"), ("FIREBASE_AUTH_DOMAIN", "acme-shop.firebaseapp.com"),
                            ("OAUTH_CLIENT_ID", "1234567890-abc.apps.googleusercontent.com"),
                            ("PASSWORD_HASH_ALGO", "argon2id"), ("_GITHUB_TOKEN_SECRET", "github-token"),
                            ("AUTH_PROVIDER", "google-oidc"), ("TOKEN_ISSUER", "accounts.google.com"),
                            ("API_KEY_HEADER", "x-api-key"), ("SECRET_VERSION", "latest"), ("AUTHOR", "jean.dupont"),
                            ("AUTHORIZED_NETWORKS", "10.0.0.0/8"), ("FTP_PASSIVE_MODE", "enabled"),
                            ("TOKENIZER", "wordpiece")]:
            self.assertEqual(scan_kv(name, value), [], name)

    def test_the_secret_itself(self):
        for name, value in [("DB_PASSWORD", "S3cr3t!2024"), ("PGPASSWORD", "hunter2xyz"), ("DB_PASSWORD", "db-password"),
                            ("JWT_SECRET", "Xk9fQ2mZ7pLw"), ("API_KEY", "abcd1234efgh"), ("dbPassword", "S3cr3t!2024"),
                            ("CLIENT_SECRET", "GOCSPX-AbCdEf123456"), ("DB_PASSWORD_1", "S3cr3t!2024"),
                            ("SECRET_KEY", "django-insecure-7f$k2"), ("CLIENT_SECRET", "s3cr3t-value-xyz")]:
            self.assertEqual([k for k, _ in scan_kv(name, value)], [f"Variable au nom sensible « {name} »"], name)
        self.assertTrue(designates_secret("PASSPHRASE") and not designates_secret("PASSPORT_NUMBER"))
        # la valeur d'un en-tête d'authentification est un secret ; son nom (x-api-key) n'en est pas un
        self.assertEqual(len(scan_kv("AUTH_HEADER", "Bearer 7f3kQ9zL2xW")), 1)

    def test_startup_script(self):
        """La pratique recommandée (lire le secret dans Secret Manager au démarrage) n'est plus signalée."""
        script = ("export DB_PASS=$(gcloud secrets versions access latest --secret=db-password)\n"
                  "export FIREBASE_AUTH_DOMAIN=acme.firebaseapp.com\n"
                  "export DB_PASSWORD='S3cr3tPr0d!2024'\n")
        self.assertEqual(scan_text(script), [("Affectation DB_PASSWORD", "S3cr3tPr0d!2024")])


if __name__ == "__main__":
    unittest.main()
