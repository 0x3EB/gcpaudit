#!/usr/bin/env python3
"""Cas différentiels secrets.py (Python) -> testdata/cases.json pour le test Go. Déterministe."""
import json, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..", "..")))
from gcpaudit.secrets import scan_kv, scan_text  # noqa: E402

FIXED = [
    ("deploy-note", "TOKEN: Xy7Secret99"), ("x", "PASSWORD = S3cr3t-Value"), ("x", "sshpass -p Hidden99"),
    ("maps-api-key", "AIza" + "C" * 35 + "é"), ("k", "AIza" + "C" * 35), ("k", "éAIza" + "C" * 35),
    ("k", "mysql -u root -p'S3cr3tPass'"), ("k", "mysqlé -u root -p'S3cr3tPass'"), ("k", "mysql\n-pSecr3tX"),
    ("k", "AKIA" + "A" * 16 + "_"), ("k", ".PASSWORD=abcdef12"), ("k", "é.PASSWORD=abcdef12"), ("DB_PASS", "abcdefgh1"),
    ("api_key", "  changeme  "), ("secret", "\x1cvalue123\x1c"), ("auth", "١٢٣٤٥٦"),
    ("k", "postgres://app:Sup3rS3cret@db:5432/x"), ("k", "épostgres://app:Sup3rS3cret@db"), ("k", "net user bob　P4ssw0rd!"),
]
ATOMS = ["PASSWORD", "password", "db_pass", "API_KEY", "x.token", ".secret", "-auth", "TOKEN", "PWD", "client-secret",
         "=", ":", " = ", " ", " ", "\t", "\n", "\x1c", " ", "'", '"', "é", "ß", "日本", "_", "-", ".", "$",
         "abcdef12", "S3cr3t!x", "changeme", "true", "/etc/x.pem", "k.json", "https://x/y", "${VAR}", "12345",
         "AIza" + "Ab9_-" * 7, "ya29." + "a" * 22, "AKIA" "ABCDEFGHIJKLMNOP", "ghp_" + "x" * 31, "glpat-" + "y" * 21,
         "xoxb-1234567890", "sk_live_" + "z" * 21, "eyJ" + "a" * 11 + ".eyJ" + "b" * 11 + "." + "c" * 11,
         "mysql", " -p", "-p", "sshpass", "--password=", "PGPASSWORD=", "net user u ", "-AsPlainText -Force",
         "postgres://u:", "@h", "mongodb+srv://a:", "-----BEGIN RSA PRIVATE KEY-----", '"type": "service_account"']
NAMES = ["", "DB_PASSWORD", "note", "apikey", "conn_str", "dsn", "auth_header", "x", "Token", "privé_key"]

rnd = random.Random(20261203)
cases = list(FIXED)
for _ in range(6000):
    cases.append((rnd.choice(NAMES), "".join(rnd.choice(ATOMS) for _ in range(rnd.randint(1, 9)))))
# décision 7 (audit du 10 décembre) : noms qui désignent autre chose que le secret, références Secret Manager, domaines
FIXED2 = [
    ("DB_PASSWORD_SECRET", "db-password"), ("FIREBASE_AUTH_DOMAIN", "acme-shop.firebaseapp.com"),
    ("OAUTH_CLIENT_ID", "1234567890-abc.apps.googleusercontent.com"), ("PASSWORD_HASH_ALGO", "argon2id"),
    ("_GITHUB_TOKEN_SECRET", "github-token"), ("AUTH_PROVIDER", "google-oidc"), ("TOKEN_ISSUER", "accounts.google.com"),
    ("API_KEY_HEADER", "x-api-key"), ("SECRET_VERSION", "latest"), ("AUTHOR", "jean.dupont"),
    ("AUTHORIZED_NETWORKS", "10.0.0.0/8"), ("FTP_PASSIVE_MODE", "enabled"), ("TOKENIZER", "wordpiece"),
    ("DB_PASSWORD", "db-password"), ("PGPASSWORD", "hunter2xyz"), ("JWT_SECRET", "Xk9fQ2mZ7pLw"), ("dbPassword", "S3cr3t!x"),
    ("CLIENT_SECRET", "GOCSPX-AbCdEf123456"), ("DB_PASSWORD_1", "S3cr3t!x"), ("x_idſ", "abcdef12"), ("TOKEN_İD", "abcdef12"),
    ("TOKENı", "abcdef12"), ("pass_é", "abcdef12"), ("AUTH_HEADER", "Bearer 7f3kQ9zL2xW"), ("auth_header", "X-Goog-Api-Key"),
    ("API_KEY_HEADERS", "authorizatİon"), ("x.header", "a-ſ"), ("client_secret", "s3cr3t-value-xyz"),
    ("JWT_SECRET", "jwt-signing-key"), ("DB_SECRET", "keyring-x"), ("--secret", "a-pass"),
    ("k", "export DB_PASS=$(gcloud secrets versions access latest --secret=db-password)\nexport DB_PASSWORD='S3cr3tPr0d!2024'"),
    ("k", "AUTH_DOMAIN=acme.firebaseapp.com TOKEN_URL=https://oauth2.googleapis.com/token API_SECRET=prod-api-key;"),
]
NAMES2 = NAMES + ["FIREBASE_AUTH_DOMAIN", "DB_PASSWORD_SECRET", "AUTHOR", "TOKENIZER", "SECRET_VERSION", "dbPassword",
                  "PGPASSWORD", "x_idſ", "TOKEN_İD", "TOKENı", "client_secrets", "auth.uri", "PASSPHRASE"]
ATOMS2 = ATOMS + ["db-password", "acme.firebaseapp.com", "--secret=", "AUTH_DOMAIN=", "_SECRET=", ")", ";", "x-api-key",
                  "ACME.COM", "a-b", "github-token", ".com", "-id=", "_ID=", "ſ", "İ", "ı"]
rnd2 = random.Random(20261210)
cases.extend(FIXED2)
for _ in range(4000):
    cases.append((rnd2.choice(NAMES2), "".join(rnd2.choice(ATOMS2) for _ in range(rnd2.randint(1, 7)))))
out = [{"name": n, "value": v, "text": [list(h) for h in scan_text(v)], "kv": [list(h) for h in scan_kv(n, v)]} for n, v in cases]
with open(os.path.join(HERE, "cases.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False)
print(len(out), "cas,", sum(1 for c in out if c["kv"]), "avec détection")
