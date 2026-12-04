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
out = [{"name": n, "value": v, "text": [list(h) for h in scan_text(v)], "kv": [list(h) for h in scan_kv(n, v)]} for n, v in cases]
with open(os.path.join(HERE, "cases.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False)
print(len(out), "cas,", sum(1 for c in out if c["kv"]), "avec détection")
