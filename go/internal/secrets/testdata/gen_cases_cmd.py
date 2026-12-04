#!/usr/bin/env python3
"""Cas différentiels ciblés secrets.py (Python) -> testdata/cases_cmd.json pour secrets/cmd_test.go. Déterministe.

Complète gen_cases.py : motif « Mot de passe en ligne de commande » (sshpass / mysql « -p » sensible à la casse,
ConvertTo-SecureString [-String], -AsPlainText -Force -String, valeur sans tiret initial, guillemets non
fermés), affectations, et repli de casse Python (re.I : i/I équivalent aussi à İ U+0130 et ı U+0131).
"""
import json, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..", "..")))
from gcpaudit.secrets import scan_kv, scan_text  # noqa: E402

FIXED = [
    ("k", "mysql -u root -pR00tPw2024 db && mysql -u r -p'Passw0rd$1' db"),
    ("k", "mysql -h db -P 3306 -u app -pS3cr3tPw"), ("k", "mysql -u root -P'S3cr3tPass'"),
    ("k", "sshpass -p 'Hidden99' ssh x"), ("k", "sshpass -P Hidden99 ssh x"), ("k", "SSHPASS -p Hidden99"),
    ("k", '$p = ConvertTo-SecureString "P@ssw0rd!" -AsPlainText -Force'),
    ("k", "ConvertTo-SecureString -String 'P@ssw0rd!' -AsPlainText -Force"),
    ("k", 'ConvertTo-SecureString -AsPlainText -Force -String "P@ssw0rd!"'),
    ("k", "convertto-securestring -string Secr3tVal -asplaintext -force"),
    ("k", "ConvertTo-SecureString $env:PW -AsPlainText -Force"), ("k", "ConvertTo-SecureString -Key $k"),
    ("k", "--password -x --password=-abc --password=Abcd1234"), ("k", "PGPASSWORD=-dash PGPASSWORD=Ok1234"),
    ("k", "net user bob -add"), ("k", "net user bob Sup3rPw! /add"),
    ("k", "mysql -u root -p'abc"), ("k", 'mysql -p"S3cr3t\' x'), ("k", "mysql -pab"), ("k", "mysql -p'$VAR'"),
    ("PRİVATE_KEY", "abcdefgh123"), ("k", "PRİVATE_KEY=abcdefgh123"), ("k", "APİ_KEY: zyx98765"),
    ("k", "ClİENT_SECRET=Q1w2e3r4t5"), ("k", "credentıals='Zz9Yy8Xx7'"), ("k", "İ.TOKEN=abcdef1234"),
    ("k", "ıTOKEN=abcdef1234"), ("k", "ConvertTo-SecureStrİng 'Pa55word!'"), ("k", "-AsPlaınText -Force -Strıng Pa55word!"),
    ("clıent_secret", "abcdefgh1"), ("connectİon_str", "abcdefgh1"), ("apİkey", "abcdefgh1"), ("ſecret", "abcdefgh1"),
    ("K_TOKEN", "abcdefgh1"), ("k", "PAſSWORD=abcdef12"), ("k", "TOKEN=İİİİİİ"), ("k", "TOKEN=ıIiİ12"),
]
ATOMS = ["mysql", "MySQL", "sshpass", " ", " ", "\t", "\n", " -p", " -P", "-p", "-P", "'", '"', "$", "-", "=", ":",
         "ConvertTo-SecureString", "convertto-securestring", " -String ", " -string ", "-AsPlainText", " -Force",
         " -AsPlainText -Force -String ", "--password=", "--password ", "PGPASSWORD=", "net user bob ", "net user ",
         "S3cr3t!x", "P@ss", "abcd", "-abcd", "-x", "Pa55$w", "3306", "true", "${PW}", "changeme", "xxxx",
         "é", "_", "İ", "ı", "I", "i", "ſ", "K", "PRİVATE_KEY", "APİ_KEY", "CLİENT_SECRET", "credentıals", "TOKEN",
         "Strİng", "Plaın", "x.secret", "abcdefgh", "'abcdefgh'", '"abcdefgh"', "-----BEGIN RSA PRIVATE KEY-----",
         "AKIA" "ABCDEFGHIJKLMNOP", "ghp_" + "x" * 31, "postgres://u:", "pw1234@h"]
NAMES = ["", "DB_PASSWORD", "note", "apİkey", "clıent_secret", "PRİVATE", "x", "Token", "privé_key", "connectİon"]

rnd = random.Random(20261204)
cases = list(FIXED)
for _ in range(5000):
    cases.append((rnd.choice(NAMES), "".join(rnd.choice(ATOMS) for _ in range(rnd.randint(1, 10)))))
out = [{"name": n, "value": v, "text": [list(h) for h in scan_text(v)], "kv": [list(h) for h in scan_kv(n, v)]} for n, v in cases]
with open(os.path.join(HERE, "cases_cmd.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False)
print(len(out), "cas,", sum(1 for c in out if c["kv"]), "avec détection")
