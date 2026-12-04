"""Neutralise les faux jetons des données de test générées (à lancer après chaque régénération, cf. PORTING.md).

Les corpus de test contiennent des milliers de faux secrets au format exact des fournisseurs (clé d'API Google, clés
Stripe, jetons GitLab / Slack / GitHub, jetons OAuth Google, identifiants AWS) : la détection de secrets du dépôt public
(GitHub push protection) les prendrait pour de vrais secrets. Le premier caractère de chaque jeton est donc encodé :

  * JSON relu par les tests : échappement JSON (« \\u0041Iza… ») — valeur décodée identique, aucun changement de test ;
  * références comparées octet pour octet (rapports attendus du paquet report) : marqueur « @TOKEN:A@Iza… », décodé
    par expected() dans internal/report/report_test.go.

Idempotent ; le test Go TestNoRawProviderTokens (go/neutral_test.go) vérifie qu'aucun jeton n'est resté en clair.
Usage (depuis la racine du dépôt) : python3 go/tools/neutralize_tokens.py
"""
from __future__ import annotations

import os
import re
import sys

GO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Même liste que go/neutral_test.go
TOKEN = re.compile(
    r"AIza(?=[0-9A-Za-z_\-]{35})"
    r"|(?:sk|rk)_live_"
    r"|glpat-"
    r"|xox[abposr]-"
    r"|gh[pousr]_(?=[A-Za-z0-9]{20})|github_pat_"
    r"|ya29\.(?=[0-9A-Za-z_\-]{20})"
    r"|(?:AKIA|ASIA)(?=[0-9A-Z]{16})"
)
# Rapports attendus comparés octet pour octet (report_test.go)
BYTE_REFS = re.compile(r"internal/report/testdata/(cases|index)/[^/]+/(findings\.json|report\.html|"
                       r"consolidated\.json|index\.html)$")


def neutralize(text: str, marker: bool) -> str:
    def repl(m):
        s = m.group(0)
        return (f"@TOKEN:{s[0]}@" if marker else f"\\u{ord(s[0]):04x}") + s[1:]
    return TOKEN.sub(repl, text)


def main() -> int:
    changed = 0
    for root, dirs, files in os.walk(GO):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        for f in files:
            if not (f.endswith(".json") or f.endswith(".html")):
                continue
            p = os.path.join(root, f)
            rel = os.path.relpath(p, GO).replace(os.sep, "/")
            marker = bool(BYTE_REFS.search(rel))
            if f.endswith(".html") and not marker:
                continue
            with open(p, encoding="utf-8", newline="") as fh:
                old = fh.read()
            new = neutralize(old, marker)
            if new != old:
                with open(p, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new)
                changed += 1
                print(f"neutralisé : {rel}")
    print(f"{changed} fichier(s) modifié(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
