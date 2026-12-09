"""Updates gcpaudit/kev.py (embedded CISA Known Exploited Vulnerabilities catalogue: CVE identifiers only) from the
CISA feed, or from a copy of it. Run before each release, then regenerate the Go tables (go/PORTING.md).

Usage (from the repository root):
  python3 packaging/update_kev.py                      download the feed
  python3 packaging/update_kev.py known_exploited_vulnerabilities.json   use a downloaded copy
"""
from __future__ import annotations

import json
import os
import re
import sys
import textwrap
import urllib.request

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "gcpaudit", "kev.py")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def load(src: str | None) -> dict:
    if src:
        with open(src, encoding="utf-8") as f:
            return json.load(f)
    req = urllib.request.Request(FEED, headers={"User-Agent": "gcpaudit-update-kev"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (fixed https URL)
        return json.load(r)


def render(feed: dict) -> str:
    ids = {v["cveID"].strip() for v in feed["vulnerabilities"]}
    bad = sorted(c for c in ids if not CVE.fullmatch(c))
    if bad:
        raise SystemExit(f"unexpected identifiers in the feed: {bad[:5]}")
    ids = sorted(ids, key=lambda c: tuple(int(x) for x in c.split("-")[1:]))
    version, released = feed["catalogVersion"], feed["dateReleased"][:10]
    body = "\n".join(textwrap.wrap(" ".join(ids), 118, break_long_words=False, break_on_hyphens=False))
    return ('"""Catalogue KEV de la CISA (Known Exploited Vulnerabilities : CVE exploitées activement), embarqué :\n'
            f'identifiants seuls. Généré par packaging/update_kev.py depuis le flux de la CISA\n({FEED}),\n'
            'à relancer avant chaque version ; l\'édition Go en est générée (go/tools/gen_from_python.py).\n'
            'NE PAS MODIFIER.\n"""\n\n'
            f'VERSION = "{version}"\nRELEASED = "{released}"\n\n'
            f'CVES = frozenset("""\n{body}\n""".split())\n')


def main(argv):
    if len(argv) > 2 or (len(argv) == 2 and argv[1].startswith("-")):
        raise SystemExit(__doc__)
    feed = load(argv[1] if len(argv) == 2 else None)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(render(feed))
    print(f"{OUT}: {feed['catalogVersion']} ({len(feed['vulnerabilities'])} CVE)")


if __name__ == "__main__":
    main(sys.argv)
