#!/usr/bin/env python3
"""Table de référence first_proxy / bypassed (gcpaudit/winproxy.py) et redact_url (gcpaudit/cli.py) pour les
tests Go de internal/netx (proxy système Windows : fonctions portables, testées sur toutes les plates-formes).

Sortie : go/internal/netx/testdata/winproxy_cases.json
Usage : <venv>/bin/python go/internal/netx/testdata/gen_winproxy_cases.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..", "..")))

from gcpaudit.cli import redact_url  # noqa: E402
from gcpaudit.winproxy import bypassed, first_proxy  # noqa: E402

FP = [
    ("", "https"), ("   ", "https"), ("proxy:8080", "https"), ("proxy.corp:3128", "http"),
    ("http=a:1;https=b:2", "https"), ("http=a:1;https=b:2", "http"), ("http=a:1", "https"),
    ("https=b:2", "http"), ("ftp=f:21;socks=s:1080", "https"), ("socks=s:1080", "https"),
    ("HTTPS=B:2;HTTP=a:1", "https"), ("https=;http=a:1", "https"), ("https=b:2;https=c:3", "https"),
    ("h1:8080;h2:8080", "https"), ("h1:8080 h2:8080", "https"), ("PROXY p1:8080; DIRECT", "https"),
    ("DIRECT", "https"), ("PROXY p1:8080; PROXY p2:8080", "https"), ("HTTPS p:443", "https"),
    ("proxy p:80", "https"), ("direct", "https"), ("https://secure-proxy:443", "https"),
    ("http://user:pw@p:8080", "https"), ("  p:1  ;  ", "https"), (";;p:1;;", "https"),
    ("\tp:1\t", "https"), ("p:1\n", "https"), ("a=b=c;https=x=y", "https"), (" = ;https= z:1 ", "https"),
    ("=x:1", "https"), ("http= a:1 ", "https"), ("\x1cp:1\x1f", "https"), ("\u00a0p:1\u3000", "https"),
    ("socks5://s:1080", "https"), ("PROXY", "https"), ("Https", "https"), ("https=PROXY", "https"),
    ("https=DIRECT;http=h:1", "https"), ("\ufb00:1", "https"), ("prox\u017f:1", "https"),
]
BP = [
    ("intranet", "<local>"), ("x.corp.com", "<local>"), ("oauth2.googleapis.com", "<local>;*.corp.com"),
    ("x.corp.com", "*.corp.com"), ("X.CORP.COM", "*.Corp.Com"), ("corp.com", "*.corp.com"),
    ("cloudresourcemanager.googleapis.com", "*.googleapis.com"), ("cloudresourcemanager.googleapis.com", "*google*"),
    ("cloudresourcemanager.googleapis.com", "googleapis.com"), ("a.b", "a.?"), ("a.bc", "a.?"),
    ("10.1.2.3", "10.*"), ("10.1.2.3", "10.1.2.[0-9]"), ("10.1.2.3", "10.1.2.[!3]"), ("10.1.2.3", "10.1.2.[!4]"),
    ("host", "[a-z]ost"), ("host", "[z-a]ost"), ("host", "[!z-a]ost"), ("h-st", "h[-]st"), ("h-st", "h[a-]st"),
    ("hast", "h[a-]st"), ("hbst", "h[a-c-e]st"), ("h-st", "h[a-c-e]st"), ("hest", "h[a-c-e]st"), ("hdst", "h[a-c-e]st"),
    ("h]st", "h[]]st"), ("h]st", "h[!]]st"), ("hxst", "h[!]]st"), ("h[st", "h[st"), ("h[st", "h["),
    ("h^st", "h[^a]st"), ("hast", "h[^a]st"), ("hbst", "h[^a]st"), ("h\\st", "h[\\]st"), ("a", "*"),
    ("", "*"), ("", "<local>"), ("abc", "a**c"), ("abc", "a*b*c*"), ("ab", "a*b*c*"), ("a.b.c", "a*c"),
    ("x", "  ;  ; "), ("x", ""), ("x.y", " x.y "), ("x.y", "a;x.y"), ("x.y", "a x.y"), ("é.corp", "é.*"),
    ("É.corp", "é.*"), ("h", "[!]"), ("h!", "h[!]"), ("hb", "h[!a-c]"), ("hd", "h[!a-c]"), ("h-", "h[!-]"),
    ("h/x", "h*x"), ("a\nb", "a*b"), ("ab", "a?b"), ("a.b", "a[.]b"), ("aXb", "a[A-Z]b"), ("axb", "a[A-Z]b"),
    ("a&b", "a[&]b"), ("a~b", "a[~~]b"), ("a|b", "a[||]b"), ("a-b", "a[--]b"), ("a-b", "a[!--]b"),
    ("abc", "[a-][b-]c"), ("-bc", "[a-][b-]c"), ("b", "[a-c-]"), ("-", "[a-c-]"), ("d", "[a-c-]"),
]
RU = ["", "http://p:8080", "http://u:pw@p:8080", "u:pw@p:8080", "http://u:p@ss@h:1", "socks5://a@b",
      "://x@y", "noat", "http://p:8080/a@b"]

doc = {
    "first_proxy": [[s, sc, first_proxy(s, sc)] for s, sc in FP],
    "bypassed": [[h, b, bypassed(h, b)] for h, b in BP],
    "redact_url": [[u, redact_url(u)] for u in RU],
}
with open(os.path.join(HERE, "winproxy_cases.json"), "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print(f"winproxy_cases.json : {sum(len(v) for v in doc.values())} cas")
