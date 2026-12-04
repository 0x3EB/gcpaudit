#!/usr/bin/env python3
"""Jeu de parité du client HTTP (gcpaudit/http.py) pour le portage Go (internal/httpc).

Le VRAI http.Client Python tourne sur une fausse session qui sert, dans l'ordre, des réponses requests
construites comme par HTTPAdapter.build_response (en-têtes, encodage) ou lève une RefreshError google-auth
(échec d'obtention du jeton). Les attentes (time.sleep) sont enregistrées sans dormir, random.random vaut 0,5.
On enregistre pour chaque cas : les requêtes reçues par la session (méthode, URL, paramètres, corps), les
résultats de chaque appel, les statistiques et les attentes. Le test Go rejoue les mêmes réponses sur un
serveur httptest et compare tout.

Les erreurs réseau (exceptions de requests) ne sont pas rejouables à l'identique (messages propres à chaque
bibliothèque) : elles sont testées côté Go seulement (httpc_test.go).

Sortie : go/internal/httpc/testdata/http_parity.json
Usage : <venv>/bin/python go/internal/httpc/testdata/gen_http_parity.py   (requests et google-auth requis)
"""
from __future__ import annotations

import base64
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, ROOT)

import requests  # noqa: E402
from google.auth.exceptions import RefreshError  # noqa: E402
from requests.structures import CaseInsensitiveDict  # noqa: E402
from requests.utils import get_encoding_from_headers  # noqa: E402

from gcpaudit import http as http_mod  # noqa: E402

U = "https://api.example.test/v1/things"
JSON = {"Content-Type": "application/json; charset=UTF-8"}
HTML = {"Content-Type": "text/html; charset=utf-8"}


def R(status: int, body: object = "", headers: dict | None = None) -> dict:
    if not isinstance(body, str):
        body = json.dumps(body, ensure_ascii=False)
    return {"status": status, "headers": dict(JSON if headers is None else headers), "body": body}


def RB(status: int, raw: bytes, ctype: str | None) -> dict:
    """Réponse au corps en octets bruts (charsets, UTF-8 mal formé)."""
    return {"status": status, "headers": {} if ctype is None else {"Content-Type": ctype},
            "body_b64": base64.b64encode(raw).decode()}


def AUTH(msg):
    """Échec d'obtention du jeton (RefreshError google-auth ; Go : erreur de TokenSource.Token)."""
    return {"auth_error": msg}


def gerr(code, msg, reason="", status="PERMISSION_DENIED", metadata=None, legacy=False):
    if legacy:
        return {"error": {"code": code, "message": msg, "errors": [{"reason": reason, "domain": "global"}]}}
    e = {"code": code, "message": msg, "status": status}
    if reason:
        d = {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "googleapis.com"}
        if metadata is not None:
            d["metadata"] = metadata
        e["details"] = [{"@type": "type.googleapis.com/google.rpc.Help"}, d]
    return {"error": e}


NEED = ("Your application is authenticating by using local Application Default Credentials. The "
        "securitycenter.googleapis.com API requires a quota project, which is not set by default.")
SHARED = {"consumer": "projects/764086051850", "service": "securitycenter.googleapis.com"}
LONG = "Permission « iam.serviceAccounts.list » refusée sur la ressource. " * 9
PAGE = ("<!DOCTYPE html><html><head><title>Accès refusé</title></head><body><h1>Site bloqué par la politique "
        "de sécurité</h1><p>Catégorie : Cloud. Contactez le support informatique. " + "é" * 300 + "</p></body></html>")


def page(items, tok=None, field="items"):
    d = {field: items}
    if tok is not None:
        d["nextPageToken"] = tok
    return R(200, d)


def agg(scopes, tok=None, unreachables=None):
    d = {"items": scopes}
    if tok is not None:
        d["nextPageToken"] = tok
    if unreachables is not None:
        d["unreachables"] = unreachables
    return R(200, d)


CASES = [
    {"name": "ok", "calls": [["get", U, {"a": 1, "b": ["x", "y"], "n": None}]], "events": [R(200, {"x": 1})]},
    {"name": "ok-vide", "calls": [["get", U]], "events": [R(200, "")]},
    {"name": "ok-non-json", "calls": [["get", U]], "events": [R(200, "<html>bonjour</html>", HTML)]},
    {"name": "post", "calls": [["post", U + ":getIamPolicy", {"options": {"requestedPolicyVersion": 3}}],
                               ["post", U + ":search"]],
     "events": [R(200, {"bindings": []}), R(200, {})]},
    {"name": "503-relances", "calls": [["get", U]], "events": [R(503, gerr(503, "busy", status="UNAVAILABLE")),
                                                               R(503, "oops"), R(200, {"ok": True})]},
    {"name": "retry-after-plafond", "calls": [["get", U]],
     "events": [R(429, gerr(429, "quota"), {**JSON, "Retry-After": "120"}),
                R(503, "x", {"Retry-After": "7"}), R(502, "x", {"Retry-After": "1.5"}),
                R(500, "x", {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}), R(200, {"fin": 1})]},
    {"name": "relances-epuisees", "retries": 2, "calls": [["get", U]],
     "events": [R(503, gerr(503, "busy", status="UNAVAILABLE"))] * 3},
    {"name": "500-texte", "calls": [["get", U]], "retries": 0, "events": [R(500, "Internal error " * 60, {})]},
    {"name": "403-desactivee-consumer", "calls": [["get", U]],
     "events": [R(403, gerr(403, "Cloud Asset API has not been used in project 123 before or it is disabled.",
                            "SERVICE_DISABLED", metadata={"consumer": "projects/123",
                                                          "service": "cloudasset.googleapis.com"}))]},
    {"name": "403-consumer-long", "calls": [["get", U]],
     "events": [R(403, gerr(403, LONG, "IAM_PERMISSION_DENIED", metadata={"consumer": "projects/quota-prj"}))]},
    {"name": "403-consumer-nombre", "calls": [["get", U]],
     "events": [R(403, gerr(403, "refus", "X", metadata={"consumer": 42}))]},
    {"name": "403-metadata-non-objet", "calls": [["get", U]],
     "events": [R(403, gerr(403, "refus", "X", metadata=["a"]))]},
    {"name": "403-legacy", "calls": [["get", U]],
     "events": [R(403, gerr(403, "Access Not Configured.", "accessNotConfigured", legacy=True))]},
    {"name": "400-oauth", "calls": [["get", U]],
     "events": [R(400, {"error": "invalid_request", "error_description": "Requête invalide"})]},
    {"name": "404-message-vide", "calls": [["get", U]], "events": [R(404, {"error": {"code": 404, "message": ""}})]},
    {"name": "403-html-proxy", "calls": [["get", U], ["get", U], ["get", U]],
     "events": [R(403, PAGE, HTML), R(401, PAGE, {"Content-Type": "TEXT/HTML"}), R(404, "", HTML)]},
    {"name": "html-autres", "retries": 0, "calls": [["get", U], ["get", U], ["get", U]],
     "events": [R(403, gerr(403, "refus JSON"), HTML), R(502, PAGE, HTML), R(404, "", {})]},
    # corps d'erreur non JSON : charset annoncé (r.text), sinon UTF-8 (_body_text) ; corps JSON : r.json()
    {"name": "texte-sans-charset", "retries": 0, "calls": [["get", U]] * 3,
     "events": [R(500, PAGE, {"Content-Type": "text/html"}), RB(502, "réponse « proxy » : accès refusé".encode(), None),
                RB(404, PAGE.encode() + b"\xe9\xe2\x82", "text/html")]},
    {"name": "charsets", "retries": 0, "calls": [["get", U]] * 13,
     "events": [RB(500, b"caf\xe9 \xe0 \xff", "text/plain; charset=iso-8859-1"),
                RB(500, bytes(range(0x80, 0xA0)) + b" \xe9", "text/plain; charset=windows-1252"),
                RB(500, b"caf\xc3\xa9 \x80", "text/plain; charset=us-ascii"),
                RB(500, b"a\xe2\x82A \xff\xfe \xf0\x80\x80 \xed\xa0\x80 \xf0\x9f\x98 \xe0\x9f\x80 \xf4\x90\x80\x80 "
                         b"\xc0\xaf \xef\xbf\xbe \xf0\x9f\x98\x80 \xc3", "text/plain; charset=utf-8"),
                RB(500, b"\xe2\x82A \xff \xc3\xa9", None),
                RB(500, "accès".encode(), 'text/html; charset="UTF-8"'),
                RB(500, b"caf\xe9 \xe2\x82", "text/plain; charset=x-inconnu"),
                RB(500, b"caf\xe9", "text/plain; Charset=L1"),
                RB(500, b"caf\xe9", "text/plain; charset="),
                RB(500, b"caf\xe9 \x80", "text/plain; charset=iso.8859.1; format=flowed"),
                RB(500, b"\x80\x81 caf\xe9", "text/plain; charset='Windows_1252'"),
                RB(500, "é".encode() * 700, "text/plain; charset=utf8"),
                RB(500, b"x\xe9", "text/plain; xcharset=utf-8")]},
    {"name": "json-charsets", "retries": 0, "calls": [["get", U]] * 5,
     "events": [RB(403, '{"error": {"code": 403, "message": "accès refusé"}}'.encode("latin-1"),
                   "application/json; charset=iso-8859-1"),
                RB(403, '{"error": {"code": 403, "message": "accès refusé"}}'.encode(), "text/plain"),
                RB(403, b'{"error": {"code": 403, "message": "mal \xe2\x82 form\xc3"}}', "application/json; charset=UTF-8"),
                RB(200, '{"nom": "été"}'.encode(), "text/plain"),
                RB(404, "<html>accès refusé</html>".encode("latin-1"), "text/html; charset=iso-8859-1")]},
    # JSON lu depuis _body_text : BOM refusé par json.loads, octets invalides remplacés avant l'analyse
    {"name": "json-bom-invalide", "retries": 0, "calls": [["get", U]] * 7,
     "events": [RB(200, b'\xef\xbb\xbf{"a": 1}', "application/json; charset=UTF-8"),
                RB(200, b'\xef\xbb\xbf{"a": 1}', None),
                RB(403, '\ufeff{"error": {"code": 403, "message": "refus"}}'.encode(), "application/json; charset=UTF-8"),
                RB(200, b'{"nom": "x\xe9y \xe2\x82 \xf0\x9f\x98"}', "application/json"),
                RB(403, b'{"error": {"code": 403, "message": "acc\xe8s \xff\xfe refus\xc3"}}', None),
                RB(200, '{"nom": "été", "n": [1, 2.50, -0.0, 1E5, 12345678901234567890]}'.encode(), "text/plain"),
                RB(403, '{"error": {"code": 403, "message": "accès refusé", "message": "dernier"}}'.encode(), "text/plain")]},
    {"name": "pages", "calls": [["paged", U, "items", {"pageSize": 2}, 100]],
     "events": [page([1, 2], "t1"), page([3, 4], "t2"), page([5])]},
    {"name": "pages-plafond", "calls": [["paged", U, "items", None, 3]],
     "events": [page([1], "a"), page([2], "b"), page([3], "c")]},
    {"name": "pages-jeton-repete", "calls": [["paged", U, "items", {"filter": "x"}, 100]],
     "events": [page([1], "a"), page([2], "b"), page([3], "a")]},
    {"name": "pages-jeton-nombre", "calls": [["paged", U, "accounts", None, 100, "pageToken", "next"]],
     "events": [R(200, {"accounts": [1], "next": 5}), R(200, {"accounts": [2], "next": 0})]},
    {"name": "pages-erreur", "retries": 0, "calls": [["paged", U, "items", None, 100]],
     "events": [page([1, 2], "t1"), R(403, gerr(403, "refus"))]},
    {"name": "pages-erreur-premiere", "retries": 0, "calls": [["paged", U, "items", None, 100]],
     "events": [R(500, "boom", {})]},
    {"name": "pages-une-seule", "calls": [["paged", U, "items", None, 1]], "events": [page([1], "a")]},
    {"name": "agregat", "calls": [["aggregated", U, "instances", 100]],
     "events": [agg({"zones/a": {"instances": [{"name": "i1"}, {"name": "i2", "_scope": "x"}]},
                     "zones/b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}, "t", ["zones/c"]),
                agg({"zones/d": {"instances": [{"name": "i3"}]}}, None, ["zones/e"])]},
    {"name": "agregat-plafond", "calls": [["aggregated", U, "disks", 2]],
     "events": [agg({"zones/a": {"disks": [{"name": "d1"}]}}, "t1"),
                agg({"zones/a": {"disks": [{"name": "d2"}]}}, "t2", ["zones/x"])]},
    {"name": "agregat-jeton-repete", "calls": [["aggregated", U, "disks", 100]],
     "events": [agg({}, "t1"), agg({"zones/a": {"disks": [{"name": "d"}]}}, "t1")]},
    {"name": "jeton-definitif", "calls": [["get", U], ["get", U + "/2"], ["paged", U, "items", None, 10]],
     "events": [AUTH("('invalid_grant: Token has been expired or revoked.', {'error': 'invalid_grant'})")]},
    {"name": "jeton-reauth", "calls": [["get", U], ["post", U]],
     "events": [AUTH("Reauthentication is needed. Please run `gcloud auth application-default login`")]},
    {"name": "jeton-transitoire", "calls": [["get", U]],
     "events": [AUTH("temporarily_unavailable"), AUTH("HTTP 500"), R(200, {"ok": 1})]},
    {"name": "jeton-transitoire-epuise", "retries": 1, "calls": [["get", U], ["get", U]],
     "events": [AUTH("backend error"), AUTH("backend error " + "z" * 500), R(200, {})]},
    # projet de quota envoyé aux seules API qui l'exigent (préflights WIF réels du 2026-12-04)
    {"name": "quota-a-la-demande", "quota": "qp", "calls": [["get", U], ["get", U + "/2"], ["paged", U, "items", None, 5]],
     "events": [R(403, gerr(403, NEED, "SERVICE_DISABLED", metadata=SHARED)), R(200, {"a": 1}), R(200, {"b": 2}),
                page([1], "t"), page([2])]},
    {"name": "quota-api-non-activee-dans-le-projet-de-quota", "quota": "qp", "calls": [["get", U], ["get", U]],
     "events": [R(403, gerr(403, NEED, "SERVICE_DISABLED", metadata=SHARED)),
                R(403, gerr(403, "Security Command Center API has not been used in project qp before or it is disabled.",
                            "SERVICE_DISABLED", metadata={"consumer": "projects/987"})),
                R(403, gerr(403, "refus", "IAM_PERMISSION_DENIED"))]},
    {"name": "quota-droit-manquant", "quota": "qp", "calls": [["get", U]],
     "events": [R(403, gerr(403, "We recommend configuring the billing/quota_project setting in gcloud", "SERVICE_DISABLED",
                            metadata={"consumer": "projects/32555940559"})),
                R(403, gerr(403, "Caller does not have required permission to use project qp.", "USER_PROJECT_DENIED"))]},
    {"name": "quota-sans-projet", "calls": [["get", U], ["get", U]],
     "events": [R(403, gerr(403, NEED, "SERVICE_DISABLED", metadata=SHARED))] * 2},
    {"name": "quota-autres-refus", "quota": "qp", "calls": [["get", U], ["get", U], ["get", U], ["get", U]],
     "events": [R(403, gerr(403, "Kubernetes Engine API has not been used in project p1 before or it is disabled.",
                            "SERVICE_DISABLED", metadata={"consumer": "projects/111"})),
                R(429, gerr(429, "quota project exhausted", status="RESOURCE_EXHAUSTED")), R(401, gerr(401, "x")),
                R(404, gerr(404, "absent", status="NOT_FOUND"))], "retries": 0},
    {"name": "quota-relance-503", "quota": "qp", "retries": 1, "calls": [["get", U]],
     "events": [R(403, gerr(403, NEED, "SERVICE_DISABLED", metadata=SHARED)), R(503, "busy"), R(200, {"ok": 1})]},
    {"name": "jeton-apres-pages", "calls": [["paged", U, "items", None, 10], ["get", U]],
     "events": [page([1], "a"), AUTH("invalid_rapt")]},
]


class FakeSession:
    def __init__(self, events):
        self.events = list(events)
        self.log = []

    def request(self, method, url, params=None, json=None, timeout=None, headers=None):
        pairs = []
        for k, v in (params or {}).items():
            for x in (v if isinstance(v, list) else [v]):
                if x is not None:
                    pairs.append([k, str(x)])
        e = {"method": method, "url": url, "query": sorted(pairs), "body": json}
        if headers and http_mod.QUOTA_HEADER in headers:
            e["quota"] = headers[http_mod.QUOTA_HEADER]
        self.log.append(e)
        ev = self.events.pop(0)
        if "auth_error" in ev:
            raise RefreshError(ev["auth_error"])
        r = requests.models.Response()
        r.status_code = ev["status"]
        r.headers = CaseInsensitiveDict(ev["headers"])
        r._content = base64.b64decode(ev["body_b64"]) if "body_b64" in ev else ev["body"].encode("utf-8")
        r.encoding = get_encoding_from_headers(r.headers)
        r.url = url
        return r


def run(case):
    sleeps = []
    http_mod.time = types.SimpleNamespace(sleep=sleeps.append, monotonic=http_mod.time.monotonic)
    http_mod.random = types.SimpleNamespace(random=lambda: 0.5, uniform=lambda a, b: a)
    sess = FakeSession(case["events"])
    c = http_mod.Client(sess, retries=case.get("retries", 4), quota_project=case.get("quota"))
    results = []
    for call in case["calls"]:
        fn, args = call[0], call[1:]
        results.append(getattr(c, fn)(*args))
    assert not sess.events, f"{case['name']} : réponses non consommées"
    return {"name": case["name"], "retries": case.get("retries", 4), "calls": case["calls"],
            "events": case["events"], "requests": sess.log, "results": results,
            "stats": {str(k): v for k, v in c.stats.items()}, "sleeps": sleeps,
            "auth_failed": c.auth_failed, "quota": case.get("quota", ""), "quota_apis": len(c.quota_apis)}


def main():
    import time as _time
    http_mod.time = _time
    doc = {"cases": [run(c) for c in CASES],
           "constants": {"retry_codes": sorted(http_mod.RETRY_CODES), "max_retry_after": http_mod.MAX_RETRY_AFTER,
                         "auth_permanent": list(http_mod.AUTH_PERMANENT),
                         "fatal_net": [list(x) for x in http_mod.FATAL_NET]}}
    out = os.path.join(HERE, "http_parity.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    print(f"{out} : {len(doc['cases'])} cas")


if __name__ == "__main__":
    main()
