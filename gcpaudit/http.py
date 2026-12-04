"""Client REST Google Cloud en lecture seule.

Chaque appel renvoie un dict « résultat » sérialisable :
    {"status": "ok", "data": ...}
    {"status": "denied" | "disabled" | "notfound" | "error", "http": 403, "error": "...", "reason": "..."}

Le statut est la base du principe « pas de donnée -> pas de verdict » : le moteur
d'analyse ne conclut que sur des statuts "ok".
"""
from __future__ import annotations

import collections
import json
import random
import threading
import time

RETRY_CODES = {429, 500, 502, 503, 504}
MAX_RETRY_AFTER = 60  # s : un Retry-After plus long n'est pas honoré tel quel

# Erreurs réseau définitives : relancer ne sert à rien (15 s perdues par appel) ; message explicite.
# Motifs propres au message d'erreur, jamais à l'URL citée (un motif « 407 » seul prendrait pour un refus du proxy
# toute erreur sur une URL contenant 407, ex. projet prod-407) ; http.client : « Tunnel connection failed: 407 <motif> ».
FATAL_NET = (
    ("Tunnel connection failed: 407", "le proxy exige une authentification (NTLM / Kerberos non pris en charge) : passer par un proxy sans "
            "authentification ou --proxy http://utilisateur:motdepasse@hôte:port"),
    ("Proxy Authentication Required", "le proxy exige une authentification : --proxy http://utilisateur:motdepasse@hôte:port"),
    ("CERTIFICATE_VERIFY_FAILED", "certificat TLS non reconnu (proxy d'inspection ?) : AC de l'entreprise via "
                                  "REQUESTS_CA_BUNDLE, ou --insecure en dernier recours"),
    ("NameResolutionError", "nom DNS non résolu : proxy obligatoire ? (--proxy hôte:port)"),
    ("Failed to resolve", "nom DNS non résolu : proxy obligatoire ? (--proxy hôte:port)"),
    ("getaddrinfo failed", "nom DNS non résolu : proxy obligatoire ? (--proxy hôte:port)"),
)
# Échec définitif d'obtention de jeton (session fédérée expirée, refresh token révoqué...) : on arrête d'appeler.
AUTH_PERMANENT = ("invalid_grant", "invalid_rapt", "reauth", "Reauthentication", "expired", "revoked",
                  "unauthorized_client", "invalid_client")


def _classify(code: int, msg: str, reason: str) -> str:
    low = msg.lower()
    if code == 403 and (
        reason in ("SERVICE_DISABLED", "accessNotConfigured")
        or "has not been used in project" in low
        or "it is disabled" in low
        or "api has not been used" in low
    ):
        return "disabled"
    if code in (401, 403):
        return "denied"
    if code == 404:
        return "notfound"
    return "error"


def _is_auth_error(e) -> bool:
    """Échec d'obtention du jeton (google-auth RefreshError / OAuthError, AuthError de gcpaudit)."""
    names = {t.__name__ for t in type(e).__mro__}
    return bool(names & {"RefreshError", "OAuthError", "ReauthFailError", "AuthError", "UserAccessTokenError"})


class Client:
    def __init__(self, session, delay: float = 0.0, jitter: float = 0.0, timeout: int = 60,
                 retries: int = 4, log=None):
        self.s = session
        self.delay = delay
        self.jitter = jitter
        self.timeout = timeout
        self.retries = retries
        self.log = log or (lambda *_: None)
        self.stats = collections.Counter()
        self._lock = threading.Lock()
        self._last = 0.0
        self.auth_failed = ""  # message si l'obtention du jeton a échoué de façon définitive

    # -- bas niveau ---------------------------------------------------------
    def _throttle(self) -> None:
        if not self.delay and not self.jitter:
            return
        with self._lock:
            wait = self.delay + random.uniform(0, self.jitter) - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()

    def request(self, method: str, url: str, params=None, body=None) -> dict:
        if self.auth_failed:
            return {"status": "error", "error": f"jeton indisponible (session expirée ?) : {self.auth_failed}"[:400]}
        err = ""
        for attempt in range(self.retries + 1):
            self._throttle()
            try:
                r = self.s.request(method, url, params=params, json=body, timeout=self.timeout)
            except Exception as e:  # réseau, échec d'obtention du jeton (google-auth), proxy...
                err = f"{type(e).__name__}: {e}"
                with self._lock:
                    self.stats["exception"] += 1
                auth = _is_auth_error(e)
                if auth and any(x in err for x in AUTH_PERMANENT):
                    self.auth_failed = err[:300]
                    return {"status": "error", "error": f"jeton indisponible (session expirée ?) : {err}"[:400]}
                hint = next((h for k, h in FATAL_NET if k in err), None)
                if hint:
                    return {"status": "error", "error": f"{hint} — {err}"[:400]}
                if attempt < self.retries:
                    time.sleep(min(2 ** attempt, 20))
                    continue
                return {"status": "error", "error": err[:400]}
            with self._lock:
                self.stats[r.status_code] += 1
            if r.status_code in RETRY_CODES and attempt < self.retries:
                ra = r.headers.get("Retry-After", "")
                wait = float(ra) if ra.isdigit() else min(2 ** attempt + random.random(), 30)
                time.sleep(min(wait, MAX_RETRY_AFTER))
                continue
            if r.status_code < 300:
                try:
                    return {"status": "ok", "data": json.loads(self._body_text(r)) if r.content else {}}
                except ValueError:
                    return {"status": "error", "http": r.status_code, "error": "réponse non JSON"}
            return self._error(r)
        return {"status": "error", "error": err or "retries épuisés"}

    @staticmethod
    def _body_text(r) -> str:
        """Corps de réponse en texte : charset annoncé, sinon UTF-8 (requests décode un text/* sans charset en
        ISO-8859-1, ce qui abîme les accents d'une page de proxy, et r.json() fait de même pour un JSON servi en
        text/plain). Le JSON est lu depuis ce texte avec le module json standard (r.json() prendrait simplejson
        s'il est installé)."""
        if "charset=" in (r.headers.get("Content-Type") or "").lower():
            return r.text
        return (r.content or b"").decode("utf-8", errors="replace")

    @staticmethod
    def _error(r) -> dict:
        code = r.status_code
        text = Client._body_text(r)
        msg = text[:600]
        reason = ""
        consumer = ""
        try:
            j = json.loads(text)
            e = j.get("error", {}) if isinstance(j, dict) else {}
            if isinstance(e, dict):
                msg = e.get("message", msg) or msg
                for d in e.get("details", []) or []:
                    if isinstance(d, dict) and d.get("reason"):
                        reason = d["reason"]
                        consumer = str(((d.get("metadata") or {}) if isinstance(d.get("metadata"), dict) else {})
                                       .get("consumer") or "")
                        break
                if not reason:
                    for x in e.get("errors", []) or []:
                        if isinstance(x, dict) and x.get("reason"):
                            reason = x["reason"]
                            break
            elif isinstance(e, str):
                msg = j.get("error_description", e)
        except ValueError:
            ctype = (r.headers.get("Content-Type") or "").lower()
            if code in (401, 403, 404) and "html" in ctype:
                # page HTML d'un proxy (blocage, authentification) : ce n'est pas un refus de l'API Google
                return {"status": "error", "http": code, "error": f"réponse HTML (page d'un proxy ?) : {msg[:300]}",
                        "reason": ""}
        if consumer:  # projet dont le quota est consommé (projet de quota si --quota-project) : à afficher
            msg = f"{str(msg)[:330]} [projet consommateur : {consumer}]"
        return {"status": _classify(code, msg, reason), "http": code, "error": str(msg)[:400], "reason": reason}

    # -- helpers ------------------------------------------------------------
    def get(self, url: str, params=None) -> dict:
        return self.request("GET", url, params=params)

    def post(self, url: str, body=None, params=None) -> dict:
        return self.request("POST", url, params=params, body=body if body is not None else {})

    def paged(self, url: str, field: str, params=None, max_pages: int = 100,
              token_param: str = "pageToken", token_field: str = "nextPageToken") -> dict:
        """Liste paginée ; renvoie data = liste concaténée de `field`."""
        items: list = []
        params = dict(params or {})
        seen, truncated = set(), False
        for page in range(max_pages):
            r = self.get(url, params)
            if r["status"] != "ok":
                if items:
                    r["partial_count"] = len(items)
                return r
            d = r["data"] or {}
            v = d.get(field)
            if isinstance(v, list):
                items.extend(v)
            tok = d.get(token_field)
            if not tok:
                break
            if str(tok) in seen or page == max_pages - 1:
                truncated = True  # jeton de page répété ou plafond de pages atteint : données partielles
                break
            seen.add(str(tok))
            params[token_param] = tok
        res = {"status": "ok", "data": items}
        if truncated:
            res["truncated"] = True
        return res

    def aggregated(self, url: str, kind: str, max_pages: int = 100) -> dict:
        """compute aggregatedList : aplatit items[scope][kind]."""
        items: list = []
        unreachable: list = []
        params = {"returnPartialSuccess": "true", "maxResults": 500}
        seen, truncated = set(), False
        for page in range(max_pages):
            r = self.get(url, params)
            if r["status"] != "ok":
                return r
            d = r["data"] or {}
            for scope, v in (d.get("items") or {}).items():
                for it in (v or {}).get(kind, []) or []:
                    it.setdefault("_scope", scope)
                    items.append(it)
            unreachable.extend(d.get("unreachables") or [])
            tok = d.get("nextPageToken")
            if not tok:
                break
            if str(tok) in seen or page == max_pages - 1:
                truncated = True
                break
            seen.add(str(tok))
            params["pageToken"] = tok
        res = {"status": "ok", "data": items}
        if unreachable:
            res["unreachable"] = unreachable
        if truncated:
            res["truncated"] = True
        return res
