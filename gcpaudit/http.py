"""Client REST Google Cloud en lecture seule.

Chaque appel renvoie un dict « résultat » sérialisable :
    {"status": "ok", "data": ...}
    {"status": "denied" | "disabled" | "notfound" | "error", "http": 403, "error": "...", "reason": "..."}
    (+ "quota_project": "<projet>" si la réponse en erreur a été obtenue avec le projet de quota)

Le statut est la base du principe « pas de donnée -> pas de verdict » : le moteur
d'analyse ne conclut que sur des statuts "ok".
"""
from __future__ import annotations

import collections
import json
import random
import threading
import time
from urllib.parse import urlsplit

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

QUOTA_HEADER = "x-goog-user-project"
# Projets des clients OAuth de Google (gcloud, ADC) : consommateur imposé par une API « client » (Recommender,
# Security Command Center...) appelée avec des identifiants utilisateur ou fédérés sans projet de quota. Leur quota
# est partagé par tous les utilisateurs de gcloud : un 429 qui les nomme est levé par le projet de quota.
SHARED_CONSUMERS = ("32555940559", "764086051850")
# 403 de limite de débit (Compute, BigQuery : format d'erreur historique) : relancé comme un 429
RATE_REASONS = ("rateLimitExceeded", "userRateLimitExceeded", "RATE_LIMIT_EXCEEDED")


def _shared_consumer(low: str) -> bool:
    return any(f"projects/{c}" in low or f"project {c}" in low or f"project_number:{c}" in low
               for c in SHARED_CONSUMERS)


def needs_quota(r: dict) -> bool:
    """Refus dû à l'absence de projet de quota (« requires a quota project », « billing/quota_project »,
    consommateur = client OAuth de Google, quota épuisé de ce client) : l'API veut l'en-tête x-goog-user-project."""
    code = r.get("http")
    if code not in (403, 429):
        return False
    low = str(r.get("error") or "").lower()
    if code == 403 and ("quota project" in low or "quota_project" in low):
        return True
    return _shared_consumer(low)


def quota_refused(r: dict) -> bool:
    """Refus côté projet de quota : API non activée dans ce projet, ou serviceusage.services.use manquant."""
    return r.get("http") == 403 and (r.get("status") == "disabled" or r.get("reason") == "USER_PROJECT_DENIED"
                                     or "serviceusage.services.use" in str(r.get("error") or ""))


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
                 retries: int = 4, log=None, quota_project: str | None = None):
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
        self.quota_project = quota_project or ""
        self.quota_apis: set[str] = set()  # hôtes des API qui exigent le projet de quota (appris sur leur refus)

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
        """Le projet de quota n'est envoyé qu'aux API qui l'exigent. Envoyé partout, il devient le consommateur de
        chaque appel : toute API non activée dans ce projet y est refusée, et le refus passe pour une API
        désactivée dans le projet audité. Une API refusée faute de projet de quota est rappelée avec l'en-tête,
        puis le reçoit d'emblée jusqu'à la fin de la session."""
        host = urlsplit(url).netloc.lower()
        learned = bool(self.quota_project) and host in self.quota_apis
        quota = learned
        r = self._request(method, url, params, body, quota)
        if self.quota_project and not quota and needs_quota(r):
            with self._lock:
                self.quota_apis.add(host)
            quota = True
            r = self._request(method, url, params, body, quota)
        elif learned and quota_refused(r):
            # en-tête appris sur un autre appel de cet hôte, refusé par le projet de quota : cet appel-ci (rattaché à
            # une ressource) passe peut-être sans lui, son projet étant alors le consommateur
            r2 = self._request(method, url, params, body, False)
            if not needs_quota(r2):
                return r2
        if quota and "http" in r:  # réponse en erreur du serveur, obtenue avec le projet de quota
            r["quota_project"] = self.quota_project
        return r

    def _request(self, method: str, url: str, params, body, quota: bool) -> dict:
        if self.auth_failed:
            return {"status": "error", "error": f"jeton indisponible (session expirée ?) : {self.auth_failed}"[:400]}
        kw = {"headers": {QUOTA_HEADER: self.quota_project}} if quota else {}
        err = ""
        for attempt in range(self.retries + 1):
            self._throttle()
            try:
                r = self.s.request(method, url, params=params, json=body, timeout=self.timeout, **kw)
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
            res = self._error(r)
            if r.status_code == 401 and res.get("reason") == "ACCESS_TOKEN_EXPIRED":
                # jeton expiré que rien n'a pu rafraîchir (jeton brut) : plus aucun appel, comme une session expirée
                with self._lock:
                    self.auth_failed = "jeton expiré (ACCESS_TOKEN_EXPIRED)"
                return {"status": "error", "error": f"jeton indisponible (session expirée ?) : {self.auth_failed}"}
            if r.status_code == 403 and res.get("reason") in RATE_REASONS and attempt < self.retries:
                time.sleep(min(2 ** attempt + random.random(), 30))  # limite de débit : comme un 429
                continue
            return res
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
        unreachable: list = []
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
            # emplacements injoignables (« unreachable » des listes multi-régions, « missingZones » de GKE)
            miss = d.get("unreachable") if d.get("unreachable") is not None else d.get("missingZones")
            if isinstance(miss, list):
                unreachable.extend(str(x) for x in miss)
            tok = d.get(token_field)
            if not tok:
                break
            if str(tok) in seen or page == max_pages - 1:
                truncated = True  # jeton de page répété ou plafond de pages atteint : données partielles
                break
            seen.add(str(tok))
            params[token_param] = tok
        res = {"status": "ok", "data": items}
        if unreachable:
            res["unreachable"] = unreachable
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
