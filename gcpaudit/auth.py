"""Modes d'authentification.

  adc         Application Default Credentials (gcloud auth application-default login,
              GOOGLE_APPLICATION_CREDENTIALS, métadonnées GCE/Cloud Shell)
  gcloud      jeton de `gcloud auth print-access-token` (rafraîchi automatiquement)
  key         fichier de clé JSON d'un compte de service
  token       jeton d'accès OAuth brut (--token ou variable GCPAUDIT_TOKEN), non rafraîchi
  browser     connexion Google dans le navigateur (OAuth « application installée », retour sur 127.0.0.1,
              PKCE) : aucun outil requis sur le poste, jetons gardés en mémoire uniquement
  workforce   identité fédérée (Workforce Identity Federation : Entra ID, Okta...) dans le navigateur,
              comme gcloud auth login --login-config ; --workforce = URL de connexion auth.cloud.google/signin/...

  --impersonate SA  s'applique par-dessus adc / gcloud / key (iam.serviceAccounts.getAccessToken)
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys

SCOPE_FULL = "https://www.googleapis.com/auth/cloud-platform"
SCOPE_RO = "https://www.googleapis.com/auth/cloud-platform.read-only"


# Client OAuth « application installée » public de Google Cloud SDK (celui de `gcloud auth login`, publié dans le
# code source de gcloud) : même écran de consentement (« Google Cloud SDK ») et mêmes quotas que gcloud. Remplaçable
# par --oauth-client client_secret.json (client OAuth « Application de bureau » créé dans un projet à soi).
GCLOUD_CLIENT = ("32555940559.apps.googleusercontent.com", "ZmssLNjJy2998hD4CTg2ejr2")
AUTH_URI = "https://accounts.google.com/o/oauth2/auth"
TOKEN_URI = "https://oauth2.googleapis.com/token"
SCOPE_ID = ["openid", "https://www.googleapis.com/auth/userinfo.email"]
PORTS = range(8085, 8185)  # plage de ports de retour utilisée par gcloud


class AuthError(Exception):
    pass


USER_AGENT = "gcpaudit"  # remplacé par la CLI (gcpaudit/<version> ou --user-agent)
# Connexion directe imposée : la CLI a résolu le proxy système en DIRECT (script PAC, exclusion) ; voir _pin.
PROXY_DIRECT = False


def _pin(s, proxy: str | None, insecure: bool):
    """Impose à chaque requête de la session le proxy choisi (--proxy ou proxy système résolu), la connexion directe
    décidée par le proxy système, et --insecure. requests laisse sinon un proxy d'environnement (HTTPS_PROXY...) ou
    du registre Windows écraser s.proxies, et une variable REQUESTS_CA_BUNDLE écraser verify=False. Sans choix
    explicite (proxy d'environnement ou aucun), le comportement de requests est inchangé (NO_PROXY compris)."""
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    if insecure:
        s.verify = False
    if not (proxy or PROXY_DIRECT or insecure):
        return s
    fixed = {"http": proxy, "https": proxy} if proxy else {}
    pinned = bool(proxy or PROXY_DIRECT)
    merge_env = s.merge_environment_settings

    def merge(url, proxies, stream, verify, cert):
        r = merge_env(url, proxies, stream, verify, cert)
        if pinned:
            r["proxies"] = dict(fixed)
        if insecure:
            r["verify"] = False
        return r

    s.merge_environment_settings = merge
    if pinned:
        s.rebuild_proxies = lambda prepared_request, proxies: dict(fixed)  # redirections : même proxy
    return s


def http_session(proxy: str | None = None, insecure: bool = False):
    import requests
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT  # échanges de jetons : même empreinte que les appels d'API
    return _pin(s, proxy, insecure)


def _now():
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)  # google-auth : datetime UTC naïf


def oauth_client(spec: str | None):
    """(client_id, client_secret) : client gcloud par défaut, ou fichier client_secret*.json (Application de bureau)."""
    if not spec or spec == "gcloud":
        return GCLOUD_CLIENT
    try:
        with open(spec, encoding="utf-8") as f:
            j = json.load(f)
        c = j.get("installed") or j.get("web") or j
        return c["client_id"], c.get("client_secret", "")
    except (OSError, ValueError, KeyError, AttributeError) as e:
        raise AuthError(f"--oauth-client : fichier client OAuth illisible ({e})") from e


def _jwt_email(id_token: str | None) -> str | None:
    try:
        payload = id_token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("email")
    except Exception:
        return None


def browser_login(scopes, client=GCLOUD_CLIENT, proxy=None, insecure=False, timeout=300, log=print,
                  open_browser=None, auth_uri=AUTH_URI, token_uri=TOKEN_URI):
    """Compte Google dans le navigateur (accounts.google.com). Rien n'est écrit sur disque."""
    cid, csec = client
    t = _oauth_flow(scopes, client, proxy, insecure, timeout, log, open_browser, auth_uri, token_uri,
                    extra={"prompt": "select_account consent"}, optional=SCOPE_ID)
    from google.oauth2 import credentials as oauth2
    creds = oauth2.Credentials(
        token=t["access_token"], refresh_token=t.get("refresh_token"), token_uri=token_uri, client_id=cid,
        client_secret=csec, scopes=scopes,
        expiry=_now() + dt.timedelta(seconds=int(t.get("expires_in", 3600)) - 60))
    return creds, _jwt_email(t.get("id_token")), bool(t.get("refresh_token"))


def _oauth_flow(scopes, client, proxy, insecure, timeout, log, open_browser, auth_uri, token_uri,
                extra=None, basic=False, optional=()):
    """Flux OAuth « application installée » : ouvre le navigateur, reçoit le code sur http://localhost:<port>/,
    l'échange (PKCE) contre les jetons. basic : client authentifié en HTTP Basic (STS, identités fédérées)."""
    import threading
    import urllib.parse
    import webbrowser
    from http.server import BaseHTTPRequestHandler, HTTPServer

    cid, csec = client
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    got: dict = {}
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).items()}
            if not ({"code", "error"} & q.keys()):
                self.send_response(404)
                self.end_headers()
                return
            if q.get("state") != state:  # réponse qui ne vient pas de notre demande : ignorée
                self.send_response(400)
                self.end_headers()
                return
            got.update(q)
            ok = "code" in q
            msg = ("Authentification terminée. Tu peux fermer cet onglet et revenir à la console gcpaudit."
                   if ok else f"Authentification refusée ({q.get('error')}). Reviens à la console gcpaudit.")
            body = (f"<!DOCTYPE html><meta charset='utf-8'><title>gcpaudit</title>"
                    f"<p style='font:16px sans-serif;margin:3em'>{msg}</p>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            done.set()

        def log_message(self, *a):
            pass

    class Server(HTTPServer):
        allow_reuse_address = False  # sous Windows, SO_REUSEADDR permettrait de partager un port déjà pris

    srv = port = None
    for port in PORTS:
        try:
            srv = Server(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    if srv is None:
        raise AuthError(f"aucun port local libre entre {PORTS.start} et {PORTS.stop - 1} pour recevoir la réponse")
    redirect = f"http://localhost:{port}/"
    url = auth_uri + "?" + urllib.parse.urlencode({
        "client_id": cid, "redirect_uri": redirect, "response_type": "code", "scope": " ".join(scopes),
        "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
        "access_type": "offline", **(extra or {})})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        log("[*] Connexion : le navigateur va s'ouvrir. S'il ne s'ouvre pas, copie ce lien dans un navigateur "
            "de CE poste :")
        log(f"    {url}")
        try:
            (open_browser or webbrowser.open)(url)
        except Exception:
            pass
        deadline = _now() + dt.timedelta(seconds=timeout)
        while not done.wait(0.5):  # attente courte en boucle : Ctrl+C reste actif sous Windows
            if _now() > deadline:
                raise AuthError(f"pas de réponse du navigateur en {timeout} s")
    finally:
        srv.shutdown()
        srv.server_close()
    if "error" in got:
        raise AuthError(f"connexion refusée ou annulée : {got['error']}")

    import requests
    data = {"code": got["code"], "redirect_uri": redirect, "grant_type": "authorization_code",
            "code_verifier": verifier}
    if not basic:
        data.update({"client_id": cid, "client_secret": csec})
    try:
        r = http_session(proxy, insecure).post(token_uri, timeout=60, data=data,
                                               auth=(cid, csec) if basic else None)
    except requests.RequestException as e:
        raise AuthError(f"impossible de joindre {urllib.parse.urlsplit(token_uri).netloc} ({type(e).__name__}) : "
                        "vérifier le proxy (--proxy) ou l'inspection TLS") from e
    if r.status_code != 200:
        raise AuthError(f"échange du code refusé (HTTP {r.status_code}) : {r.text[:300]}")
    t = r.json()
    granted = set((t.get("scope") or " ".join(scopes)).split())
    missing = [s for s in scopes if s not in optional and s not in granted]
    if missing:
        raise AuthError("accès non accordé : " + ", ".join(missing) + " (relancer et cocher l'accès Google Cloud)")
    return t


# ------------------------------------------------------------------ identité fédérée (Workforce Identity Federation)
# Même flux que `gcloud auth login --login-config=...` (googlecloudsdk 594, workforce_login_config.py / flow.py) :
# autorisation sur auth.cloud.google avec provider_name, échange et rafraîchissement sur STS (client en HTTP
# Basic), identité par introspection STS (champ « username »).
WF_AUTH_URL = "https://auth.cloud.google/authorize"
WF_TOKEN_URL = "https://sts.googleapis.com/v1/oauthtoken"
WF_TOKEN_INFO_URL = "https://sts.googleapis.com/v1/introspect"
WF_SCOPES = ["https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/appengine.admin",
             "https://www.googleapis.com/auth/sqlservice.login", "https://www.googleapis.com/auth/compute"]
# Identifiants Google : minuscules, chiffres, tirets (le reste d'un lien enrobé est ignoré).
_PROVIDER_RE = re.compile(r"locations/[a-z0-9-]+/workforcePools/[a-z0-9-]+/providers/[a-z0-9-]+")


def _unwrap_link(s: str) -> str:
    """Retire l'enrobage Proofpoint URL Defense v1/v2 (u=..., « / » codé « _ », « % » codé « - ») ; le format v3
    (urldefense.com/v3/__<lien>__;...) garde le chemin en clair."""
    import urllib.parse
    low = s.lower()
    if "urldefense" not in low or "u=" not in s or not ("/v2/url" in low or "/v1/url" in low):
        return s
    u = s[s.index("u=") + 2:].split("&", 1)[0]
    if "/v2/url" in low:
        u = u.translate(str.maketrans("-_", "%/"))
    return urllib.parse.unquote(u)


def _trusted_endpoint(u: str) -> bool:
    import urllib.parse
    p = urllib.parse.urlsplit(u)
    h = (p.hostname or "").lower()
    return p.scheme == "https" and (h.endswith(".googleapis.com") or h == "auth.cloud.google")


def parse_workforce(spec: str) -> dict:
    """URL de connexion console (https://auth.cloud.google/signin/locations/...), nom du fournisseur, audience
    ou fichier login-config gcloud -> {provider, auth_url, token_url, token_info_url}."""
    import urllib.parse
    spec = (spec or "").strip().strip("'\"")
    w = {"auth_url": WF_AUTH_URL, "token_url": WF_TOKEN_URL, "token_info_url": WF_TOKEN_INFO_URL}
    if os.path.isfile(spec):
        try:
            with open(spec, encoding="utf-8") as f:
                c = json.load(f)
        except (OSError, ValueError) as e:
            raise AuthError(f"fichier de configuration illisible : {e}") from e
        if c.get("type") != "external_account_authorized_user_login_config":
            raise AuthError(f"{spec} n'est pas une configuration de connexion gcloud "
                            "(external_account_authorized_user_login_config)")
        for k in ("auth_url", "token_url", "token_info_url"):
            if c.get(k):
                if not _trusted_endpoint(c[k]):
                    raise AuthError(f"point d'accès refusé dans {spec} : {c[k]} (seuls *.googleapis.com et "
                                    "auth.cloud.google sont acceptés)")
                w[k] = c[k]
        spec = c.get("audience", "")
    m = _PROVIDER_RE.search(urllib.parse.unquote(_unwrap_link(spec)))
    if not m:
        raise AuthError(f"identité fédérée : fournisseur introuvable dans « {spec} » (attendu : URL "
                        "https://auth.cloud.google/signin/locations/global/workforcePools/<pool>/providers/"
                        "<fournisseur>..., ou locations/global/workforcePools/<pool>/providers/<fournisseur>)")
    w["provider"] = m.group(0)
    return w


def workforce_login(spec, proxy=None, insecure=False, timeout=300, log=print, open_browser=None):
    """Connexion fédérée : (credentials, identité, rafraîchissable)."""
    w = parse_workforce(spec)
    t = _oauth_flow(WF_SCOPES, GCLOUD_CLIENT, proxy, insecure, timeout, log, open_browser, w["auth_url"],
                    w["token_url"], extra={"provider_name": w["provider"]}, basic=True, optional=WF_SCOPES[1:])
    from google.auth import external_account_authorized_user as eaau
    cid, csec = GCLOUD_CLIENT
    creds = eaau.Credentials(
        token=t["access_token"], expiry=_now() + dt.timedelta(seconds=int(t.get("expires_in", 3600)) - 60),
        refresh_token=t.get("refresh_token"), audience="//iam.googleapis.com/" + w["provider"],
        client_id=cid, client_secret=csec, token_url=w["token_url"], token_info_url=w["token_info_url"])
    who = None
    try:
        r = http_session(proxy, insecure).post(w["token_info_url"], timeout=30, auth=(cid, csec), data={
            "token": t["access_token"], "token_type_hint": "urn:ietf:params:oauth:token-type:access_token"})
        if r.ok and r.json().get("active"):
            who = r.json().get("username")
    except Exception:
        pass
    return creds, who or w["provider"], bool(t.get("refresh_token"))


def _gcloud_bin() -> str:
    for name in ("gcloud", "gcloud.cmd"):
        p = shutil.which(name)
        if p:
            return p
    raise AuthError("gcloud introuvable dans le PATH (installer Google Cloud SDK, ou --auth browser / key)")


def _gcloud_token(impersonate: str | None = None) -> str:
    cmd = [_gcloud_bin(), "auth", "print-access-token"]
    if impersonate:
        cmd.append(f"--impersonate-service-account={impersonate}")
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                             shell=(sys.platform == "win32" and cmd[0].lower().endswith(".cmd")))
    except (OSError, subprocess.TimeoutExpired) as e:
        raise AuthError(f"échec gcloud : {e}") from e
    if out.returncode != 0:
        raise AuthError("gcloud auth print-access-token a échoué :\n" + out.stderr.strip()[-800:])
    tok = out.stdout.strip().splitlines()[-1].strip() if out.stdout.strip() else ""
    if not tok:
        raise AuthError("gcloud n'a renvoyé aucun jeton (lancer `gcloud auth login`)")
    return tok


def _gcloud_credentials(impersonate: str | None):
    from google.oauth2 import credentials as oauth2

    def refresh_handler(request, scopes):  # signature attendue par google-auth
        tok = _gcloud_token(impersonate)
        return tok, _now() + dt.timedelta(minutes=50)

    tok, exp = refresh_handler(None, None)
    # sans projet de quota : http.Client l'ajoute aux seules API qui l'exigent (with_quota_project() perdrait le
    # refresh_handler)
    return oauth2.Credentials(token=tok, expiry=exp, refresh_handler=refresh_handler)


def build_credentials(mode: str, key_file: str | None = None, impersonate: str | None = None,
                      token: str | None = None, quota_project: str | None = None,
                      readonly_scope: bool = False, oauth_client_spec: str | None = None,
                      proxy: str | None = None, insecure: bool = False, log=print, workforce: str | None = None):
    """Renvoie (credentials, description_textuelle)."""
    try:
        import google.auth
        import google.auth.exceptions
        from google.auth import impersonated_credentials
        from google.oauth2 import credentials as oauth2
        from google.oauth2 import service_account
    except ImportError as e:  # pragma: no cover
        raise AuthError("module google-auth absent : pip install google-auth requests") from e

    scope = SCOPE_RO if readonly_scope else SCOPE_FULL
    desc = mode

    if readonly_scope and mode in ("workforce", "gcloud", "token"):
        log(f"[!] --readonly-scope sans effet en mode {mode} : la portée est fixée par le jeton obtenu "
            "(lecture seule garantie seulement par les rôles accordés).")
    if mode == "gcloud":
        if impersonate:
            # gcloud gère lui-même l'impersonation
            creds = _gcloud_credentials(impersonate)
            desc = f"gcloud (impersonation {impersonate})"
            impersonate = None
        else:
            creds = _gcloud_credentials(None)
            desc = "gcloud (compte actif)"
    elif mode == "key":
        if not key_file or not os.path.isfile(key_file):
            raise AuthError("--key-file manquant ou introuvable")
        creds = service_account.Credentials.from_service_account_file(key_file, scopes=[scope])
        desc = f"clé de compte de service ({creds.service_account_email})"
    elif mode == "token":
        token = token or os.environ.get("GCPAUDIT_TOKEN")
        if not token:
            raise AuthError("--token ou variable GCPAUDIT_TOKEN requis")
        creds = oauth2.Credentials(token=token.strip())
        desc = "jeton d'accès fourni (non rafraîchi, durée de vie ~1 h)"
    elif mode == "workforce":
        if not workforce:
            raise AuthError("--auth workforce nécessite --workforce <URL de connexion auth.cloud.google/signin/... ou "
                            "locations/global/workforcePools/<pool>/providers/<fournisseur>>")
        creds, who, refreshable = workforce_login(workforce, proxy=proxy, insecure=insecure, log=log)
        creds._gcpaudit_identity = who  # tokeninfo ne connaît pas les jetons STS : identité issue de l'introspection
        desc = f"identité fédérée ({who})" + ("" if refreshable else " [sans jeton de rafraîchissement : ~1 h]")
    elif mode == "browser":
        creds, email, refreshable = browser_login([scope, *SCOPE_ID], client=oauth_client(oauth_client_spec),
                                                  proxy=proxy, insecure=insecure, log=log)
        desc = f"navigateur ({email or 'compte Google'}"
        desc += ", client OAuth gcloud)" if not oauth_client_spec or oauth_client_spec == "gcloud" else ")"
        if not refreshable:
            desc += " [sans jeton de rafraîchissement : ~1 h]"
    elif mode == "adc":
        try:
            creds, _ = google.auth.default(scopes=[scope])
        except google.auth.exceptions.DefaultCredentialsError as e:
            raise AuthError(
                "Aucune ADC trouvée. Lancer `gcloud auth application-default login`, ou --auth browser / gcloud / key"
            ) from e
        desc = "Application Default Credentials"
    else:
        raise AuthError(f"mode d'authentification inconnu : {mode}")

    if impersonate:
        creds = impersonated_credentials.Credentials(
            source_credentials=creds, target_principal=impersonate,
            target_scopes=[scope], lifetime=3600)
        desc += f" -> impersonation {impersonate}"

    if quota_project:
        desc += f" [quota project {quota_project}]"
    # Projet de quota effectif : --quota-project, sinon celui des identifiants (fichier ADC, GOOGLE_CLOUD_QUOTA_PROJECT ;
    # pas celui des identifiants source d'une impersonation). Retiré des identifiants, avec lesquels google-auth
    # l'enverrait à toutes les API : http.Client ne l'envoie qu'à celles qui l'exigent (creds._gcpaudit_quota).
    own = getattr(creds, "quota_project_id", None)
    if own and hasattr(creds, "with_quota_project"):
        creds = creds.with_quota_project(None)
    creds._gcpaudit_quota = quota_project or own or ""
    return creds, desc


def make_session(creds, proxy: str | None = None, insecure: bool = False, user_agent: str = "gcpaudit"):
    from google.auth.transport.requests import AuthorizedSession, Request

    # Le rafraîchissement du jeton (oauth2 / iamcredentials) passe par une session distincte :
    # elle doit recevoir le même proxy et la même vérification TLS que les appels d'API.
    auth_request = Request(session=http_session(proxy, insecure))
    # Jeton brut (--auth token) : rien pour le rafraîchir. Sans cela, un 401 (jeton expiré ou invalide)
    # déclenche une RefreshError incompréhensible au lieu d'un simple refus d'accès.
    refreshable = bool(getattr(creds, "refresh_token", None) or getattr(creds, "_refresh_handler", None)
                       or type(creds).__module__ != "google.oauth2.credentials")
    s = AuthorizedSession(creds, auth_request=auth_request, **({} if refreshable else {"refresh_status_codes": ()}))
    s.gcpaudit_auth_request = auth_request
    s.headers["User-Agent"] = user_agent
    _pin(s, proxy, insecure)
    if insecure:
        try:
            import urllib3
            urllib3.disable_warnings()
        except Exception:
            pass
    return s


def whoami(session, creds) -> str:
    """Identité effective (sans appel bruyant : tokeninfo sur oauth2.googleapis.com)."""
    for attr in ("_gcpaudit_identity", "service_account_email", "_target_principal"):
        v = getattr(creds, attr, None)
        if isinstance(v, str) and "@" in v:
            return v
    try:
        if not getattr(creds, "token", None) or not creds.valid:
            creds.refresh(session.gcpaudit_auth_request)
        # jeton dans l'en-tête Authorization (POST), jamais dans l'URL : les proxys d'inspection journalisent les URL
        r = session.post("https://oauth2.googleapis.com/tokeninfo",
                         headers={"Authorization": f"Bearer {creds.token}"}, timeout=20)
        if r.ok:
            j = r.json()
            return j.get("email") or j.get("azp") or "inconnu"
    except Exception:
        pass
    return "inconnu"
