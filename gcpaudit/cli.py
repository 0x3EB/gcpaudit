"""Interface en ligne de commande gcpaudit."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import zipfile

from . import __version__

SUBCOMMANDS = ("audit", "projects", "preflight", "analyze", "consolidate", "report", "list-checks", "demo")


# ----------------------------------------------------------------- console
def _enable_vt() -> bool:
    """Active les séquences ANSI sur la console Windows 10+ (SetConsoleMode, sans lancer de cmd.exe)."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        k = ctypes.windll.kernel32
        ok = False
        for std in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            h = k.GetStdHandle(std)
            mode = ctypes.c_uint32()
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                ok = bool(k.SetConsoleMode(h, mode.value | 0x0004)) or ok  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        return ok
    except Exception:
        return False


ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Out:
    def __init__(self, color=True):
        vt = _enable_vt()
        for s in (sys.stdout, sys.stderr):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        self.color = color and vt and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self._log = None
        self._hist = []

    def c(self, code, s):
        return f"\033[{code}m{s}\033[0m" if self.color else s

    def _rec(self, s):
        line = ANSI.sub("", str(s))
        if self._log is not None:
            try:
                self._log.write(line + "\n")
                self._log.flush()
            except OSError:
                self._log = None
        elif len(self._hist) < 5000:
            self._hist.append(line)

    def log_to(self, path):
        """Copie de la console (sans couleurs) dans un fichier : trace de l'audit après fermeture de la fenêtre."""
        if self._log is not None:
            return
        try:
            f = open(path, "a", encoding="utf-8")
        except OSError:
            return
        for line in self._hist:
            f.write(line + "\n")
        self._hist = []
        self._log = f

    def info(self, s):
        print(s, flush=True)
        self._rec(s)

    def ok(self, s):
        print(self.c("32", s), flush=True)
        self._rec(s)

    def warn(self, s):
        print(self.c("33", s), file=sys.stderr, flush=True)
        self._rec(s)

    def err(self, s):
        print(self.c("31;1", s), file=sys.stderr, flush=True)
        self._rec(s)


def redact_url(u) -> str:
    """URL de proxy sans identifiants (http://***@hôte:port)."""
    if not u or "@" not in str(u):
        return u or ""
    scheme, sep, rest = str(u).partition("://")
    if not sep:
        scheme, rest = "", str(u)
    host = rest.rsplit("@", 1)[1]
    return f"{scheme}://***@{host}" if scheme else f"***@{host}"


def _quickedit_off():
    """Console Windows : désactive la sélection rapide (QuickEdit) pendant la collecte. Un clic dans la fenêtre
    suspendrait l'écriture, donc l'audit. Renvoie la fonction de restauration."""
    if sys.platform != "win32":
        return lambda: None
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-10)  # STD_INPUT_HANDLE
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            old = mode.value
            if k.SetConsoleMode(h, (old & ~0x0040) | 0x0080):  # QUICK_EDIT off, EXTENDED_FLAGS on
                return lambda: k.SetConsoleMode(h, old)
    except Exception:
        pass
    return lambda: None


def owner_only(path) -> bool:
    """Fichier sensible (raw.json) : DACL protégée réservée au propriétaire sous Windows, mode 600 ailleurs. False si
    la restriction n'a pas pu être posée (FAT/exFAT, partage réseau sans droit de modifier les permissions...)."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
            return True
        except OSError:
            return False
    try:
        import ctypes
        adv = ctypes.windll.advapi32
        sd = ctypes.c_void_p()
        ok = False
        if adv.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;;FA;;;OW)", 1, ctypes.byref(sd), None):
            ok = bool(adv.SetFileSecurityW(os.path.abspath(path), 0x00000004 | 0x80000000, sd))  # DACL | PROTECTED
            ctypes.windll.kernel32.LocalFree(sd)
        return ok
    except Exception:
        return False


def free_dir(path):
    """Nom de dossier libre : path, sinon path-2, path-3... (jamais d'écrasement d'une collecte)."""
    if not os.path.exists(path):
        return path
    i = 2
    while os.path.exists(f"{path}-{i}"):
        i += 1
    return f"{path}-{i}"


SEV_COLOR = {"critical": "41;97;1", "high": "31;1", "medium": "33;1", "low": "34;1", "info": "37"}


# ----------------------------------------------------------------- arguments
def add_auth(p):
    g = p.add_argument_group("authentification")
    g.add_argument("--auth", choices=["adc", "browser", "workforce", "gcloud", "key", "impersonate", "token"],
                   default=None,
                   help="adc | browser (connexion Google dans le navigateur, aucun outil requis) | gcloud | key | "
                        "impersonate (= adc + --impersonate) | token. Défaut : adc si des ADC existent sur le poste "
                        "(ou sur GCE / Cloud Shell), sinon browser")
    g.add_argument("--workforce", metavar="URL|FOURNISSEUR|FICHIER",
                   help="identité fédérée (Workforce Identity Federation) : URL de connexion console "
                        "https://auth.cloud.google/signin/locations/global/workforcePools/<pool>/providers/<fournisseur>..., "
                        "ou locations/global/workforcePools/<pool>/providers/<fournisseur>, ou login-config JSON de gcloud")
    g.add_argument("--oauth-client", metavar="gcloud|FICHIER",
                   help="--auth browser : client OAuth (défaut : client public de gcloud) ou client_secret.json "
                        "d'un client « Application de bureau »")
    g.add_argument("--key-file", help="clé JSON de compte de service (--auth key)")
    g.add_argument("--impersonate", metavar="SA_EMAIL",
                   help="compte de service à impersonner (avec adc, browser, gcloud ou key)")
    g.add_argument("--token", help="jeton d'accès OAuth (--auth token ; préférer la variable GCPAUDIT_TOKEN)")
    g.add_argument("--quota-project", help="projet de quota (en-tête x-goog-user-project, envoyé aux seules API qui l'exigent)")
    g.add_argument("--readonly-scope", action="store_true",
                   help="demander le scope cloud-platform.read-only (key / browser / impersonate) : garantie "
                        "technique de lecture seule")
    n = p.add_argument_group("réseau / OPSEC")
    n.add_argument("--proxy", help="proxy HTTP(S), ex. http://127.0.0.1:8080")
    n.add_argument("--insecure", action="store_true", help="ne pas vérifier le certificat TLS (proxy d'interception)")
    n.add_argument("--no-system-ca", action="store_true",
                   help="Windows/macOS : ne pas utiliser le magasin de certificats du système (truststore) ; "
                        "équivaut à la variable GCPAUDIT_NO_SYSTEM_CA=1")
    n.add_argument("--user-agent", help="User-Agent HTTP (défaut gcpaudit/<version>, visible dans les journaux "
                                        "d'audit du client : à garder identifiable pour un audit déclaré)")
    n.add_argument("--delay", type=float, default=0.0, help="délai minimal entre requêtes (s)")
    n.add_argument("--jitter", type=float, default=0.0, help="aléa ajouté au délai (s)")
    n.add_argument("--threads", type=int, default=4, help="requêtes parallèles pour les sous-ressources (défaut 4)")
    n.add_argument("--timeout", type=int, default=60, help="délai d'attente d'une lecture réseau (s, défaut 60)")
    n.add_argument("--max-effective-fw", type=int, default=300,
                   help="nombre max d'interfaces à IP publique dont le pare-feu effectif est lu (défaut 300)")


def add_analysis(p):
    g = p.add_argument_group("analyse")
    g.add_argument("--domain", action="append", default=[],
                   help="domaine(s) d'identité de l'entreprise en plus de celui de l'organisation (répétable : domaines secondaires, filiales)")
    g.add_argument("--show-secrets", action="store_true", help="afficher les secrets détectés en clair dans le rapport")
    g.add_argument("--mission", "-m",
                   help="fiche de mission JSON : fonction déclarée des comptes de service (identity_profiles), "
                        "environnement des projets (environments), domaines (domains) ; voir gcpaudit report "
                        "--init-mission")
    g.add_argument("--out", help="dossier de sortie")


def parser():
    ap = argparse.ArgumentParser(
        prog="gcpaudit",
        description="Audit de configuration de sécurité d'un projet Google Cloud (lecture seule).",
        epilog="Sans argument : mode guidé. Avec des options mais sans sous-commande : « audit ». Exemples :\n"
               "  gcpaudit                                  # mode guidé (menus), comme un double-clic\n"
               "  gcpaudit --auth browser                   # connexion Google dans le navigateur\n"
               "  gcpaudit --auth gcloud --project my-proj\n"
               "  gcpaudit --auth key --key-file audit-sa.json --readonly-scope\n"
               "  gcpaudit --impersonate auditor@my-proj.iam.gserviceaccount.com\n"
               "  gcpaudit -p all                           # tous les projets visibles + synthèse index.html\n"
               "  gcpaudit preflight -p my-proj             # droits / API manquants\n"
               "  gcpaudit analyze gcpaudit-my-proj-*/raw.json --domain corp.com\n"
               "  gcpaudit consolidate out/gcpaudit-*        # synthèse multi-projets\n"
               "  gcpaudit report out/gcpaudit-* --template modele.docx --mission mission.json  # rapport Word",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"gcpaudit {__version__}")
    ap.add_argument("--no-color", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    a = sub.add_parser("audit", help="collecter puis analyser un ou plusieurs projets")
    a.add_argument("--project", "-p", help="ID ou numéro de projet, liste séparée par des virgules, ou « all » ; sinon choix interactif")
    a.add_argument("--only", help=f"ne collecter que ces services (virgules) parmi : {', '.join(_services())}")
    a.add_argument("--skip", help="services à ne pas collecter (virgules)")
    a.add_argument("--yes", "-y", action="store_true", help="pas de confirmation interactive")
    add_auth(a)
    add_analysis(a)

    pr = sub.add_parser("projects", help="lister les projets visibles par l'identité")
    add_auth(pr)

    pf = sub.add_parser("preflight", help="tester les droits / API disponibles avant l'audit (1 requête par capacité)")
    pf.add_argument("--project", "-p", help="ID ou numéro de projet, liste séparée par des virgules (sinon choix interactif)")
    add_auth(pf)

    co = sub.add_parser("consolidate", help="synthèse multi-projets à partir de collectes existantes")
    co.add_argument("inputs", nargs="+", help="fichiers raw.json ou dossiers gcpaudit-<projet>-*")
    add_analysis(co)

    an = sub.add_parser("analyze", help="réanalyser hors ligne un raw.json")
    an.add_argument("raw", help="fichier raw.json produit par une collecte")
    add_analysis(an)

    rp = sub.add_parser("report", help="rapport Word (.docx) prérempli à partir de collectes existantes",
                        description="Rapport Word prérempli : vulnérabilités regroupées par cause racine et classées "
                                    "selon le contexte collecté (exposition, chaînage, environnement, données), "
                                    "recommandations, vérifications et observations par domaine.")
    rp.add_argument("inputs", nargs="*", help="fichiers raw.json ou dossiers gcpaudit-<projet>-*")
    rp.add_argument("--template", "-t", help="modèle .docx (styles, page de garde, pieds de page) ; défaut : modèle neutre")
    rp.add_argument("--mission", "-m", help="fiche de mission JSON (client, périmètre, auteurs, page de garde...)")
    rp.add_argument("--init-mission", metavar="FICHIER",
                    help="écrire une fiche de mission à compléter (avec --template : textes et images de sa page de garde)")
    rp.add_argument("--out", "-o", help="fichier .docx produit (défaut : rapport-audit-gcp.docx, jamais écrasé)")
    rp.add_argument("--lang", choices=["fr", "en"], default="fr", help="langue du rapport (défaut : fr)")
    rp.add_argument("--max-vln", type=int, default=0,
                    help="nombre maximal de vulnérabilités retenues ; les suivantes passent en informatif avec "
                         "leur risque (défaut 0 : aucune limite)")
    rp.add_argument("--threshold", type=float, default=5.0,
                    help="score de classement minimal d'une vulnérabilité retenue (défaut 5.0)")
    rp.add_argument("--max-rows", type=int, default=10,
                    help="écarts avérés montrés par point de contrôle, les plus graves d'abord (défaut 10 ; 0 : tous) ; "
                         "au-delà, et pour les lignes à vérifier ou de contexte, liste complète dans le classeur annexe "
                         "de la vulnérabilité (<rapport>-VLN03.xlsx, à côté du rapport)")
    rp.add_argument("--explain", action="store_true", help="afficher le calcul du classement de chaque thème")
    rp.add_argument("--cvss", choices=("3.0", "3.1", "4.0"), default="3.1",
                    help="version CVSS du risque affiché et du classement (défaut : 3.1) ; 3.0 : mêmes métriques et "
                         "équations de base que 3.1, vecteur CVSS:3.0")
    rp.add_argument("--csv", metavar="FICHIER",
                    help="exporter aussi les vulnérabilités en CSV : risque, score, vecteur et une colonne par métrique "
                         "CVSS de la version --cvss (séparateur « ; » en français, « , » en anglais)")
    rp.add_argument("--xlsx", metavar="FICHIER",
                    help="exporter aussi les vulnérabilités dans un classeur Excel (mêmes colonnes que --csv)")
    rp.add_argument("--pptx", metavar="FICHIER",
                    help="produire aussi un support PowerPoint de restitution intermédiaire (contexte et avancement, "
                         "premiers constats, plan d'action, prochaines étapes ; preuves en annexe)")
    rp.add_argument("--pptx-template", metavar="MODELE",
                    help="modèle PowerPoint du support (.pptx, .potx ou .potm : masque, dispositions, thème) ; "
                         "défaut : modèle neutre")
    rp.add_argument("--domain", action="append", default=[],
                    help="domaine(s) d'identité de l'entreprise en plus de celui de l'organisation (répétable : domaines secondaires, filiales)")

    lc = sub.add_parser("list-checks", help="lister les contrôles")
    lc.add_argument("--prowler", action="store_true", help="afficher la correspondance avec les contrôles GCP de Prowler")
    d = sub.add_parser("demo", help="générer un rapport de démonstration (données fictives)")
    d.add_argument("--out", default="gcpaudit-demo")
    return ap


def _services():
    from .collect import SERVICES
    return [s for s in SERVICES if s != "project"]


# ----------------------------------------------------------------- helpers
def connect(args, out):
    from .auth import AuthError, build_credentials, make_session, whoami
    from .http import Client

    if getattr(args, "_conn", None):
        return args._conn
    from . import auth as _auth
    ua = getattr(args, "user_agent", None) or f"gcpaudit/{__version__}"
    _auth.USER_AGENT = ua
    psrc = _resolve_proxy(args)
    mode = args.auth or ("workforce" if getattr(args, "workforce", None) else _default_auth())
    imp = args.impersonate
    if mode == "impersonate":
        if not imp:
            raise AuthError("--auth impersonate nécessite --impersonate <SA_EMAIL>")
        mode = "adc"
    creds, desc = build_credentials(mode, key_file=args.key_file, impersonate=imp, token=args.token,
                                    quota_project=args.quota_project, readonly_scope=args.readonly_scope,
                                    oauth_client_spec=args.oauth_client, proxy=args.proxy, insecure=args.insecure,
                                    log=out.info, workforce=getattr(args, "workforce", None))
    sess = make_session(creds, proxy=args.proxy, insecure=args.insecure, user_agent=ua)
    ident = whoami(sess, creds)
    client = Client(sess, delay=args.delay, jitter=args.jitter, timeout=args.timeout,
                    log=lambda *a: None, quota_project=getattr(creds, "_gcpaudit_quota", ""))
    out.info(f"[*] Authentification : {desc}")
    if mode == "workforce" and not args.quota_project:
        out.warn("[!] Identité fédérée sans --quota-project : certaines API (Recommender, Security Command Center...) "
                 "exigent un projet de quota où tu as serviceusage.services.use ; le préflight les signalera.")
    out.info(f"[*] Identité         : {out.c('1', ident)}")
    if psrc:
        out.info(f"[*] Proxy            : {psrc}")
    if mode == "workforce":
        exp = getattr(creds, "expiry", None)
        out.info("[*] Session fédérée  : " + (f"jeton valable jusqu'à {exp:%H:%M} UTC ; " if exp else "")
                 + "la durée de session du pool (1 h par défaut) borne l'audit : au-delà, la collecte s'arrête "
                   "proprement et indique les projets à relancer.")
    args._conn = (client, ident, desc)
    return args._conn


def _resolve_proxy(args) -> str:
    """Proxy effectif (affichage sans identifiants) : --proxy > variables d'environnement > proxy système Windows
    (paramètres, script PAC, WPAD) > direct. Le proxy système résolu est imposé via args.proxy, la connexion directe
    qu'il décide (script PAC qui répond DIRECT, hôte exclu) via auth.PROXY_DIRECT."""
    from . import auth as _auth
    _auth.PROXY_DIRECT = False
    if args.proxy:
        return f"{redact_url(args.proxy)} (--proxy)"
    import urllib.request
    env = urllib.request.getproxies_environment()
    px = env.get("https") or env.get("all")
    if px:
        return f"{redact_url(px)} (variables d'environnement)"
    from .winproxy import system_proxy
    px, src = system_proxy()
    if px:
        args.proxy = px
        return f"{redact_url(px)} ({src})"
    if src:
        _auth.PROXY_DIRECT = True
        return f"connexion directe ({src})"
    return ""


def parse_selection(s: str, n: int):
    sel = set()
    for part in re.split(r"[,\s]+", s.strip()):
        if not part:
            continue
        if re.fullmatch(r"\d+-\d+", part):
            a, b = map(int, part.split("-"))
            if min(a, b) < 1 or max(a, b) > n:
                return None  # bornes vérifiées avant de construire la plage (pas de plage géante)
            sel |= set(range(min(a, b), max(a, b) + 1))
        elif part.isdigit():
            sel.add(int(part))
        else:
            return None
    if not sel or any(i < 1 or i > n for i in sel):
        return None
    return sorted(sel)


def visible_projects(client):
    from .collect import list_projects
    return list_projects(client)


def choose_projects(client, out):
    r = visible_projects(client)
    if r["status"] != "ok":
        out.err(f"[!] Impossible de lister les projets ({r['status']} : {r.get('error', '')})")
        return _ask_project_ids(out)
    projs = sorted(r["data"], key=lambda p: p["id"] or "")
    if not projs:
        out.err("[!] Aucun projet visible pour cette identité (accès limité au projet ?).")
        return _ask_project_ids(out)
    shown = projs
    while True:
        out.info("")
        w = max(len(p["id"] or "") for p in shown)
        for i, p in enumerate(shown, 1):
            out.info(f"  {i:>3}  {p['id']:<{w}}  {p['name'][:40]:<40}  {p['parent']}")
        out.info("")
        try:
            s = input("Projet(s) — n°, plage (1-3), liste (1,4), « tout » = projets affichés, texte = filtrer, "
                      "vide = réafficher, q = quitter : ").strip()
        except (EOFError, KeyboardInterrupt):
            return []
        if s.lower() in ("q", "quit", "exit"):
            return []
        if not s:
            shown = projs
            continue
        if s.lower() in ("tout", "tous", "all", "a", "*"):
            return [p["id"] for p in shown]
        sel = parse_selection(s, len(shown))
        if sel:
            return [shown[i - 1]["id"] for i in sel]
        f = [p for p in projs if s.lower() in (p["id"] + " " + p["name"]).lower()]
        if not f:
            out.warn(f"  aucun projet ne correspond à « {s} »")
        else:
            shown = f


def _ask_project_ids(out):
    """Saisie directe d'ID (ou de numéros) de projet (liste refusée ou vide), utile en mode guidé."""
    from .collect import project_ref_ok, split_projects
    if not sys.stdin.isatty():
        out.info("    Indiquer directement le projet avec --project <ID>.")
        return []
    while True:
        try:
            s = input("ID du ou des projets (virgules ; Entrée = abandon) : ").strip()
        except (EOFError, KeyboardInterrupt):
            return []
        if not s:
            return []
        ids = split_projects(s)
        bad = [x for x in ids if not project_ref_ok(x)]
        if not bad:
            return ids
        out.warn(f"  ID invalide : {', '.join(bad)}")


def bad_projects(out, bad):
    out.err(f"[!] ID de projet invalide : {', '.join(bad)}")
    out.err("    Attendu : ID (ex. mon-projet-123) ou numéro de projet, séparés par des virgules ; "
            "projets visibles : gcpaudit projects")


def resolve_projects(client, refs, out):
    """Numéros de projet remplacés par l'ID (Resource Manager v3 accepte projects/<numéro>), doublons retirés.
    None si un numéro n'est pas résolu (projet inexistant ou non visible) : rien n'est collecté."""
    from .collect import CRM3, PROJECT_NUMBER, SAFE_ID
    ids, ok = [], True
    for x in refs:
        pid = x
        if PROJECT_NUMBER.fullmatch(x):
            r = client.get(f"{CRM3}/projects/{x}")
            d = r.get("data") if r["status"] == "ok" else None
            pid = d.get("projectId") if isinstance(d, dict) else None
            if not isinstance(pid, str) or not SAFE_ID.fullmatch(pid):
                why = f"{r['status']} : {r.get('error', '')}" if r["status"] != "ok" else "réponse sans projectId"
                out.err(f"[!] Projet n° {x} introuvable ou non visible ({why})")
                ok = False
                continue
            out.info(f"[*] Projet n° {x} : {pid}")
        if pid not in ids:
            ids.append(pid)
    return ids if ok else None


def load_analysis_mission(args, out) -> bool:
    """Fiche de mission des commandes d'analyse (audit, analyze, consolidate) : fonction déclarée des comptes de
    service (identity_profiles), environnement des projets (environments) et domaines (domains), dans args._mission.
    False si elle est illisible ou invalide."""
    args._mission = {}
    if not getattr(args, "mission", None):
        return True
    from .profiles import pending_profiles
    from .report_word import load_mission
    try:
        args._mission = load_mission(args.mission)
    except (OSError, ValueError) as e:
        out.err(f"[!] {e}")
        return False
    for k in pending_profiles(args._mission.get("identity_profiles")):
        out.warn(f"[!] identity_profiles : {k} sans justification (« why ») : déclaration ignorée")
    return True


def analyze_and_report(raw, outdir, args, out, extra_meta):
    from .model import SEV_LABEL, SEV_ORDER, run_checks
    from .report import summary, write_html, write_json

    mission = getattr(args, "_mission", None) or {}
    ctx, results, coverage = run_checks(raw, show_secrets=getattr(args, "show_secrets", False),
                                        domains=list(getattr(args, "domain", None) or []) +
                                        list(mission.get("domains") or []),
                                        profiles=mission.get("identity_profiles"),
                                        environments=mission.get("environments"))
    os.makedirs(outdir, exist_ok=True)
    extra_meta = {**extra_meta, "show_secrets": bool(getattr(args, "show_secrets", False))}
    jpath = os.path.join(outdir, "findings.json")
    hpath = os.path.join(outdir, "report.html")
    write_json(jpath, ctx, results, coverage, extra_meta)
    write_html(hpath, ctx, results, coverage, extra_meta)
    s = summary(results, coverage)
    fs = s["fail_by_severity"]
    out.info("")
    out.info(out.c("1", f"=== {raw['meta'].get('project')} : {s['fail']} non-conformité(s), {s['pass']} conforme(s), "
                        f"{s['info']} observation(s), {s['na']} N/A, {s['not_evaluated']} non évalué(s)"))
    out.info("    " + "  ".join(out.c(SEV_COLOR[k], f" {SEV_LABEL[k]} {fs[k]} ") for k in ("critical", "high", "medium", "low")))
    fails = sorted([r for r in results if r["status"] == "FAIL"], key=lambda r: (SEV_ORDER[r["severity"]], r["id"]))
    for r in fails[:25]:
        lab = f"{SEV_LABEL[r['severity']]:<8}"
        out.info(f"    {out.c(SEV_COLOR[r['severity']], lab)} {r['id']:<8} {r['title'][:70]} — {r['observed'][:60]}")
    if len(fails) > 25:
        out.info(f"    … {len(fails) - 25} autre(s) dans le rapport")
    if coverage:
        out.warn(f"    {len(coverage)} contrôle(s) non évalué(s) faute de données (droits / API) : voir annexe A du rapport")
    out.ok(f"[+] Rapport  : {os.path.abspath(hpath)}")
    out.ok(f"[+] Findings : {os.path.abspath(jpath)}")
    return {"project": raw["meta"].get("project"), "ctx": ctx, "results": results, "coverage": coverage,
            "dir": outdir, "html": hpath}


def rel_link(target, base) -> str:
    """Lien de index.html vers un rapport : relatif ; URI file:// absolue si impossible (lecteurs différents)."""
    try:
        return os.path.relpath(os.path.abspath(target), os.path.abspath(base)).replace(os.sep, "/")
    except ValueError:
        import pathlib
        return pathlib.Path(os.path.abspath(target)).as_uri()


def write_consolidated(entries, base, out):
    from .report_multi import write_index
    for x in entries:
        x["report"] = rel_link(x["html"], base)
    path, edges = write_index(base, entries)
    high = sum(1 for e in edges if e["risque"] == "élevé")
    out.info("")
    out.info(out.c("1", f"=== Synthèse {len(entries)} projet(s) : {len(edges)} lien(s) inter-projets, dont {high} à risque élevé"))
    for e in edges[:10]:
        out.info(f"    [{e['risque']}] {e['projet source']} → {e['projet cible']} : {e['compte de service']} "
                 f"({e['niveau']})")
    out.ok(f"[+] Synthèse : {os.path.abspath(path)}")


# ----------------------------------------------------------------- commandes
def cmd_audit(args, out):
    from .auth import AuthError
    from .collect import SAFE_ID, SERVICES, Collector, project_ref_ok, split_projects

    # options vérifiées avant toute connexion (sinon une connexion dans le navigateur pour rien)
    projects = split_projects(args.project)
    bad = [p for p in projects if p != "all" and not project_ref_ok(p)]
    if bad:
        bad_projects(out, bad)
        return 2
    only = set(args.only.split(",")) if args.only else None
    skip = set(args.skip.split(",")) if args.skip else set()
    unknown = (only or set()) | skip
    unknown -= set(SERVICES)
    if unknown:
        out.err(f"[!] Service(s) inconnu(s) : {', '.join(sorted(unknown))}")
        return 2
    if not load_analysis_mission(args, out):
        return 2
    if not projects and not sys.stdin.isatty():
        out.err("[!] --project requis en mode non interactif")
        return 2
    try:
        client, ident, desc = connect(args, out)
    except AuthError as e:
        out.err(f"[!] {e}")
        return 2
    if projects == ["all"]:
        r = visible_projects(client)
        if r["status"] != "ok" or not r["data"]:
            out.err(f"[!] Impossible de lister les projets ({r['status']} : {r.get('error', '')})")
            return 1
        projects = sorted(p["id"] for p in r["data"])
    if not projects:
        projects = choose_projects(client, out)
        if not projects:
            return 1
    projects = resolve_projects(client, projects, out)
    if projects is None:
        return 1
    bad = [p for p in projects if not SAFE_ID.match(p)]
    if bad:
        out.err(f"[!] ID de projet invalide : {', '.join(bad)}")
        return 2
    out.info(f"[*] Projet(s)        : {', '.join(projects)}")
    if not args.yes and not getattr(args, "preconfirmed", False) and sys.stdin.isatty():
        try:
            if input("Lancer l'audit (lecture seule) ? [O/n] ").strip().lower() in ("n", "non", "no"):
                return 1
        except (EOFError, KeyboardInterrupt):
            return 1
    rc = 0
    shared: dict = {}
    entries = []
    stamp = f"{dt.datetime.now():%Y%m%d-%H%M}"
    multi = len(projects) > 1
    base = args.out or (free_dir(f"gcpaudit-{stamp}") if multi else ".")
    if multi:
        os.makedirs(base, exist_ok=True)
        out.log_to(os.path.join(base, "gcpaudit.log"))
    restore = _quickedit_off()
    dirs: dict = {}  # dossier de sortie par projet : une reprise après reconnexion réécrit le même dossier
    try:
        i = 0
        while i < len(projects):
            p = projects[i]
            out.info("")
            out.info(out.c("1", f"[*] Collecte {p}"))
            outdir = dirs.get(p) or (os.path.join(base, f"gcpaudit-{p}") if multi else
                                     (args.out or free_dir(f"gcpaudit-{p}-{stamp}")))
            dirs[p] = outdir
            if not multi:
                os.makedirs(outdir, exist_ok=True)
                out.log_to(os.path.join(outdir, "gcpaudit.log"))
            col = Collector(client, p, threads=args.threads, log=out.info, only=only, skip=skip, shared=shared,
                            max_effective_fw=args.max_effective_fw)
            pr = client.get(f"https://cloudresourcemanager.googleapis.com/v1/projects/{p}")
            if pr["status"] != "ok" and not client.auth_failed:
                out.err(f"[!] Projet {p} inaccessible ({pr['status']} : {pr.get('error', '')})")
                rc = 1
                i += 1
                continue
            if not client.auth_failed:
                t0 = dt.datetime.now()
                meta = {"identity": ident, "auth": desc, "project_name": (pr.get("data") or {}).get("name", ""),
                        "options": {"only": sorted(only) if only else None, "skip": sorted(skip),
                                    "readonly_scope": args.readonly_scope}}
                try:
                    raw = col.run()
                except KeyboardInterrupt:
                    raw = col.result(interrupted=True)
                    raw["meta"].update(meta)
                    rpath = _write_raw(raw, outdir, out)
                    out.err(f"\n[!] interrompu : collecte partielle de {p} enregistrée dans {os.path.abspath(rpath)}")
                    raise
                raw["meta"].update({**meta, "duration_s": round((dt.datetime.now() - t0).total_seconds(), 1)})
                if client.auth_failed:
                    raw["meta"]["auth_failed"] = client.auth_failed
                rpath = _write_raw(raw, outdir, out)
                out.info(f"[*] {len(raw['calls'])} jeux de données collectés en {raw['meta']['duration_s']} s "
                         f"(HTTP : {', '.join(f'{k}={v}' for k, v in sorted(raw['meta']['http_stats'].items()))})")
                out.warn(f"[!] {os.path.abspath(rpath)} contient la configuration brute (métadonnées, variables "
                         f"d'environnement non masquées) : à protéger.")
                entries = [e for e in entries if e["project"] != p]
                entries.append(analyze_and_report(raw, outdir, args, out, {"identity": ident, "auth": desc}))
            if client.auth_failed:
                rest = projects[i:]
                out.err(f"[!] Jeton indisponible pendant l'audit de {p} : {client.auth_failed[:200]}")
                out.err("    Collecte interrompue (session fédérée expirée ? durée de session du pool).")
                if sys.stdin.isatty() and not args.yes and _yes(f"Se reconnecter et reprendre {', '.join(rest)} ? [O/n] "):
                    args._conn = None
                    restore()  # sélection à la souris rétablie pendant la reconnexion (lien de connexion à copier)
                    try:
                        client, ident, desc = connect(args, out)
                    except AuthError as e:
                        out.err(f"[!] {e}")
                        rc = 1
                        break
                    finally:
                        restore = _quickedit_off()
                    continue  # même projet, collecte complète avec le nouveau jeton
                out.err(f"    Projets à relancer : {', '.join(rest)}  (gcpaudit audit -p {','.join(rest)} ...)")
                rc = 1
                break
            i += 1
    finally:
        restore()
    if len(entries) > 1:
        write_consolidated(entries, base, out)
        args.report_path = os.path.join(base, "index.html")
    elif entries:
        args.report_path = entries[0]["html"]
    return rc


def _yes(prompt) -> bool:
    try:
        return input(prompt).strip().lower() not in ("n", "non", "no")
    except (EOFError, KeyboardInterrupt):
        return False


def _write_raw(raw, outdir, out=None):
    """raw.json (sensible) : fichier temporaire créé vide et restreint au propriétaire, écrit, puis renommé (une
    interruption pendant l'écriture ne laisse pas de raw.json tronqué)."""
    os.makedirs(outdir, exist_ok=True)
    rpath = os.path.join(outdir, "raw.json")
    tmp = rpath + ".tmp"
    with open(tmp, "w", encoding="utf-8"):
        pass
    protected = owner_only(tmp)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(raw, f, ensure_ascii=False, indent=1)
    os.replace(tmp, rpath)
    if not protected and out is not None:
        out.warn(f"[!] Droits de {os.path.abspath(rpath)} non restreints au propriétaire (système de fichiers ou partage "
                 "sans gestion des droits) : préférer un dossier local NTFS.")
    return rpath


def cmd_projects(args, out):
    from .auth import AuthError
    from .collect import list_projects
    try:
        client, _, _ = connect(args, out)
    except AuthError as e:
        out.err(f"[!] {e}")
        return 2
    r = list_projects(client)
    if r["status"] != "ok":
        out.err(f"[!] {r['status']} : {r.get('error', '')}")
        return 1
    for p in sorted(r["data"], key=lambda x: x["id"] or ""):
        out.info(f"{p['id']}\t{p['number']}\t{p['name']}\t{p['parent']}")
    return 0


def cmd_preflight(args, out):
    from .auth import AuthError
    from .collect import project_ref_ok, split_projects
    from .preflight import HINT, LABEL, run_preflight
    bad = [p for p in split_projects(args.project) if not project_ref_ok(p)]
    if bad:
        bad_projects(out, bad)
        return 2
    try:
        client, _, _ = connect(args, out)
    except AuthError as e:
        out.err(f"[!] {e}")
        return 2
    projects = split_projects(args.project) if args.project else choose_projects(client, out)
    projects = resolve_projects(client, projects, out)
    if projects is None:
        return 1
    args.chosen_projects = projects
    color = {"ok": "32", "notfound": "32", "denied": "31;1", "disabled": "33;1", "error": "31", "skip": "37",
             "quota": "33;1", "qdisabled": "33;1", "qdenied": "31;1", "unsupported": "35"}
    for p in projects:
        out.info("")
        out.info(out.c("1", f"[*] Préflight {p}"))
        res = run_preflight(client, p)
        for cap, st, err, role, checks in res:
            lab = f"{LABEL.get(st, st):<16}"
            line = f"  {out.c(color.get(st, '0'), lab)} {cap:<34} {checks}"
            if st not in ("ok", "notfound", "skip"):
                todo = role if st not in HINT else f"{HINT[st]} ; ensuite : {role}" if st == "quota" else HINT[st]
                line += f"\n  {'':<16} -> {todo}" + (f"\n  {'':<16}    {err}" if err else "")
            out.info(line)
        bad = [r for r in res if r[1] not in ("ok", "notfound", "skip")]
        off = sum(1 for r in bad if r[1] == "disabled")
        (out.warn if bad else out.ok)(f"  {len(bad)} capacité(s) indisponible(s) sur {len(res)}"
                                      + (f", dont {off} API désactivée(s) dans le projet audité (rien à demander)"
                                         if off else ""))
    return 0


def load_raw(path):
    if os.path.isdir(path):
        path = os.path.join(path, "raw.json")
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    if "calls" not in raw or "meta" not in raw:
        raise ValueError(f"{path} : fichier raw.json invalide")
    return raw, path


def expand_inputs(inputs):
    """Jokers développés par l'outil (PowerShell et cmd ne le font pas pour un exécutable). Un dossier sans raw.json
    (dossier d'un audit multi-projets) est remplacé par ses sous-dossiers qui en contiennent un ; parmi les fichiers
    d'un joker (out/*), seuls les raw*.json sont retenus (pas index.html ni consolidated.json)."""
    import glob
    res = []
    for i in inputs:
        if any(ch in i for ch in "*?[") and not os.path.exists(i):
            hits = sorted(glob.glob(i))
            if not hits:
                raise ValueError(f"{i} : aucun fichier ni dossier correspondant")
            res += [h for h in hits if os.path.isdir(h) or
                    (os.path.basename(h).startswith("raw") and h.endswith(".json"))]
        else:
            res.append(i)
    out = []
    for i in res:
        if os.path.isdir(i) and not os.path.exists(os.path.join(i, "raw.json")):
            subs = sorted(os.path.join(i, d) for d in os.listdir(i)
                          if os.path.isfile(os.path.join(i, d, "raw.json")))
            if subs:
                out += subs
                continue
        out.append(i)
    return out


def cmd_consolidate(args, out):
    if not load_analysis_mission(args, out):
        return 2
    try:
        inputs = expand_inputs(args.inputs)
    except ValueError as e:
        out.err(f"[!] {e}")
        return 2
    entries, used = [], set()
    for i in inputs:
        try:
            raw, path = load_raw(i)
        except (OSError, ValueError) as e:
            out.err(f"[!] {e}")
            return 2
        src = os.path.dirname(os.path.abspath(path))
        if args.out:  # rapports réanalysés dans --out : les rapports d'origine ne sont pas modifiés
            d0 = os.path.join(args.out, f"gcpaudit-{raw['meta'].get('project') or os.path.basename(src)}")
            d, n = d0, 2
            while d in used:
                d, n = f"{d0}-{n}", n + 1
        else:
            d = src
        used.add(d)
        entries.append(analyze_and_report(raw, d, args, out, {k: raw["meta"].get(k) for k in ("identity", "auth")}))
    if not args.out:
        out.info("[i] Rapports régénérés à côté de chaque raw.json (--out <dossier> pour ne pas les modifier).")
    try:
        base = args.out or os.path.commonpath([os.path.dirname(x["dir"]) for x in entries]) or "."
    except ValueError:  # lecteurs différents
        base = "."
    write_consolidated(entries, base, out)
    return 0


def cmd_analyze(args, out):
    if not load_analysis_mission(args, out):
        return 2
    try:
        found = expand_inputs([args.raw])
        if len(found) != 1:
            raise ValueError(f"{args.raw} : {len(found)} correspondances (consolidate pour plusieurs collectes)")
        raw, path = load_raw(found[0])
    except (OSError, ValueError) as e:
        out.err(f"[!] {e}")
        return 2
    outdir = args.out or os.path.dirname(os.path.abspath(path))
    analyze_and_report(raw, outdir, args, out, {k: raw["meta"].get(k) for k in ("identity", "auth")})
    return 0


def cmd_list(args, out):
    from . import checks  # noqa: F401
    from .model import CHECKS, SECTION_NAME, SEV_LABEL
    if getattr(args, "prowler", False):
        from .prowler_map import NOT_COVERED, PROWLER_GCP
        for k, v in PROWLER_GCP.items():
            out.info(f"  {k:<85} {v or '— ' + NOT_COVERED.get(k, '')[:60]}")
        out.info(f"\n{sum(1 for v in PROWLER_GCP.values() if v)}/{len(PROWLER_GCP)} contrôles Prowler couverts")
        return 0
    cur = None
    for c in CHECKS:
        if c.section != cur:
            cur = c.section
            out.info("")
            out.info(out.c("1", SECTION_NAME[cur]))
        out.info(f"  {c.id:<8} {SEV_LABEL[c.severity]:<9} {c.title}  [{', '.join(c.refs)}]")
    out.info(f"\n{len(CHECKS)} contrôles")
    return 0


def _complete(raw) -> bool:
    m = raw.get("meta") or {}
    return not (m.get("interrupted") or m.get("auth_failed"))


def _rank(raw):
    return _complete(raw), str((raw.get("meta") or {}).get("collected_at") or "")


def write_init_mission(args, out, props) -> bool:
    """report --init-mission : fiche de mission à compléter ; avec des collectes, fonctions des comptes de service à
    confirmer (identity_profiles)."""
    from .report_word import init_mission
    try:
        m = init_mission(args.init_mission, args.template, props)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        out.err(f"[!] {e}")
        return False
    out.ok(f"[+] Fiche de mission : {os.path.abspath(args.init_mission)}")
    out.info("    À compléter : client, scope (nom du périmètre), auditor_company, authors, distribution, dates...")
    if m.get("cover"):
        out.info(f"    « cover » : {len(m['cover'])} texte(s) de la page de garde et des pieds de page du modèle ; "
                 "remplacer chaque valeur par le texte voulu.")
    if m.get("cover_images"):
        out.info("    « cover_images » : chemin d'une nouvelle image (logo client), ou \"\" pour retirer l'image.")
    if m.get("identity_profiles"):
        out.info(f"    « identity_profiles » : {len(m['identity_profiles'])} compte(s) de service dont la fonction "
                 "déduite est à confirmer : compléter « why » (et corriger « profile » si besoin), supprimer les "
                 "autres ; une déclaration sans « why » est ignorée.")
    return True


def cmd_report(args, out):
    from . import export
    from .lateral import lateral
    from .model import run_checks
    from .profiles import proposals
    from .report_word import Report, annex_prefix, load_mission
    from .vln import cvss_label as vln_label

    if args.init_mission:
        if os.path.exists(args.init_mission):
            out.err(f"[!] {args.init_mission} existe déjà (jamais écrasé)")
            return 2
        if not args.inputs:
            return 0 if write_init_mission(args, out, None) else 2
    try:
        mission = load_mission(args.mission)
        inputs = expand_inputs(args.inputs)
    except (OSError, ValueError) as e:
        out.err(f"[!] {e}")
        return 2
    latest = {}
    for i in inputs:
        try:
            raw, path = load_raw(i)
        except (OSError, ValueError) as e:
            out.err(f"[!] {e}")
            return 2
        p = raw["meta"].get("project") or path
        prev = latest.get(p)
        # collecte complète d'abord (une collecte interrompue ou à session expirée ne remplace pas une complète),
        # puis la plus récente
        if prev and _rank(prev[0]) >= _rank(raw):
            out.warn(f"[!] {p} : collecte {path} ignorée (" + ("une collecte complète est fournie)" if
                     _complete(prev[0]) and not _complete(raw) else "une collecte plus récente est fournie)"))
            continue
        if prev:
            out.warn(f"[!] {p} : collecte {prev[1]} remplacée par " + ("la collecte complète" if
                     _complete(raw) and not _complete(prev[0]) else "la plus récente") + f" ({path})")
        latest[p] = (raw, path)
    domains = list(args.domain) + list(mission.get("domains") or [])
    entries = []
    for raw, _ in latest.values():
        ctx, results, coverage = run_checks(raw, show_secrets=False, domains=domains,
                                            profiles=mission.get("identity_profiles"),
                                            environments=mission.get("environments"))
        entries.append({"ctx": ctx, "results": results, "coverage": coverage})
    if args.init_mission and not write_init_mission(args, out, proposals([e["ctx"] for e in entries])):
        return 2
    try:
        edges = lateral([e["ctx"] for e in entries])
    except Exception as e:  # donnée malformée : rapport sans les liens inter-projets plutôt qu'un arrêt
        out.warn(f"[!] mouvements latéraux non calculés : {type(e).__name__}: {e}")
        edges = []
    path = args.out or "rapport-audit-gcp.docx"
    if not args.out:
        base, i = path[:-5], 2
        while os.path.exists(path):
            path, i = f"{base}-{i}.docx", i + 1
    try:
        rep = Report(entries, edges, mission, args.template, args.threshold, args.max_vln, args.max_rows,
                     lang=args.lang, cvss=args.cvss, annex=annex_prefix(path))
        rep.write(path)
        if args.csv:
            export.write_csv(rep, args.csv)
        if args.xlsx:
            export.write_xlsx(rep, args.xlsx)
        if args.pptx:
            from .report_deck import Deck
            Deck(rep, args.pptx_template).write(args.pptx)
        # liste complète des tableaux de preuves tronqués : un classeur par vulnérabilité, à côté du rapport
        annexes = export.write_annexes(rep, os.path.dirname(path))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        out.err(f"[!] {e}")
        return 2
    kept = [v for v in rep.vlns if v["decision"] == "vln"]
    out.info("")
    out.info(out.c("1", f"=== Rapport Word : {len(entries)} projet(s), {len(kept)} vulnérabilité(s) retenue(s), "
                        f"{len(rep.vlns) - len(kept)} informative(s) ; niveau global : {rep.level}"))
    if args.explain:
        for line in rep.explain():
            out.info("    " + line)
    else:
        for v in rep.vlns:
            tag = rep.tag(v) if v["decision"] == "vln" or v["capped"] else "info"
            out.info(f"    {v['ref']} [{tag}] {v['title']} (score {v['score']:.1f})")
    for w in rep.warnings():
        out.warn(f"[!] {w}")
    out.info("    Sommaire et numéros de page : mis à jour par Word à l'ouverture (accepter la mise à jour des champs).")
    out.ok(f"[+] Rapport Word : {os.path.abspath(path)}")
    if args.csv:
        out.ok(f"[+] Export CSV ({vln_label(args.cvss)}) : {os.path.abspath(args.csv)}")
    if args.xlsx:
        out.ok(f"[+] Export Excel ({vln_label(args.cvss)}) : {os.path.abspath(args.xlsx)}")
    if args.pptx:
        out.ok(f"[+] Support de restitution intermédiaire (PowerPoint) : {os.path.abspath(args.pptx)}")
    for v, p in annexes:
        out.ok(f"[+] Classeur annexe {v['ref']} (preuve complète) : {os.path.abspath(p)}")
    stale = export.stale_annexes(rep, os.path.dirname(path), annexes)
    if stale:
        out.warn(f"[!] classeur(s) annexe(s) d'un rapport précédent du même nom, non cité(s) par ce rapport : "
                 f"{', '.join(stale)} (à ne pas remettre avec le rapport)")
    return 0


def cmd_demo(args, out):
    from .demo import build_demo, build_demo_dev
    ns = argparse.Namespace(show_secrets=False, domain=["example.com"])
    entries = []
    for raw in (build_demo(), build_demo_dev()):
        d = os.path.join(args.out, f"gcpaudit-{raw['meta']['project']}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "raw.json"), "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=1)
        entries.append(analyze_and_report(raw, d, ns, out, {"identity": raw["meta"]["identity"], "auth": raw["meta"]["auth"]}))
    write_consolidated(entries, args.out, out)
    args.report_path = os.path.join(args.out, "index.html")
    return 0


# ----------------------------------------------------------------- mode guidé (double-clic)
def _ask(prompt, default=""):
    try:
        v = input(prompt).strip()
    except EOFError:
        raise KeyboardInterrupt from None
    return v or default


def _choice(out, title, options, default=1):
    """options : liste de (clé, libellé). Renvoie la clé choisie."""
    out.info("")
    out.info(out.c("1", title))
    for i, (_, lab) in enumerate(options, 1):
        out.info(f"  {i}. {lab}")
    while True:
        v = _ask(f"Choix [{default}] : ", str(default))
        if v.isdigit() and 1 <= int(v) <= len(options):
            return options[int(v) - 1][0]
        out.warn("  choix invalide")


def _adc_file():
    p = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    if p and os.path.isfile(p):
        return p
    base = os.environ.get("APPDATA") if sys.platform == "win32" else os.path.expanduser("~/.config")
    p = os.path.join(base or "", "gcloud", "application_default_credentials.json")
    return p if os.path.isfile(p) else None


def _default_auth():
    """adc si des ADC existent (fichier, Cloud Shell, VM GCE), sinon browser en session interactive."""
    gce = False
    try:
        with open("/sys/class/dmi/id/product_name", encoding="ascii", errors="ignore") as f:
            gce = "Google" in f.read()
    except OSError:
        pass
    if _adc_file() or gce or os.environ.get("CLOUD_SHELL") or not sys.stdin.isatty():
        return "adc"
    return "browser"


def _writable_base():
    """Dossier des rapports : dossier courant (celui de l'exécutable en double-clic), sinon Documents\\gcpaudit."""
    import tempfile
    for d in (os.getcwd(), os.path.join(os.path.expanduser("~"), "Documents", "gcpaudit")):
        try:
            os.makedirs(d, exist_ok=True)
            with tempfile.TemporaryFile(dir=d):
                pass
            return d
        except OSError:
            continue
    return os.getcwd()


def _open(path):
    try:
        if sys.platform == "win32":
            os.startfile(os.path.abspath(path))  # navigateur par défaut
        else:
            import pathlib
            import webbrowser
            webbrowser.open(pathlib.Path(path).resolve().as_uri())
    except Exception:
        pass


def wizard(out) -> int:
    import shutil
    import urllib.request

    out.info(out.c("1", f"gcpaudit {__version__} — audit de configuration Google Cloud (lecture seule)"))
    out.info("Rien n'est modifié dans GCP. Ctrl+C pour quitter à tout moment.")
    base = _writable_base()
    os.chdir(base)
    out.info(f"Rapports enregistrés dans : {base}")

    action = _choice(out, "Que veux-tu faire ?", [
        ("audit", "Auditer un ou plusieurs projets"),
        ("preflight", "Vérifier seulement mes droits et les API (préflight, aucun fichier écrit)"),
        ("demo", "Rapport de démonstration (données fictives, sans connexion)")])
    if action == "demo":
        args = parser().parse_args(["demo", "--out", f"gcpaudit-demo-{dt.datetime.now():%Y%m%d-%H%M}"])
        rc = cmd_demo(args, out)
        _open(args.report_path)
        return rc

    auths = [("browser", "Connexion Google dans le navigateur (compte Google / Workspace)"),
             ("workforce", "Identité fédérée dans le navigateur (lien de connexion https://auth.cloud.google/signin/...)"),
             ("key", "Clé JSON de compte de service"),
             ("token", "Jeton d'accès collé (Cloud Shell : gcloud auth print-access-token, valable ~1 h)")]
    if shutil.which("gcloud") or shutil.which("gcloud.cmd"):
        auths.append(("gcloud", "gcloud installé sur ce poste (compte actif)"))
    if _adc_file():
        auths.append(("adc", "Application Default Credentials présentes sur ce poste"))
    mode = _choice(out, "Authentification", auths)
    argv = [action, "--auth", mode]
    if mode == "workforce":
        from .auth import AuthError as _AE, parse_workforce
        while True:
            u = _ask("Colle le lien de connexion du client (https://auth.cloud.google/signin/...) : ").strip().strip('"').strip("'")
            try:
                parse_workforce(u)
                argv += ["--workforce", u]
                break
            except _AE as e:
                out.warn(f"  {e}")
        qp = _ask("Projet de quota (recommandé avec une identité fédérée ; Entrée = aucun) : ")
        if qp:
            argv += ["--quota-project", qp]
    if mode == "key":
        while True:
            k = _ask("Chemin de la clé JSON (tu peux glisser-déposer le fichier ici) : ").strip().strip('"').strip("'")
            if os.path.isfile(k):
                argv += ["--key-file", k]
                break
            out.warn("  fichier introuvable")
    elif mode == "token":
        import getpass
        tok = getpass.getpass("Colle le jeton (rien ne s'affiche), puis Entrée : ").strip()
        if not tok:
            return 1
        argv += ["--token", tok]  # arguments internes : ni environnement hérité par le navigateur, ni ligne de commande
    imp = _ask("\nCompte de service à impersonner (Entrée = aucun) : ")
    if imp:
        argv += ["--impersonate", imp]
    env = urllib.request.getproxies_environment()
    sysproxy, src = env.get("https") or env.get("all"), "variables d'environnement"
    if not sysproxy:
        from .winproxy import system_proxy
        sysproxy, src = system_proxy()
    hint = f"Entrée = {redact_url(sysproxy)} ({src})" if sysproxy else "Entrée = connexion directe"
    px = _ask(f"Proxy HTTP, ex. http://proxy:8080 ({hint}) : ")
    if px:
        argv += ["--proxy", px]

    args = parser().parse_args(argv)
    if action == "preflight":
        rc = cmd_preflight(args, out)
        projects = getattr(args, "chosen_projects", [])
        if rc or not projects:
            return rc
        if _ask("\nLancer maintenant l'audit de ce(s) projet(s) avec la même connexion ? [O/n] ", "o").lower() in (
                "n", "non", "no"):
            return 0
        conn = args._conn
        args = parser().parse_args(["audit", *argv[1:], "-p", ",".join(projects)])
        args._conn = conn
        args.preconfirmed = True  # confirmation déjà donnée ; la reconnexion reste proposée (pas de -y)
    rc = cmd_audit(args, out)
    if getattr(args, "report_path", None):
        _open(args.report_path)
    return rc


def validate_args(args):
    """Valeurs numériques hors bornes (négatives, nan, inf...) : erreur d'usage plutôt qu'un blocage."""
    import math
    for k in ("delay", "jitter"):
        v = getattr(args, k, None)
        if v is not None and (not math.isfinite(v) or v < 0 or v > 3600):
            return f"--{k} : valeur attendue entre 0 et 3600 secondes"
    t = getattr(args, "timeout", None)
    if t is not None and not 1 <= t <= 3600:
        return "--timeout : valeur attendue entre 1 et 3600 secondes"
    th = getattr(args, "threads", None)
    if th is not None and not 1 <= th <= 64:
        return "--threads : valeur attendue entre 1 et 64"
    m = getattr(args, "max_effective_fw", None)
    if m is not None and m < 0:
        return "--max-effective-fw : valeur positive attendue"
    if getattr(args, "cmd", None) == "report":
        if not 0 <= args.max_vln <= 99:
            return "--max-vln : valeur attendue entre 0 et 99"
        if not math.isfinite(args.threshold) or not 0 <= args.threshold <= 20:
            return "--threshold : valeur attendue entre 0 et 20"
        if not 0 <= args.max_rows <= 500:
            return "--max-rows : valeur attendue entre 0 et 500 (0 : tous)"
        if not args.inputs and not args.init_mission:
            return "report : indiquer des collectes (raw.json ou dossiers) ou --init-mission"
    return None


def _ca_loads(**kw) -> bool:
    """OpenSSL accepte-t-il ces AC (load_verify_locations : cafile=chemin, ou cadata=PEM str / DER bytes) ?"""
    import ssl
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(**kw)
        return True
    except (ssl.SSLError, OSError, ValueError, TypeError):
        return False


def _der_split(b: bytes):
    """Certificats DER concaténés -> liste (une SEQUENCE ASN.1 chacun) ; None si la structure ne colle pas."""
    out, i = [], 0
    while i < len(b):
        if b[i] != 0x30 or i + 2 > len(b):
            return None
        n, h = b[i + 1], 2
        if n & 0x80:
            k = n & 0x7F
            if not 1 <= k <= 4 or i + 2 + k > len(b):
                return None
            n, h = int.from_bytes(b[i + 2:i + 2 + k], "big"), 2 + k
        if i + h + n > len(b):
            return None
        out.append(b[i:i + h + n])
        i += h + n
    return out or None


def usable_ca(data: bytes):
    """(PEM à écrire, explication) pour le contenu d'un fichier d'AC qu'OpenSSL refuse tel quel ; (None, "") si rien
    d'utilisable. Retient ce que retient la version Go : blocs PEM lisibles (fichier UTF-16 compris, ex. Out-File de
    Windows PowerShell 5.1), sinon certificat(s) DER."""
    import re
    import ssl
    u16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    text = data.decode("utf-16", errors="replace") if u16 else data.decode("latin-1")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if blocks:
        good = [x for x in blocks if _ca_loads(cadata=x)]
        if not good:
            return None, ""
        why = "fichier UTF-16 converti" if u16 else "PEM réécrit"
        if len(good) < len(blocks):
            why += f", {len(blocks) - len(good)} certificat(s) illisible(s) ignoré(s)"
        return "\n".join(good) + "\n", why
    ders = _der_split(data)
    if ders and _ca_loads(cadata=data):
        return "".join(ssl.DER_cert_to_PEM_cert(d) for d in ders), "certificat DER converti en PEM"
    return None, ""


def check_ca_env(out):
    """Variable d'AC (REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, SSL_CERT_FILE) qu'OpenSSL refuserait (DER, UTF-16, bloc
    corrompu, pas un certificat) : réécrite en PEM avec les certificats lisibles, ou ignorée avec un avertissement,
    au lieu de faire échouer toutes les connexions."""
    import tempfile
    for k in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"):
        v = os.environ.get(k)
        if not v:
            continue
        try:
            with open(v, "rb") as f:
                data = f.read()
        except OSError:
            out.warn(f"[!] {k}={v} : fichier illisible, variable ignorée")
            del os.environ[k]
            continue
        if _ca_loads(cafile=v):
            continue
        pem, why = usable_ca(data)
        if not pem:
            out.warn(f"[!] {k}={v} : aucun certificat lisible, variable ignorée")
            del os.environ[k]
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as f:
            f.write(pem)
        os.environ[k] = f.name
        out.warn(f"[!] {k} : {why} ({f.name})")


def _system_ca(disabled: bool):
    """Windows/macOS : faire confiance au magasin de certificats du système (AC d'entreprise des proxys
    d'inspection TLS comprises) au lieu du seul bundle certifi."""
    if disabled or os.environ.get("GCPAUDIT_NO_SYSTEM_CA") or sys.platform not in ("win32", "darwin"):
        return
    try:
        import truststore
        truststore.inject_into_ssl()
    except Exception:
        pass


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv and sys.stdin.isatty():
        out = Out()
        check_ca_env(out)
        _system_ca(False)
        try:
            rc = wizard(out)
        except KeyboardInterrupt:
            out.err("\n[!] interrompu")
            rc = 130
        except Exception as e:  # la fenêtre ne doit pas se fermer sans laisser lire l'erreur
            import traceback
            traceback.print_exc()
            out.err(f"[!] erreur inattendue : {e}")
            rc = 1
        try:
            input("\nAppuie sur Entrée pour fermer… ")
        except (EOFError, KeyboardInterrupt):
            pass
        return rc
    if not argv or (argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version", "--no-color")):
        argv.insert(0, "audit")
    elif argv[0] == "--no-color" and (len(argv) == 1 or argv[1] not in SUBCOMMANDS):
        argv.insert(1, "audit")
    args = parser().parse_args(argv)
    out = Out(color=not args.no_color)
    err = validate_args(args)
    if err:
        out.err(f"gcpaudit : {err}")
        return 2
    check_ca_env(out)
    _system_ca(getattr(args, "no_system_ca", False))
    cmd = args.cmd or "audit"
    try:
        return {"audit": cmd_audit, "projects": cmd_projects, "preflight": cmd_preflight, "analyze": cmd_analyze,
                "consolidate": cmd_consolidate, "report": cmd_report, "list-checks": cmd_list,
                "demo": cmd_demo}[cmd](args, out)
    except KeyboardInterrupt:
        out.err("\n[!] interrompu")
        return 130
