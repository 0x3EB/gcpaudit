"""Registre des contrôles, contexte d'analyse et moteur.

Principes :
  * pas de donnée collectée -> pas de verdict : le contrôle passe en « couverture » (cause) ;
  * API non activée dans le projet -> « non applicable » (aucune ressource ne peut exister) ;
  * un constat par contrôle : les ressources concernées sont des lignes de preuve ;
  * état effectif : héritage IAM (dossiers/organisation), contraintes d'organisation,
    métadonnées projet vs instance, valeurs par défaut GCP.
"""
from __future__ import annotations

import datetime as dt
import re
import traceback
from dataclasses import dataclass, field

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_LABEL = {"critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible", "info": "Info"}
STATUS_LABEL = {"FAIL": "Non conforme", "PASS": "Conforme", "INFO": "Observation", "NA": "Non applicable"}

SECTIONS = [
    ("gov", "Gouvernance & politiques d'organisation"),
    ("iam", "IAM & comptes de service"),
    ("privesc", "Chemins d'élévation de privilèges"),
    ("network", "Réseau VPC & exposition"),
    ("compute", "Compute Engine"),
    ("storage", "Cloud Storage"),
    ("sql", "Cloud SQL"),
    ("bigquery", "BigQuery"),
    ("kms", "Cloud KMS & Secret Manager"),
    ("logging", "Journalisation & supervision"),
    ("gke", "Google Kubernetes Engine"),
    ("serverless", "Serverless (Functions, Cloud Run, App Engine)"),
    ("cicd", "Cloud Build & Artifact Registry"),
    ("pubsub", "Pub/Sub"),
    ("analytics", "Dataproc & Vertex AI Workbench"),
    ("apikeys", "Clés d'API"),
]
SECTION_NAME = dict(SECTIONS)

PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
PRIMITIVE = ("roles/owner", "roles/editor")


class Missing(Exception):
    def __init__(self, key: str, status: str, error: str = ""):
        super().__init__(key)
        self.key, self.status, self.error = key, status, error


@dataclass
class Verdict:
    status: str  # PASS | FAIL | INFO | NA
    observed: str = ""
    evidence: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def PASS(observed, evidence=None, notes=None):
    return Verdict("PASS", observed, evidence or [], notes or [])


def FAIL(observed, evidence=None, notes=None):
    return Verdict("FAIL", observed, evidence or [], notes or [])


def INFO(observed, evidence=None, notes=None):
    return Verdict("INFO", observed, evidence or [], notes or [])


def NA(observed, notes=None):
    return Verdict("NA", observed, [], notes or [])


@dataclass
class Check:
    id: str
    section: str
    title: str
    severity: str
    refs: tuple
    rationale: str
    remediation: str
    fn: object
    proof: str = ""


CHECKS: list[Check] = []


def check(id, section, title, severity, refs=(), rationale="", remediation=""):
    def deco(fn):
        assert section in SECTION_NAME, section
        assert severity in SEV_ORDER, severity
        assert all(c.id != id for c in CHECKS), f"id dupliqué {id}"
        CHECKS.append(Check(id, section, title, severity, tuple(refs), rationale.strip(), remediation.strip(), fn))
        return fn
    return deco


# --------------------------------------------------------------------------------------
def parse_ts(s):
    if not s:
        return None
    s = str(s)
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", s)
    if not m:
        m2 = re.match(r"(\d{4}-\d{2}-\d{2})$", s)
        if not m2:
            return None
        return dt.datetime.fromisoformat(m2.group(1)).replace(tzinfo=dt.timezone.utc)
    return dt.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}").replace(tzinfo=dt.timezone.utc)


def _str(x) -> str:
    """Valeur textuelle d'un champ de l'API : null -> "" (comme .Str() en Go)."""
    return "" if x is None else x if isinstance(x, str) else str(x)


_SP = "[ \\t\\n\\r\\f\\v]*"  # espaces ASCII (même ensemble en Go)
_EXPIRY_RE = re.compile(r"request\.time" + _SP + r"<=?" + _SP + r"timestamp\(" + _SP + r"[\"']([^\"']+)[\"']" + _SP + r"\)")


def condition_expired(expr, now) -> bool:
    """Condition IAM qui ne peut plus être vraie : conjonction (ni « || » ni négation) contenant
    « request.time < timestamp(T) » avec T antérieur à la date de collecte. La liaison ne donne alors plus aucun droit."""
    expr = str(expr or "")
    if not expr or now is None or "||" in expr or "!" in expr:
        return False
    for m in _EXPIRY_RE.finditer(expr):
        try:
            t = parse_ts(m.group(1))
        except ValueError:  # horodatage invalide : condition non interprétée
            continue
        if t is not None and t <= now:
            return True
    return False


def last(url: str | None) -> str:
    return (url or "").rstrip("/").rsplit("/", 1)[-1]


def parse_bool(v):
    """Booléen de métadonnée tel que le lit l'agent invité Google (strconv.ParseBool) : None si invalide."""
    s = "" if v is None else str(v)
    if s in ("1", "t", "T", "TRUE", "true", "True"):
        return True
    if s in ("0", "f", "F", "FALSE", "false", "False"):
        return False
    return None


class Ctx:
    def __init__(self, raw: dict, show_secrets: bool = False, domains=None):
        self.raw = raw
        self.calls: dict = raw.get("calls", {})
        self.meta: dict = raw.get("meta", {})
        self.p: str = self.meta.get("project", "")
        self.show_secrets = show_secrets
        self.domains_arg = {d.lower().lstrip("@") for d in (domains or []) if d}
        self.now = parse_ts(self.meta.get("collected_at")) or dt.datetime.now(dt.timezone.utc)
        self._c: dict = {}

    # -- accès bruts ---------------------------------------------------------
    def st(self, key) -> str:
        r = self.calls.get(key)
        return r.get("status", "absent") if r else "absent"

    def res(self, key) -> dict:
        return self.calls.get(key) or {"status": "absent"}

    def get(self, key):
        r = self.calls.get(key)
        if not r or r.get("status") != "ok":
            raise Missing(key, (r or {}).get("status", "absent"), (r or {}).get("error", ""))
        return r.get("data")

    def opt(self, key, default=None):
        r = self.calls.get(key)
        return r.get("data", default) if r and r.get("status") == "ok" else default

    def need(self, *keys):
        for k in keys:
            self.get(k)

    def sub(self, prefix: str):
        """[(suffixe, résultat)] des clés « prefix:xxx »."""
        n = len(prefix) + 1
        return [(k[n:], v) for k, v in self.calls.items() if k.startswith(prefix + ":")]

    def cached(self, name, fn):
        if name not in self._c:
            self._c[name] = fn()
        return self._c[name]

    def age_days(self, ts):
        t = parse_ts(ts)
        return None if t is None else (self.now - t).days

    def redact(self, s: str) -> str:
        s = str(s)
        if self.show_secrets or len(s) <= 6:
            return s if self.show_secrets else "*" * len(s)
        return f"{s[:4]}…({len(s)} car.)"

    # -- projet --------------------------------------------------------------
    @property
    def number(self) -> str:
        """Numéro du projet ; repli si crm.project est illisible : noms des API activées (projects/<N>/services/...)
        puis compte de service Compute par défaut du projet (<N>-compute@developer.gserviceaccount.com)."""
        pr = self.opt("crm.project") or {}
        n = pr.get("projectNumber") or self.meta.get("project_number")
        if n:
            return str(n)
        for x in self.opt("serviceusage.enabled") or []:
            m = re.match(r"projects/(\d+)/services/", str((x or {}).get("name") or "") if isinstance(x, dict) else "")
            if m:
                return m.group(1)
        cp = self.opt("compute.project") or {}
        m = re.match(r"(\d+)-compute@developer\.gserviceaccount\.com$", str(cp.get("defaultServiceAccount") or "")
                     if isinstance(cp, dict) else "")
        return m.group(1) if m else ""

    @property
    def default_ce_sa(self) -> str:
        return f"{self.number}-compute@developer.gserviceaccount.com"

    @property
    def default_ae_sa(self) -> str:
        return f"{self.p}@appspot.gserviceaccount.com"

    def enabled_services(self):
        d = self.opt("serviceusage.enabled")
        if d is None:
            return None
        return {s.get("config", {}).get("name") or last(s.get("name")) for s in d}

    def ancestors(self):
        """[(type, id)] du parent direct à l'organisation."""
        anc = self.opt("crm.ancestry")
        if anc is None:
            return None
        return [(a["resourceId"]["type"], a["resourceId"]["id"]) for a in anc.get("ancestor", [])[1:]]

    @property
    def org_id(self):
        for t, i in self.ancestors() or []:
            if t == "organization":
                return i
        return None

    def safe_org_id(self):
        """org_id hors contrôle (commande de preuve, synthèse multi-projets) : None si l'ascendance est illisible
        (données malformées). Dans un contrôle, org_id reste strict : « non évalué » plutôt qu'un ancêtre ignoré."""
        try:
            return self.org_id
        except (KeyError, TypeError, AttributeError, IndexError):
            return None

    def safe_number(self) -> str:
        """number hors contrôle (commande de preuve) : "" si crm.project est malformé."""
        try:
            return self.number
        except (KeyError, TypeError, AttributeError, IndexError):
            return ""

    @property
    def org_domain(self):
        o = self.opt("crm.org") or {}
        return (o.get("displayName") or "").lower() or None

    def allowed_domains(self) -> set:
        """Domaines de l'entreprise : domaine de l'organisation (displayName = domaine principal du compte Cloud
        Identity / Workspace) et domaines --domain (domaines secondaires, filiales), qui s'y ajoutent."""
        return ({self.org_domain} if self.org_domain else set()) | self.domains_arg

    # -- IAM -----------------------------------------------------------------
    def policies(self):
        """[(portée, policy | None, statut)] : projet puis ancêtres."""
        def build():
            out = [("projet", self.opt("crm.iam"), self.st("crm.iam"))]
            for t, i in self.ancestors() or []:
                k = f"crm.iam.{'folder' if t == 'folder' else 'org'}:{i}"
                out.append((f"{'dossier' if t == 'folder' else 'organisation'} {i}", self.opt(k), self.st(k)))
            return out
        return self.cached("policies", build)

    def inherited_complete(self) -> bool:
        return self.ancestors() is not None and all(st == "ok" for _, _, st in self.policies()[1:])

    def unread_policy_keys(self):
        anc = self.ancestors()
        if anc is None:
            return ["crm.ancestry"]
        keys = [f"crm.iam.{'folder' if t == 'folder' else 'org'}:{i}" for t, i in anc]
        return [k for k in keys if self.st(k) != "ok"]

    def missing_from(self, keys):
        k = keys[0]
        return Missing(k, self.st(k), self.res(k).get("error", ""))

    def unread_scopes(self):
        out = [s for s, _, st in self.policies()[1:] if st != "ok"]
        if self.ancestors() is None:
            out.append("hiérarchie (getAncestry illisible)")
        return out

    def bindings(self, inherited=True):
        """Liste de dicts {role, member, scope, condition} (projet + ancêtres lisibles)."""
        self.get("crm.iam")
        out = []
        for scope, pol, st in self.policies():
            if pol is None or (scope != "projet" and not inherited):
                continue
            for b in pol.get("bindings", []) or []:
                if condition_expired((b.get("condition") or {}).get("expression"), self.now):
                    continue  # liaison expirée : plus aucun droit
                for m in b.get("members", []) or []:
                    out.append({"role": _str(b.get("role", "")), "member": _str(m), "scope": scope,
                                "condition": (b.get("condition") or {}).get("title") or
                                (b.get("condition") or {}).get("expression", "")})
        return out

    def custom_roles(self) -> dict:
        return self.cached("custom_roles", lambda: {r["name"]: r for r in (self.opt("iam.custom_roles") or [])})

    def role_perms(self, role: str):
        cr = self.custom_roles().get(role)
        if cr is not None:
            return set(cr.get("includedPermissions", []) or [])
        d = self.opt(f"iam.role:{role}")
        if d is None:
            return None
        return set(d.get("includedPermissions", []) or [])

    @staticmethod
    def is_service_agent(member: str) -> bool:
        """Agents de service gérés par Google (exclus des contrôles « utilisateur »)."""
        m = member.split(":", 1)[-1].lower()
        dom = m.split("@")[-1]
        return bool(
            re.match(r"service-(org-|folder-)?\d+@", m)
            or dom == "cloudservices.gserviceaccount.com"
            or dom.startswith("gcp-sa-")
            or dom in ("system.gserviceaccount.com", "containerregistry.iam.gserviceaccount.com",
                       "cloud-ml.google.com.iam.gserviceaccount.com")
        )

    # -- groupes & identités ----------------------------------------------------
    def group_members(self, group_email: str):
        """[(membre, type)] membres directs d'un groupe, ou None si non lu."""
        d = self.opt(f"cloudidentity.members:{group_email}")
        if d is None:
            return None
        out = []
        for m in d:
            k = (m.get("preferredMemberKey") or {}).get("id", "")
            t = m.get("type", "USER")
            out.append(("" if k is None else str(k), "" if t is None else str(t)))  # null : chaîne vide (comme en Go)
        return out

    def home_project(self, member: str):
        """Projet d'origine d'un compte de service (id, ou 'n°<number>'), None si non déductible."""
        m = member.split(":", 1)[-1].lower()
        if "@" not in m:
            return None
        local, dom = m.split("@", 1)
        if dom.endswith(".iam.gserviceaccount.com") and not dom.startswith("gcp-sa-"):
            return dom[: -len(".iam.gserviceaccount.com")]
        if dom == "appspot.gserviceaccount.com":
            return local
        if dom in ("developer.gserviceaccount.com", "cloudbuild.gserviceaccount.com"):
            return "n°" + local.split("-")[0]
        return None

    def is_foreign_sa(self, member: str) -> bool:
        if not member.startswith("serviceAccount:") or self.is_service_agent(member):
            return False
        h = self.home_project(member)
        return h is not None and h not in (self.p, f"n°{self.number}")

    def member_roles(self, member: str):
        return [b for b in self.bindings() if b["member"] == member]

    def sa_privilege(self, email: str):
        """Raison pour laquelle un SA est privilégié au niveau projet (ou None)."""
        from .privesc import DANGEROUS  # import local (cycle)
        roles = {b["role"] for b in self.member_roles(f"serviceAccount:{email}") if not b["condition"]}
        for r in sorted(roles):
            if r in PRIMITIVE or is_admin_role(r):
                return r
        for r in sorted(roles):
            perms = self.role_perms(r) or set()
            hit = sorted(p for p in perms if p in DANGEROUS)
            if hit:
                return f"{r} ({hit[0]})"
        return None

    # -- politiques d'organisation -------------------------------------------
    def orgpol(self, constraint: str):
        """True (appliquée) / False (non appliquée) / None (illisible)."""
        r = self.res(f"orgpolicy:{constraint}")
        if r.get("status") != "ok":
            return None
        d = r.get("data") or {}
        if r.get("api") == "v1":
            if "booleanPolicy" in d:
                return bool(d["booleanPolicy"].get("enforced"))
            lp = d.get("listPolicy")
            if lp is not None:
                if lp.get("allValues") == "DENY":
                    return True
                if lp.get("allowedValues") or lp.get("deniedValues"):
                    return True
                return False
            return False
        spec = d.get("spec") or {}
        rules = spec.get("rules") or []
        for rule in rules:
            if rule.get("condition"):
                continue
            if rule.get("enforce") is True or rule.get("denyAll") is True:
                return True
            vals = rule.get("values") or {}
            if vals.get("allowedValues") or vals.get("deniedValues"):
                return True
        return False

    def orgpol_values(self, constraint: str):
        r = self.res(f"orgpolicy:{constraint}")
        if r.get("status") != "ok":
            return None
        d = r.get("data") or {}
        vals = []
        if r.get("api") == "v1":
            lp = d.get("listPolicy") or {}
            return lp.get("allowedValues", []) + [f"!{v}" for v in lp.get("deniedValues", [])]
        for rule in (d.get("spec") or {}).get("rules") or []:
            v = rule.get("values") or {}
            vals += v.get("allowedValues", []) + [f"!{x}" for x in v.get("deniedValues", [])]
        return vals

    # -- Compute ---------------------------------------------------------------
    @staticmethod
    def is_gke_node(inst: dict) -> bool:
        labels = inst.get("labels") or {}
        return "goog-gke-node" in labels or any(
            i.get("key") == "cluster-name" for i in (inst.get("metadata") or {}).get("items", []) or [])

    def instances(self, include_gke=False):
        insts = self.get("compute.instances") or []
        return [i for i in insts if include_gke or not self.is_gke_node(i)]

    @staticmethod
    def meta_items(obj) -> dict:
        md = (obj or {}).get("metadata") or (obj or {}).get("commonInstanceMetadata") or {}
        return {i.get("key"): i.get("value", "") for i in md.get("items", []) or []}

    def project_meta(self) -> dict:
        pr = self.get("compute.project") or {}
        return {i.get("key"): i.get("value", "") for i in (pr.get("commonInstanceMetadata") or {}).get("items", []) or []}

    def eff_meta_bool(self, inst, key, default=False):
        """Valeur effective d'une métadonnée booléenne : instance > projet > défaut. Lecture identique à l'agent
        invité (strconv.ParseBool) : une valeur invalide est ignorée et le niveau suivant s'applique."""
        im = self.meta_items(inst)
        if key in im:
            b = parse_bool(im[key])
            if b is not None:
                return b, "instance"
        pm = self.project_meta()
        if key in pm:
            b = parse_bool(pm[key])
            if b is not None:
                return b, "projet"
        return default, "défaut"


def is_admin_role(role: str) -> bool:
    r = role.split("/")[-1]
    return r.endswith("Admin") or r.endswith("admin") or r in ("owner", "editor")


def public_bindings(policy) -> list:
    out = []
    for b in (policy or {}).get("bindings", []) or []:
        for m in b.get("members", []) or []:
            if m in PUBLIC_MEMBERS:
                out.append((b.get("role", ""), m))
    return out


# --------------------------------------------------------------------------------------
def proof_for(cid: str, ctx) -> str:
    """Commande de preuve paramétrée (calculée hors du contrôle : une donnée malformée laisse les marqueurs <ORG_ID> /
    <N> au lieu d'interrompre toute l'analyse)."""
    from .proofs import PROOFS
    t = PROOFS.get(cid, "")
    return t.replace("{p}", ctx.p).replace("{org}", ctx.safe_org_id() or "<ORG_ID>").replace(
        "{n}", ctx.safe_number() or "<N>")


def quota_status(r: dict, status: str) -> str:
    """Cause d'un refus obtenu avec le projet de quota (champ quota_project de la collecte) : l'API n'y est pas activée
    (qdisabled) ou l'identité n'a pas serviceusage.services.use sur ce projet (qdenied) ; sinon le statut tel quel."""
    if not (r or {}).get("quota_project"):
        return status
    if status == "disabled":
        return "qdisabled"
    if status == "denied" and (r.get("reason") == "USER_PROJECT_DENIED" or
                               "serviceusage.services.use" in str(r.get("error") or "")):
        return "qdenied"
    return status


def run_checks(raw: dict, show_secrets=False, domains=None):
    from . import checks  # noqa: F401  (enregistre les contrôles)

    ctx = Ctx(raw, show_secrets=show_secrets, domains=domains)
    results, coverage = [], []
    for c in CHECKS:
        base = {"id": c.id, "section": c.section, "title": c.title, "severity": c.severity,
                "refs": list(c.refs)}
        try:
            v = c.fn(ctx)
        except Missing as m:
            if m.status == "api_off":
                api = ctx.res(m.key).get("api", "")
                v = NA(f"API {api} non activée dans le projet : aucune ressource de ce type")
            else:
                coverage.append({**base, "key": m.key, "status": quota_status(ctx.res(m.key), m.status),
                                 "error": m.error})
                continue
        except Exception as e:  # bug d'un contrôle : on le signale sans conclure
            coverage.append({**base, "key": "-", "status": "bug",
                             "error": f"{type(e).__name__}: {e} @ {traceback.extract_tb(e.__traceback__)[-1].lineno}"})
            continue
        if v is None:
            continue
        r = {**base, "status": v.status, "observed": v.observed, "evidence": v.evidence,
             "notes": v.notes, "rationale": c.rationale, "remediation": c.remediation,
             "proof": proof_for(c.id, ctx)}
        if v.status == "FAIL":
            from .cvss_map import assess
            cv = assess(c.id, r)
            if cv is not None:
                r["cvss"] = cv
        results.append(r)
    return ctx, results, coverage
