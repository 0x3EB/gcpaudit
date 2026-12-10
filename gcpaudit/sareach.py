"""Accès aux comptes de service : qui peut obtenir les droits d'un compte de service, directement (politique IAM du
compte : jeton, clé, rattachement à une ressource) ou par rebond, en prenant le contrôle d'une ressource qui s'exécute
avec lui (VM, nœud GKE, build, service Cloud Run, fonction, cluster Dataproc, version App Engine) ; privilège effectif
d'un compte de service : rôles dans le projet et ses ancêtres, droits dans d'autres projets, dossiers ou dans
l'organisation (Cloud Asset), sinon chaîne d'accès vers un compte de service privilégié.

Exigence actAs (documentation Google Cloud) :
  * exigée pour rattacher un compte de service à une ressource (création, nouvelle révision, redéploiement), pour
    modifier les métadonnées d'une VM qui s'exécute avec un compte de service ou s'y connecter par OS Login, pour les
    métadonnées du projet (actAs au niveau du projet), pour soumettre un job Dataproc et pour lancer un build avec un
    compte choisi ou avec le compte Compute par défaut ;
  * non exigée pour un build exécuté avec le compte Cloud Build hérité quand il est le compte par défaut des builds
    (projets dont le premier build précède le changement de 2024), pour un pod GKE (serveur de métadonnées du nœud),
    pour un script de démarrage hébergé dans Cloud Storage (droit d'écriture sur l'objet), pour les scripts VM Manager
    (patch jobs, règles OS, exécutés en root par l'agent OS Config) et pour Deployment Manager (compte des API Google).
"""
from __future__ import annotations

import re

from .model import PRIMITIVE, condition_expired, is_admin_role, last, parse_bool
from .privesc import ACTAS_COMBOS, DANGEROUS

ACTAS = "iam.serviceAccounts.actAs"
TOKEN = ("iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt")
SETPOL = "iam.serviceAccounts.setIamPolicy"
KEY = "iam.serviceAccountKeys.create"
DELEG = "iam.serviceAccounts.implicitDelegation"
OIDC = "iam.serviceAccounts.getOpenIdToken"
SA_CAPS = TOKEN + (SETPOL, KEY, ACTAS, DELEG, OIDC)
# permissions qui, accordées sur le projet lui-même, ne donnent que les droits d'un compte de service du projet : ce
# sont des arêtes du graphe d'accès (évaluées par chaîne), pas un privilège propre ; un jeton OIDC ne donne aucun
# accès aux API Google
EDGE_PERMS = TOKEN + (SETPOL, KEY, DELEG, OIDC, "cloudbuild.builds.create")
# rattacher un compte de service à une ressource créée ou mise à jour (avec actAs)
DEPLOY = tuple(ACTAS_COMBOS)

# usage d'un compte de service que donnent les rôles prédéfinis d'impersonation, sans lecture de leur définition
ROLE_CAPS = {
    "roles/iam.serviceAccountTokenCreator": TOKEN + (DELEG, OIDC),
    "roles/iam.serviceAccountOpenIdTokenCreator": (OIDC,),
    "roles/iam.serviceAccountUser": (ACTAS,),
    "roles/iam.serviceAccountKeyAdmin": (KEY,),
    "roles/iam.workloadIdentityUser": ("iam.serviceAccounts.getAccessToken", OIDC),
    "roles/iam.serviceAccountAdmin": (SETPOL,),
    "roles/owner": TOKEN + (SETPOL, KEY, ACTAS, DELEG, OIDC),
    "roles/editor": (KEY, ACTAS),
}
# permissions utiles des rôles prédéfinis courants des politiques de ressources, quand leur définition n'est pas lue
KNOWN_PERMS = {
    "roles/storage.admin": ("storage.objects.create", "storage.objects.delete"),
    "roles/storage.objectAdmin": ("storage.objects.create", "storage.objects.delete"),
    "roles/storage.objectUser": ("storage.objects.create", "storage.objects.delete"),
    "roles/storage.objectCreator": ("storage.objects.create",),
    "roles/storage.legacyBucketOwner": ("storage.objects.create", "storage.objects.delete"),
    "roles/storage.legacyBucketWriter": ("storage.objects.create", "storage.objects.delete"),
    "roles/run.admin": ("run.services.update",),
    "roles/run.developer": ("run.services.update",),
    "roles/cloudfunctions.admin": ("cloudfunctions.functions.update",),
    "roles/cloudfunctions.developer": ("cloudfunctions.functions.update",),
}

# Moyens de prendre le contrôle d'une ressource exécutée avec un compte de service :
#   identifiant: (libellé, alternatives de permissions (toutes celles d'une alternative), actAs exigé
#                 (« sa » : sur le compte, « projet » : au niveau du projet, None : non), conditionnel)
TECHS = {
    "vm-meta": ("métadonnées de la VM (clé SSH, script de démarrage)", (("compute.instances.setMetadata",),), "sa",
                False),
    "projet-meta": ("métadonnées du projet (clé SSH, script de démarrage)",
                    (("compute.projects.setCommonInstanceMetadata",),), "projet", False),
    "oslogin": ("connexion OS Login", (("compute.instances.osLogin",), ("compute.instances.osAdminLogin",)), "sa",
                False),
    "script-gcs": ("script de démarrage hébergé dans Cloud Storage (exécuté au démarrage)",
                   (("storage.objects.create", "storage.objects.delete"),), None, False),
    "osconfig": ("VM Manager : patch job ou règle OS (scripts exécutés en root)",
                 (("osconfig.patchJobs.exec",), ("osconfig.osPolicyAssignments.create",),
                  ("osconfig.osPolicyAssignments.update",)), None, False),
    "gke-pods": ("pods GKE (serveur de métadonnées du nœud exposé)",
                 (("container.pods.create",), ("container.pods.exec",)), None, False),
    "gke-hostnet": ("pods GKE hostNetwork (contournement du serveur de métadonnées GKE)",
                    (("container.pods.create",),), None, True),
    "run-rev": ("nouvelle révision du service Cloud Run", (("run.services.update",),), "sa", False),
    "fn-redeploy": ("redéploiement de la fonction", (("cloudfunctions.functions.update",),), "sa", False),
    "dataproc-job": ("job Dataproc sur le cluster", (("dataproc.jobs.create",),), "sa", False),
    "ae-deploy": ("déploiement d'une version App Engine", (("appengine.versions.create",),), "sa", False),
    "build-legacy": ("build Cloud Build (compte hérité par défaut, sans actAs)", (("cloudbuild.builds.create",),),
                     None, False),
    "build-default": ("build Cloud Build avec le compte par défaut", (("cloudbuild.builds.create",),), "sa", False),
    "trigger": ("exécution ou modification du déclencheur Cloud Build",
                (("cloudbuild.builds.create",), ("cloudbuild.builds.update",)), "sa", False),
    "dm": ("déploiement Deployment Manager (compte des API Google)", (("deploymentmanager.deployments.create",),),
           None, False),
}
TECH_ORDER = tuple(TECHS)
INTEREST = set(SA_CAPS) | set(DEPLOY) | {p for t in TECHS.values() for alt in t[1] for p in alt}

# libellés de la colonne « exploitation » de PE-002
EXPL_TOKEN = "directe : jeton d'accès"
EXPL_POLICY = "directe : modification de la politique IAM du compte"
EXPL_KEY = "directe : clé du compte"
EXPL_DEPLOY = "rattachement à une ressource : "
EXPL_XPROJ = "rattachement à une ressource d'un autre projet (usage inter-projets non bloqué)"
EXPL_FOREIGN = "rattachement à une ressource du projet du compte ou d'un autre projet (droits de déploiement non visibles)"
EXPL_NODEPLOY = "rattachement impossible : aucun droit de déploiement dans le projet, usage inter-projets bloqué"
EXPL_KEY_BLOCKED = "clé : création bloquée par contrainte d'organisation"
EXPL_DELEG = "délégation : comptes que le compte cible peut usurper"
EXPL_OIDC = "jeton OIDC uniquement (aucun accès aux API Google)"
EXPL_COND = "sous condition IAM (à vérifier)"
NOT_REQUIRED = "non requis"

# sources des ressources exécutées avec un compte de service (non lues : chemins non évalués)
SOURCES = ("compute.instances", "gke.clusters", "run.services", "functions.list", "dataproc.clusters",
           "cloudbuild.triggers", "appengine.app")
SCRIPT_KEYS = ("startup-script-url", "windows-startup-script-url", "sysprep-specialize-script-url")
SKIP_MEMBERS = ("deleted:", "projectOwner:", "projectEditor:", "projectViewer:")
GCS_URL = re.compile(r"(?:gs://|https?://storage\.(?:googleapis|cloud\.google)\.com/)([^/?#\s]+)")
SCOPE_ORDER = {"organisation": 0, "dossier": 1, "projet": 2}
ASSET_SCOPES = {"cloudresourcemanager.googleapis.com/Organization": "organisation",
                "cloudresourcemanager.googleapis.com/Folder": "dossier",
                "cloudresourcemanager.googleapis.com/Project": "projet"}
# mots d'un nom de compte de service évoquant le déploiement ou l'administration (Terraform, CI/CD...)
NAME_WORDS = ("admin", "ansible", "argo", "argocd", "atlantis", "automation", "bootstrap", "build", "builder", "cd",
              "ci", "cicd", "cloudbuild", "deploy", "deployer", "deployment", "flux", "github", "gitlab", "iac",
              "infra", "jenkins", "org", "pipeline", "pipelines", "provisioner", "pulumi", "seed", "spinnaker",
              "terraform", "tf", "tfe")


# --------------------------------------------------------------------------- rôles et permissions
def role_caps(c, role):
    """Permissions d'usage d'un compte de service que donne un rôle posé sur sa politique (ensemble vide : aucune ;
    None : définition non lue)."""
    if role in ROLE_CAPS:
        return set(ROLE_CAPS[role])
    perms = c.role_perms(role)
    if perms is None:
        return None
    return {p for p in perms if p in SA_CAPS}


def role_perms_x(c, role) -> set:
    """Permissions d'un rôle : définition lue, sinon permissions connues des rôles prédéfinis courants ; plus l'usage
    des comptes de service des rôles d'impersonation (ROLE_CAPS)."""
    p = c.role_perms(role)
    out = set(p) if p is not None else set(KNOWN_PERMS.get(role, ()))
    return out | set(ROLE_CAPS.get(role, ()))


def _index(c, ancestors_only=False):
    """{membre: {permission: (sans condition, portée)}} : permissions utiles au graphe détenues par le projet et ses
    ancêtres lisibles (ancestors_only : dossiers et organisation seulement, seules portées qui couvrent un compte de
    service d'un autre projet) ; une liaison sans condition l'emporte, puis la première lue (projet d'abord)."""
    def build():
        idx = {}
        for b in c.bindings():
            m = b["member"]
            if m.startswith("deleted:") or (ancestors_only and b["scope"] == "projet"):
                continue
            perms = role_perms_x(c, b["role"]) & INTEREST
            if not perms:
                continue
            unc = not b["condition"]
            d = idx.setdefault(m, {})
            for p in perms:
                cur = d.get(p)
                if cur is None or (unc and not cur[0]):
                    d[p] = (unc, b["scope"])
        return idx
    return c.cached("sareach.index_anc" if ancestors_only else "sareach.index", build)


def deploy_perm(c, member):
    """Première permission de déploiement avec un compte de service (privesc.ACTAS_COMBOS) détenue sans condition."""
    have = _index(c).get(member, {})
    for p in DEPLOY:
        if have.get(p, (False, ""))[0]:
            return p
    return None


def _key_blocked(c, local) -> bool:
    return bool(local) and c.orgpol("iam.disableServiceAccountKeyCreation") is True


def _xproj_blocked(c, local) -> bool:
    return bool(local) and c.orgpol("iam.disableCrossProjectServiceAccountUsage") is True


def exploit(c, member, caps, local):
    """(libellé, effectif, nature) de l'usage d'un compte de service que donnent ces permissions à un membre ; None si
    aucune. local : compte du projet (contraintes d'organisation du projet applicables). Pour une délégation, l'effet
    dépend des comptes que le compte cible peut usurper : effectif vaut None."""
    if caps & set(TOKEN):
        return EXPL_TOKEN, True, "jeton"
    if SETPOL in caps:
        return EXPL_POLICY, True, "politique"
    if KEY in caps and not _key_blocked(c, local):
        return EXPL_KEY, True, "clé"
    if ACTAS in caps:
        dp = deploy_perm(c, member)
        if dp:
            return EXPL_DEPLOY + dp, True, "rattachement"
        if not local:
            return EXPL_FOREIGN, True, "rattachement"
        if _xproj_blocked(c, local):
            return EXPL_NODEPLOY, False, "rattachement"
        return EXPL_XPROJ, True, "rattachement"
    if KEY in caps:
        return EXPL_KEY_BLOCKED, False, "clé"
    if DELEG in caps:
        return EXPL_DELEG, None, "délégation"
    if OIDC in caps:
        return EXPL_OIDC, False, "oidc"
    return None


def sa_policies(c):
    """[(compte de service, politique, local)] : politiques IAM lues des comptes de service du projet (iam.sa_iam), puis
    de ceux d'autres projets dotés de droits ici (iam.ext_sa_iam), par ordre d'adresse."""
    out = []
    for prefix, local in (("iam.sa_iam", True), ("iam.ext_sa_iam", False)):
        for e, r in sorted(c.sub(prefix), key=lambda x: x[0]):
            if r.get("status") == "ok":
                out.append((e, r.get("data") or {}, local))
    return out


def _active(c, b):
    """(active, sous condition) d'une liaison : une condition expirée ne donne plus aucun droit."""
    cond = b.get("condition") or {}
    if cond and condition_expired(cond.get("expression"), c.now):
        return False, True
    return True, bool(cond)


# --------------------------------------------------------------------------- ressources exécutées avec un compte
def _project_meta(c) -> dict:
    pr = c.opt("compute.project") or {}
    return {i.get("key"): i.get("value", "") for i in (pr.get("commonInstanceMetadata") or {}).get("items", []) or []}


def _meta_on(c, inst, key) -> bool:
    """Métadonnée booléenne effective (instance, puis projet, sinon fausse) ; métadonnées du projet illisibles :
    instance seule."""
    for items in (c.meta_items(inst), _project_meta(c)):
        if key in items:
            b = parse_bool(items[key])
            if b is not None:
                return b
    return False


def _script_buckets(c, inst) -> list:
    """Buckets des scripts de démarrage hébergés dans Cloud Storage (instance, sinon projet)."""
    im, pm = c.meta_items(inst), _project_meta(c)
    out = []
    for k in SCRIPT_KEYS:
        v = im[k] if k in im else pm.get(k)
        m = GCS_URL.match(str(v or "").strip())
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def _full_scope(scopes) -> bool:
    return any(str(s).endswith("/cloud-platform") for s in scopes or [])


def workloads(c):
    """(ressources, sources non lues, notes) : ressources exécutées avec un compte de service. Ressource : {label, sa,
    limited (jeton limité par les scopes), techs (moyens de contrôle), pols ({moyen: [politiques de ressource]})}."""
    def build():
        out, notes = [], []
        dce = c.default_ce_sa if c.number else ""
        buckets = {str(b.get("name") or "") for b in c.opt("storage.buckets") or []}
        outside = []
        for i in c.opt("compute.instances") or []:
            sas = i.get("serviceAccounts") or []
            sa = str((sas[0] or {}).get("email") or "") if sas else ""
            if not sa:
                continue
            techs, pols = ["vm-meta", "projet-meta"], {}
            if _meta_on(c, i, "enable-oslogin"):
                techs.append("oslogin")
            bks = _script_buckets(c, i)
            mine = [b for b in bks if b in buckets]
            outside += [b for b in bks if b not in buckets and b not in outside]
            if mine:
                techs.append("script-gcs")
                pols["script-gcs"] = [c.opt(f"storage.iam:{b}") for b in mine]
            if _meta_on(c, i, "enable-osconfig"):
                techs.append("osconfig")
            out.append({"label": f"VM {i.get('name') or ''}", "sa": sa, "limited": not _full_scope(sas[0].get("scopes")),
                        "techs": techs, "pols": pols})
        if outside:
            notes.append(f"Scripts de démarrage hébergés dans des buckets hors du projet (droits non lus) : "
                         f"{', '.join(outside)}.")
        for cl in c.opt("gke.clusters") or []:
            if (cl.get("autopilot") or {}).get("enabled"):
                continue  # Autopilot : serveur de métadonnées GKE imposé, pods hostNetwork refusés
            wi = bool((cl.get("workloadIdentityConfig") or {}).get("workloadPool"))
            for p in cl.get("nodePools") or []:
                cfg = p.get("config") or {}
                sa = str(cfg.get("serviceAccount") or "default")
                if sa == "default":
                    sa = dce
                if not sa:
                    continue
                wmc = cfg.get("workloadMetadataConfig") or {}
                mode = str(wmc.get("mode") or wmc.get("nodeMetadata") or ("GKE_METADATA" if wi else "GCE_METADATA"))
                hidden = mode in ("GKE_METADATA", "GKE_METADATA_SERVER")
                out.append({"label": f"nœuds GKE {cl.get('name') or ''}/{p.get('name') or ''}", "sa": sa,
                            "limited": not _full_scope(cfg.get("oauthScopes")),
                            "techs": ["gke-hostnet" if hidden else "gke-pods"], "pols": {}})
        for s in c.opt("run.services") or []:
            name = str(s.get("name") or "")
            sa = str((s.get("template") or {}).get("serviceAccount") or "") or dce
            if sa:
                out.append({"label": f"Cloud Run {last(name)}", "sa": sa, "limited": False, "techs": ["run-rev"],
                            "pols": {"run-rev": [c.opt(f"run.iam:{name}")]}})
        for f in c.opt("functions.list") or []:
            name = str(f.get("name") or "")
            sc = f.get("serviceConfig") or {}
            sa = str(sc.get("serviceAccountEmail") or f.get("serviceAccountEmail") or "")
            if not sa:  # compte d'exécution par défaut : Compute (2e génération) ou App Engine (1re génération)
                sa = dce if (sc or f.get("environment") == "GEN_2") else c.default_ae_sa
            if sa:
                out.append({"label": f"fonction {last(name)}", "sa": sa, "limited": False, "techs": ["fn-redeploy"],
                            "pols": {"fn-redeploy": [c.opt(f"functions.iam:{name}")]}})
        for cl in c.opt("dataproc.clusters") or []:
            sa = str(((cl.get("config") or {}).get("gceClusterConfig") or {}).get("serviceAccount") or "") or dce
            if sa:
                out.append({"label": f"cluster Dataproc {cl.get('clusterName') or ''}", "sa": sa, "limited": False,
                            "techs": ["dataproc-job"], "pols": {}})
        for sv, r in sorted(c.sub("appengine.versions"), key=lambda x: x[0]):
            if r.get("status") != "ok":
                continue
            for v in r.get("data") or []:
                out.append({"label": f"App Engine {sv}/{v.get('id') or ''}",
                            "sa": str(v.get("serviceAccount") or c.default_ae_sa), "limited": False,
                            "techs": ["ae-deploy"], "pols": {}})
        legacy = f"{c.number}@cloudbuild.gserviceaccount.com" if c.number else ""
        dflt = build_default_sa(c)
        if dflt:
            out.append({"label": "builds Cloud Build", "sa": dflt, "limited": False,
                        "techs": ["build-legacy" if dflt == legacy else "build-default"], "pols": {}})
        for t in c.opt("cloudbuild.triggers") or []:
            sa = str(t.get("serviceAccount") or "").split("/")[-1]
            if sa and sa != dflt and not t.get("disabled"):
                out.append({"label": f"déclencheur {t.get('name') or t.get('id') or ''}", "sa": sa, "limited": False,
                            "techs": ["trigger"], "pols": {}})
        en = c.enabled_services() or set()
        if "deploymentmanager.googleapis.com" in en and c.number:
            out.append({"label": "Deployment Manager", "sa": f"{c.number}@cloudservices.gserviceaccount.com",
                        "limited": False, "techs": ["dm"], "pols": {}})
        unread = [k for k in SOURCES if c.st(k) not in ("ok", "api_off", "notfound")]
        return out, unread, notes
    return c.cached("sareach.workloads", build)


def build_default_sa(c) -> str:
    """Compte de service par défaut des builds : celui que déclare Cloud Build, sinon le compte hérité quand les
    déclencheurs sont lisibles (repli de CB-002) ; "" s'il est inconnu."""
    legacy = f"{c.number}@cloudbuild.gserviceaccount.com" if c.number else ""
    d = c.opt("cloudbuild.default_sa")
    if isinstance(d, dict):
        return str(d.get("serviceAccountEmail") or "").split("/")[-1] or legacy
    if c.st("cloudbuild.triggers") == "ok":
        return legacy
    return ""


def trigger_event(t) -> str:
    """Événement qui lance un déclencheur (colonne « déclenchement ») : pull request ou push (branche, tag) d'un dépôt,
    message Pub/Sub, webhook, sinon lancement manuel."""
    for k in ("github", "repositoryEventConfig", "bitbucketServerTriggerConfig", "gitlabEnterpriseEventsConfig"):
        cfg = t.get(k) or {}
        pr = cfg.get("pullRequest") or {}
        if pr:
            return f"pull request : {pr.get('branch') or ''}"
        push = cfg.get("push") or {}
        if push:
            return f"push : branche {push['branch']}" if push.get("branch") else f"push : tag {push.get('tag') or ''}"
    tt = t.get("triggerTemplate") or {}
    if tt:
        return f"push : branche {tt['branchName']}" if tt.get("branchName") else f"push : tag {tt.get('tagName') or ''}"
    if t.get("pubsubConfig"):
        return f"Pub/Sub : {(t.get('pubsubConfig') or {}).get('topic') or ''}"
    if t.get("webhookConfig") is not None:
        return "webhook"
    return "manuel"


def holders(c, alts, pols=(), key=None):
    """{membre: sous condition} : membres qui détiennent toutes les permissions d'au moins une alternative, par le
    projet et ses ancêtres, complétés par l'une des politiques de ressource (None : politique non lue). key : clé de
    cache (même moyen, mêmes politiques)."""
    cache = c.cached("sareach.holders", dict)
    if key is not None and key in cache:
        return cache[key]
    idx = _index(c)
    best = {}
    for pol in [p for p in pols if isinstance(p, dict)] or [None]:
        extra = {}
        for b in (pol or {}).get("bindings") or []:
            active, cond = _active(c, b)
            if not active:
                continue
            perms = role_perms_x(c, str(b.get("role") or "")) & INTEREST
            for m in b.get("members") or []:
                d = extra.setdefault(m, {})
                for p in perms:
                    d[p] = d.get(p, False) or not cond
        for m in set(idx) | set(extra):
            have = {p: u for p, (u, _) in idx.get(m, {}).items()}
            for p, u in extra.get(m, {}).items():
                have[p] = have.get(p, False) or u
            ok = [all(have[p] for p in alt) for alt in alts if all(p in have for p in alt)]
            if ok:
                cond = not any(ok)
                best[m] = cond if m not in best else (best[m] and cond)
    if key is not None:
        cache[key] = best
    return best


def actas_on(c, member, sa):
    """(sous condition, libellé) si le membre détient actAs sur le compte (projet et ancêtres, ou politique du compte),
    None sinon. Un droit sans condition l'emporte. Compte d'un autre projet : seuls les dossiers et l'organisation (et sa
    propre politique) le couvrent, pas la politique du projet audité."""
    cache = c.cached("sareach.actas", dict)
    if (member, sa) not in cache:
        cache[(member, sa)] = _actas_on(c, member, sa)
    return cache[(member, sa)]


def _actas_on(c, member, sa):
    cur = _index(c, c.is_foreign_sa(f"serviceAccount:{sa}")).get(member, {}).get(ACTAS)
    if cur and cur[0]:
        return False, f"détenu ({cur[1]})"
    pol = c.opt(f"iam.sa_iam:{sa}")
    if pol is None:
        pol = c.opt(f"iam.ext_sa_iam:{sa}")
    on_sa = None
    for b in (pol or {}).get("bindings") or []:
        if member not in (b.get("members") or []) or ACTAS not in (role_caps(c, str(b.get("role") or "")) or set()):
            continue
        active, cond = _active(c, b)
        if not active:
            continue
        if not cond:
            return False, "détenu (compte de service)"
        on_sa = True
    if cur:
        return True, f"détenu ({cur[1]})"
    if on_sa:
        return True, "détenu (compte de service)"
    return None


def sa_policy_read(c, sa) -> bool:
    """Politique IAM du compte de service lue (iam.sa_iam, ou iam.ext_sa_iam pour un compte d'un autre projet) : sinon
    actAs détenu sur ce seul compte ne se voit pas, et son absence ne se conclut pas."""
    return any(c.st(f"{p}:{sa}") in ("ok", "api_off", "notfound") for p in ("iam.sa_iam", "iam.ext_sa_iam"))


def actas_project(c, member):
    """(sous condition, libellé) si le membre détient actAs au niveau du projet ou d'un ancêtre, None sinon."""
    cur = _index(c).get(member, {}).get(ACTAS)
    return None if cur is None else (not cur[0], f"détenu ({cur[1]})")


def service_edges(c):
    """Chemins de rebond : [{from, to, tech, res, actas, cond, limited}] pour chaque principal capable de prendre le
    contrôle d'une ressource exécutée avec un compte de service."""
    def build():
        out = []
        ws, _, _ = workloads(c)
        for w in ws:
            for t in w["techs"]:
                _, alts, need, tcond = TECHS[t]
                pols = w["pols"].get(t)
                hold = holders(c, alts, pols or (), None if pols else t)
                for m in sorted(hold):
                    # membres de commodité des politiques de bucket (projectOwner:...) : rôles de base du projet,
                    # déjà évalués par sa politique
                    if m == f"serviceAccount:{w['sa']}" or m.startswith(SKIP_MEMBERS) or c.is_service_agent(m):
                        continue
                    if need == "sa":
                        a = actas_on(c, m, w["sa"])
                    elif need == "projet":
                        a = actas_project(c, m)
                    else:
                        a = (False, NOT_REQUIRED)
                    if a is None:
                        continue
                    out.append({"from": m, "to": w["sa"], "tech": t, "res": w["label"], "actas": a[1],
                                "cond": hold[m] or a[0] or tcond, "limited": w["limited"]})
        return out
    return c.cached("sareach.service_edges", build)


# --------------------------------------------------------------------------- graphe et privilège effectif
def _graph(c):
    """({compte: {compte atteint: nature}}, {compte: comptes dont il obtient un jeton}) : accès effectifs sans
    condition d'un compte de service à un autre."""
    def build():
        g, tok, deleg = {}, {}, []

        def add(member, dst, kind):
            if member.startswith("serviceAccount:"):
                src = member.split(":", 1)[1]
                if src != dst:
                    g.setdefault(src, {}).setdefault(dst, kind)
                    if kind == "jeton":
                        tok.setdefault(src, set()).add(dst)

        def grant(member, dst, caps, local):
            x = exploit(c, member, caps, local)
            if x is None:
                return
            if x[2] == "délégation":
                deleg.append((member, dst))
            elif x[1]:
                add(member, dst, x[2])

        for t, pol, local in sa_policies(c):
            for b in pol.get("bindings") or []:
                if b.get("condition"):
                    continue
                caps = role_caps(c, str(b.get("role") or "")) or set()
                for m in b.get("members") or []:
                    grant(m, t, caps, local)
        sas = sorted(c.project_sas() or [])
        idx = _index(c)
        for m in sorted(idx):
            if m.startswith("serviceAccount:"):
                caps = {p for p, (u, _) in idx[m].items() if u and p in SA_CAPS}
                for t in sas:
                    grant(m, t, caps, True)
        for e in service_edges(c):
            if not (e["cond"] or e["limited"]):
                add(e["from"], e["to"], "ressource")
        for x, r in sorted(c.sub("asset.sa_iam"), key=lambda y: y[0]):
            if r.get("status") != "ok":
                continue
            member = f"serviceAccount:{x}"
            for res in r.get("data") or []:
                if res.get("assetType") != "iam.googleapis.com/ServiceAccount":
                    continue
                y = last(str(res.get("resource") or ""))
                if "@" not in y:
                    continue
                for b in (res.get("policy") or {}).get("bindings") or []:
                    if b.get("condition") or member not in (b.get("members") or []):
                        continue
                    grant(member, y, role_caps(c, str(b.get("role") or "")) or set(), False)
        # implicitDelegation sur t : jetons des comptes dont t obtient lui-même un jeton
        for m, t in deleg:
            for w in sorted(tok.get(t, ())):
                add(m, w, "délégation")
        return {k: dict(sorted(v.items())) for k, v in g.items()}, tok
    return c.cached("sareach.graph", build)


def graph(c):
    """{compte de service: {compte de service atteint: nature}} : accès effectifs sans condition d'un compte de
    service à un autre (politique du compte cible, permissions au niveau du projet, délégation, contrôle d'une
    ressource exécutée avec le compte cible, droits hors projet lus par Cloud Asset)."""
    return _graph(c)[0]


def deleg_privilege(c, email):
    """Privilège obtenu par délégation (implicitDelegation sur ce compte) : celui du premier compte dont ce compte obtient
    un jeton et qui est privilégié ; None sinon."""
    for w in sorted(_graph(c)[1].get(email, ())):
        p = privilege(c, w)
        if p:
            return {"text": f"via {w} → {p['text']}", "outside": p["outside"], "role": p["role"]}
    return None


def _rank(c, role, local):
    """(rang, libellé) du privilège que donne un rôle : 0 rôle de base ou d'administration, 1 rôle comportant une
    permission d'élévation (hors jeton OIDC ; sur le projet lui-même, hors arêtes vers ses comptes de service) ; None
    sinon."""
    if role in PRIMITIVE or is_admin_role(role):
        return 0, role
    perms = c.role_perms(role) or set()
    hit = sorted(p for p in perms if p in DANGEROUS and p != OIDC and not (local and p in EDGE_PERMS))
    return (1, f"{role} ({hit[0]})") if hit else None


def own_privilege(c, email):
    """(libellé, rôle) du privilège d'un compte dans le projet et ses ancêtres lisibles (liaisons sans condition)."""
    binds = [b for b in c.member_roles(f"serviceAccount:{email}") if not b["condition"]]
    best = None
    for r in sorted({b["role"] for b in binds}):
        x = _rank(c, r, all(b["scope"] == "projet" for b in binds if b["role"] == r))
        if x and (best is None or x[0] < best[0]):
            best = (x[0], x[1], r)
    return None if best is None else (best[1], best[2])


def _where(c, res):
    """(type, libellé) de la portée d'un résultat Cloud Asset, None si elle est déjà évaluée (ce projet, ancêtre dont
    la politique est lue) ou n'est ni un projet, ni un dossier, ni l'organisation."""
    kind = ASSET_SCOPES.get(str(res.get("assetType") or ""))
    if kind is None:
        return None
    name = last(str(res.get("resource") or ""))
    if kind == "projet":
        if name in (c.p, c.number) or (c.number and res.get("project") == f"projects/{c.number}"):
            return None
    elif any(s == f"{kind} {name}" and st == "ok" for s, _, st in c.policies()[1:]):
        return None
    return kind, f"{kind} {name}"


def outside_privilege(c, email):
    """(libellé, rôle) du privilège le plus large d'un compte hors du projet et de ses ancêtres lus (Cloud Asset,
    asset.sa_iam) : organisation, puis dossier, puis autre projet."""
    r = c.res(f"asset.sa_iam:{email}")
    if r.get("status") != "ok":
        return None
    member, best = f"serviceAccount:{email}", None
    for res in r.get("data") or []:
        w = _where(c, res)
        if w is None:
            continue
        for b in (res.get("policy") or {}).get("bindings") or []:
            if b.get("condition") or member not in (b.get("members") or []):
                continue
            role = str(b.get("role") or "")
            x = _rank(c, role, False)
            if x is None:
                continue
            key = (SCOPE_ORDER[w[0]], x[0], w[1], x[1])
            if best is None or key < best[0]:
                best = (key, f"{w[1]} : {x[1]}", role)
    return None if best is None else (best[1], best[2])


def _direct(c, email):
    cache = c.cached("sareach.direct", dict)
    if email not in cache:
        own, out = own_privilege(c, email), outside_privilege(c, email)
        cache[email] = None if not (own or out) else {
            "text": " | ".join(x[0] for x in (own, out) if x), "outside": out is not None, "role": (own or out)[1]}
    return cache[email]


def chain(c, email):
    """Privilège obtenu par une chaîne d'accès (le plus court chemin vers un compte privilégié), None sinon."""
    g = graph(c)
    seen, queue = {email}, [(email, [])]
    while queue:
        cur, path = queue.pop(0)
        for nxt in g.get(cur, {}):
            if nxt in seen:
                continue
            seen.add(nxt)
            p2 = path + [nxt]
            d = _direct(c, nxt)
            if d:
                return {"text": " → ".join([f"via {n}" for n in p2] + [d["text"]]), "outside": d["outside"],
                        "role": d["role"]}
            queue.append((nxt, p2))
    return None


def privilege(c, email):
    """Privilège effectif d'un compte de service : {text, outside (droits hors projet), role} ou None. Rôles dans le
    projet et ses ancêtres, puis droits hors projet (« | »), sinon chaîne d'accès (« via compte → privilège »)."""
    cache = c.cached("sareach.priv", dict)
    if email not in cache:
        cache[email] = _direct(c, email) or chain(c, email)
    return cache[email]


def gain(c, member, priv) -> bool:
    """Le compte apporte-t-il au membre des droits qu'il n'a pas déjà ? Non quand son privilège ne vient que du projet
    et de ses ancêtres et que le membre détient Owner ou le même rôle sans condition."""
    if priv["outside"]:
        return True
    roles = {b["role"] for b in c.member_roles(member) if not b["condition"]}
    return not ("roles/owner" in roles or priv["role"] in roles)


# --------------------------------------------------------------------------- restitution
def service_rows(c):
    """(lignes effectives, lignes sous condition, autres chemins) des chemins de rebond vers des comptes de service
    privilégiés, agrégés par (principal, moyen, compte de service, portée du jeton)."""
    groups, order = {}, []
    for e in service_edges(c):
        k = (e["from"], e["tech"], e["to"], e["limited"])
        g = groups.get(k)
        if g is None:
            g = groups[k] = {"res": [], "eff": False, "actas": e["actas"]}
            order.append(k)
        if e["res"] not in g["res"]:
            g["res"].append(e["res"])
        if not (e["cond"] or e["limited"]) and not g["eff"]:
            g["eff"], g["actas"] = True, e["actas"]
    fail, info, other = [], [], 0
    high = {m: c.high_roles(m) for m, _, _, _ in order}
    # principaux sans rôle élevé d'abord : l'élévation y est la plus nette
    for k in sorted(order, key=lambda k: (high[k[0]] != "—", k[0], k[2], TECH_ORDER.index(k[1]), k[3])):
        m, t, sa, limited = k
        g = groups[k]
        p = privilege(c, sa)
        if not p or not gain(c, m, p):
            other += 1
            continue
        res = g["res"]
        row = {"principal": m, "technique": TECHS[t][0],
               "ressources": ", ".join(res),
               "compte de service": sa, "privilège du SA": p["text"], "actAs": g["actas"],
               "portée du jeton": "scopes limités" if limited else "cloud-platform", "rôles élevés": high[m]}
        (fail if g["eff"] else info).append(row)
    return fail, info, other


def named_for_deploy(email) -> bool:
    """Nom de compte de service évoquant le déploiement ou l'administration (indice, jamais un verdict)."""
    return any(w in NAME_WORDS for w in re.split(r"[^a-z]+", email.split("@")[0].lower()))


def outside_notes(c, emails) -> list[str]:
    """Notes : droits hors du projet non lus (Cloud Asset) pour ces comptes, et ceux dont le nom évoque le déploiement
    ou l'administration (Terraform, CI/CD...), à vérifier."""
    unread = [e for e in emails if c.st(f"asset.sa_iam:{e}") != "ok" and not c.is_service_agent(f"serviceAccount:{e}")]
    if not unread:
        return []
    out = [f"Droits hors du projet non lus pour {len(unread)} compte(s) de service (Cloud Asset : "
           "roles/cloudasset.viewer sur l'organisation) : leur privilège est évalué sur le projet, ses ancêtres et les "
           "chaînes d'accès visibles."]
    named = [e for e in unread if named_for_deploy(e)]
    if named:
        out.append("Comptes de service dont le nom évoque le déploiement ou l'administration, droits hors du projet à "
                   f"vérifier : {', '.join(named[:8])}" + (f" (+{len(named) - 8})" if len(named) > 8 else "") + ".")
    return out
