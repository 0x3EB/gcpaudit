"""Journalisation & supervision, GKE, Cloud Functions / Cloud Run, clés d'API."""
from __future__ import annotations

import re

from .. import lifecycle
from ..model import FAIL, INFO, NA, PASS, Missing, check, last, public_bindings
from ..secrets import scan_kv


# ===================================================================== LOGGING
ADMIN_READ_NOTE = ("ADMIN_READ non activé sur allServices : recommandé (lectures de configuration et de "
                   "métadonnées), mais non exigé par CIS 2.1.")


@check("LOG-001", "logging", "Journaux d'audit Data Access activés pour tous les services", "medium", ["CIS 2.1"],
       rationale="Par défaut seuls les journaux Admin Activity sont produits : les lectures et écritures de données "
                 "(lecture d'un secret, téléchargement d'objets, requêtes BigQuery) ne laissent aucune trace.",
       remediation="Ajouter à la politique IAM (projet ou, mieux, organisation) un auditConfigs "
                   "{service: allServices, auditLogConfigs: [ADMIN_READ, DATA_READ, DATA_WRITE]} sans exemptedMembers.")
def log_audit(c):
    c.get("crm.iam")
    need = {"DATA_READ", "DATA_WRITE"}  # CIS 2.1 ; ADMIN_READ est recommandé (note), pas exigé
    types, ev, exempt = set(), [], []
    for scope, pol, st in c.policies():
        if pol is None:
            continue
        for ac in pol.get("auditConfigs", []) or []:
            lt = {x.get("logType") for x in ac.get("auditLogConfigs", []) or []}
            ex = sorted({m for x in ac.get("auditLogConfigs", []) or [] for m in x.get("exemptedMembers", []) or []})
            ev.append({"portée": scope, "service": ac.get("service"), "types": ", ".join(sorted(lt)),
                       "exemptés": ", ".join(ex)})
            if ac.get("service") == "allServices":
                types |= lt
                exempt += ex
            else:  # CIS 2.1 : aucun membre exempté, dans aucune section (pas seulement allServices)
                exempt += [f"{m} ({ac.get('service')})" for m in ex]
    missing = need - types
    notes = [] if "ADMIN_READ" in types else [ADMIN_READ_NOTE]
    if not missing and not exempt:
        unread = c.unread_policy_keys()
        if unread:
            notes.append(f"Politique IAM illisible à {len(unread)} niveau(x) parent(s) : une exemption définie à ce "
                         "niveau n'a pas pu être vérifiée.")
        return PASS("allServices : ADMIN_READ, DATA_READ, DATA_WRITE sans exemption" if "ADMIN_READ" in types
                    else "allServices : DATA_READ, DATA_WRITE sans exemption", ev, notes)
    unread = c.unread_policy_keys()
    if missing and unread:
        raise c.missing_from(unread)  # l'activation peut être héritée d'un niveau illisible
    obs = (f"Types manquants pour allServices : {', '.join(sorted(missing))}" if missing else "") + \
          (f" ; membres exemptés : {', '.join(exempt)}" if exempt else "")
    return FAIL(obs.strip(" ;"), ev, notes)


def _sinks(c):
    out = [("projet", s) for s in c.get("logging.sinks") or []]
    unread = []
    for t, i in c.ancestors() or []:
        k = f"logging.sinks.{t}:{i}"
        d = c.opt(k)
        if d is None:
            unread.append(k)
            continue
        out += [(f"{t} {i}", s) for s in d if s.get("includeChildren")]
    return out, unread


@check("LOG-002", "logging", "Export de l'ensemble des journaux (sink sans filtre)", "low", ["CIS 2.2"],
       rationale="Un sink sans filtre vers un stockage maîtrisé (bucket, BigQuery, SIEM) assure une conservation "
                 "longue durée et indépendante des journaux du projet.",
       remediation="gcloud logging sinks create all-logs storage.googleapis.com/<BUCKET> --project=<PROJET> "
                   "(ou un sink agrégé --include-children au niveau organisation)")
def log_sink(c):
    sinks, unread = _sinks(c)
    ev = [{"portée": sc, "sink": s.get("name"), "destination": s.get("destination"), "filtre": s.get("filter") or "—",
           "désactivé": "oui" if s.get("disabled") else "non"} for sc, s in sinks if s.get("name") not in ("_Required", "_Default")]
    full = [e for e in ev if e["filtre"] == "—" and e["désactivé"] == "non"]
    if full:
        return PASS(f"{len(full)} sink(s) exportant tous les journaux", ev)
    if unread:
        raise c.missing_from(unread)
    return FAIL("Aucun sink sans filtre (projet ni hérité)", ev)


@check("LOG-003", "logging", "Rétention verrouillée sur les destinations d'export des journaux", "low", ["CIS 2.3"],
       rationale="Un verrou de rétention (Bucket Lock / bucket de logs verrouillé) empêche un attaquant administrateur "
                 "d'effacer les traces exportées.",
       remediation="gcloud storage buckets update gs://<B> --retention-period=<durée> puis --lock-retention-period ; "
                   "gcloud logging buckets update <LB> --location=<L> --locked")
def log_lock(c):
    sinks = c.get("logging.sinks") or []
    bks = {b["name"]: b for b in c.opt("storage.buckets") or []}
    lbs = {b["name"]: b for b in c.opt("logging.buckets") or []}
    bks_ok, lbs_ok = c.st("storage.buckets") == "ok", c.st("logging.buckets") == "ok"
    unread = set()
    ev, n = [], 0
    for s in sinks:
        d = s.get("destination", "")
        if s.get("disabled"):
            continue
        if d.startswith("storage.googleapis.com/"):
            n += 1
            b = bks.get(d.split("/", 1)[1])
            rp = (b or {}).get("retentionPolicy") or {}
            if b is None and not bks_ok:
                unread.add("storage.buckets")
            state = ("illisible (liste des buckets non lue)" if b is None and not bks_ok else
                     "illisible (autre projet ?)" if b is None else ("verrouillée" if rp.get("isLocked") else
                                                                     ("non verrouillée" if rp else "aucune rétention")))
            ev.append({"sink": s["name"], "destination": d, "rétention": state})
        elif d.startswith("logging.googleapis.com/") and "/buckets/" in d:
            name = d.split("logging.googleapis.com/", 1)[1]
            if name.endswith("/_Default") or name.endswith("/_Required"):
                continue
            n += 1
            b = lbs.get(name)
            if b is None and not lbs_ok:
                unread.add("logging.buckets")
            state = ("illisible (liste des buckets de logs non lue)" if b is None and not lbs_ok else
                     "illisible (autre projet ?)" if b is None else (f"verrouillé, {b.get('retentionDays')} j" if b.get("locked")
                                                                     else f"non verrouillé, {b.get('retentionDays')} j"))
            ev.append({"sink": s["name"], "destination": d, "rétention": state})
    if not n:
        return NA("Aucun sink vers un bucket Cloud Storage ou un bucket de logs personnalisé")
    bad = [e for e in ev if e["rétention"].startswith(("non", "aucune"))]
    if bad:
        return FAIL(f"{len(bad)}/{n} destination(s) sans rétention verrouillée", ev,
                    ["Rétention illisible pour certaines destinations (liste non lue)."] if unread else [])
    if unread:
        raise c.missing_from(sorted(unread))
    return PASS(f"{n} destination(s) avec rétention verrouillée ou hors projet", ev)


METRICS = [
    ("CIS 2.4", "Changements de propriétaires du projet", [["projectownership", "roles/owner"]]),
    ("CIS 2.5", "Changements de configuration d'audit", [["auditconfigdeltas"]]),
    ("CIS 2.6", "Changements de rôles personnalisés", [["iam_role", "updaterole"]]),
    ("CIS 2.7", "Changements de règles de pare-feu VPC", [["gce_firewall_rule"]]),
    ("CIS 2.8", "Changements de routes VPC", [["gce_route"]]),
    ("CIS 2.9", "Changements de réseaux VPC", [["gce_network", "compute.networks"]]),
    ("CIS 2.10", "Changements d'IAM Cloud Storage", [["gcs_bucket", "storage.setiampermissions"]]),
    ("CIS 2.11", "Changements de configuration Cloud SQL", [["cloudsql.instances.update"]]),
    ("Prowler compute", "Changements de configuration Compute Engine", [["gce_instance", "compute.instances"]]),
]


def _norm(s):
    return re.sub(r"[\s\"']", "", (s or "").lower())


USER_METRIC = re.compile(r"logging\.googleapis\.com/user/([^\"'\s)|,]+)")
PROM_METRIC = re.compile(r"logging_googleapis_com:user_([A-Za-z0-9_]+)")


def _alert_refs(alerts):
    """Métriques de journaux référencées par les conditions des politiques d'alerte actives : (noms exacts des
    filtres / requêtes MQL, noms PromQL logging_googleapis_com:user_<nom normalisé>)."""
    names, prom = set(), set()
    for a in alerts or []:
        if not a.get("enabled", True):
            continue
        for cond in a.get("conditions", []) or []:
            for key in ("conditionThreshold", "conditionAbsent"):
                names |= set(USER_METRIC.findall(str((cond.get(key) or {}).get("filter") or "")))
            names |= set(USER_METRIC.findall(str((cond.get("conditionMonitoringQueryLanguage") or {}).get("query") or "")))
            prom |= set(PROM_METRIC.findall(str((cond.get("conditionPrometheusQueryLanguage") or {}).get("query") or "")))
    return names, prom


@check("LOG-004", "logging", "Métriques et alertes sur les événements d'administration sensibles", "low",
       [m[0] for m in METRICS],
       rationale="Des alertes sur les changements d'IAM, de pare-feu, de routes, d'audit ou de bases de données "
                 "permettent de détecter rapidement une compromission ou une erreur.",
       remediation="Créer pour chaque événement une métrique de journal (gcloud logging metrics create ... "
                   "--log-filter=<filtre CIS>) et une politique d'alerte Cloud Monitoring associée.")
def log_metrics(c):
    metrics = c.get("logging.metrics") or []
    st = c.st("monitoring.alert_policies")
    alerts = c.opt("monitoring.alert_policies") if st == "ok" else ([] if st == "api_off" else None)
    names, prom = _alert_refs(alerts)
    ev, bad = [], 0
    for ref, label, tokensets in METRICS:
        found = [m for m in metrics if any(all(t in _norm(m.get("filter")) for t in ts) for ts in tokensets)]
        alerted = [m["name"] for m in found
                   if m["name"] in names or re.sub(r"[^A-Za-z0-9_]", "_", m["name"]) in prom]
        ok = bool(found) and alerts is not None and bool(alerted)
        if not found or (alerts is not None and not alerted):
            bad += 1
        ev.append({"réf": ref, "événement": label, "métrique": ", ".join(m["name"] for m in found) or "absente",
                   "alerte": "politiques d'alerte illisibles" if alerts is None else (", ".join(alerted) or "aucune alerte")})
    notes = []
    if alerts is None:
        if not bad:  # toutes les métriques existent, les alertes ne sont pas lisibles : pas de conclusion
            c.get("monitoring.alert_policies")
        notes.append("Politiques d'alerte illisibles : seule la présence des métriques est évaluée.")
    if bad:
        return FAIL(f"{bad}/{len(METRICS)} événement(s) sans métrique + alerte", ev, notes)
    return PASS(f"Métrique et alerte présentes pour les {len(METRICS)} événements", ev)


@check("LOG-005", "logging", "Journalisation Cloud DNS activée sur les réseaux VPC", "low", ["CIS 2.12"],
       rationale="Les journaux DNS révèlent les communications C2, l'exfiltration DNS et les résolutions vers des "
                 "domaines malveillants.",
       remediation="gcloud dns policies create dns-logging --networks=<VPC> --enable-logging --description=...")
def log_dns(c):
    nets = c.get("compute.networks")
    if not nets:
        return NA("Aucun réseau VPC")
    pols = [] if c.st("dns.policies") == "api_off" else c.get("dns.policies")
    logged = set()
    for p in pols or []:
        if p.get("enableLogging"):
            for n in p.get("networks", []) or []:
                logged.add(last(n.get("networkUrl")))
    ev = [{"réseau": n["name"]} for n in nets if n["name"] not in logged]
    if ev:
        return FAIL(f"{len(ev)}/{len(nets)} réseau(x) sans journalisation DNS", ev)
    return PASS(f"Journalisation DNS active sur les {len(nets)} réseau(x)")


@check("LOG-006", "logging", "Journalisation activée sur les load balancers HTTP(S) externes", "low", ["CIS 2.16"],
       rationale="Les journaux de requêtes du load balancer sont la première source d'investigation d'une attaque "
                 "applicative.",
       remediation="gcloud compute backend-services update <BS> --enable-logging --logging-sample-rate=1 --global")
def log_lb(c):
    bs = [b for b in c.get("compute.backend_services") if b.get("loadBalancingScheme") in ("EXTERNAL", "EXTERNAL_MANAGED")
          and b.get("protocol", "HTTP") in ("HTTP", "HTTPS", "HTTP2")]
    if not bs:
        return NA("Aucun backend HTTP(S) externe")
    ev = [{"backend": b["name"], "taux": (b.get("logConfig") or {}).get("sampleRate", "")} for b in bs
          if not (b.get("logConfig") or {}).get("enable")]
    if ev:
        return FAIL(f"{len(ev)}/{len(bs)} backend(s) sans journalisation", ev)
    return PASS(f"Journalisation active sur les {len(bs)} backend(s)")


# terme nié (NOT logName:… / -logName:… / NOT LOG_ID(…)) qui vise les journaux d'audit : l'exclusion les épargne
_W = "[ \\t\\n\\r\\f\\v]"  # espaces ASCII (même ensemble en Go)
_NEG_AUDIT = re.compile(r"(?i)((^|[^a-z0-9_])not" + _W + r"+|(^|[ \t\n\r\f\v(])-)\(?" + _W + r"*(logname" + _W + r"*[:=]"
                        + _W + r"*\(?|log_id" + _W + r"*\()[^()]*cloudaudit")


def _targets_audit(flt: str) -> bool:
    """Filtre d'exclusion qui vise des journaux d'audit (mention de cloudaudit hors d'un terme nié)."""
    return "cloudaudit" in _NEG_AUDIT.sub(" ", str(flt or "")).lower()


@check("LOG-007", "logging", "Bucket de logs _Default actif et sans exclusion des journaux d'audit", "medium",
       ["Bonne pratique Cloud Logging"],
       rationale="Désactiver le sink _Default ou y exclure des journaux d'audit (Data Access) supprime la visibilité "
                 "sur l'activité du projet.",
       remediation="gcloud logging sinks update _Default --remove-exclusions=<EXCL> ; ne pas désactiver _Default "
                   "sans export équivalent.")
def log_default(c):
    sinks = c.get("logging.sinks") or []
    d = next((s for s in sinks if s.get("name") == "_Default"), None)
    if d is None:
        return FAIL("Sink _Default absent")
    ev = [{"exclusion": e.get("name"), "filtre": e.get("filter", ""), "désactivée": "oui" if e.get("disabled") else "non"}
          for e in d.get("exclusions", []) or []]
    bad = [e for e in ev if e["désactivée"] == "non" and _targets_audit(e["filtre"])]
    lb = next((b for b in c.opt("logging.buckets") or [] if b.get("name", "").endswith("/_Default")), None)
    notes = [f"Rétention _Default : {lb.get('retentionDays', 30)} j"] if lb else []
    if d.get("disabled"):
        return FAIL("Sink _Default désactivé", ev, notes)
    if bad:
        return FAIL(f"{len(bad)} exclusion(s) visant des journaux d'audit", ev, notes)
    return PASS("_Default actif" + (f", {len(ev)} exclusion(s) hors audit" if ev else ", aucune exclusion"), ev, notes)


# ===================================================================== GKE
def clusters(c):
    return c.get("gke.clusters") or []


def cl_row(cl, **kw):
    return {"cluster": cl["name"], "emplacement": cl.get("location"), "autopilot": "oui" if (cl.get("autopilot") or {}).get("enabled") else "non", **kw}


def _gke(fn_ok, c, label_fail, label_ok, row_fn=None):
    cls = clusters(c)
    if not cls:
        return NA("Aucun cluster GKE")
    ev = []
    for cl in cls:
        r = fn_ok(cl)
        if r:
            ev.append(cl_row(cl, **(r if isinstance(r, dict) else {"détail": r})))
    if ev:
        return FAIL(f"{len(ev)}/{len(cls)} {label_fail}", ev)
    return PASS(f"{len(cls)} cluster(s) : {label_ok}")


@check("GKE-001", "gke", "Plan de contrôle GKE non exposé sans restriction", "medium", ["CIS GKE 5.6.3 / 5.6.4"],
       rationale="Un endpoint public sans réseaux autorisés expose l'API Kubernetes à Internet (attaques sur "
                 "l'authentification, CVE kube-apiserver, jetons volés utilisables de partout).",
       remediation="gcloud container clusters update <C> --enable-master-authorized-networks "
                   "--master-authorized-networks=<CIDR> --no-enable-google-cloud-access ; idéalement endpoint privé.")
def gke_endpoint(c):
    def bad(cl):
        pcc = cl.get("privateClusterConfig") or {}
        ipe = ((cl.get("controlPlaneEndpointsConfig") or {}).get("ipEndpointsConfig") or {})
        if ipe.get("enabled") is False:
            return None  # accès au plan de contrôle par IP désactivé (point d'accès DNS seul, régi par IAM)
        public = not pcc.get("enablePrivateEndpoint") and ipe.get("enablePublicEndpoint", True)
        if not public:
            return None
        man = cl.get("masterAuthorizedNetworksConfig") or ipe.get("authorizedNetworksConfig") or {}
        cidrs = [b.get("cidrBlock") for b in man.get("cidrBlocks", []) or []]
        if not man.get("enabled"):
            return {"endpoint": cl.get("endpoint", ""), "réseaux autorisés": "désactivés (tout Internet)"}
        if any(x in ("0.0.0.0/0",) for x in cidrs):
            return {"endpoint": cl.get("endpoint", ""), "réseaux autorisés": ", ".join(cidrs)}
        if man.get("gcpPublicCidrsAccessEnabled"):
            return {"endpoint": cl.get("endpoint", ""), "réseaux autorisés": "toutes les IP Google Cloud autorisées "
                    "(gcpPublicCidrsAccessEnabled)"}
        return None
    return _gke(bad, c, "cluster(s) avec API Kubernetes exposée", "endpoint privé ou restreint")


@check("GKE-002", "gke", "ABAC legacy désactivé", "high", ["CIS GKE 5.8.3"],
       rationale="L'ABAC legacy accorde des droits très larges et contourne RBAC.",
       remediation="gcloud container clusters update <C> --no-enable-legacy-authorization")
def gke_abac(c):
    return _gke(lambda cl: "legacy ABAC activé" if (cl.get("legacyAbac") or {}).get("enabled") else None, c,
                "cluster(s) avec ABAC legacy", "ABAC legacy désactivé")


@check("GKE-003", "gke", "Authentification basique et certificats client désactivés", "medium", ["CIS GKE 5.8.1"],
       rationale="Mot de passe statique ou certificat client admin non révocable : identifiants permanents "
                 "cluster-admin.",
       remediation="Recréer le cluster sans --issue-client-certificate ; la basic auth n'est plus supportée (≥1.19).")
def gke_basic(c):
    def bad(cl):
        ma = cl.get("masterAuth") or {}
        if ma.get("username"):
            return "authentification basique (mot de passe)"
        if ma.get("clientCertificate") or (ma.get("clientCertificateConfig") or {}).get("issueClientCertificate"):
            return "certificat client émis"
        return None
    return _gke(bad, c, "cluster(s) avec identifiant statique", "ni basic auth ni certificat client")


@check("GKE-004", "gke", "Workload Identity et protection du serveur de métadonnées", "medium", ["CIS GKE 5.2.2 / 5.4.1"],
       rationale="Sans Workload Identity (mode GKE_METADATA), tout pod peut lire le jeton du SA du nœud via "
                 "169.254.169.254 et, sur les vieux clusters, kube-env (identifiants kubelet).",
       remediation="gcloud container clusters update <C> --workload-pool=<PROJET>.svc.id.goog ; "
                   "gcloud container node-pools update <POOL> --cluster=<C> --workload-metadata=GKE_METADATA")
def gke_wi(c):
    def bad(cl):
        if (cl.get("autopilot") or {}).get("enabled"):
            return None
        if not (cl.get("workloadIdentityConfig") or {}).get("workloadPool"):
            return "Workload Identity désactivé"
        pools = [p["name"] for p in cl.get("nodePools", []) or []
                 if ((p.get("config") or {}).get("workloadMetadataConfig") or {}).get("mode") != "GKE_METADATA"]
        return f"pools sans GKE_METADATA : {', '.join(pools)}" if pools else None
    return _gke(bad, c, "cluster(s) exposant les métadonnées du nœud aux pods", "Workload Identity actif")


@check("GKE-005", "gke", "Nœuds GKE sans le compte de service Compute par défaut", "medium", ["CIS GKE 5.2.1"],
       rationale="Le SA par défaut (souvent Editor) des nœuds est accessible à tout pod sans Workload Identity et à "
                 "tout attaquant ayant compromis un nœud.",
       remediation="Créer des pools avec un SA dédié minimal (roles/container.defaultNodeServiceAccount) : "
                   "gcloud container node-pools create ... --service-account=<SA>")
def gke_node_sa(c):
    def bad(cl):
        pools = []
        for p in cl.get("nodePools", []) or []:
            sa = (p.get("config") or {}).get("serviceAccount", "default")
            if sa in ("default", "", c.default_ce_sa):
                scopes = (p.get("config") or {}).get("oauthScopes", []) or []
                pools.append(f"{p['name']}" + (" (cloud-platform)" if any(s.endswith("/cloud-platform") for s in scopes) else ""))
        return f"pools : {', '.join(pools)}" if pools else None
    return _gke(bad, c, "cluster(s) avec nœuds sur le SA par défaut", "SA de nœuds dédiés")


@check("GKE-006", "gke", "Nœuds privés (sans IP publique)", "medium", ["CIS GKE 5.6.5"],
       rationale="Des nœuds avec IP publique exposent kubelet, NodePorts et services hostNetwork à Internet.",
       remediation="gcloud container clusters update <C> --enable-private-nodes (ou par pool)")
def gke_private_nodes(c):
    def bad(cl):
        if (cl.get("privateClusterConfig") or {}).get("enablePrivateNodes") or \
                (cl.get("networkConfig") or {}).get("defaultEnablePrivateNodes"):
            return None
        pools = [p["name"] for p in cl.get("nodePools", []) or []
                 if not (p.get("networkConfig") or {}).get("enablePrivateNodes")]
        return f"pools avec nœuds publics : {', '.join(pools)}" if pools else None
    return _gke(bad, c, "cluster(s) avec nœuds publics", "nœuds privés")


@check("GKE-007", "gke", "Network Policies / Dataplane V2", "low", ["CIS GKE 5.6.7"],
       rationale="Sans Network Policy, tout pod peut joindre tous les autres : un pod compromis permet le mouvement "
                 "latéral dans le cluster.",
       remediation="gcloud container clusters update <C> --enable-network-policy (ou Dataplane V2 à la création)")
def gke_netpol(c):
    def bad(cl):
        if (cl.get("autopilot") or {}).get("enabled"):
            return None
        if (cl.get("networkPolicy") or {}).get("enabled") or \
                (cl.get("networkConfig") or {}).get("datapathProvider") == "ADVANCED_DATAPATH":
            return None
        return "aucun moteur de Network Policy"
    return _gke(bad, c, "cluster(s) sans Network Policy", "Network Policy / Dataplane V2")


@check("GKE-008", "gke", "Shielded GKE Nodes et Secure Boot", "low", ["CIS GKE 5.5.5 / 5.5.7"],
       rationale="Shielded Nodes empêche un attaquant d'usurper un nœud du cluster (bootstrapping kubelet).",
       remediation="gcloud container clusters update <C> --enable-shielded-nodes ; pools --shielded-secure-boot")
def gke_shielded(c):
    def bad(cl):
        if not (cl.get("shieldedNodes") or {}).get("enabled"):
            return "Shielded Nodes désactivé"
        pools = [p["name"] for p in cl.get("nodePools", []) or []
                 if not ((p.get("config") or {}).get("shieldedInstanceConfig") or {}).get("enableSecureBoot")
                 and not (cl.get("autopilot") or {}).get("enabled")]
        return f"Secure Boot absent : {', '.join(pools)}" if pools else None
    return _gke(bad, c, "cluster(s) sans Shielded Nodes / Secure Boot", "Shielded Nodes + Secure Boot")


@check("GKE-009", "gke", "Mises à jour automatiques (canal de publication, auto-upgrade, auto-repair)", "low",
       ["CIS GKE 5.5.2 / 5.5.3 / 5.5.4"],
       rationale="Les correctifs de sécurité Kubernetes et du système des nœuds ne sont appliqués qu'avec un canal "
                 "de publication ou l'auto-upgrade.",
       remediation="gcloud container clusters update <C> --release-channel=regular ; "
                   "gcloud container node-pools update <POOL> --enable-autoupgrade --enable-autorepair")
def gke_upgrade(c):
    def bad(cl):
        issues = []
        if (cl.get("releaseChannel") or {}).get("channel", "UNSPECIFIED") in ("UNSPECIFIED", ""):
            issues.append("aucun canal")
        for p in cl.get("nodePools", []) or []:
            m = p.get("management") or {}
            if not m.get("autoUpgrade"):
                issues.append(f"{p['name']} sans auto-upgrade")
            if not m.get("autoRepair"):
                issues.append(f"{p['name']} sans auto-repair")
        return {"version": cl.get("currentMasterVersion", ""), "détail": ", ".join(issues)} if issues else None
    return _gke(bad, c, "cluster(s) sans maintenance automatique complète", "maintenance automatique")


@check("GKE-010", "gke", "Dashboard Kubernetes et fonctionnalités alpha désactivés", "medium", ["CIS GKE 5.10.1 / 5.10.2"],
       rationale="Le dashboard legacy et les clusters alpha (sans support ni mises à jour) augmentent la surface "
                 "d'attaque.",
       remediation="gcloud container clusters update <C> --update-addons=KubernetesDashboard=DISABLED ; "
                   "recréer les clusters alpha.")
def gke_dashboard(c):
    def bad(cl):
        out = []
        kd = (cl.get("addonsConfig") or {}).get("kubernetesDashboard")
        if kd is not None and not kd.get("disabled"):
            out.append("dashboard actif")
        if cl.get("enableKubernetesAlpha"):
            out.append("cluster alpha")
        return ", ".join(out) or None
    return _gke(bad, c, "cluster(s) concerné(s)", "ni dashboard ni alpha")


@check("GKE-011", "gke", "Binary Authorization", "low", ["CIS GKE 5.10.5"],
       rationale="Binary Authorization n'autorise que des images signées / provenant de registres approuvés.",
       remediation="gcloud container clusters update <C> --binauthz-evaluation-mode=PROJECT_SINGLETON_POLICY_ENFORCE")
def gke_binauthz(c):
    def bad(cl):
        ba = cl.get("binaryAuthorization") or {}
        on = ba.get("enabled") or ba.get("evaluationMode", "DISABLED") not in ("DISABLED", "EVALUATION_MODE_UNSPECIFIED")
        return None if on else "désactivé"
    return _gke(bad, c, "cluster(s) sans Binary Authorization", "Binary Authorization actif")


@check("GKE-012", "gke", "Chiffrement applicatif des Secrets Kubernetes (CMEK)", "low", ["CIS GKE 5.3.1"],
       rationale="Le chiffrement des secrets etcd avec une clé KMS client protège contre un accès aux sauvegardes etcd.",
       remediation="gcloud container clusters update <C> --database-encryption-key=<KEY>")
def gke_secrets_enc(c):
    return _gke(lambda cl: None if (cl.get("databaseEncryption") or {}).get("state") == "ENCRYPTED" else "non chiffrés (CMEK)",
                c, "cluster(s) sans chiffrement applicatif des secrets", "secrets chiffrés CMEK")


@check("GKE-013", "gke", "Journalisation et supervision des clusters", "low", ["CIS GKE 5.7.1"],
       rationale="Sans Cloud Logging, les journaux d'audit Kubernetes et des workloads ne sont pas conservés.",
       remediation="gcloud container clusters update <C> --logging=SYSTEM,WORKLOAD,API_SERVER --monitoring=SYSTEM")
def gke_logging(c):
    def bad(cl):
        ls = cl.get("loggingService", "")
        comps = ((cl.get("loggingConfig") or {}).get("componentConfig") or {}).get("enableComponents")
        if ls == "none" or (comps is not None and not comps):
            return "journalisation désactivée"
        if cl.get("monitoringService", "") == "none":
            return "supervision désactivée"
        return None
    return _gke(bad, c, "cluster(s) sans journalisation/supervision", "journalisation et supervision actives")


@check("GKE-014", "gke", "Image de nœud Container-Optimized OS", "low", ["CIS GKE 5.5.1"],
       rationale="COS est durci (système en lecture seule, surface minimale, mises à jour automatiques).",
       remediation="gcloud container node-pools update <POOL> --cluster=<C> --image-type=COS_CONTAINERD")
def gke_cos(c):
    def bad(cl):
        pools = [f"{p['name']} ({(p.get('config') or {}).get('imageType', '?')})" for p in cl.get("nodePools", []) or []
                 if not str((p.get("config") or {}).get("imageType", "COS")).upper().startswith("COS")
                 and not (cl.get("autopilot") or {}).get("enabled")]
        return ", ".join(pools) or None
    return _gke(bad, c, "cluster(s) avec pools hors COS", "COS")


# ===================================================================== SERVERLESS
def _functions(c):
    return c.get("functions.list") or []


def _run(c):
    return [s for s in c.get("run.services") or [] if (s.get("labels") or {}).get("goog-managed-by") != "cloudfunctions"]


def _fn_iam_unread(c, f):
    """Clé illisible de la politique IAM d'une fonction ; gen2 : aussi celle du service Cloud Run sous-jacent, qui
    porte run.invoker. None si tout est lu."""
    k = f"functions.iam:{f['name']}"
    if c.st(k) != "ok":
        return k
    svc = (f.get("serviceConfig") or {}).get("service")
    if svc and c.st(f"run.iam:{svc}") != "ok":
        return f"run.iam:{svc}"
    return None


def _list_or_none(c, key):
    """Liste collectée ; [] si l'API est désactivée (aucune ressource) ; None si illisible."""
    st = c.st(key)
    if st == "api_off":
        return []
    return (c.get(key) or []) if st == "ok" else None


# Ingress d'une fonction ou d'un service : « Internet » (tout trafic) ; « réseaux internes uniquement » (ingress interne :
# Internet n'atteint pas le service, documentation Cloud Run) ; sinon « via load balancer » (interne et load balancer :
# un load balancer externe le rend joignable depuis Internet)
INTERNAL_EFF = "réseaux internes uniquement"
SRV_INTERNAL_NOTE = ("Ingress interne (« réseaux internes uniquement ») : Internet n'atteint pas ces services, ils ne sont pas comptés comme publics. Toute ressource des réseaux VPC du projet ou du périmètre VPC-SC, et les services Google du projet (Pub/Sub, Cloud Scheduler, Eventarc…), peuvent pourtant les appeler sans authentification : un attaquant qui a pris pied dans le réseau s'en servirait pour progresser. Exiger l'IAM (rôle d'invocateur donné aux seuls comptes appelants), sauf si le service est destiné à tout le réseau interne.")


def _ingress_eff(ing, all_value, internal_value) -> str:
    return "Internet" if ing == all_value else INTERNAL_EFF if ing == internal_value else "via load balancer"


@check("SRV-001", "serverless", "Cloud Functions invocables sans authentification", "medium", ["CIS 1.x (esprit)"],
       rationale="Une fonction invocable par allUsers et joignable depuis Internet expose sa logique (et les droits "
                 "de son SA) à tout internaute. À valider : certaines fonctions publiques sont légitimes (webhooks).",
       remediation="gcloud functions remove-iam-policy-binding <F> --member=allUsers --role=roles/cloudfunctions.invoker "
                   "(gen2 : roles/run.invoker sur le service) ; --ingress-settings=internal-only si possible.")
def srv_fn_public(c):
    fns = _functions(c)
    if not fns:
        return NA("Aucune fonction")
    ev = []
    for f in fns:
        sc = f.get("serviceConfig") or {}
        pubs = public_bindings(c.opt(f"functions.iam:{f['name']}"))
        if sc.get("service"):
            pubs += public_bindings(c.opt(f"run.iam:{sc['service']}"))
        if not pubs:
            continue
        ing = sc.get("ingressSettings", "ALLOW_ALL")
        ev.append({"fonction": last(f["name"]), "génération": f.get("environment", ""), "accès": ", ".join(f"{m} ({r})" for r, m in pubs),
                   "ingress": ing, "URL": sc.get("uri") or f.get("url", ""),
                   "effectif": _ingress_eff(ing, "ALLOW_ALL", "ALLOW_INTERNAL_ONLY")})
    unread = [k for k in (_fn_iam_unread(c, f) for f in fns) if k]
    notes = [f"Politique IAM illisible pour {len(unread)} fonction(s)"] if unread else []
    if not ev and unread:  # une fonction illisible peut être publique : pas de verdict favorable
        raise Missing(unread[0], c.st(unread[0]), c.res(unread[0]).get("error", ""))
    pub = [e for e in ev if e["effectif"] != INTERNAL_EFF]
    if len(pub) < len(ev):
        notes.append(SRV_INTERNAL_NOTE)
    if pub:
        return FAIL(f"{len(pub)}/{len(fns)} fonction(s) publique(s)", ev, notes)
    if ev:
        return INFO(f"{len(ev)}/{len(fns)} fonction(s) sans authentification, joignable(s) seulement depuis les réseaux internes", ev, notes)
    return PASS(f"Aucune fonction publique sur {len(fns)}", notes=notes)


@check("SRV-002", "serverless", "Services Cloud Run invocables sans authentification", "medium", ["Bonne pratique Cloud Run"],
       rationale="allUsers en run.invoker (ou invokerIamDisabled) rend le service public si son ingress laisse passer "
                 "Internet (« all », ou « internal-and-cloud-load-balancing » derrière un load balancer externe). En "
                 "ingress « internal », il reste appelable sans authentification depuis les réseaux internes. À valider "
                 "avec le métier (sites publics légitimes).",
       remediation="gcloud run services remove-iam-policy-binding <S> --region=<R> --member=allUsers --role=roles/run.invoker ; "
                   "pour un service destiné aux seuls réseaux internes : --ingress=internal (derrière un load balancer "
                   "externe, contrôler l'accès par IAP ou Cloud Armor)")
def srv_run_public(c):
    svcs = _run(c)
    if not svcs:
        return NA("Aucun service Cloud Run")
    ev = []
    for s in svcs:
        pubs = public_bindings(c.opt(f"run.iam:{s['name']}"))
        if s.get("invokerIamDisabled"):
            pubs.append(("invokerIamDisabled", "tout le monde"))
        if not pubs:
            continue
        ing = s.get("ingress", "INGRESS_TRAFFIC_ALL")
        ev.append({"service": last(s["name"]), "région": s["name"].split("/")[3], "accès": ", ".join(f"{m} ({r})" for r, m in pubs),
                   "ingress": ing, "URL": s.get("uri", ""),
                   "effectif": _ingress_eff(ing, "INGRESS_TRAFFIC_ALL", "INGRESS_TRAFFIC_INTERNAL_ONLY")})
    unread = sum(1 for s in svcs if c.st(f"run.iam:{s['name']}") != "ok")
    if unread == len(svcs):
        c.get(f"run.iam:{svcs[0]['name']}")
    notes = [f"Politique IAM illisible pour {unread} service(s)"] if unread else []
    fl = c.res("run.services").get("failed_locations")
    if fl:
        notes.append(f"{len(fl)} région(s) Cloud Run non lues")
    pub = [e for e in ev if e["effectif"] != INTERNAL_EFF]
    if len(pub) < len(ev):
        notes.append(SRV_INTERNAL_NOTE)
    if pub:
        return FAIL(f"{len(pub)}/{len(svcs)} service(s) public(s)", ev, notes)
    if ev:
        return INFO(f"{len(ev)}/{len(svcs)} service(s) sans authentification, joignable(s) seulement depuis les réseaux internes", ev, notes)
    return PASS(f"Aucun service public sur {len(svcs)}", notes=notes)


@check("SRV-003", "serverless", "Pas de secrets en clair dans les variables d'environnement serverless", "high",
       ["CIS 1.18"],
       rationale="Les variables d'environnement sont lisibles par quiconque peut consulter la configuration "
                 "(cloudfunctions.functions.get / run.services.get, rôle Viewer) et figurent dans les révisions.",
       remediation="Utiliser Secret Manager (--set-secrets / secretEnvironmentVariables) et faire tourner les "
                   "secrets exposés.")
def srv_env(c):
    fns = c.opt("functions.list")
    svcs = c.opt("run.services")
    if fns is None and svcs is None:
        c.get("functions.list")
    ev = []
    for f in fns or []:
        sc, bc = f.get("serviceConfig") or {}, f.get("buildConfig") or {}
        for scope, env in (("exécution", sc.get("environmentVariables") or {}), ("build", bc.get("environmentVariables") or {})):
            for k, v in env.items():
                for kind, val in scan_kv(k, v):
                    ev.append({"ressource": f"fonction {last(f['name'])}", "variable": f"{k} ({scope})", "type": kind,
                               "extrait": c.redact(val)})
    n_run = 0
    for s in svcs or []:
        if fns is not None and (s.get("labels") or {}).get("goog-managed-by") == "cloudfunctions":
            continue  # service porteur d'une fonction 2e génération : variables déjà analysées avec la fonction
        n_run += 1
        for ct in (s.get("template") or {}).get("containers", []) or []:
            for e in ct.get("env", []) or []:
                if "value" not in e:
                    continue
                for kind, val in scan_kv(e.get("name", ""), e.get("value")):
                    ev.append({"ressource": f"Cloud Run {last(s['name'])}", "variable": e.get("name"), "type": kind,
                               "extrait": c.redact(val)})
    n_ae = 0
    for k, r in c.sub("appengine.versions"):
        for v in r.get("data") or [] if r.get("status") == "ok" else []:
            n_ae += 1
            for name, val in (v.get("envVariables") or {}).items():
                for kind, hit in scan_kv(name, val):
                    ev.append({"ressource": f"App Engine {k}/{v.get('id')}", "variable": name, "type": kind,
                               "extrait": c.redact(hit)})
    notes = []
    if fns is None:
        notes.append(f"Fonctions non lues ({c.st('functions.list')})")
    if svcs is None:
        notes.append(f"Services Cloud Run non lus ({c.st('run.services')})")
    if ev:
        return FAIL(f"{len(ev)} secret(s) potentiel(s)", ev, notes)
    n = len(fns or []) + n_run + n_ae
    return PASS(f"Aucun secret détecté ({n} ressource(s))", notes=notes) if n else NA("Aucune fonction, service ni version App Engine")


@check("SRV-004", "serverless", "Fonctions et services sans compte de service par défaut", "medium", ["CIS 4.1 (esprit)"],
       rationale="Le SA par défaut (Compute ou App Engine, souvent Editor) donne au code serverless — et à quiconque "
                 "l'exploite (SSRF, RCE) — des droits étendus sur le projet.",
       remediation="Déployer avec --service-account=<SA dédié minimal>.")
def srv_default_sa(c):
    fns, svcs = _list_or_none(c, "functions.list"), _list_or_none(c, "run.services")
    if fns is None and svcs is None:
        c.get("functions.list")
    ev = []
    for f in fns or []:
        sa = (f.get("serviceConfig") or {}).get("serviceAccountEmail", "")
        dflt = c.default_ae_sa if f.get("environment") == "GEN_1" else c.default_ce_sa
        if sa in ("", dflt):
            ev.append({"ressource": f"fonction {last(f['name'])}", "compte de service": sa or f"{dflt} (implicite)"})
    # services Cloud Run hors fonctions gen2 (déjà vues ci-dessus) ; liste vide si l'API Cloud Run est désactivée
    for s in [x for x in svcs or [] if (x.get("labels") or {}).get("goog-managed-by") != "cloudfunctions"]:
        sa = (s.get("template") or {}).get("serviceAccount", "")
        if sa in ("", c.default_ce_sa):
            ev.append({"ressource": f"Cloud Run {last(s['name'])}", "compte de service": sa or f"{c.default_ce_sa} (implicite)"})
    unread = [k for k, v in (("functions.list", fns), ("run.services", svcs)) if v is None]
    notes = [f"Inventaire illisible : {', '.join(unread)} (verdict partiel)"] if unread else []
    if ev:
        return FAIL(f"{len(ev)} ressource(s) avec SA par défaut", ev, notes)
    if unread:  # l'autre moitié du périmètre n'a pas pu être lue : pas de verdict favorable
        raise Missing(unread[0], c.st(unread[0]), c.res(unread[0]).get("error", ""))
    n = len(fns or []) + len(svcs or [])
    return PASS(f"SA dédiés sur les {n} ressource(s)") if n else NA("Aucune fonction ni service")


@check("SRV-005", "serverless", "Runtimes Cloud Functions supportés", "medium", ["Cycle de vie des runtimes"],
       rationale="Un runtime déprécié ou décommissionné ne reçoit plus de correctifs de sécurité du langage ni de "
                 "l'image de base.",
       remediation="Redéployer avec un runtime supporté (gcloud functions deploy <F> --runtime=<runtime récent>)")
def srv_runtime(c):
    fns = _functions(c)
    if not fns:
        return NA("Aucune fonction")
    now, ev, known = lifecycle.today(c), [], []
    for f in fns:
        rt = (f.get("buildConfig") or {}).get("runtime", "")
        d = lifecycle.FUNCTIONS_RUNTIMES.get(rt)
        if d is None:
            continue
        known.append((rt, d))
        if d <= now:
            ev.append({"fonction": last(f["name"]), "runtime": rt, "déprécié depuis": d})
    notes = ["Calendrier des runtimes Cloud Run functions relevé le 2026-12-04."] + lifecycle.soon_note(c, known)
    if ev:
        return FAIL(f"{len(ev)}/{len(fns)} fonction(s) sur un runtime déprécié", ev, notes)
    return PASS("Runtimes : " + ", ".join(sorted({(f.get('buildConfig') or {}).get('runtime', '?') for f in fns})),
                notes=notes)


# ===================================================================== API KEYS
def _keys(c):
    return [k for k in c.get("apikeys.keys") or [] if not k.get("deleteTime")]


def key_row(k, **kw):
    return {"clé": k.get("displayName") or last(k.get("name")), "uid": k.get("uid", "")[:13],
            "créée": (k.get("createTime") or "")[:10], **kw}


# Restrictions qui n'en sont pas (CIS 1.13 / 1.14) : un référent générique (*, *.TLD, *.TLD/*) ou une adresse « toutes
# IP » dans la liste autorisée ouvre la clé à tous ; la cible « Google Cloud APIs » couvre toutes les API.
WILDCARD_REFERRER = re.compile(r"\*(\.[^./*]+)?(/\*)?")
ANY_IPS = {"0.0.0.0", "0.0.0.0/0", "::", "::0", "::/0"}


def key_app_gap(k) -> str:
    """Motif d'une clé sans restriction d'application effective ; "" si la clé est restreinte."""
    r = k.get("restrictions") or {}
    refs = (r.get("browserKeyRestrictions") or {}).get("allowedReferrers") or []
    ips = (r.get("serverKeyRestrictions") or {}).get("allowedIps") or []
    if any(isinstance(x, str) and WILDCARD_REFERRER.fullmatch(x) for x in refs):
        return "référent générique (*, *.TLD)"
    if any(isinstance(x, str) and x in ANY_IPS for x in ips):
        return "toutes les adresses IP (0.0.0.0/0, ::/0)"
    if refs or ips or (r.get("androidKeyRestrictions") or {}).get("allowedApplications") or \
            (r.get("iosKeyRestrictions") or {}).get("allowedBundleIds"):
        return ""
    return "aucune restriction"


def key_api_gap(k) -> str:
    """Motif d'une clé sans restriction d'API effective ; "" si la clé est restreinte."""
    targets = (k.get("restrictions") or {}).get("apiTargets") or []
    if not targets:
        return "aucune restriction"
    if any(isinstance(t, dict) and t.get("service") == "cloudapis.googleapis.com" for t in targets):
        return "Google Cloud APIs (toutes les API)"
    return ""


@check("KEY-001", "apikeys", "Clés d'API restreintes à des applications (référents, IP, apps)", "medium", ["CIS 1.13"],
       rationale="Une clé sans restriction d'application est utilisable depuis n'importe où si elle fuit (code "
                 "front-end, APK, dépôt) : abus de facturation, accès aux données des API autorisées.",
       remediation="gcloud services api-keys update <KEY> --allowed-referrers=... | --allowed-ips=... | "
                   "--allowed-application=...")
def key_app(c):
    ks = _keys(c)
    if not ks:
        return NA("Aucune clé d'API")
    ev = [key_row(k, motif=g) for k in ks for g in [key_app_gap(k)] if g]
    if ev:
        return FAIL(f"{len(ev)}/{len(ks)} clé(s) sans restriction d'application", ev)
    return PASS(f"Les {len(ks)} clé(s) ont une restriction d'application")


@check("KEY-002", "apikeys", "Clés d'API restreintes à des API précises", "medium", ["CIS 1.14"],
       rationale="Une clé sans restriction d'API peut appeler toutes les API activées du projet.",
       remediation="gcloud services api-keys update <KEY> --api-target=service=<api>.googleapis.com")
def key_api(c):
    ks = _keys(c)
    if not ks:
        return NA("Aucune clé d'API")
    ev = [key_row(k, motif=g) for k in ks for g in [key_api_gap(k)] if g]
    if ev:
        return FAIL(f"{len(ev)}/{len(ks)} clé(s) sans restriction d'API", ev)
    return PASS(f"Les {len(ks)} clé(s) sont restreintes à des API")


@check("KEY-003", "apikeys", "Rotation des clés d'API (≤ 90 jours)", "low", ["CIS 1.15"],
       rationale="Une clé ancienne a plus de chances d'avoir fuité (code, journaux, captures).",
       remediation="Créer une nouvelle clé, mettre à jour les clients, supprimer l'ancienne.")
def key_age(c):
    ks = _keys(c)
    if not ks:
        return NA("Aucune clé d'API")
    ev = [key_row(k, **{"âge (j)": c.age_days(k.get("createTime"))}) for k in ks
          if (c.age_days(k.get("createTime")) or 0) > 90]
    if ev:
        return FAIL(f"{len(ev)}/{len(ks)} clé(s) de plus de 90 jours", ev)
    return PASS(f"Les {len(ks)} clé(s) ont moins de 90 jours")
