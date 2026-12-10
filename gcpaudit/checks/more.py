"""Contrôles complémentaires : ressources de test, composants inutilisés, contacts nominatifs, parité Prowler
(disponibilité, cycle de vie, CMEK, Workbench, clés Gemini...), vulnérabilités (VM Manager, Container
Analysis, OS en fin de support)."""
from __future__ import annotations

import collections
import datetime as dt
import re

from .. import kev, lifecycle, profiles
from ..model import FAIL, INFO, NA, PASS, PRIMITIVE, Missing, check, last, parse_ts, public_bindings
from .compute import INTERNET, all_open, is_windows

# ----------------------------------------------------------------- helpers
TEST_NAME = re.compile(r"(?:^|[-_.\s/])(test|tests|testing|tmp|temp|poc|sandbox|debug|todelete|to-delete|delete-?me|"
                       r"old|bak|backup-old|essai|recette|draft)(?=$|[-_.\s/\d])", re.I)
TEST_ENV = re.compile(r"^(test|tests|testing|dev|develop|development|qa|uat|staging|stage|sandbox|poc|demo|tmp|temp|"
                      r"recette|preprod|pre-prod|integration|int)$", re.I)
ENV_KEYS = ("env", "environment", "environnement", "stage", "tier", "lifecycle", "type", "usage")
NOT_RESOURCES = ("serviceusage.googleapis.com/Service", "cloudresourcemanager.googleapis.com/Project")


def need_readable(c, keys):
    """Pas de verdict sur une donnée d'appui illisible : Missing si une clé n'est ni lue ni « API non activée »."""
    for k in keys:
        if c.st(k) not in ("ok", "api_off"):
            raise c.missing_from([k])


def resources_with_labels(c):
    """[(type, nom, labels)] : Cloud Asset si disponible, sinon ressources collectées."""
    out, seen = [], set()
    for r in c.opt("asset.resources") or []:
        at = r.get("assetType") or ""
        if at in NOT_RESOURCES or "k8s.io/" in at:
            continue  # API activées, objets Kubernetes : pas des ressources déployées dans le projet
        name = r.get("displayName") or last(r.get("name"))
        key = r.get("name", name)
        seen.add(key)
        out.append((r.get("assetType", "?"), name, r.get("labels") or {}))
    if out:
        return out, "Cloud Asset Inventory"
    src = [("compute.googleapis.com/Instance", "compute.instances"), ("compute.googleapis.com/Disk", "compute.disks"),
           ("storage.googleapis.com/Bucket", "storage.buckets"), ("sqladmin.googleapis.com/Instance", "sql.instances"),
           ("container.googleapis.com/Cluster", "gke.clusters"), ("cloudfunctions.googleapis.com/Function", "functions.list"),
           ("run.googleapis.com/Service", "run.services"), ("pubsub.googleapis.com/Topic", "pubsub.topics"),
           ("compute.googleapis.com/Image", "compute.images"), ("compute.googleapis.com/Snapshot", "compute.snapshots"),
           ("secretmanager.googleapis.com/Secret", "secretmanager.secrets")]
    read = 0
    for typ, key in src:
        d = c.opt(key)
        if d is None:
            continue
        read += 1
        for x in d:
            out.append((typ, x.get("name", "").rsplit("/", 1)[-1], x.get("labels") or (x.get("settings") or {}).get("userLabels") or
                        x.get("resourceLabels") or {}))
    if not read:
        raise Missing("asset.resources", c.st("asset.resources"), c.res("asset.resources").get("error", ""))
    return out, "ressources collectées (Cloud Asset indisponible)"


def instances_by_id(c):
    return {str(i.get("id")): i for i in c.opt("compute.instances") or []}


def _days(c, ts):
    d = c.age_days(ts)
    return d if d is not None else -1


# ===================================================================== GOUVERNANCE
GENERIC_WORDS = ("secu", "security", "secops", "soc", "cert", "csirt", "cyber", "rssi", "ciso", "cloud", "gcp",
                 "google", "admin", "it", "ops", "noc", "infra", "support", "alert", "alerts", "team", "group", "devops",
                 "sre", "platform", "billing", "legal", "contact", "info", "dsi", "run", "exploit", "incident",
                 "oncall", "astreinte", "notification", "notifications", "noreply", "securite", "equipe")


def _is_generic(local) -> bool:
    """Adresse d'équipe / générique : un mot de la partie locale (séparé par . _ - + ou chiffre) est un mot générique,
    ou commence / finit par un mot générique d'au moins 4 lettres (cloudteam, itsupport, administrateur). Pas de
    recherche en sous-chaîne : « petit » (it), « bruno » (run) restent nominatifs."""
    toks = [t for t in re.split(r"[^a-z]+", local.lower()) if t]
    for t in toks:
        if t in GENERIC_WORDS:
            return True
        if any(len(w) >= 4 and (t.startswith(w) or t.endswith(w)) for w in GENERIC_WORDS):
            return True
    return False


def _contact_nature(c, email):
    st = c.st(f"cloudidentity.lookup:{email}")
    if st == "ok":
        return "groupe Google"
    local = email.split("@")[0]
    if _is_generic(local):
        return "alias / boîte générique (heuristique)" + (" — pas un groupe Google" if st == "notfound" else "")
    if re.fullmatch(r"[a-z]+[._-][a-z]+(\d+)?", local, re.I) or re.fullmatch(r"[a-z]\.?[a-z]{3,}", local, re.I):
        return "nominatif (heuristique prénom.nom)"
    return "indéterminé"


@check("GOV-009", "gov", "Contacts essentiels multiples et non nominatifs", "low", ["CIS 1.16 (esprit)", "Continuité"],
       rationale="Un contact unique ou nominatif (une personne) fait perdre les notifications de sécurité, suspension "
                 "ou incident en cas d'absence ou de départ : les contacts doivent être des listes ou groupes d'équipe, "
                 "au moins deux par catégorie critique.",
       remediation="gcloud essential-contacts create --email=secops-gcp@<domaine> (groupe) "
                   "--notification-categories=SECURITY,TECHNICAL,SUSPENSION,LEGAL --organization=<ORG>")
def gov_contacts_quality(c):
    data = c.opt("contacts.computed")
    if data is None:
        data = c.get("contacts.project")
    if not data:
        return NA("Aucun contact (voir GOV-001)")
    ev, per_cat = [], collections.defaultdict(set)
    for x in data:
        em = x.get("email", "")
        cats = x.get("notificationCategorySubscriptions", []) or []
        for cat in cats:
            per_cat[cat].add(em)
        ev.append({"contact": em, "catégories": ", ".join(cats), "nature": _contact_nature(c, em),
                   "défini sur": x.get("name", "").split("/contacts")[0]})
    issues = []
    sec = per_cat.get("SECURITY", set()) | per_cat.get("ALL", set())
    if len({e["contact"] for e in ev}) == 1:
        issues.append("contact unique")
    elif len(sec) < 2:
        issues.append(f"{len(sec)} contact pour la catégorie SECURITY")
    nomin = [e for e in ev if e["nature"].startswith("nominatif")]
    if nomin and len(nomin) == len(ev):
        issues.append("uniquement des contacts nominatifs")
    elif nomin:
        issues.append(f"{len(nomin)} contact(s) nominatif(s)")
    notes = []
    if not any(c.st(f"cloudidentity.lookup:{e['contact']}") in ("ok", "notfound") for e in ev):
        notes.append("Nature des contacts déduite du format de l'adresse (Cloud Identity non lisible).")
    if issues:
        return FAIL(" ; ".join(issues), ev, notes)
    return PASS(f"{len(ev)} contact(s), non nominatifs, ≥ 2 pour SECURITY", ev, notes)


@check("GOV-010", "gov", "Projet inclus dans un périmètre VPC Service Controls", "low",
       ["Prowler cloudstorage_uses_vpc_service_controls", "Bonne pratique exfiltration"],
       rationale="VPC Service Controls empêche l'exfiltration de données via les API Google (copie d'un bucket vers un "
                 "projet attaquant avec des identifiants volés).",
       remediation="Ajouter le projet à un périmètre de service (gcloud access-context-manager perimeters update ... "
                   "--add-resources=projects/<N>) en mode dry-run d'abord.")
def gov_vpcsc(c):
    if c.ancestors() is None and c.st("crm.ancestry") != "ok":  # hiérarchie illisible : organisation inconnue
        raise c.missing_from(["crm.ancestry"])
    if not c.org_id:  # identifiant vide : pas d'organisation (comme le Go)
        return NA("Projet hors organisation : VPC-SC indisponible")
    pers = c.get("acm.perimeters")
    if not c.number:
        raise c.missing_from(["crm.project"])
    me = f"projects/{c.number}"
    ev = []
    for p in pers:
        st, sp = p.get("status") or {}, p.get("spec") or {}
        enf = me in (st.get("resources") or [])
        dry = me in (sp.get("resources") or [])
        if enf or dry:
            bridge = p.get("perimeterType") == "PERIMETER_TYPE_BRIDGE"
            ev.append({"périmètre": p.get("title") or last(p.get("name")),
                       "mode": "pont (bridge)" if bridge else ("appliqué" if enf else "dry-run"),
                       "services restreints": len((st if enf else sp).get("restrictedServices") or [])})
    if any(e["mode"] == "appliqué" and e["services restreints"] for e in ev):
        return PASS("Projet dans un périmètre appliqué", ev)
    if ev:
        return FAIL("Projet uniquement dans un périmètre dry-run, pont ou sans service restreint", ev,
                    ["Un périmètre pont (bridge) ou sans service restreint ne protège pas contre l'exfiltration."])
    return FAIL(f"Projet hors de tout périmètre ({len(pers)} périmètre(s) dans l'organisation)")


@check("GOV-011", "gov", "Pas de ressources de test / temporaires dans le projet", "medium",
       ["Hygiène / séparation des environnements"],
       rationale="Les ressources étiquetées ou nommées test, tmp, poc, sandbox... dans un projet de production sont "
                 "rarement maintenues (correctifs, droits, exposition) et brouillent la séparation des environnements.",
       remediation="Supprimer les ressources inutiles ou les déplacer dans un projet hors production ; imposer un "
                   "label d'environnement cohérent avec le projet.")
def gov_test_resources(c):
    res, src = resources_with_labels(c)
    proj_labels = (c.opt("crm.project") or {}).get("labels") or {}
    # projet lui-même de test / hors production (label d'environnement ou nom) : ses ressources de test sont attendues,
    # et celles que Google nomme d'après le projet (<projet>_cloudbuild, <projet>.appspot.com...) en héritent le nom
    env = next((f"label {k}={v}" for k, v in proj_labels.items() if k.lower() in ENV_KEYS and TEST_ENV.match(str(v))),
               None)
    if env is None and (TEST_NAME.search(c.p) or TEST_NAME.search(c.meta.get("project_name") or "")):
        env = "nom du projet"
    if env:
        return NA(f"Projet de test / hors production ({env}) : ressources de test attendues")
    ev = []
    for typ, name, labels in res:
        why = []
        for k, v in labels.items():
            if (k.lower() in ENV_KEYS and TEST_ENV.match(str(v))) or TEST_NAME.search(f"-{k}-") or TEST_NAME.search(f"-{v}-"):
                why.append(f"label {k}={v}")
        if TEST_NAME.search(name or ""):
            why.append("nom")
        if why:
            ev.append({"type": typ.split("/")[-1], "ressource": name, "motif": ", ".join(why)})
    pe = next((f"{k}={v}" for k, v in proj_labels.items() if k.lower() in ENV_KEYS), None)
    notes = [f"Source : {src}" + (f" ; label projet {pe}" if pe else "")]
    if ev:
        return FAIL(f"{len(ev)} ressource(s) de test / temporaires", ev, notes)
    return PASS(f"Aucune ressource de test sur {len(res)}", notes=notes)


LABELABLE = ("Instance", "Disk", "Bucket", "Cluster", "Function", "Service", "Topic", "Dataset", "Secret")


@check("GOV-012", "gov", "Étiquetage des ressources (labels)", "info", ["Gouvernance / FinOps"],
       rationale="Les labels (environnement, propriétaire, application, criticité) conditionnent la revue des accès, "
                 "l'inventaire et la réponse à incident.",
       remediation="Définir une politique de labels obligatoires (env, owner, app) et l'imposer via IaC / Organization "
                   "Policy custom constraints.")
def gov_labels(c):
    res, src = resources_with_labels(c)
    lab = [(t, n, l) for t, n, l in res if t.split("/")[-1] in LABELABLE]
    if not lab:
        return NA("Aucune ressource étiquetable")
    none = [n for t, n, l in lab if not l]
    keys = collections.Counter(k for _, _, l in lab for k in l)
    ev = [{"label": k, "ressources": v} for k, v in keys.most_common(20)]
    return INFO(f"{len(lab) - len(none)}/{len(lab)} ressource(s) étiquetée(s)", ev,
                [f"Sans label : {', '.join(none[:30])}{' …' if len(none) > 30 else ''}"] if none else [])


@check("GOV-013", "gov", "API d'IA générative (Gemini) maîtrisées", "low", ["Prowler gemini_api_disabled"],
       rationale="L'API Gemini (generativelanguage) est souvent activée sans encadrement : clés d'API exposées, envoi "
                 "de données sensibles hors cadre, coûts.",
       remediation="Désactiver l'API si non utilisée (gcloud services disable generativelanguage.googleapis.com) ou "
                   "encadrer son usage (Vertex AI, restrictions de clés, VPC-SC).")
def gov_gemini(c):
    en = c.enabled_services()
    if en is None:
        c.get("serviceusage.enabled")
    on = sorted(x for x in en if x in ("generativelanguage.googleapis.com", "cloudaicompanion.googleapis.com"))
    if on:
        return FAIL("API activée(s) : " + ", ".join(on), notes=["À valider selon l'usage métier."])
    return PASS("API Gemini (generativelanguage / cloudaicompanion) non activées")


# ===================================================================== IAM
def _activity(c, kind):
    k = f"policyanalyzer.{kind}"
    if c.st(k) == "api_off":
        raise Missing(k, "noapi", "Policy Analyzer non activé : activité des comptes / clés indisponible")
    out = {}
    for a in c.get(f"policyanalyzer.{kind}") or []:
        act = a.get("activity", {})
        fr = ((act.get("serviceAccountKey") or act.get("serviceAccount") or {}).get("fullResourceName", ""))
        out[fr.rstrip("/").rsplit("/", 1)[-1]] = act.get("lastAuthenticatedTime", "")
    return out


@check("IAM-016", "iam", "Pas de clés de compte de service inutilisées", "medium",
       ["Prowler iam_sa_user_managed_key_unused", "CIS 1.7 (esprit)"],
       rationale="Une clé active qui ne sert plus est un identifiant dormant : si elle a fuité, son usage par un "
                 "attaquant ne perturbe personne et passe inaperçu.",
       remediation="Désactiver puis supprimer les clés sans authentification depuis 90 jours.")
def iam_key_unused(c):
    from .iam import _user_keys, key_expired
    _, keys, notes = _user_keys(c)
    act = [(sa, k) for sa, k in keys if not k.get("disabled") and not key_expired(c, k)]
    if not act:
        return NA("Aucune clé utilisateur active")
    la = _activity(c, "serviceAccountKeyLastAuthentication")
    ev, recent = [], 0
    for sa, k in act:
        kid = last(k.get("name"))
        t = la.get(kid)
        created = k.get("validAfterTime") or ""
        if created and 0 <= _days(c, created) < 90 and not t:
            recent += 1  # clé créée depuis moins de 90 jours : son inutilisation sur 90 jours n'est pas établie
            continue
        if not t or _days(c, t) > 90:
            ev.append(profiles.with_function(c, {"compte de service": sa["email"], "clé": kid[:12],
                                                 "créée": created[:10],
                                                 "dernière auth.": t[:10] if t else "jamais (période d'observation)"},
                                             "compte de service"))
    if recent:
        notes = notes + [f"{recent} clé(s) créée(s) depuis moins de 90 jours sans authentification enregistrée : non "
                         "retenue(s)"]
    if ev:
        return FAIL(f"{len(ev)}/{len(act)} clé(s) inutilisée(s) depuis 90 j", ev, notes)
    if recent == len(act):
        return PASS(f"Les {len(act)} clé(s) actives ont moins de 90 jours", notes=notes)
    return PASS(f"Les {len(act)} clé(s) actives ont servi dans les 90 derniers jours ou ont moins de 90 jours"
                if recent else f"Les {len(act)} clé(s) actives ont servi dans les 90 derniers jours", notes=notes)


@check("IAM-017", "iam", "Pas de comptes de service inutilisés", "low", ["Prowler iam_service_account_unused"],
       rationale="Un SA inutilisé conservant des rôles est une identité dormante exploitable (clés, impersonation).",
       remediation="Désactiver (gcloud iam service-accounts disable <SA>) puis supprimer après la période d'observation.")
def iam_sa_unused(c):
    sas = [s for s in c.get("iam.service_accounts") or [] if not s.get("disabled")]
    if not sas:
        return NA("Aucun compte de service actif")
    la = _activity(c, "serviceAccountLastAuthentication")
    created = c.cached("sa_created", lambda: {
        last(r.get("name")): r.get("createTime") for r in c.opt("asset.resources") or []
        if r.get("assetType") == "iam.googleapis.com/ServiceAccount" and r.get("createTime")})
    ev, unknown = [], 0
    for s in sas:
        t = la.get(s["email"]) or la.get(s.get("uniqueId", ""))
        ct = s.get("createTime") or created.get(s.get("uniqueId", "")) or created.get(s["email"])
        if ct and 0 <= _days(c, ct) < 90:
            continue  # SA créé récemment
        if not t or _days(c, t) > 90:
            unknown += 0 if ct else 1
            ev.append(profiles.with_function(c, {
                "compte de service": s["email"], "dernière auth.": t[:10] if t else "aucune enregistrée",
                "rôles projet": ", ".join(sorted({b["role"] for b in c.member_roles(f"serviceAccount:{s['email']}")}))
                or "—"}, "compte de service"))
    notes = [f"Date de création inconnue pour {unknown} SA signalé(s) (l'API IAM ne la fournit pas ; Cloud Asset "
             "illisible) : un SA créé depuis moins de 90 jours peut figurer ici."] if unknown else []
    if ev:
        return FAIL(f"{len(ev)}/{len(sas)} SA sans authentification depuis 90 j", ev, notes)
    return PASS(f"Les {len(sas)} SA ont été utilisés dans les 90 derniers jours")


@check("IAM-018", "iam", "Droits attribués via des groupes plutôt qu'à des utilisateurs individuels", "low",
       ["Bonne pratique Google IAM"],
       rationale="Les attributions nominatives directes se multiplient, échappent aux revues de groupes et survivent "
                 "aux changements de poste.",
       remediation="Créer des groupes par fonction et y rattacher les utilisateurs ; retirer les liaisons user: directes.")
def iam_direct_users(c):
    rows = [b for b in c.bindings(inherited=False) if b["member"].startswith("user:")]
    if not rows:
        return PASS("Aucun rôle attribué directement à un utilisateur au niveau projet")
    by = collections.defaultdict(set)
    for b in rows:
        by[b["member"]].add(b["role"])
    ev = [{"utilisateur": m, "rôles": ", ".join(sorted(r))} for m, r in sorted(by.items())]
    return FAIL(f"{len(by)} utilisateur(s) avec {len(rows)} attribution(s) directe(s)", ev)


@check("IAM-019", "iam", "Comptes de service désactivés sans rôles ni clés résiduels", "low", ["Hygiène IAM"],
       rationale="Un SA désactivé peut être réactivé par quiconque détient iam.serviceAccounts.enable : ses rôles et "
                 "clés doivent être retirés.",
       remediation="Retirer les liaisons IAM et supprimer les clés des SA désactivés, ou supprimer le SA.")
def iam_disabled_sa(c):
    sas = [s for s in c.get("iam.service_accounts") or [] if s.get("disabled")]
    if not sas:
        return NA("Aucun compte de service désactivé")
    ev, unread = [], []
    for s in sas:
        roles = sorted({b["role"] for b in c.member_roles(f"serviceAccount:{s['email']}")})
        kd = c.opt(f"iam.sa_keys:{s['email']}")
        if kd is None:
            unread.append(f"iam.sa_keys:{s['email']}")
        keys = (kd or {}).get("keys") or []
        if roles or keys:
            ev.append({"compte de service": s["email"], "rôles": ", ".join(roles) or "—",
                       "clés": len(keys) if kd is not None else "illisibles"})
    if ev:
        return FAIL(f"{len(ev)}/{len(sas)} SA désactivé(s) avec droits ou clés", ev,
                    [f"Clés illisibles pour {len(unread)} SA."] if unread else [])
    if unread:
        raise c.missing_from(unread)
    return PASS(f"{len(sas)} SA désactivé(s) sans droits ni clés")


# ===================================================================== RÉSEAU : composants inutilisés
def _nic_networks(c):
    nets, subs = set(), set()
    for i in c.opt("compute.instances") or []:
        for n in i.get("networkInterfaces", []) or []:
            nets.add(n.get("network"))
            subs.add(n.get("subnetwork"))
    for cl in c.opt("gke.clusters") or []:
        nets.add(cl.get("network") and f"/{cl['network']}")
        subs.add(cl.get("subnetwork") and f"/{cl['subnetwork']}")
    for i in c.opt("sql.instances") or []:
        pn = (i.get("settings", {}).get("ipConfiguration") or {}).get("privateNetwork")
        if pn:
            nets.add(pn)
    return {last(x) for x in nets if x}, {last(x) for x in subs if x}


@check("NET-014", "network", "Pas de réseau en mode automatique (sous-réseaux par défaut)", "low", ["CIS 3.1 (complément)"],
       rationale="Un réseau en mode auto crée un sous-réseau /20 dans chaque région (plages 10.128.0.0/9 prévisibles), "
                 "y compris là où rien n'est déployé, et empêche une segmentation maîtrisée.",
       remediation="gcloud compute networks update <RESEAU> --switch-to-custom-subnet-mode puis supprimer les "
                   "sous-réseaux inutiles.")
def net_auto(c):
    nets = c.get("compute.networks")
    if not nets:
        return NA("Aucun réseau VPC")
    subs = c.opt("compute.subnetworks") or []
    ev = []
    for n in nets:
        if n.get("autoCreateSubnetworks"):
            ss = [s for s in subs if last(s.get("network")) == n["name"]]
            ev.append({"réseau": n["name"], "sous-réseaux auto": len(ss),
                       "régions": ", ".join(sorted(last(s.get("region")) for s in ss))})
    if ev:
        return FAIL(f"{len(ev)} réseau(x) en mode auto, {sum(e['sous-réseaux auto'] for e in ev)} sous-réseau(x) par défaut", ev)
    return PASS(f"{len(nets)} réseau(x) en mode custom")


@check("NET-015", "network", "Pas d'adresses IP réservées inutilisées", "low", ["Composants inutilisés", "FinOps"],
       rationale="Une IP réservée non attachée est un composant orphelin (coût, risque de réattribution à une ressource "
                 "non durcie, enregistrements DNS pendants).",
       remediation="gcloud compute addresses delete <ADRESSE> --region=<R>")
def net_unused_ip(c):
    ad = c.get("compute.addresses")
    if not ad:
        return NA("Aucune adresse réservée")
    ev = [{"adresse": a["name"], "IP": a.get("address"), "type": a.get("addressType", "EXTERNAL"),
           "région": last(a.get("region")) or "global", "créée": (a.get("creationTimestamp") or "")[:10]}
          for a in ad if a.get("status") == "RESERVED"]
    if ev:
        return FAIL(f"{len(ev)}/{len(ad)} adresse(s) réservée(s) non utilisée(s)", ev)
    return PASS(f"Les {len(ad)} adresse(s) réservée(s) sont utilisées")


@check("NET-016", "network", "Pas de règles de pare-feu orphelines ou inactives", "low", ["Composants inutilisés"],
       rationale="Règles désactivées, ciblant des tags / SA sans aucune instance ou portées par un réseau vide : "
                 "elles deviennent actives dès qu'une ressource reçoit le tag, souvent à l'insu de l'équipe.",
       remediation="Supprimer les règles inutiles (gcloud compute firewall-rules delete <RÈGLE>).")
def net_orphan_fw(c):
    fw = c.get("compute.firewalls")
    if not fw:
        return NA("Aucune règle de pare-feu")
    insts = c.get("compute.instances") or []
    need_readable(c, ["compute.instance_templates", "gke.clusters"])
    tags, sas, nets = set(), set(), set()
    for i in insts:
        tags |= set((i.get("tags") or {}).get("items", []) or [])
        sas |= {s.get("email") for s in i.get("serviceAccounts", []) or []}
        nets |= {n.get("network") for n in i.get("networkInterfaces", []) or []}
    for t in c.opt("compute.instance_templates") or []:
        p = t.get("properties") or {}
        tags |= set((p.get("tags") or {}).get("items", []) or [])
        sas |= {s.get("email") for s in p.get("serviceAccounts", []) or []}
    gke = bool(c.opt("gke.clusters"))
    ev = []
    for r in fw:
        why = None
        if r.get("disabled"):
            why = "règle désactivée"
        elif r.get("targetTags") and not tags & set(r["targetTags"]) and not (gke and any(t.startswith("gke-") for t in r["targetTags"])):
            why = "tags cibles sans instance : " + ", ".join(r["targetTags"])
        elif r.get("targetServiceAccounts") and not sas & set(r["targetServiceAccounts"]):
            why = "SA cibles sans instance"
        elif r.get("network") not in nets and not gke:
            why = "réseau sans instance"
        if why:
            ev.append({"règle": r["name"], "réseau": last(r.get("network")), "motif": why})
    notes = ["Tags également recherchés dans les templates d'instance ; règles gke-* ignorées si des clusters existent."]
    if ev:
        return FAIL(f"{len(ev)}/{len(fw)} règle(s) orpheline(s) ou inactive(s)", ev, notes)
    return PASS(f"Les {len(fw)} règle(s) s'appliquent à des ressources existantes", notes=notes)


@check("NET-017", "network", "Pas de réseaux ou sous-réseaux sans ressource", "low", ["Composants inutilisés"],
       rationale="Réseaux et sous-réseaux vides élargissent la surface (règles, routes, peerings) sans usage, et "
                 "révèlent une dérive de configuration.",
       remediation="Supprimer les sous-réseaux et réseaux inutilisés après confirmation.")
def net_empty(c):
    nets = c.get("compute.networks")
    subs = [s for s in c.get("compute.subnetworks") or [] if s.get("purpose", "PRIVATE") in ("PRIVATE", "PRIVATE_RFC_1918")]
    if not nets:
        return NA("Aucun réseau VPC")
    need_readable(c, ["compute.instances", "gke.clusters", "sql.instances"])
    used_n, used_s = _nic_networks(c)
    ev = [{"type": "réseau", "nom": n["name"], "détail": f"{len(n.get('subnetworks', []) or [])} sous-réseau(x)",
           "peerings": len(n.get("peerings", []) or [])} for n in nets if n["name"] not in used_n]
    empty_nets = {e["nom"] for e in ev}
    ev += [{"type": "sous-réseau", "nom": s["name"], "détail": f"{last(s.get('region'))} {s.get('ipCidrRange')}",
            "peerings": ""} for s in subs if s["name"] not in used_s and last(s.get("network")) not in empty_nets]
    notes = ["Usage évalué sur les VM, nœuds GKE et IP privées Cloud SQL : connecteurs VPC serverless, Private Service "
             "Connect, Memorystore, Filestore et peerings ne sont pas inventoriés : à confirmer avant suppression."]
    if ev:
        return FAIL(f"{len([e for e in ev if e['type'] == 'réseau'])} réseau(x) et "
                    f"{len([e for e in ev if e['type'] == 'sous-réseau'])} sous-réseau(x) sans ressource", ev, notes)
    return PASS("Tous les réseaux et sous-réseaux portent des ressources", notes=notes)


@check("NET-018", "network", "Pas de routeurs, VPN ou passerelles inutilisés ou en échec", "low", ["Composants inutilisés"],
       rationale="Un Cloud Router sans NAT ni BGP, une passerelle VPN sans tunnel ou un tunnel non établi sont des "
                 "composants abandonnés (et parfois des secrets partagés IKE oubliés).",
       remediation="Supprimer les composants inutilisés ; réparer ou supprimer les tunnels en échec.")
def net_unused_hybrid(c):
    routers = c.get("compute.routers") or []
    need_readable(c, ["compute.vpn_tunnels", "compute.vpn_gateways"])
    tunnels = c.opt("compute.vpn_tunnels") or []
    gws = c.opt("compute.vpn_gateways") or []
    if not (routers or tunnels or gws):
        return NA("Aucun routeur, tunnel ni passerelle VPN")
    ev = []
    for r in routers:
        if not r.get("nats") and not r.get("bgpPeers") and not r.get("interfaces"):
            ev.append({"type": "Cloud Router", "nom": r["name"], "région": last(r.get("region")), "motif": "ni NAT ni BGP"})
    for t in tunnels:
        if t.get("status") != "ESTABLISHED":
            ev.append({"type": "tunnel VPN", "nom": t["name"], "région": last(t.get("region")),
                       "motif": f"état {t.get('status')} {t.get('detailedStatus', '')}".strip()})
    used_gw = {last(t.get("vpnGateway")) for t in tunnels}
    for g in gws:
        if g["name"] not in used_gw:
            ev.append({"type": "passerelle HA VPN", "nom": g["name"], "région": last(g.get("region")), "motif": "aucun tunnel"})
    if ev:
        return FAIL(f"{len(ev)} composant(s) hybride(s) inutilisé(s) ou en échec", ev)
    return PASS(f"{len(routers)} routeur(s), {len(tunnels)} tunnel(s), {len(gws)} passerelle(s) en usage")


@check("NET-019", "network", "Private Google Access activé sur les sous-réseaux", "low", ["Bonne pratique VPC"],
       rationale="Sans Private Google Access, les VM sans IP publique ne joignent pas les API Google, ce qui pousse à "
                 "ajouter des IP publiques.",
       remediation="gcloud compute networks subnets update <SUBNET> --region=<R> --enable-private-ip-google-access")
def net_pga(c):
    subs = [s for s in c.get("compute.subnetworks") or [] if s.get("purpose", "PRIVATE") in ("PRIVATE", "PRIVATE_RFC_1918")]
    if not subs:
        return NA("Aucun sous-réseau")
    ev = [{"sous-réseau": s["name"], "région": last(s.get("region"))} for s in subs if not s.get("privateIpGoogleAccess")]
    if ev:
        return FAIL(f"{len(ev)}/{len(subs)} sous-réseau(x) sans Private Google Access", ev)
    return PASS(f"Private Google Access actif sur les {len(subs)} sous-réseau(x)")


def _large_internal(cidr) -> bool:
    """Plage interne large : IPv4 privée (10/8, 172.16/12, 192.168/16, 100.64/10) en /16 ou plus large ; IPv6
    privée (ULA fc00::/7, lien local fe80::/10) en /48 ou plus large. Les plages publiques (dont 2000::/3, l'Internet
    IPv6) ne sont pas « internes »."""
    if cidr in INTERNET or "/" not in cidr:
        return False
    addr, _, pfx = cidr.partition("/")
    if not pfx.isdigit() or not pfx.isascii():
        return False
    n = int(pfx)
    if ":" in addr:
        h = addr.split(":", 1)[0]
        if len(h) > 4 or not all(ch in "0123456789abcdefABCDEF" for ch in h):
            return False
        v = int(h, 16) if h else 0
        return n <= 48 and ((v & 0xFE00) == 0xFC00 or (v & 0xFFC0) == 0xFE80)
    o = addr.split(".")
    if len(o) != 4 or not all(x.isdigit() and x.isascii() and len(x) <= 3 for x in o):
        return False
    a, b = int(o[0]), int(o[1])
    private = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127)
    return private and n <= 16


@check("NET-020", "network", "Pas de règles internes « tout trafic » sur de larges plages", "low",
       ["Segmentation / mouvement latéral"],
       rationale="Une règle autorisant tous les ports depuis une large plage interne (ex. default-allow-internal "
                 "10.128.0.0/9) supprime toute segmentation entre charges.",
       remediation="Remplacer par des règles par rôle (tags / SA) et ports précis.")
def net_internal_any(c):
    fw = c.get("compute.firewalls")
    ev = []
    for r in fw:
        if r.get("disabled") or r.get("direction", "INGRESS") != "INGRESS" or not r.get("allowed"):
            continue
        src = [x for x in r.get("sourceRanges", []) or [] if _large_internal(x)]
        if src and all_open(r):
            ev.append({"règle": r["name"], "réseau": last(r.get("network")), "sources": ", ".join(src),
                       "cibles": ", ".join(r.get("targetTags", []) or []) or "toutes"})
    if ev:
        return FAIL(f"{len(ev)} règle(s) interne(s) tout trafic", ev)
    return PASS("Aucune règle interne « tout trafic » sur une plage ≥ /16") if fw else NA("Aucune règle")


@check("NET-021", "network", "Journalisation des règles de pare-feu ouvertes à Internet", "low", ["Détection"],
       rationale="Sans Firewall Rules Logging, les connexions entrantes autorisées depuis Internet ne laissent aucune "
                 "trace exploitable en investigation.",
       remediation="gcloud compute firewall-rules update <RÈGLE> --enable-logging")
def net_fw_logging(c):
    from .compute import internet_allow
    allow, _ = internet_allow(c)
    if not allow:
        return NA("Aucune règle allow depuis Internet")
    ev = [{"règle": r["name"], "réseau": last(r.get("network"))} for r in allow if not (r.get("logConfig") or {}).get("enable")]
    if ev:
        return FAIL(f"{len(ev)}/{len(allow)} règle(s) Internet sans journalisation", ev)
    return PASS(f"Journalisation active sur les {len(allow)} règle(s) Internet")


@check("NET-022", "network", "Journalisation Cloud NAT", "low", ["Détection"],
       rationale="Les journaux NAT sont la seule trace des connexions sortantes des VM sans IP publique (C2, exfiltration).",
       remediation="gcloud compute routers nats update <NAT> --router=<R> --region=<RG> --enable-logging")
def net_nat_logging(c):
    nats = [(r, n) for r in c.get("compute.routers") or [] for n in r.get("nats", []) or []]
    if not nats:
        return NA("Aucune passerelle Cloud NAT")
    ev = [{"NAT": n.get("name"), "routeur": r["name"], "région": last(r.get("region"))}
          for r, n in nats if not (n.get("logConfig") or {}).get("enable")]
    if ev:
        return FAIL(f"{len(ev)}/{len(nats)} NAT sans journalisation", ev)
    return PASS(f"Journalisation active sur les {len(nats)} NAT")


# ===================================================================== COMPUTE
def _vms(c):
    return c.instances()


def _row(i, **kw):
    return {"instance": i["name"], "zone": last(i.get("zone")), **kw}


@check("CE-013", "compute", "Protection contre la suppression des VM et de leurs disques", "low",
       ["Prowler compute_instance_deletion_protection_enabled", "Prowler compute_instance_disk_auto_delete_disabled"],
       rationale="Sans deletionProtection, et avec autoDelete sur les disques, une erreur ou un attaquant supprime la "
                 "VM et ses données en une commande.",
       remediation="gcloud compute instances update <VM> --deletion-protection ; "
                   "gcloud compute instances set-disk-auto-delete <VM> --disk=<D> --no-auto-delete")
def ce_delete_protect(c):
    v = _vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = []
    for i in v:
        ad = [d.get("deviceName") for d in i.get("disks", []) or [] if d.get("autoDelete", True)]
        if not i.get("deletionProtection") or ad:
            ev.append(_row(i, **{"deletionProtection": "oui" if i.get("deletionProtection") else "non",
                                 "disques autoDelete": ", ".join(x or "?" for x in ad) or "—"}))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM sans protection complète", ev, ["À arbitrer pour les VM éphémères (MIG)."])
    return PASS(f"Les {len(v)} VM sont protégées")


@check("CE-014", "compute", "VM avec une seule interface réseau", "low", ["Prowler compute_instance_single_network_interface"],
       rationale="Une VM multi-interfaces relie plusieurs VPC : sa compromission contourne la segmentation.",
       remediation="Limiter les VM multi-NIC aux appliances réseau identifiées et durcies.")
def ce_multi_nic(c):
    v = _vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = [_row(i, interfaces=len(i.get("networkInterfaces", []) or []),
               réseaux=", ".join(last(n.get("network")) for n in i.get("networkInterfaces", []) or []))
          for i in v if len(i.get("networkInterfaces", []) or []) > 1]
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM multi-interfaces", ev, ["Légitime pour des appliances (pare-feu, NAT) : à valider."])
    return PASS(f"Les {len(v)} VM ont une seule interface")


@check("CE-015", "compute", "Aucune image personnalisée partagée publiquement", "high", ["Prowler compute_image_not_publicly_shared"],
       rationale="Une image publique expose son contenu à tout compte Google : code, configuration, clés SSH, secrets.",
       remediation="gcloud compute images remove-iam-policy-binding <IMAGE> --member=allAuthenticatedUsers --role=roles/compute.imageUser")
def ce_public_images(c):
    imgs = c.get("compute.images")
    if not imgs:
        return NA("Aucune image personnalisée")
    ev, unread = [], 0
    for im in imgs:
        r = c.res(f"compute.image_iam:{im['name']}")
        if r.get("status") != "ok":
            unread += 1
            continue
        for role, m in public_bindings(r.get("data")):
            ev.append({"image": im["name"], "rôle": role, "membre": m})
    if unread == len(imgs):
        k = f"compute.image_iam:{imgs[0]['name']}"
        raise Missing(k, c.st(k), c.res(k).get("error", ""))
    notes = [f"IAM illisible pour {unread} image(s)"] if unread else []
    if ev:
        return FAIL(f"{len(ev)} image(s) publique(s)", ev, notes)
    return PASS(f"Aucune image publique sur {len(imgs)}", notes=notes)


@check("CE-016", "compute", "Politique de planification des VM (redémarrage, maintenance, préemption)", "low",
       ["Prowler compute_instance_automatic_restart_enabled", "Prowler compute_instance_on_host_maintenance_migrate",
        "Prowler compute_instance_preemptible_vm_disabled"],
       rationale="automaticRestart désactivé, maintenance TERMINATE ou VM Spot/préemptibles : arrêts non maîtrisés des "
                 "charges (disponibilité).",
       remediation="gcloud compute instances set-scheduling <VM> --restart-on-failure --maintenance-policy=MIGRATE")
def ce_scheduling(c):
    v = _vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = []
    for i in v:
        s = i.get("scheduling") or {}
        issues = []
        if s.get("automaticRestart") is False:
            issues.append("automaticRestart=false")
        if s.get("onHostMaintenance") == "TERMINATE":
            issues.append("maintenance TERMINATE")
        if s.get("preemptible") or s.get("provisioningModel") == "SPOT":
            issues.append("préemptible / Spot")
        if issues:
            ev.append(_row(i, planification=", ".join(issues)))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM concernée(s)", ev, ["TERMINATE est imposé pour les GPU / certaines Confidential VM."])
    return PASS(f"Planification standard sur les {len(v)} VM (valeurs par défaut incluses)")


@check("CE-017", "compute", "Résilience des groupes d'instances gérés (autohealing, multi-zones, LB)", "low",
       ["Prowler compute_instance_group_autohealing_enabled", "Prowler compute_instance_group_multiple_zones",
        "Prowler compute_instance_group_load_balancer_attached"],
       rationale="Un MIG sans health check d'autohealing, mono-zone ou non rattaché à un load balancer ne remplit pas "
                 "son rôle de résilience.",
       remediation="gcloud compute instance-groups managed update <MIG> --health-check=<HC> --initial-delay=300 ; "
                   "utiliser un MIG régional.")
def ce_migs(c):
    migs = [m for m in c.get("compute.migs") or [] if not str(m.get("name", "")).startswith("gke-")]
    if not migs:
        return NA("Aucun groupe d'instances géré (hors GKE)")
    lb_known = c.st("compute.backend_services") in ("ok", "api_off")
    used = {last(b.get("group")) for bs in c.opt("compute.backend_services") or [] for b in bs.get("backends", []) or []}
    ev = []
    for m in migs:
        issues = []
        if not m.get("autoHealingPolicies"):
            issues.append("pas d'autohealing")
        zones = (m.get("distributionPolicy") or {}).get("zones") or []
        if m.get("zone") or len(zones) < 2:
            issues.append("mono-zone")
        if lb_known and last(m.get("instanceGroup")) not in used:
            issues.append("aucun load balancer")
        if issues:
            ev.append({"MIG": m["name"], "emplacement": last(m.get("zone") or m.get("region")), "problèmes": ", ".join(issues)})
    notes = [] if lb_known else ["Rattachement à un load balancer non évalué (backend services illisibles)."]
    if ev:
        return FAIL(f"{len(ev)}/{len(migs)} groupe(s) concerné(s)", ev, notes)
    if not lb_known:
        raise c.missing_from(["compute.backend_services"])
    return PASS(f"Les {len(migs)} groupe(s) sont résilients")


GOOGLE_IMAGE_PROJECTS = {
    "debian-cloud", "ubuntu-os-cloud", "ubuntu-os-pro-cloud", "centos-cloud", "rhel-cloud", "rhel-sap-cloud",
    "rocky-linux-cloud", "suse-cloud", "suse-sap-cloud", "opensuse-cloud", "windows-cloud", "windows-sql-cloud",
    "cos-cloud", "fedora-coreos-cloud", "gke-node-images", "ubuntu-os-accelerator-images", "deeplearning-platform-release",
    "ml-images", "almalinux-cloud", "oracle-linux-cloud", "confidential-vm-images", "cloud-hpc-image-public",
    "serverless-vpc-access-images", "gce-uefi-images", "click-to-deploy-images", "freebsd-org-cloud-dev",
    "ubuntu-os-gke-cloud", "ubuntu-os-cloud-devel", "rhel-byos-cloud", "windows-byol-cloud",
}


def _boot_images(c):
    """{instance: sourceImage} : disque de démarrage (disks[].boot) de chaque VM ; repli, pour les VM sans disque de
    démarrage identifié, sur le premier disque attaché portant une image."""
    disks = c.opt("compute.disks") or []
    by_link = {d.get("selfLink"): d.get("sourceImage") for d in disks if d.get("selfLink") and d.get("sourceImage")}
    out = {}
    for i in c.opt("compute.instances") or []:
        for d in i.get("disks", []) or []:
            if d.get("boot") and by_link.get(d.get("source")):
                out[i.get("name")] = by_link[d.get("source")]
                break
    for d in disks:
        if not d.get("sourceImage"):
            continue
        for u in d.get("users", []) or []:
            out.setdefault(last(u), d["sourceImage"])
    return out


@check("CE-018", "compute", "Images de démarrage d'origine non maîtrisée", "info",
       ["Prowler compute_instance_emerging_threat_image (esprit)"],
       rationale="Une VM démarrée sur une image d'un projet tiers (ni Google, ni le client) peut embarquer un code "
                 "non vérifié (mineurs, portes dérobées) : à valider (images Marketplace légitimes possibles).",
       remediation="Utiliser des images Google ou un catalogue d'images durcies interne ; contrainte "
                   "compute.trustedImageProjects.")
def ce_image_origin(c):
    c.get("compute.disks")
    imgs = _boot_images(c)
    if not imgs:
        return NA("Aucun disque de démarrage avec image source")
    ev = []
    for inst, src in sorted(imgs.items()):
        proj = src.split("/projects/")[1].split("/")[0] if "/projects/" in src else "?"
        if proj not in GOOGLE_IMAGE_PROJECTS and proj != c.p:
            ev.append({"instance": inst, "projet de l'image": proj, "image": last(src)})
    if ev:
        return INFO(f"{len(ev)}/{len(imgs)} VM sur une image tierce", ev)
    return INFO(f"Les {len(imgs)} VM démarrent sur des images Google ou du projet")


@check("CE-019", "compute", "Systèmes d'exploitation supportés (pas de fin de vie)", "medium", ["Gestion des vulnérabilités"],
       rationale="Un OS en fin de support ne reçoit plus de correctifs de sécurité : vulnérabilités connues "
                 "durablement exploitables.",
       remediation="Migrer vers une version supportée (nouvelle image, redéploiement).")
def ce_eol(c):
    c.get("compute.disks")
    imgs = _boot_images(c)
    if not imgs:
        return NA("Aucun disque de démarrage avec image source")
    now, ev, known = lifecycle.today(c), [], []
    for inst, src in sorted(imgs.items()):
        name = last(src)
        hit = lifecycle.os_image(name)
        if hit is None:
            continue
        label, d = hit
        known.append((label, d))
        if d <= now:
            ev.append({"instance": inst, "image": name, "système": label, "fin de support": d})
    notes = ["Évalué sur le nom de l'image source du disque de démarrage (l'OS a pu être mis à niveau depuis) ; "
             "voir CE-020 pour l'inventaire réel."] + lifecycle.soon_note(c, known)
    if ev:
        return FAIL(f"{len(ev)}/{len(imgs)} VM sur un OS en fin de vie", ev, notes)
    return PASS(f"Aucune des {len(imgs)} VM sur une image en fin de vie connue", notes=notes)


# échelles propres aux distributions (RHEL / SUSE / Windows : Important, Moderate ; Ubuntu / Debian : negligible,
# unimportant) ramenées à l'échelle commune
SEV_ALIASES = {"IMPORTANT": "HIGH", "MODERATE": "MEDIUM", "NEGLIGIBLE": "LOW", "UNIMPORTANT": "LOW"}


def vuln_severity(d) -> str:
    """Sévérité d'une vulnérabilité d'un rapport OS Config : celle de la distribution, sinon le score CVSS v3."""
    sev = str(d.get("severity") or "").upper()
    sev = SEV_ALIASES.get(sev, sev)
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return sev
    x = (d.get("cvssV3") or {}).get("baseScore")
    score = float(x) if isinstance(x, (int, float)) and not isinstance(x, bool) else 0.0
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return sev or "UNKNOWN"


# ----------------------------------------------------------------- CVE retenues (CE-020, AR-004)
# Une CVE est retenue si elle est critique ou élevée, et corrigeable (correctif disponible) ou exploitée activement
# (catalogue KEV de la CISA embarqué, kev.py). Les autres sont comptées à part, hors constat. Le tableau de preuves a
# une ligne par ressource (VM, version d'image) ; la liste complète des CVE retenues est le détail du résultat
# (classeur annexe du rapport Word).
SEV_FR = {"CRITICAL": "critique", "HIGH": "élevée"}
VECTOR_FR = {"ATTACK_VECTOR_NETWORK": "réseau", "ATTACK_VECTOR_ADJACENT": "adjacent",
             "ATTACK_VECTOR_LOCAL": "local", "ATTACK_VECTOR_PHYSICAL": "physique"}
FIX_RANK = {True: 2, None: 1, False: 0}  # correctif disponible / inconnu / aucun
CVE_TOP = 3  # CVE citées par ressource dans le tableau de preuves
UNFIXED = "{0} CVE critique(s) ou élevée(s) sans correctif disponible, hors constat"
KEV_NOTE = f"CVE exploitées activement : catalogue KEV de la CISA du {kev.RELEASED} (embarqué)."


def _s(x) -> str:
    """Champ textuel de l'API ; tout autre type (absent, nombre, liste...) -> ""."""
    return x if isinstance(x, str) else ""


def _dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def _list(x) -> list:
    return x if isinstance(x, list) else []


def _score(x):
    """Score CVSS numérique (booléen exclu), sinon None."""
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) else None


def cve_entry(cid, sev, score, vector, kev_, fix, pkgs) -> dict:
    """CVE d'une ressource : sévérité (CRITICAL / HIGH), score et vecteur d'accès CVSS v3, exploitée activement,
    correctif disponible (True / False / None : inconnu), paquets « installé → correctif »."""
    return {"id": cid, "sev": sev, "score": _score(score), "vector": VECTOR_FR.get(_s(vector), ""), "kev": kev_,
            "fix": fix, "pkgs": pkgs}


def cve_prio(x):
    """Ordre de citation : exploitées activement, critiques, accessibles par le réseau, score décroissant."""
    return (not x["kev"], x["sev"] != "CRITICAL", x["vector"] != "réseau", -(x["score"] or 0), x["id"])


def merge_cves(xs) -> list:
    """CVE distinctes d'une ressource (une CVE citée plusieurs fois compte une fois : sévérité et score les plus
    hauts, correctif disponible si l'une des citations en a un, paquets réunis), triées par cve_prio."""
    by = {}
    for x in xs:
        y = by.get(x["id"])
        if y is None:
            by[x["id"]] = dict(x, pkgs=list(x["pkgs"]))
            continue
        if x["sev"] == "CRITICAL":
            y["sev"] = "CRITICAL"
        if x["score"] is not None and (y["score"] is None or x["score"] > y["score"]):
            y["score"] = x["score"]
        y["vector"] = y["vector"] or x["vector"]
        y["kev"] = y["kev"] or x["kev"]
        if FIX_RANK[x["fix"]] > FIX_RANK[y["fix"]]:
            y["fix"] = x["fix"]
        y["pkgs"] += [p for p in x["pkgs"] if p not in y["pkgs"]]
    return sorted(by.values(), key=cve_prio)


def cve_label(x) -> str:
    parts = ([str(x["score"])] if x["score"] is not None else []) + ([x["vector"]] if x["vector"] else []) + \
        (["KEV"] if x["kev"] else [])
    return f"{x['id']} ({', '.join(parts)})" if parts else x["id"]


def cve_counts(kept) -> dict:
    """Colonnes d'une ressource du tableau de preuves (CVE retenues triées par cve_prio)."""
    return {"critiques": sum(1 for x in kept if x["sev"] == "CRITICAL"),
            "élevées": sum(1 for x in kept if x["sev"] == "HIGH"),
            "exploitées (KEV)": sum(1 for x in kept if x["kev"]),
            "principales CVE": " ; ".join(cve_label(x) for x in kept[:CVE_TOP])}


def cve_detail(x) -> dict:
    """Colonnes d'une CVE retenue dans le détail."""
    return {"CVE": x["id"], "sévérité": SEV_FR[x["sev"]], "CVSS": "" if x["score"] is None else str(x["score"]),
            "vecteur d'attaque": x["vector"], "exploitée (KEV)": "oui" if x["kev"] else "non",
            "paquet → correctif": " ; ".join(x["pkgs"])}


def cve_tail(extra) -> str:
    """Éléments hors constat, ajoutés au constat (« … ; 3 CVE … sans correctif disponible, hors constat »)."""
    return "".join(" ; " + x for x in extra)


# ----------------------------------------------------------------- VM Manager
VM_STOPPED = ("STOPPING", "STOPPED", "SUSPENDING", "SUSPENDED", "TERMINATED")
REPORT_MAX_AGE = 30  # jours : rapport plus ancien signalé (agent arrêté ?), sans être écarté


def os_fix(v, informed):
    """Correctif d'une vulnérabilité d'un rapport OS Config -> (disponible, paquets).

    disponible : True si un paquet correctif est disponible pour la VM, False sinon, None (inconnu) si le rapport ne
    renseigne aucun paquet ; paquets : « installé → correctif » (identifiants d'inventaire, sans les préfixes
    installedPackage- / availablePackage-)."""
    pkgs, avail = [], False
    for it in _list(v.get("items")):
        it = _dict(it)
        a = _s(it.get("installedInventoryItemId")).removeprefix("installedPackage-")
        b = _s(it.get("availableInventoryItemId")).removeprefix("availablePackage-")
        avail = avail or bool(b)
        if a or b:
            pkgs.append(f"{a or '?'} → {b or 'aucun correctif'}")
    if not pkgs:  # champs dépréciés : listes sans correspondance un à un
        a = ", ".join(_s(x).removeprefix("installedPackage-") for x in _list(v.get("installedInventoryItemIds"))
                      if _s(x))
        b = ", ".join(_s(x).removeprefix("availablePackage-") for x in _list(v.get("availableInventoryItemIds"))
                      if _s(x))
        avail = bool(b)
        if a or b:
            pkgs.append(f"{a or '?'} → {b or 'aucun correctif'}")
    return (True if avail else False if informed else None), pkgs


@check("CE-020", "compute", "Vulnérabilités des systèmes (rapports VM Manager)", "high", ["Gestion des vulnérabilités"],
       rationale="Rapports de vulnérabilités de l'agent OS Config. Sont retenues, sur les VM en marche, les CVE "
                 "critiques ou élevées corrigeables (correctif disponible pour la VM) ou exploitées activement "
                 "(catalogue KEV de la CISA) ; une CVE critique sur une VM exposée est un point d'entrée direct.",
       remediation="Appliquer les correctifs (VM Manager patch jobs / patch deployments), en commençant par les CVE "
                   "exploitées activement et les VM exposées.")
def ce_vulns(c):
    if c.st("osconfig.vulns") == "api_off":
        return INFO("VM Manager (OS Config) non activé : vulnérabilités OS non évaluées (voir CE-022)")
    reps = c.get("osconfig.vulns")
    if not reps:
        return INFO("Aucun rapport de vulnérabilité (agent OS Config absent ou inventaire désactivé, voir CE-022)")
    byid = instances_by_id(c)
    inst_ok = c.st("compute.instances") == "ok"
    found, stopped, stale = [], [], []
    running = unfixed = 0
    for r in reps:
        iid = r.get("name", "").split("/instances/")[1].split("/")[0] if "/instances/" in r.get("name", "") else "?"
        inst = byid.get(iid, {})
        name = inst.get("name", iid)
        vulns = r.get("vulnerabilities", []) or []
        # le rapport renseigne-t-il les paquets (et donc l'absence de correctif) ?
        informed = "highestUpgradableCveSeverity" in r or any(
            _list(v.get("items")) or _list(v.get("installedInventoryItemIds"))
            or _list(v.get("availableInventoryItemIds")) for v in vulns)
        cves = []
        for v in vulns:
            d = v.get("details") or {}
            sev = vuln_severity(d)
            if sev not in SEV_FR:
                continue
            fix, pkgs = os_fix(v, informed)
            cid, cv = _s(d.get("cve")), _dict(d.get("cvssV3"))
            cves.append(cve_entry(cid, sev, cv.get("baseScore"), cv.get("attackVector"), cid in kev.CVES, fix, pkgs))
        cves = merge_cves(cves)
        kept = [x for x in cves if x["fix"] is not False or x["kev"]]
        if inst.get("status") in VM_STOPPED:
            if kept:
                stopped.append(name)
            continue
        running += 1
        unfixed += len(cves) - len(kept)
        age = c.age_days(r.get("updateTime"))
        if age is not None and age > REPORT_MAX_AGE:
            stale.append(f"{name} ({str(r.get('updateTime'))[:10]})")
        if kept:
            pub = any(ac.get("natIP") for n in inst.get("networkInterfaces", []) or []
                      for ac in n.get("accessConfigs", []) or [])
            found.append((name, ("oui" if pub else "non") if inst_ok else "inconnue", kept))
    rows = [({"instance": n, "IP publique": ip, **cve_counts(kept)}, n, ip, kept) for n, ip, kept in found]
    rows.sort(key=lambda x: (-x[0]["exploitées (KEV)"], -x[0]["critiques"], -x[0]["élevées"]))
    ev = [x[0] for x in rows]
    details = [{"instance": n, "IP publique": ip, **cve_detail(x)} for _, n, ip, kept in rows for x in kept]
    notes = [f"{len(byid) - len(reps)} VM sans rapport (agent absent / OS non supporté)"] if len(byid) > len(reps) else []
    if not inst_ok:
        notes.append("Liste des VM illisible : noms, état et exposition (IP publique) des VM inconnus.")
    fl = c.res("osconfig.vulns").get("failed_locations")
    if fl:
        notes.append(f"{len(fl)} zone(s) non lue(s)")
    if stopped:
        notes.append("VM arrêtée(s) présentant des CVE critiques ou élevées corrigeables, hors constat (à corriger "
                     f"avant tout redémarrage) : {', '.join(stopped)}")
    if stale:
        notes.append(f"Rapport(s) de plus de {REPORT_MAX_AGE} jours (agent arrêté ou VM inchangée ?), CVE à "
                     f"revérifier : {', '.join(stale)}")
    notes.append(KEV_NOTE)
    tail = cve_tail(([UNFIXED.format(unfixed)] if unfixed else []) +
                    ([f"{len(stopped)} VM arrêtée(s), hors constat"] if stopped else []))
    if ev:
        return FAIL(f"{len(ev)}/{running} VM avec CVE critiques ou élevées corrigeables : "
                    f"{sum(e['critiques'] for e in ev)} critique(s), {sum(e['élevées'] for e in ev)} élevée(s), dont "
                    f"{sum(e['exploitées (KEV)'] for e in ev)} exploitée(s) activement" + tail, ev, notes, details)
    if not running:
        return INFO("Aucune VM en marche : vulnérabilités non évaluées" + tail, notes=notes)
    return PASS(f"Aucune CVE critique ou élevée corrigeable sur {running} VM en marche" + tail, notes=notes)


@check("CE-021", "compute", "OS Login avec validation en deux étapes", "low", ["Prowler compute_project_os_login_2fa_enabled"],
       rationale="OS Login 2FA exige un second facteur à chaque connexion SSH, en plus de la clé.",
       remediation="gcloud compute project-info add-metadata --metadata=enable-oslogin=TRUE,enable-oslogin-2fa=TRUE")
def ce_oslogin_2fa(c):
    v = [i for i in _vms(c) if not is_windows(i)]
    if not v:
        return NA("Aucune VM Linux (hors nœuds GKE)")
    ev = []
    for i in v:
        on, src = c.eff_meta_bool(i, "enable-oslogin-2fa")
        if not on:
            ev.append(_row(i, **{"enable-oslogin-2fa": f"non ({src})"}))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM sans 2FA OS Login", ev)
    return PASS(f"2FA OS Login actif sur les {len(v)} VM")


@check("CE-022", "compute", "Gestion des correctifs (VM Manager : agent, déploiements planifiés)", "medium",
       ["Gestion des vulnérabilités"],
       rationale="Sans VM Manager (ou outil équivalent), ni inventaire ni application planifiée des correctifs ne sont "
                 "vérifiables sur les VM.",
       remediation="gcloud services enable osconfig.googleapis.com ; métadonnée enable-osconfig=TRUE ; "
                   "gcloud compute os-config patch-deployments create ...")
def ce_patching(c):
    v = _vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    if c.st("osconfig.patch_deployments") == "api_off":
        return FAIL("VM Manager (osconfig.googleapis.com) non activé", notes=[
            "Un autre outil de gestion des correctifs peut être utilisé (à confirmer en entretien)."])
    pd = c.get("osconfig.patch_deployments") or []
    inv_ok = c.st("osconfig.inventories") == "ok"
    inv = c.opt("osconfig.inventories") or []
    with_agent = {r.get("name", "").split("/instances/")[1].split("/")[0] for r in inv if "/instances/" in r.get("name", "")}
    byid = {str(i.get("id")): i for i in v}
    no_agent = [i["name"] for k, i in byid.items() if k not in with_agent] if inv_ok else []
    ev = [{"déploiement": last(p.get("name")), "planification": (p.get("recurringSchedule") or {}).get("frequency", "ponctuel"),
           "dernière exécution": (p.get("lastExecuteTime") or "")[:10]} for p in pd]
    issues = []
    if not pd:
        issues.append("aucun déploiement de correctifs planifié")
    if no_agent:
        issues.append(f"{len(no_agent)}/{len(v)} VM sans inventaire OS Config")
    notes = [f"VM sans agent : {', '.join(no_agent[:30])}"] if no_agent else []
    if not inv_ok:
        notes.append("Inventaires OS Config illisibles : présence de l'agent non évaluée.")
    if issues:
        return FAIL(" ; ".join(issues), ev, notes)
    if not inv_ok:
        raise c.missing_from(["osconfig.inventories"])
    return PASS(f"{len(pd)} déploiement(s) planifié(s), agent présent sur les {len(v)} VM", ev)


@check("CE-023", "compute", "Pas de disques non attachés", "low", ["Composants inutilisés"],
       rationale="Un disque détaché conserve des données (souvent d'anciennes VM) sans propriétaire ni surveillance.",
       remediation="Instantané si nécessaire puis gcloud compute disks delete <DISQUE> --zone=<Z>")
def ce_unattached(c):
    d = c.get("compute.disks")
    if not d:
        return NA("Aucun disque")
    ev = [{"disque": x["name"], "zone": last(x.get("zone") or x.get("region")), "taille (Go)": x.get("sizeGb"),
           "dernier détachement": (x.get("lastDetachTimestamp") or "")[:10], "créé": (x.get("creationTimestamp") or "")[:10]}
          for x in d if not x.get("users")]
    if ev:
        return FAIL(f"{len(ev)}/{len(d)} disque(s) non attaché(s)", ev)
    return PASS(f"Les {len(d)} disque(s) sont attachés")


@check("CE-024", "compute", "Pas de VM arrêtées ou suspendues depuis plus de 90 jours", "low",
       ["Composants inutilisés", "Prowler compute_instance_suspended_without_persistent_disks"],
       rationale="Une VM arrêtée de longue date n'est plus corrigée : au redémarrage elle expose des vulnérabilités "
                 "anciennes, et ses disques et SA restent exploitables.",
       remediation="Supprimer la VM (après instantané éventuel) ou la remettre en conformité avant redémarrage.")
def ce_stopped(c):
    v = _vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = []
    for i in v:
        if i.get("status") in ("TERMINATED", "SUSPENDED", "STOPPED"):
            ts = i.get("lastStopTimestamp") or i.get("lastSuspendedTimestamp")
            age = _days(c, ts) if ts else None
            if age is None or age > 90:
                ev.append(_row(i, état=i.get("status"), **{"arrêtée depuis (j)": age if age is not None else "inconnu"}))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM arrêtée(s) depuis plus de 90 jours", ev)
    return PASS("Aucune VM arrêtée depuis plus de 90 jours")


@check("CE-025", "compute", "Pas d'instantanés obsolètes (> 90 jours)", "low", ["Prowler compute_snapshot_not_outdated"],
       rationale="Les instantanés anciens conservent des données (et secrets) historiques hors cycle de vie.",
       remediation="Définir des snapshot schedules avec rétention ; supprimer les instantanés manuels obsolètes.")
def ce_snapshots(c):
    s = c.get("compute.snapshots")
    if not s:
        return NA("Aucun instantané")
    ev = [{"instantané": x["name"], "disque source": last(x.get("sourceDisk")), "créé": (x.get("creationTimestamp") or "")[:10],
           "âge (j)": _days(c, x.get("creationTimestamp")), "auto": "oui" if x.get("autoCreated") else "non"}
          for x in s if _days(c, x.get("creationTimestamp")) > 90]
    if ev:
        return FAIL(f"{len(ev)}/{len(s)} instantané(s) de plus de 90 jours", ev)
    return PASS(f"Les {len(s)} instantané(s) ont moins de 90 jours")


# ===================================================================== STOCKAGE
def _bk(c):
    return c.get("storage.buckets") or []


@check("GCS-005", "storage", "Journaux d'utilisation des buckets", "low", ["Prowler cloudstorage_bucket_logging_enabled"],
       rationale="Les journaux d'utilisation (usage logs) tracent les accès, y compris anonymes sur les buckets publics.",
       remediation="gcloud storage buckets update gs://<B> --log-bucket=gs://<LOGS> (ou journaux Data Access, LOG-001)")
def gcs_usage_logs(c):
    bk = _bk(c)
    if not bk:
        return NA("Aucun bucket")
    ev = [{"bucket": b["name"]} for b in bk if not (b.get("logging") or {}).get("logBucket")]
    if ev:
        return FAIL(f"{len(ev)}/{len(bk)} bucket(s) sans journaux d'utilisation", ev,
                    ["Compensé si les journaux Data Access Cloud Storage sont actifs (LOG-001)."])
    return PASS(f"Journaux d'utilisation sur les {len(bk)} bucket(s)")


@check("GCS-006", "storage", "Gestion du cycle de vie des objets", "info", ["Prowler cloudstorage_bucket_lifecycle_management_enabled"],
       rationale="Les règles de cycle de vie limitent la conservation de données inutiles (minimisation, coûts).",
       remediation="gcloud storage buckets update gs://<B> --lifecycle-file=lifecycle.json")
def gcs_lifecycle(c):
    bk = _bk(c)
    if not bk:
        return NA("Aucun bucket")
    without = [b["name"] for b in bk if not (b.get("lifecycle") or {}).get("rule")]
    return INFO(f"{len(bk) - len(without)}/{len(bk)} bucket(s) avec règles de cycle de vie",
                [{"bucket sans règle": n} for n in without])


@check("GCS-007", "storage", "Chiffrement CMEK des buckets", "info", ["CIS / bonne pratique KMS"],
       rationale="Une clé CMEK par défaut donne au client la maîtrise (révocation, journalisation d'usage).",
       remediation="gcloud storage buckets update gs://<B> --default-encryption-key=<KEY>")
def gcs_cmek(c):
    bk = _bk(c)
    if not bk:
        return NA("Aucun bucket")
    without = [b["name"] for b in bk if not (b.get("encryption") or {}).get("defaultKmsKeyName")]
    return INFO(f"{len(bk) - len(without)}/{len(bk)} bucket(s) en CMEK", [{"bucket sans CMEK": n} for n in without])


@check("GCS-008", "storage", "Soft delete avec rétention suffisante (≥ 7 jours)", "low",
       ["Prowler cloudstorage_bucket_soft_delete_enabled", "Prowler cloudstorage_bucket_sufficient_retention_period"],
       rationale="Le soft delete permet de restaurer des objets supprimés (erreur, ransomware) pendant la durée de rétention.",
       remediation="gcloud storage buckets update gs://<B> --soft-delete-duration=7d")
def gcs_softdelete(c):
    bk = _bk(c)
    if not bk:
        return NA("Aucun bucket")
    ev = []
    for b in bk:
        sd = (b.get("softDeletePolicy") or {})
        secs = int(sd.get("retentionDurationSeconds", 604800 if not sd else 0) or 0)
        if secs < 7 * 86400:
            ev.append({"bucket": b["name"], "soft delete": f"{secs // 86400} j" if secs else "désactivé"})
    if ev:
        return FAIL(f"{len(ev)}/{len(bk)} bucket(s) avec soft delete < 7 j", ev)
    return PASS(f"Soft delete ≥ 7 j sur les {len(bk)} bucket(s) (défaut GCP : 7 j)")


# ===================================================================== CLOUD SQL
def _sql(c):
    return c.get("sql.instances") or []


def _sqlrow(i, **kw):
    return {"instance": i["name"], "moteur": i.get("databaseVersion", ""), **kw}


CMEK_NOTE = ("Google chiffre ces données par défaut (AES-256, clés gérées par Google) : CMEK est un choix de "
             "maîtrise des clés, à exiger seulement si une contrainte d'organisation l'impose "
             "(gcp.restrictNonCmekServices, non collectée à ce jour).")


@check("SQL-009", "sql", "Chiffrement CMEK des instances Cloud SQL", "info", ["Prowler cloudsql_instance_cmek_encryption_enabled"],
       rationale="CMEK donne au client la maîtrise du chiffrement des données et sauvegardes de la base.",
       remediation="Recréer / cloner l'instance avec --disk-encryption-key=<KEY> (non modifiable à chaud).")
def sql_cmek(c):
    ins = _sql(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    ev = [_sqlrow(i) for i in ins if not (i.get("diskEncryptionConfiguration") or {}).get("kmsKeyName")]
    return INFO(f"{len(ins) - len(ev)}/{len(ins)} instance(s) en CMEK", ev, [CMEK_NOTE])


@check("SQL-010", "sql", "Protection contre la suppression des instances Cloud SQL", "low",
       ["Prowler cloudsql_instance_deletion_protection_enabled"],
       rationale="Sans deletionProtectionEnabled, une instance (et ses sauvegardes automatiques) peut être supprimée en "
                 "une commande.",
       remediation="gcloud sql instances patch <I> --deletion-protection")
def sql_delprot(c):
    ins = _sql(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    ev = [_sqlrow(i) for i in ins if not (i.get("settings") or {}).get("deletionProtectionEnabled")]
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) sans protection", ev)
    return PASS(f"Protection active sur les {len(ins)} instance(s)")


@check("SQL-011", "sql", "Haute disponibilité des instances Cloud SQL", "low", ["Prowler cloudsql_instance_high_availability_enabled"],
       rationale="Une instance zonale est indisponible en cas de panne de zone.",
       remediation="gcloud sql instances patch <I> --availability-type=REGIONAL")
def sql_ha(c):
    ins = [i for i in _sql(c) if i.get("instanceType") != "READ_REPLICA_INSTANCE"]
    if not ins:
        return NA("Aucune instance primaire Cloud SQL")
    ev = [_sqlrow(i) for i in ins if (i.get("settings") or {}).get("availabilityType", "ZONAL") != "REGIONAL"]
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) zonale(s)", ev, ["À arbitrer selon la criticité (coût)."])
    return PASS(f"Les {len(ins)} instance(s) sont régionales")


@check("SQL-012", "sql", "Instances Cloud SQL avec IP privée", "low", ["Prowler cloudsql_instance_private_ip_assignment"],
       rationale="Une IP privée (Private Service Access) permet de supprimer l'IP publique et de rester dans le VPC.",
       remediation="gcloud sql instances patch <I> --network=projects/<P>/global/networks/<VPC>")
def sql_private(c):
    ins = _sql(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    ev = [_sqlrow(i) for i in ins if not ((i.get("settings") or {}).get("ipConfiguration") or {}).get("privateNetwork")]
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) sans IP privée", ev)
    return PASS(f"IP privée sur les {len(ins)} instance(s)")


@check("SQL-013", "sql", "Authentification des bases : politique de mot de passe ou IAM", "low", ["Bonne pratique Cloud SQL"],
       rationale="Sans politique de mot de passe ni authentification IAM, les comptes de base peuvent avoir des mots de "
                 "passe faibles et non renouvelés.",
       remediation="gcloud sql instances patch <I> --enable-password-policy --password-policy-min-length=14 ... ou "
                   "--database-flags=cloudsql.iam_authentication=on")
def sql_auth(c):
    ins = [i for i in _sql(c) if not i.get("databaseVersion", "").startswith("SQLSERVER")]
    if not ins:
        return NA("Aucune instance MySQL / PostgreSQL")
    ev = []
    for i in ins:
        st = i.get("settings") or {}
        pol = (st.get("passwordValidationPolicy") or {}).get("enablePasswordPolicy")
        iam = any(f.get("name") in ("cloudsql.iam_authentication", "cloudsql_iam_authentication") and str(f.get("value")).lower() == "on"
                  for f in st.get("databaseFlags", []) or [])
        if not pol and not iam:
            ev.append(_sqlrow(i, **{"politique mdp": "non", "auth IAM": "non"}))
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) sans politique de mot de passe ni IAM", ev)
    return PASS(f"Politique de mot de passe ou IAM sur les {len(ins)} instance(s)")


# ===================================================================== BIGQUERY
@check("BQ-003", "bigquery", "Tables BigQuery chiffrées par CMEK", "info", ["CIS 7.2", "Prowler bigquery_table_cmk_encryption"],
       rationale="CMEK au niveau table donne au client la maîtrise du chiffrement des données analytiques.",
       remediation="bq cp -f --destination_kms_key=<KEY> <dataset.table> <dataset.table>")
def bq_tables(c):
    if not c.get("bigquery.datasets"):
        return NA("Aucun dataset")
    scope = c.get("bigquery.tables_scope") or {}
    tabs = [(k, r.get("data") or {}) for k, r in c.sub("bigquery.table") if r.get("status") == "ok"]
    if not tabs:
        if not scope.get("tables"):
            return NA("Aucune table")
        raise Missing("bigquery.table:*", "denied", "tables illisibles")
    # vues et tables externes : elles ne stockent pas de données, CMEK est sans objet
    stored = [(k, t) for k, t in tabs if t.get("type") not in ("VIEW", "EXTERNAL")]
    ev = [{"table": k} for k, t in stored if not (t.get("encryptionConfiguration") or {}).get("kmsKeyName")]
    notes = [f"{scope.get('read')} table(s) lue(s) sur {scope.get('tables')}"] if scope.get("tables", 0) > len(tabs) else []
    if not stored:
        return NA("Aucune table qui stocke des données (vues et tables externes exclues)", notes=notes)
    return INFO(f"{len(stored) - len(ev)}/{len(stored)} table(s) en CMEK", ev[:500], notes + [CMEK_NOTE])


# ===================================================================== LOGGING
@check("LOG-008", "logging", "Rétention suffisante des journaux (≥ 90 jours sans export)", "low", ["ANSSI / bonne pratique"],
       rationale="Le bucket _Default conserve 30 jours par défaut ; sans export complet, une compromission découverte "
                 "tardivement n'est plus investigable.",
       remediation="gcloud logging buckets update _Default --location=global --retention-days=365 ; ou sink complet (LOG-002)")
def log_retention(c):
    lbs = c.get("logging.buckets") or []
    d = next((b for b in lbs if b.get("name", "").endswith("/_Default")), None)
    if d is None:
        return NA("Bucket _Default non trouvé")
    days = d.get("retentionDays", 30)
    sinks = c.opt("logging.sinks") or []
    full = [s for s in sinks if s.get("name") not in ("_Required", "_Default") and not s.get("filter") and not s.get("disabled")]
    if days >= 90:
        return PASS(f"_Default : {days} j")
    if full:
        return PASS(f"_Default : {days} j, compensé par un export complet ({full[0]['name']})")
    need_readable(c, ["logging.sinks"])  # sinks illisibles : export complet inconnu, pas de verdict
    return FAIL(f"_Default : {days} j et aucun export complet au niveau projet",
                notes=["Un sink agrégé au niveau organisation peut compenser (voir LOG-002)."])


@check("LOG-009", "logging", "Politiques d'alerte rattachées à des canaux de notification", "low", ["Détection"],
       rationale="Une politique d'alerte sans canal de notification ne prévient personne.",
       remediation="gcloud alpha monitoring policies update <POLICY> --add-notification-channels=<CHANNEL>")
def log_channels(c):
    al = c.get("monitoring.alert_policies") or []
    if not al:
        return NA("Aucune politique d'alerte")
    ev = [{"politique": a.get("displayName") or last(a.get("name")), "active": "oui" if a.get("enabled", True) else "non"}
          for a in al if not a.get("notificationChannels")]
    if ev:
        return FAIL(f"{len(ev)}/{len(al)} politique(s) sans canal", ev)
    return PASS(f"Les {len(al)} politique(s) ont un canal")


# ===================================================================== GKE
def _cl(c):
    return c.get("gke.clusters") or []


@check("GKE-015", "gke", "Audit de posture des workloads GKE", "low", ["GKE security posture"],
       rationale="L'audit de configuration des workloads (posture GKE, niveau standard) signale les workloads mal "
                 "configurés (privilèges, capacités, montages de l'hôte). L'analyse des vulnérabilités des workloads "
                 "par GKE a été retirée par Google (2025-2026) : les vulnérabilités des images relèvent d'Artifact "
                 "Analysis (AR-004) ou de Security Command Center.",
       remediation="gcloud container clusters update <C> --security-posture=standard")
def gke_posture(c):
    cls = _cl(c)
    if not cls:
        return NA("Aucun cluster GKE")
    ev, absent = [], 0
    for cl in cls:
        mode = (cl.get("securityPostureConfig") or {}).get("mode")
        if mode == "DISABLED":
            ev.append({"cluster": cl["name"], "posture": mode})
        elif mode in (None, "", "MODE_UNSPECIFIED"):
            absent += 1
    # vulnerabilityMode n'est plus jugé : VULNERABILITY_BASIC n'est plus pris en charge (API GKE), et l'analyse
    # des workloads a été retirée (palier standard le 2025-07-31, Advanced Vulnerability Insights le 2026-06-16).
    notes = [f"{absent} cluster(s) sans mode de posture renseigné : défaut GKE (audit de configuration actif par "
             "défaut depuis la version 1.27)."] if absent else []
    if ev:
        return FAIL(f"{len(ev)}/{len(cls)} cluster(s) sans audit de posture", ev, notes)
    return PASS(f"Audit de posture actif ou par défaut sur les {len(cls)} cluster(s)", notes=notes)


@check("GKE-016", "gke", "Google Groups for RBAC", "low", ["CIS GKE 5.8.2"],
       rationale="Sans Google Groups for RBAC, les autorisations Kubernetes sont attribuées compte par compte.",
       remediation="gcloud container clusters update <C> --security-group=gke-security-groups@<domaine>")
def gke_groups(c):
    cls = _cl(c)
    if not cls:
        return NA("Aucun cluster GKE")
    ev = [{"cluster": cl["name"]} for cl in cls if not (cl.get("authenticatorGroupsConfig") or {}).get("enabled")]
    if ev:
        return FAIL(f"{len(ev)}/{len(cls)} cluster(s) sans Google Groups for RBAC", ev)
    return PASS(f"Google Groups for RBAC sur les {len(cls)} cluster(s)")


@check("GKE-017", "gke", "Versions des clusters GKE", "info", ["Cycle de vie GKE"],
       rationale="Versions du plan de contrôle et des nœuds, à comparer au calendrier de support GKE.",
       remediation="Suivre un canal de publication (GKE-009).")
def gke_versions(c):
    cls = _cl(c)
    if not cls:
        return NA("Aucun cluster GKE")
    return INFO(", ".join(sorted({cl.get("currentMasterVersion", "?") for cl in cls})),
                [{"cluster": cl["name"], "plan de contrôle": cl.get("currentMasterVersion"),
                  "nœuds": ", ".join(sorted({p.get("version", "?") for p in cl.get("nodePools", []) or []})),
                  "canal": (cl.get("releaseChannel") or {}).get("channel", "aucun")} for cl in cls])


# ===================================================================== SERVERLESS


@check("SRV-008", "serverless", "Cloud Functions 1re génération", "info", ["Cycle de vie Cloud Functions"],
       rationale="Les fonctions gen1 n'ont pas les contrôles de Cloud Run (révisions, ingress fin, binary auth).",
       remediation="Migrer vers Cloud Run functions (gen2).")
def srv_gen1(c):
    fns = c.get("functions.list") or []
    if not fns:
        return NA("Aucune fonction")
    g1 = [last(f["name"]) for f in fns if f.get("environment") == "GEN_1"]
    return INFO(f"{len(g1)}/{len(fns)} fonction(s) gen1", [{"fonction gen1": n} for n in g1])


@check("SRV-009", "serverless", "Runtimes App Engine supportés", "medium", ["Prowler appengine_version_php_runtime_supported"],
       rationale="Un runtime App Engine déprécié ne reçoit plus de correctifs du langage.",
       remediation="Migrer app.yaml vers un runtime supporté et redéployer.")
def srv_ae_runtime(c):
    from .extra import _ae
    if _ae(c) is None:
        return NA("Aucune application App Engine")
    vs = [(k, v) for k, r in c.sub("appengine.versions") if r.get("status") == "ok" for v in r.get("data") or []
          if v.get("servingStatus") == "SERVING"]
    unread = [f"appengine.versions:{k}" for k, r in c.sub("appengine.versions") if r.get("status") != "ok"]
    now, ev, known = lifecycle.today(c), [], []
    for k, v in vs:
        d = lifecycle.APPENGINE_RUNTIMES.get(v.get("runtime", ""))
        if d is None:
            continue
        known.append((v.get("runtime", ""), d))
        if d <= now:
            ev.append({"service": k, "version": v.get("id"), "runtime": v.get("runtime"), "fin de support": d})
    notes = ["Calendrier des runtimes App Engine standard relevé le 2026-12-04."] + lifecycle.soon_note(c, known)
    if unread:
        notes.append(f"Versions illisibles pour {len(unread)} service(s).")
    if ev:
        return FAIL(f"{len(ev)}/{len(vs)} version(s) sur un runtime déprécié", ev, notes)
    if unread:
        raise c.missing_from(unread)
    if not vs:
        return NA("Aucune version en service")
    return PASS("Runtimes : " + ", ".join(sorted({v.get('runtime', '?') for _, v in vs})), notes=notes)


@check("SRV-010", "serverless", "Fonctions rattachées à un VPC (sortie contrôlée)", "low", ["Prowler cloudfunction_function_inside_vpc"],
       rationale="Sans connecteur VPC / Direct VPC egress, la fonction sort directement sur Internet et ne peut pas "
                 "joindre les ressources privées sans exposition.",
       remediation="gcloud functions deploy <F> --vpc-connector=<CONN> --egress-settings=all")
def srv_vpc(c):
    fns = c.get("functions.list") or []
    if not fns:
        return NA("Aucune fonction")
    ev = [{"fonction": last(f["name"])} for f in fns if not (f.get("serviceConfig") or {}).get("vpcConnector")]
    if ev:
        return FAIL(f"{len(ev)}/{len(fns)} fonction(s) hors VPC", ev)
    return PASS(f"Les {len(fns)} fonction(s) sont rattachées à un VPC")


# ===================================================================== ARTIFACT / VULNÉRABILITÉS IMAGES
# paquets du noyau Linux : sans objet dans une image de conteneur (le noyau est celui de l'hôte)
KERNEL_PKG = re.compile(r"(linux|kernel)(-(libc-dev|headers|api-headers|image|modules|devel|tools|firmware|source)"
                        r"([-.].*)?)?")
VEX_DISCARD = ("NOT_AFFECTED", "FIXED")  # déclaration VEX : version non affectée ou corrigée
TS_MIN = dt.datetime.min.replace(tzinfo=dt.timezone.utc)


def image_ref(ref: str) -> tuple[str, str, str]:
    """Référence d'image (URI de ressource Artifact Analysis, image d'un conteneur) -> (chemin sans schéma ni
    étiquette, empreinte, étiquette)."""
    for p in ("https://", "http://"):
        ref = ref.removeprefix(p)
    path, _, digest = ref.partition("@")
    head, sep, tail = path.rpartition("/")
    name, _, tag = tail.partition(":")
    return head + sep + name, digest, tag


def _ver(x) -> str:
    """Version d'un paquet (Grafeas) ; "" si absente ou « aucun correctif » (kind MAXIMUM)."""
    x = _dict(x)
    if _s(x.get("kind")) == "MAXIMUM":
        return ""
    full, name, rev = _s(x.get("fullName")), _s(x.get("name")), _s(x.get("revision"))
    return full or (f"{name}-{rev}" if name and rev else name)


def image_cve(o):
    """CVE critique ou élevée d'une occurrence Artifact Analysis -> (entrée, exclusion), (None, "") sinon ;
    exclusion : "vex" (déclarée non applicable), "noyau" (paquets du noyau seulement) ou ""."""
    v = _dict(o.get("vulnerability"))
    sev = (_s(v.get("effectiveSeverity")) or _s(v.get("severity"))).upper()
    if sev not in SEV_FR:
        return None, ""
    cid = _s(v.get("shortDescription")) or last(_s(o.get("noteName")))
    pis = [_dict(p) for p in _list(v.get("packageIssue"))]
    fix = v.get("fixAvailable") is True or any(
        p.get("fixAvailable") is True or _s(_dict(p.get("fixedVersion")).get("kind")) == "NORMAL" for p in pis)
    kev_ = cid in kev.CVES or isinstance(_dict(v.get("risk")).get("cisaKev"), dict)
    cv = _dict(v.get("cvssv3"))
    score = _score(cv.get("baseScore"))
    pkgs = []
    for p in pis:
        name = _s(p.get("affectedPackage"))
        if name:
            pkgs.append(" ".join(x for x in (name, _ver(p.get("affectedVersion"))) if x) + " → "
                        + (_ver(p.get("fixedVersion")) or "aucun correctif"))
    x = cve_entry(cid, sev, _score(v.get("cvssScore")) if score is None else score, cv.get("attackVector"), kev_, fix,
                  pkgs)
    if _s(_dict(v.get("vexAssessment")).get("state")) in VEX_DISCARD:
        return x, "vex"
    if pis and all(_s(p.get("packageType")).upper() in ("", "OS") and KERNEL_PKG.fullmatch(_s(p.get("affectedPackage")))
                   for p in pis):
        return x, "noyau"
    return x, ""


def version_cves(occs) -> tuple[list, list, set, set]:
    """CVE d'une version d'image -> (retenues, sans correctif, CVE du noyau, CVE déclarées non applicables), CVE
    distinctes (une CVE écartée pour une occurrence mais retenue pour une autre n'est comptée qu'une fois)."""
    cves, kern, vex = [], set(), set()
    for o in occs:
        x, why = image_cve(o)
        if x is None:
            continue
        if why == "vex":
            vex.add(x["id"])
        elif why == "noyau":
            kern.add(x["id"])
        else:
            cves.append(x)
    cves = merge_cves(cves)
    ids = {x["id"] for x in cves}
    kept = [x for x in cves if x["fix"] or x["kev"]]
    return kept, [x for x in cves if not (x["fix"] or x["kev"])], kern - ids, vex - ids - kern


@check("AR-004", "cicd", "Vulnérabilités des images de conteneurs (Artifact Analysis)", "high", ["Gestion des vulnérabilités"],
       rationale="CVE détectées par Artifact Analysis, jugées sur les images qui tournent (services Cloud Run et "
                 "fonctions du projet), à défaut sur la dernière version de chaque image. Sont retenues les CVE "
                 "critiques ou élevées corrigeables ou exploitées activement (catalogue KEV de la CISA), hors CVE du "
                 "noyau Linux (sans objet dans un conteneur) et CVE déclarées non applicables (VEX).",
       remediation="Reconstruire les images sur des bases à jour et corriger les dépendances, en commençant par les "
                   "images déployées ; supprimer les anciennes versions du registre ; bloquer le déploiement d'images "
                   "critiques (Binary Authorization).")
def ar_vulns(c):
    if c.st("containeranalysis.vulns") == "api_off":
        return INFO("Analyse de conteneurs non activée : vulnérabilités des images non évaluées (voir AR-002)")
    occ = c.get("containeranalysis.vulns") or []
    if not occ:
        en = c.enabled_services()
        if en is not None and "containerscanning.googleapis.com" not in en:
            return INFO("Analyse automatique des images (containerscanning) non activée : l'absence de vulnérabilité "
                        "remontée n'est pas significative (voir AR-002)")
        return PASS("Aucune vulnérabilité remontée par Artifact Analysis",
                    notes=[] if en is not None else ["Activation de l'analyse automatique (containerscanning) non vérifiée."])
    # versions des images du registre : date de publication, étiquettes (liste partielle : dates non utilisées)
    listed, partial = {}, set()
    for _, res in c.sub("artifactregistry.images"):
        if res.get("status") != "ok":
            continue
        for im in _list(res.get("data")):
            im = _dict(im)
            path, digest, _ = image_ref(_s(im.get("uri")))
            if digest:
                listed.setdefault(path, {})[digest] = (
                    parse_ts(_s(im.get("uploadTime")) or _s(im.get("updateTime"))),
                    [t for t in _list(im.get("tags")) if isinstance(t, str)])
                if res.get("truncated"):
                    partial.add(path)
    # versions qui tournent : images des services Cloud Run (et des fonctions, qui en sont) du projet
    deployed = {}
    for s in _list(c.opt("run.services")):
        s = _dict(s)
        kind = "Cloud Functions" if _dict(s.get("labels")).get("goog-managed-by") == "cloudfunctions" else "Cloud Run"
        for ct in _list(_dict(s.get("template")).get("containers")):
            path, digest, tag = image_ref(_s(_dict(ct).get("image")))
            if not digest:
                tag = tag or "latest"
                digest = next((d for d, (_, tags) in listed.get(path, {}).items() if tag in tags), "")
            if digest:
                svc = f"{kind} : {last(_s(s.get('name')))}"
                if svc not in deployed.setdefault((path, digest), []):
                    deployed[(path, digest)].append(svc)
    remote = []  # dépôts distants (cache d'un registre externe)
    for rp in _list(c.opt("artifactregistry.repos")):
        rp = _dict(rp)
        parts = _s(rp.get("name")).split("/")
        if _s(rp.get("mode")) == "REMOTE_REPOSITORY" and len(parts) == 6:
            remote.append(f"{parts[3]}-docker.pkg.dev/{parts[1]}/{parts[5]}/")
    images = {}  # chemin -> {empreinte: [occurrences]}
    for o in occ:
        path, digest, _ = image_ref(_s(o.get("resourceUri")) or "?")
        images.setdefault(path, {}).setdefault(digest, []).append(o)
    found = []
    judged_n = old = unfixed = kern = vex = skipped = 0
    estimated = False
    for path, digs in images.items():
        dep = sorted(d for p, d in deployed if p == path)
        if dep:
            judged = dep
        elif any(path.startswith(r) for r in remote):
            skipped += 1
            continue
        elif path in listed and path not in partial:  # dernière version publiée
            vers = listed[path]
            top = max(t or TS_MIN for t, _ in vers.values())
            judged = [d for d, (t, _) in vers.items() if (t or TS_MIN) == top]
        else:  # dernière version analysée (première analyse la plus récente)
            estimated = True
            first = {d: min((t for t in (parse_ts(_s(o.get("createTime"))) for o in os_) if t), default=TS_MIN)
                     for d, os_ in digs.items()}
            top = max(first.values())
            judged = [d for d in digs if first[d] == top]
        for d in judged:
            judged_n += 1
            kept, nofix, k, x = version_cves(digs.get(d, []))
            unfixed, kern, vex = unfixed + len(nofix), kern + len(k), vex + len(x)
            if kept:
                tags = listed.get(path, {}).get(d, (None, []))[1]
                found.append((path, ", ".join(tags) if tags else d[:19],
                              ", ".join(deployed[(path, d)]) if (path, d) in deployed else "dernière version", kept))
        old += sum(1 for d, os_ in digs.items() if d not in judged and version_cves(os_)[0])
    rows = [({"image": p, "version": v, "déploiement": w, **cve_counts(kept)}, p, v, w, kept) for p, v, w, kept in found]
    rows.sort(key=lambda x: (-x[0]["exploitées (KEV)"], -x[0]["critiques"], -x[0]["élevées"]))
    ev = [x[0] for x in rows]
    details = [{"image": p, "version": v, "déploiement": w, **cve_detail(x)} for _, p, v, w, kept in rows for x in kept]
    notes = ["Occurrences plafonnées à 10 000."] if len(occ) >= 10000 else []
    if estimated:
        notes.append("Liste des images du registre non disponible (collecte antérieure à la version 2.8.0 ou droits "
                     "insuffisants) : version la plus récente déduite des dates d'analyse, une version plus récente "
                     "sans vulnérabilité n'est pas visible.")
    if c.st("run.services") not in ("ok", "api_off"):
        notes.append("Services Cloud Run illisibles : images déployées non identifiées (dernière version jugée).")
    notes.append(KEV_NOTE)
    tail = cve_tail(([f"{old} version(s) antérieure(s) non déployée(s), hors constat"] if old else []) +
                    ([UNFIXED.format(unfixed)] if unfixed else []) +
                    ([f"{kern} CVE du noyau Linux, sans objet dans un conteneur"] if kern else []) +
                    ([f"{vex} CVE déclarée(s) non applicable(s) (VEX)"] if vex else []) +
                    ([f"{skipped} image(s) de dépôts distants (cache), hors constat"] if skipped else []))
    if ev:
        return FAIL(f"{len(ev)}/{judged_n} image(s) avec CVE critiques ou élevées corrigeables : "
                    f"{sum(e['critiques'] for e in ev)} critique(s), {sum(e['élevées'] for e in ev)} élevée(s), dont "
                    f"{sum(e['exploitées (KEV)'] for e in ev)} exploitée(s) activement" + tail, ev, notes, details)
    if not judged_n:
        return INFO("Aucune image jugée" + tail, notes=notes)
    return PASS(f"Aucune CVE critique ou élevée corrigeable sur {judged_n} image(s) déployée(s) ou récente(s)" + tail,
                notes=notes)


# ===================================================================== WORKBENCH
@check("NB-003", "analytics", "Durcissement des instances Workbench (mises à jour, téléchargement, terminal)", "low",
       ["Prowler vertexai_workbench_instance_auto_upgrade_enabled", "Prowler vertexai_workbench_instance_file_download_disabled",
        "Prowler vertexai_workbench_instance_terminal_access_disabled"],
       rationale="Mises à jour automatiques absentes, téléchargement de fichiers et terminal ouverts facilitent "
                 "l'exfiltration et l'exécution de code sur le notebook.",
       remediation="Métadonnées notebook-upgrade-schedule=<cron>, notebook-disable-downloads=true, "
                   "notebook-disable-terminal=true")
def nb_hardening(c):
    nb = c.get("notebooks.instances") or []
    if not nb:
        return NA("Aucune instance Workbench")
    ev = []
    for x in nb:
        md = (x.get("gceSetup") or {}).get("metadata") or {}
        issues = []
        if not md.get("notebook-upgrade-schedule"):
            issues.append("pas de mise à jour auto")
        if str(md.get("notebook-disable-downloads", "false")).lower() != "true":
            issues.append("téléchargement autorisé")
        if str(md.get("notebook-disable-terminal", "false")).lower() != "true":
            issues.append("terminal autorisé")
        if issues:
            ev.append({"instance": last(x["name"]), "problèmes": ", ".join(issues)})
    if ev:
        return FAIL(f"{len(ev)}/{len(nb)} instance(s) à durcir", ev)
    return PASS(f"Les {len(nb)} instance(s) sont durcies")


# ===================================================================== CLÉS D'API
@check("KEY-004", "apikeys", "Usage de clés d'API limité (préférer les comptes de service / OAuth)", "low",
       ["CIS 1.12", "Prowler apikeys_key_exists"],
       rationale="Les clés d'API sont des secrets statiques non liés à une identité ; elles fuient facilement (code "
                 "front, APK) et ne sont pas révocables par utilisateur.",
       remediation="Supprimer les clés inutiles ; remplacer par des SA / OAuth quand l'API le permet.")
def key_exists(c):
    ks = [k for k in c.get("apikeys.keys") or [] if not k.get("deleteTime")]
    if not ks:
        return PASS("Aucune clé d'API")
    return FAIL(f"{len(ks)} clé(s) d'API", [{"clé": k.get("displayName") or last(k.get("name")),
                                              "créée": (k.get("createTime") or "")[:10]} for k in ks])


@check("KEY-005", "apikeys", "Clés d'API n'autorisant pas l'API Gemini", "medium", ["Prowler apikeys_api_restricted_with_gemini_api"],
       rationale="Une clé publique (Maps, Firebase...) qui autorise aussi generativelanguage permet à quiconque la "
                 "récupère d'utiliser Gemini aux frais du client et d'accéder aux fichiers / caches Gemini du projet.",
       remediation="Restreindre apiTargets aux seules API nécessaires (sans generativelanguage.googleapis.com).")
def key_gemini(c):
    ks = [k for k in c.get("apikeys.keys") or [] if not k.get("deleteTime")]
    if not ks:
        return NA("Aucune clé d'API")
    en = c.enabled_services()
    gem = en is not None and "generativelanguage.googleapis.com" in en
    ev, open_keys = [], 0
    for k in ks:
        tg = [t.get("service") for t in (k.get("restrictions") or {}).get("apiTargets", []) or []]
        open_keys += 0 if tg else 1
        if "generativelanguage.googleapis.com" in tg or (not tg and gem):
            ev.append({"clé": k.get("displayName") or last(k.get("name")),
                       "motif": "Gemini explicitement autorisée" if tg else "aucune restriction d'API alors que Gemini est activée"})
    if ev:
        return FAIL(f"{len(ev)}/{len(ks)} clé(s) utilisables pour Gemini", ev,
                    [f"{open_keys} clé(s) sans restriction d'API : état de l'API Gemini inconnu (liste des API "
                     "illisible)."] if en is None and open_keys else [])
    if en is None and open_keys:
        c.get("serviceusage.enabled")  # clés sans restriction et API Gemini d'état inconnu : pas de verdict
    return PASS(f"Aucune des {len(ks)} clé(s) n'autorise Gemini" + ("" if gem or en is None else " (API Gemini non activée)"))
