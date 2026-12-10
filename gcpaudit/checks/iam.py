"""Gouvernance, IAM, chemins d'élévation de privilèges."""
from __future__ import annotations

import collections

from .. import profiles, sareach
from ..model import (FAIL, HIGH_ROLES, INFO, NA, PASS, PRIMITIVE, PUBLIC_MEMBERS, Missing, check, condition_expired,
                     is_admin_role, last, parse_ts, public_bindings, role_tier)
from .. import privesc
from ..privesc import IMPERSONATION_PERMS, IMPERSONATION_ROLES, reach, techniques


def inherited_note(c):
    miss = c.unread_scopes()
    return [f"Politiques IAM héritées non lisibles ({', '.join(miss)}) : seul le niveau lu est évalué."] if miss else []


# ===================================================================== GOUVERNANCE
@check("GOV-001", "gov", "Contacts essentiels configurés pour les notifications de sécurité", "low", ["CIS 1.16"],
       rationale="Sans contact essentiel, les notifications Google (incident, suspension, juridique, sécurité) "
                 "partent vers des propriétaires individuels qui peuvent avoir quitté l'organisation.",
       remediation="gcloud essential-contacts create --email=secops@<domaine> "
                   "--notification-categories=SECURITY,TECHNICAL,LEGAL,SUSPENSION --project=<PROJET> "
                   "(ou au niveau organisation, hérité par tous les projets)")
def gov_contacts(c):
    data = c.opt("contacts.computed")
    origin = "calculé (projet + hérités)"
    if data is None:
        anc = c.ancestors()
        if anc is None or anc:  # des contacts hérités peuvent exister : pas de conclusion sur le seul projet
            proj = c.opt("contacts.project")
            if not proj:
                c.get("contacts.computed")
        data = c.get("contacts.project")
        origin = "projet uniquement"
    need = {"SECURITY", "TECHNICAL", "LEGAL", "SUSPENSION"}
    cats, ev = set(), []
    for x in data:
        cs = x.get("notificationCategorySubscriptions", []) or []
        cats |= set(cs)
        ev.append({"contact": x.get("email", ""), "catégories": ", ".join(cs),
                   "défini sur": x.get("name", "").split("/contacts")[0]})
    if not data:
        return FAIL(f"Aucun contact essentiel ({origin})")
    missing = set() if "ALL" in cats else need - cats
    if missing:
        return FAIL(f"Catégories non couvertes : {', '.join(sorted(missing))}", ev)
    return PASS(f"{len(data)} contact(s), catégories {', '.join(sorted(cats))} ({origin})", ev)


BASELINE = [
    ("iam.disableServiceAccountKeyCreation", "Création de clés de compte de service bloquée"),
    ("iam.disableServiceAccountKeyUpload", "Import de clés de compte de service bloqué"),
    ("iam.allowedPolicyMemberDomains", "Partage IAM restreint aux domaines de l'organisation (DRS)"),
    ("iam.automaticIamGrantsForDefaultServiceAccounts", "Pas de rôle Editor automatique pour les SA par défaut"),
    ("compute.requireOsLogin", "OS Login imposé sur les VM"),
    ("compute.disableSerialPortAccess", "Accès au port série désactivé"),
    ("compute.vmExternalIpAccess", "IP publiques de VM restreintes"),
    ("compute.skipDefaultNetworkCreation", "Pas de réseau « default » à la création de projet"),
    ("compute.requireShieldedVm", "Shielded VM imposées"),
    ("storage.uniformBucketLevelAccess", "Accès uniforme imposé sur les buckets"),
    ("storage.publicAccessPrevention", "Prévention de l'accès public imposée sur les buckets"),
    ("sql.restrictPublicIp", "IP publique Cloud SQL interdite"),
    ("sql.restrictAuthorizedNetworks", "Réseaux autorisés Cloud SQL interdits"),
    ("iam.serviceAccountKeyExpiryHours", "Expiration imposée des clés de compte de service"),
    ("iam.disableCrossProjectServiceAccountUsage", "Usage inter-projets des comptes de service bloqué"),
    ("compute.disableGuestAttributesAccess", "Accès aux guest attributes désactivé"),
    ("compute.disableNestedVirtualization", "Virtualisation imbriquée désactivée"),
    ("compute.trustedImageProjects", "Images limitées à des projets de confiance"),
    ("compute.restrictProtocolForwardingCreationForTypes", "Protocol forwarding externe restreint"),
    ("compute.disableVpcExternalIpv6", "IPv6 externe désactivé"),
    ("compute.requireOsConfig", "Agent VM Manager (OS Config) imposé"),
    ("storage.secureHttpTransport", "HTTPS imposé pour Cloud Storage"),
    ("essentialcontacts.allowedContactDomains", "Contacts essentiels restreints aux domaines de l'organisation"),
    ("gcp.resourceLocations", "Localisation des ressources restreinte"),
    ("run.allowedIngress", "Ingress Cloud Run restreint"),
    ("cloudfunctions.allowedIngressSettings", "Ingress Cloud Functions restreint"),
    ("appengine.disableCodeDownload", "Téléchargement du code App Engine désactivé"),
]
# Socle : parmi ces 27 contraintes, les 16 que la fondation de référence de Google (terraform-example-foundation, 1-org)
# applique à toute l'organisation ; celles de « secure by default » (organisations récentes) en font toutes partie.
# Les 11 autres dépendent du contexte (images, régions, ingress, App Engine ; expiration des clés, que Google déconseille
# en production) : présentées, elles ne font pas échouer le contrôle.
CONTEXT = frozenset({
    "compute.requireShieldedVm", "iam.serviceAccountKeyExpiryHours", "iam.disableCrossProjectServiceAccountUsage",
    "compute.disableGuestAttributesAccess", "compute.trustedImageProjects", "compute.requireOsConfig",
    "storage.secureHttpTransport", "gcp.resourceLocations", "run.allowedIngress",
    "cloudfunctions.allowedIngressSettings", "appengine.disableCodeDownload"})


@check("GOV-002", "gov", "Contraintes d'organisation de sécurité appliquées (état effectif)", "medium",
       ["Google Cloud security foundations", "Secure-by-default org policies"],
       rationale="Les contraintes d'organisation sont des garde-fous préventifs : elles empêchent la création de "
                 "configurations dangereuses (clés de SA, IP publiques, partage hors domaine) quel que soit le "
                 "niveau de droits des administrateurs du projet. Le contrôle exige le socle que la fondation de "
                 "référence de Google applique à toute l'organisation ; les autres contraintes dépendent du contexte : "
                 "elles sont présentées sans faire échouer le contrôle.",
       remediation="Appliquer les contraintes au niveau organisation ou dossier : "
                   "gcloud resource-manager org-policies enable-enforce <contrainte> --organization=<ORG_ID> "
                   "(contraintes booléennes) ou définir une politique de liste (gcloud org-policies set-policy).")
def gov_orgpol(c):
    ev, off, unread = [], [], []
    # le socle d'abord, puis les contraintes selon le contexte (ordre de BASELINE dans chaque groupe)
    for cons, label in sorted(BASELINE, key=lambda x: x[0] in CONTEXT):
        v = c.orgpol(cons)
        if v is None:
            unread.append(cons)
            continue
        vals = c.orgpol_values(cons) or []
        ev.append({"contrainte": cons, "objectif": label, "niveau": "selon contexte" if cons in CONTEXT else "socle",
                   "état effectif": ("appliquée" + (f" ({', '.join(vals[:5])})" if vals else "")) if v else "NON appliquée"})
        if not v:
            off.append(cons)
    if not ev:
        raise Missing("orgpolicy:*", c.st(f"orgpolicy:{BASELINE[0][0]}"),
                      c.res(f"orgpolicy:{BASELINE[0][0]}").get("error", ""))
    notes = [f"État illisible : {', '.join(unread)}"] if unread else []
    off_ctx = [k for k in off if k in CONTEXT]
    if off_ctx:
        notes.append(f"{len(off_ctx)} contrainte(s) selon le contexte non appliquée(s) ({', '.join(off_ctx)}) : sans effet sur le verdict, à décider selon l'usage du projet.")
    socle = sum(1 for e in ev if e["niveau"] == "socle")
    off_socle = [k for k in off if k not in CONTEXT]
    if off_socle:
        return FAIL(f"{len(off_socle)}/{socle} contrainte(s) du socle non appliquée(s)", ev, notes)
    unread_socle = [k for k in unread if k not in CONTEXT]
    if unread_socle:  # socle illisible : pas de verdict favorable
        k = f"orgpolicy:{unread_socle[0]}"
        raise Missing(k, c.st(k), c.res(k).get("error", ""))
    return PASS(f"{socle} contrainte(s) du socle appliquée(s)", ev, notes)


@check("GOV-003", "gov", "Cloud Asset Inventory activé", "low", ["CIS 2.13"],
       rationale="Cloud Asset Inventory conserve l'historique des ressources et des politiques IAM (5 semaines), "
                 "indispensable aux investigations et à la détection de dérives.",
       remediation="gcloud services enable cloudasset.googleapis.com --project=<PROJET>")
def gov_asset(c):
    en = c.enabled_services()
    if en is None:
        c.get("serviceusage.enabled")
    if "cloudasset.googleapis.com" in en:
        return PASS("cloudasset.googleapis.com activée")
    return FAIL("cloudasset.googleapis.com non activée")


@check("GOV-004", "gov", "Access Approval activé", "low", ["CIS 2.15"],
       rationale="Access Approval impose une approbation explicite avant tout accès du support Google aux données.",
       remediation="gcloud access-approval settings update --project=<PROJET> --enrolled_services=all "
                   "--notification_emails=secops@<domaine> (nécessite Access Transparency / support adéquat)")
def gov_access_approval(c):
    if c.st("accessapproval.settings") == "notfound":
        return FAIL("Aucun paramétrage Access Approval")
    d = c.get("accessapproval.settings") or {}
    svcs = [e.get("cloudProduct") for e in d.get("enrolledServices", []) or []]
    if not svcs:
        return FAIL("Access Approval non activé (aucun service enrôlé)")
    return PASS(f"Services enrôlés : {', '.join(svcs)}", notes=[f"origine : {d.get('enrolledAncestor') and 'héritée' or 'projet'}"])


@check("GOV-005", "gov", "Projet rattaché à une organisation", "low", ["Google Cloud security foundations"],
       rationale="Un projet hors organisation n'hérite d'aucune politique d'organisation ni journal agrégé, "
                 "et sa propriété dépend de comptes individuels.",
       remediation="Migrer le projet sous l'organisation (gcloud beta projects move <PROJET> --organization=<ORG_ID>).")
def gov_parent(c):
    pr = c.get("crm.project") or {}
    par = pr.get("parent") or {}
    if not par:
        return FAIL("Projet sans parent (hors organisation)")
    chain = c.ancestors()
    path = " > ".join(f"{t} {i}" for t, i in (chain or [])) or f"{par.get('type')} {par.get('id')}"
    dom = f" — organisation « {c.org_domain} »" if c.org_domain else ""
    return PASS(f"Hiérarchie : {path}{dom}")


@check("GOV-006", "gov", "Findings actifs de Security Command Center", "info", ["SCC"],
       rationale="Reprise des constats actifs (non masqués) détectés par Security Command Center, à croiser avec "
                 "les constats de cet audit.",
       remediation="Traiter ou masquer avec justification les findings actifs ; activer SCC Premium/Enterprise si "
                   "seul le niveau Standard est disponible.")
def gov_scc(c):
    d = c.get("scc.findings")
    if not d:
        return INFO("Aucun finding actif (ou SCC non activé pour ce projet)")
    sev = collections.Counter()
    ev = []
    for x in d:
        f = x.get("finding", {})
        sev[f.get("severity", "?")] += 1
        ev.append({"sévérité": f.get("severity", ""), "catégorie": f.get("category", ""),
                   "ressource": f.get("resourceName", "").split("/")[-1] or f.get("resourceName", ""),
                   "classe": f.get("findingClass", ""), "depuis": (f.get("eventTime") or "")[:10]})
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ev.sort(key=lambda e: order.get(e["sévérité"], 9))
    return INFO(", ".join(f"{k}: {v}" for k, v in sorted(sev.items(), key=lambda kv: order.get(kv[0], 9))), ev[:300],
                [f"{len(ev)} finding(s), 300 premiers affichés"] if len(ev) > 300 else [])


COVERED_TYPES = ("storage.googleapis.com/Bucket", "bigquery.googleapis.com/Dataset",
                 "cloudkms.googleapis.com/CryptoKey", "cloudkms.googleapis.com/KeyRing",
                 "secretmanager.googleapis.com/Secret", "cloudfunctions.googleapis.com/",
                 "run.googleapis.com/Service", "cloudresourcemanager.googleapis.com/Project",
                 "pubsub.googleapis.com/Topic", "pubsub.googleapis.com/Subscription",
                 "artifactregistry.googleapis.com/Repository", "compute.googleapis.com/Image")


@check("GOV-007", "gov", "Autres ressources accessibles publiquement (Cloud Asset)", "high", ["CIS 5.1 / 7.1 (extension)"],
       rationale="Toute liaison IAM à allUsers / allAuthenticatedUsers rend la ressource accessible à n'importe quel "
                 "internaute ou compte Google. Ce contrôle couvre les types non traités par un contrôle dédié "
                 "(Pub/Sub, Artifact Registry, images, Dataproc, Vertex AI, etc.).",
       remediation="Retirer la liaison publique : gcloud <service> remove-iam-policy-binding <ressource> "
                   "--member=allUsers --role=<rôle> ; appliquer iam.allowedPolicyMemberDomains.")
def gov_public_assets(c):
    d = c.get("asset.public_iam")
    ev = []
    for r in d:
        at = r.get("assetType", "")
        if any(at.startswith(t) for t in COVERED_TYPES):
            continue
        for role, m in public_bindings(r.get("policy")):
            ev.append({"type": at, "ressource": r.get("resource", "").replace("//", ""), "rôle": role, "membre": m})
    if ev:
        return FAIL(f"{len(ev)} liaison(s) publique(s) sur {len({e['ressource'] for e in ev})} ressource(s)", ev)
    return PASS("Aucune autre ressource publique")


@check("GOV-008", "gov", "Inventaire des ressources du projet", "info", [],
       rationale="Volumétrie par type de ressource (Cloud Asset Inventory), pour cadrer le périmètre audité.",
       remediation="—")
def gov_inventory(c):
    d = c.get("asset.resources")
    cnt = collections.Counter(r.get("assetType", "?") for r in d)
    ev = [{"type": t, "nombre": n} for t, n in cnt.most_common()]
    notes = ["Inventaire tronqué à 20 000 ressources"] if len(d) >= 20000 else []
    return INFO(f"{len(d)} ressource(s), {len(cnt)} type(s)", ev, notes)


# ===================================================================== IAM
@check("IAM-001", "iam", "Aucun accès public (allUsers / allAuthenticatedUsers) sur le projet", "critical",
       ["CIS 1.1 (extension)"],
       rationale="Une liaison publique au niveau projet donne le rôle concerné à tout internaute (allUsers) ou à "
                 "tout compte Google (allAuthenticatedUsers) sur toutes les ressources du projet.",
       remediation="gcloud projects remove-iam-policy-binding <PROJET> --member=allUsers --role=<rôle> ; "
                   "appliquer la contrainte iam.allowedPolicyMemberDomains.")
def iam_public(c):
    ev = [{"portée": b["scope"], "rôle": b["role"], "membre": b["member"]}
          for b in c.bindings() if b["member"] in PUBLIC_MEMBERS]
    if ev:
        return FAIL(f"{len(ev)} liaison(s) publique(s)", ev)
    return PASS("Aucun membre public dans la politique IAM", notes=inherited_note(c))


@check("IAM-002", "iam", "Pas d'identités externes à l'organisation (comptes personnels, domaines tiers)", "medium",
       ["CIS 1.1"],
       rationale="Les comptes Gmail personnels et les domaines tiers échappent à la gestion du cycle de vie, à la MFA "
                 "imposée et à la journalisation de l'annuaire de l'entreprise.",
       remediation="Remplacer par des identités du domaine de l'entreprise ; appliquer "
                   "iam.allowedPolicyMemberDomains (Domain Restricted Sharing).")
def iam_external(c):
    allowed = c.allowed_domains()
    ev, other_domains = [], collections.Counter()
    for b in c.bindings():
        typ, _, ident = b["member"].partition(":")
        if typ not in ("user", "group", "domain"):
            continue
        dom = (ident.split("@")[-1] if "@" in ident else ident).lower()
        personal = dom in ("gmail.com", "googlemail.com")
        if personal or (allowed and dom not in allowed and not any(dom.endswith("." + a) for a in allowed)):
            ev.append({"membre": b["member"], "rôle": b["role"], "portée": b["scope"],
                       "motif": "compte personnel" if personal else "domaine externe",
                       "type de rôle": c.role_kinds([b["role"]])})
        elif not allowed:
            other_domains[dom] += 1
    # membres des groupes liés (Cloud Identity)
    unread, nested = [], 0
    for g in sorted({b["member"].split(":", 1)[1] for b in c.bindings() if b["member"].startswith("group:")}):
        mem = c.group_members(g)
        if mem is None:
            unread.append(g)
            continue
        groles = sorted({b["role"] for b in c.bindings() if b["member"] == f"group:{g}"})
        roles = ", ".join(groles)
        for m, typ in mem:
            if "@" not in m:
                continue  # membre sans adresse (drive partagé, navigateur géré...) : pas une identité de domaine
            dom = m.split("@")[-1].lower()
            if typ == "SERVICE_ACCOUNT" or dom.endswith("gserviceaccount.com"):
                continue  # comptes de service : origine évaluée par IAM-014 (SA d'autres projets)
            if typ == "GROUP":
                nested += 1
            personal = dom in ("gmail.com", "googlemail.com")
            if personal or (allowed and dom not in allowed and not any(dom.endswith("." + a) for a in allowed)):
                ev.append({"membre": m, "rôle": roles, "portée": f"via groupe {g}",
                           "motif": "compte personnel" if personal else "domaine externe",
                           "type de rôle": c.role_kinds(groles)})
    notes = inherited_note(c)
    if nested:
        notes.append(f"{nested} groupe(s) imbriqué(s) : leurs membres ne sont pas développés (premier niveau seulement).")
    if unread and c.st("cloudidentity.scope") == "ok":
        notes.append(f"Membres non lisibles pour {len(unread)} groupe(s) (Cloud Identity) : identités externes "
                     "éventuelles via groupes non évaluées.")
    if not allowed:
        notes.append("Domaine de référence inconnu (organisation illisible, pas de --domain) : seuls les comptes "
                     "personnels sont signalés. Domaines vus : " + ", ".join(sorted(other_domains)) if other_domains
                     else "Domaine de référence inconnu : seuls les comptes personnels sont signalés.")
    ext = sorted({(e["membre"].split(":", 1)[-1].split("@")[-1]).lower() for e in ev if e["motif"] == "domaine externe"})
    if ext:
        notes.append(f"Domaines jugés externes : {', '.join(ext[:10])}{' …' if len(ext) > 10 else ''} (référence : "
                     f"{', '.join(sorted(allowed))}). S'il s'agit de domaines de l'entreprise (domaines secondaires, "
                     "filiales), relancer l'analyse avec --domain <domaine> pour chacun.")
    if ev:
        return FAIL(f"{len({e['membre'] for e in ev})} identité(s) externe(s)", ev, notes)
    return PASS("Uniquement des identités du domaine " + (", ".join(sorted(allowed)) if allowed else "(non déterminé)"),
                notes=notes)


@check("IAM-003", "iam", "Rôles primitifs (Owner / Editor) limités pour les utilisateurs et groupes", "medium",
       ["Bonne pratique Google IAM", "CIS 1.5 (esprit)"],
       rationale="Owner et Editor donnent des milliers de permissions sur tous les services, y compris la capacité "
                 "d'utiliser n'importe quel compte de service (Editor). Le principe du moindre privilège impose des "
                 "rôles prédéfinis ou personnalisés.",
       remediation="Remplacer roles/editor par des rôles prédéfinis ciblés ; limiter roles/owner à 2-3 comptes "
                   "d'administration ou à un groupe break-glass.")
def iam_primitive(c):
    # deleted:* : principal supprimé, sans titulaire (IAM-010) ; ni utilisateur ni groupe actif
    rows = [b for b in c.bindings() if b["role"] in PRIMITIVE and not b["member"].startswith(("serviceAccount:", "deleted:"))
            and not c.is_service_agent(b["member"])]
    ev = [{"membre": b["member"], "rôle": b["role"], "portée": b["scope"], "condition": b["condition"]} for b in rows]
    owners = {b["member"] for b in rows if b["role"] == "roles/owner"}
    editors = {b["member"] for b in rows if b["role"] == "roles/editor"}
    if editors or len(owners) > 3:
        return FAIL(f"{len(owners)} Owner, {len(editors)} Editor (utilisateurs/groupes)", ev, inherited_note(c))
    return PASS(f"{len(owners)} Owner, aucun Editor humain", ev, inherited_note(c))


def _key_last_auth(c):
    out = {}
    for a in c.opt("policyanalyzer.serviceAccountKeyLastAuthentication") or []:
        act = a.get("activity", {})
        fr = (act.get("serviceAccountKey") or {}).get("fullResourceName", "")
        out[last(fr)] = (act.get("lastAuthenticatedTime") or "")[:10]
    return out


def key_expired(c, k) -> bool:
    """Clé expirée (validBeforeTime dépassé, par exemple par la contrainte iam.serviceAccountKeyExpiryHours) :
    Google bloque son authentification (progressivement, en quelques jours) ; elle reste attachée au compte jusqu'à
    sa suppression, donc listée par IAM-004, mais n'est plus une clé active (IAM-005, IAM-016)."""
    t = parse_ts(k.get("validBeforeTime"))
    return t is not None and t <= c.now


def _user_keys(c):
    sas = c.get("iam.service_accounts")
    keys, unread = [], []
    for sa in sas:
        r = c.res(f"iam.sa_keys:{sa['email']}")
        if r.get("status") != "ok":
            unread.append(sa["email"])
            continue
        for k in (r.get("data") or {}).get("keys", []) or []:
            keys.append((sa, k))
    if sas and len(unread) == len(sas):
        raise Missing(f"iam.sa_keys:{unread[0]}", c.st(f"iam.sa_keys:{unread[0]}"), c.res(f"iam.sa_keys:{unread[0]}").get("error", ""))
    notes = [f"Clés illisibles pour {len(unread)} SA : {', '.join(unread[:10])}"] if unread else []
    return sas, keys, notes


@check("IAM-004", "iam", "Pas de clés gérées par l'utilisateur sur les comptes de service", "medium", ["CIS 1.4"],
       rationale="Une clé JSON de compte de service est un identifiant longue durée, exportable et souvent retrouvé "
                 "dans des dépôts de code, postes ou pipelines. Préférer l'impersonation, Workload Identity "
                 "(Federation) ou les SA attachés.",
       remediation="gcloud iam service-accounts keys delete <KEY_ID> --iam-account=<SA> ; appliquer "
                   "iam.disableServiceAccountKeyCreation.")
def iam_user_keys(c):
    sas, keys, notes = _user_keys(c)
    if not sas:
        return NA("Aucun compte de service")
    la = _key_last_auth(c)
    if c.st("policyanalyzer.serviceAccountKeyLastAuthentication") != "ok":
        notes.append("Dernière authentification des clés non disponible (Policy Analyzer)")
    ev = [profiles.with_function(c, {"compte de service": sa["email"], "clé": last(k.get("name"))[:12],
                                     "créée": (k.get("validAfterTime") or "")[:10],
                                     "expire": (k.get("validBeforeTime") or "")[:10],
                                     "désactivée": "oui" if k.get("disabled") else
                                     "expirée" if key_expired(c, k) else "non",
                                     "origine": k.get("keyOrigin", ""),
                                     "dernière auth.": la.get(last(k.get("name")), "—" if la else "?"),
                                     "SA privilégié": c.sa_privilege(sa["email"]) or ""}, "compte de service")
          for sa, k in keys]
    if ev:
        return FAIL(f"{len(ev)} clé(s) utilisateur sur {len({e['compte de service'] for e in ev})} SA", ev, notes)
    return PASS(f"Aucune clé utilisateur sur {len(sas)} SA", notes=notes)


@check("IAM-005", "iam", "Rotation des clés de compte de service (≤ 90 jours)", "medium", ["CIS 1.7"],
       rationale="Une clé ancienne a davantage de chances d'avoir été copiée ou divulguée.",
       remediation="Créer une nouvelle clé, la déployer, supprimer l'ancienne ; idéalement supprimer les clés "
                   "(voir IAM-004).")
def iam_key_age(c):
    sas, keys, notes = _user_keys(c)
    active = [(sa, k) for sa, k in keys if not k.get("disabled") and not key_expired(c, k)]
    if not active:
        return NA("Aucune clé utilisateur active")
    ev = []
    for sa, k in active:
        age = c.age_days(k.get("validAfterTime"))
        if age is not None and age > 90:
            ev.append(profiles.with_function(c, {"compte de service": sa["email"], "clé": last(k.get("name"))[:12],
                                                 "créée": (k.get("validAfterTime") or "")[:10], "âge (j)": age},
                                             "compte de service"))
    if ev:
        ev.sort(key=lambda e: -e["âge (j)"])
        return FAIL(f"{len(ev)}/{len(active)} clé(s) active(s) de plus de 90 jours (max {ev[0]['âge (j)']} j)", ev, notes)
    return PASS(f"{len(active)} clé(s) active(s), toutes de moins de 90 jours", notes=notes)


@check("IAM-006", "iam", "Pas de privilèges d'administration pour les comptes de service", "high", ["CIS 1.5"],
       rationale="Un SA porteur d'Owner/Editor/*Admin transforme toute compromission de la charge qui l'utilise "
                 "(VM, fonction, pipeline, clé) en compromission du projet.",
       remediation="Remplacer par des rôles prédéfinis minimaux ; utiliser le recommandeur IAM pour réduire les "
                   "permissions inutilisées.")
def iam_sa_admin(c):
    ev = [{"compte de service": b["member"].split(":", 1)[1], "rôle": b["role"], "portée": b["scope"],
           "condition": b["condition"], "type de rôle": role_tier(b["role"])}
          for b in c.bindings() if b["member"].startswith("serviceAccount:") and not c.is_service_agent(b["member"])
          and (b["role"] in PRIMITIVE or is_admin_role(b["role"]))]
    ev, counted, med, n = profiles.sift(ev, lambda e: profiles.expectation(
        c, f"serviceAccount:{e['compte de service']}", e["rôle"], e["portée"]))
    cnt = profiles.counted_of(ev, med, lambda e: not e["condition"])
    ev = [profiles.with_function(c, e, "compte de service", verdict=profiles.verdict(
        c, f"serviceAccount:{e['compte de service']}", e["rôle"], e["portée"])[1]) for e in ev]
    notes = inherited_note(c) + profiles.relief_notes(n, [e["compte de service"] for e in med])
    hard = {e["compte de service"] for e in counted if not e["condition"]}
    if hard:
        return FAIL(f"{len(hard)} SA avec rôle d'administration", ev, notes, counted=[ev[i] for i in cnt])
    if counted:
        return INFO(f"{len({e['compte de service'] for e in counted})} SA avec rôle d'administration uniquement sous "
                    "condition IAM (à vérifier)", ev, notes)
    if med:
        return INFO(f"{len({e['compte de service'] for e in med})} SA avec rôle d'administration probablement attendu "
                    "pour leur fonction (à confirmer)", ev, notes)
    return PASS("Aucun SA (hors agents Google) avec rôle Owner/Editor/*Admin", notes=notes)


def reachable_privileged(c) -> str:
    """Comptes de service du projet dotés d'un rôle élevé : noms, « aucun » ou « inconnu »."""
    sas = c.privileged_project_sas()
    if sas is None:
        return "inconnu"
    return ", ".join(sas) or "aucun"


@check("IAM-007", "iam", "Pas de rôles ServiceAccountUser / TokenCreator au niveau projet", "high", ["CIS 1.6"],
       rationale="Attribués au niveau projet, ces rôles permettent d'agir en tant que n'importe quel compte de "
                 "service du projet, y compris les plus privilégiés (élévation de privilèges directe).",
       remediation="Retirer la liaison projet et attribuer le rôle sur le seul SA nécessaire : "
                   "gcloud iam service-accounts add-iam-policy-binding <SA> --member=<membre> --role=<rôle>.")
def iam_project_sa_user(c):
    roles = ("roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator")
    ev = [{"membre": b["member"], "rôle": b["role"], "portée": b["scope"], "condition": b["condition"],
           "rôles élevés": c.high_roles(b["member"]),
           "SA privilégiés atteignables": reachable_privileged(c) if b["scope"] == "projet" else
           "hors projet (non évalué)"}
          for b in c.bindings() if b["role"] in roles and not c.is_service_agent(b["member"])]
    ev, counted, med, n = profiles.sift(ev, lambda e: profiles.expectation(c, e["membre"], e["rôle"], e["portée"]))
    cnt = profiles.counted_of(ev, med, lambda e: not e["condition"])
    ev = [profiles.with_function(c, e, "membre", verdict=profiles.verdict(c, e["membre"], e["rôle"], e["portée"])[1])
          for e in ev]
    notes = inherited_note(c) + profiles.relief_notes(n, [e["membre"].split(":", 1)[-1] for e in med])
    hard = [e for e in counted if not e["condition"]]
    if hard:
        return FAIL(f"{len(hard)} liaison(s) au niveau projet/hérité", ev, notes, counted=[ev[i] for i in cnt])
    if counted:
        return INFO(f"{len(counted)} liaison(s) au niveau projet/hérité, toutes sous condition IAM (à vérifier)", ev,
                    notes)
    if med:
        return INFO(f"{len(med)} liaison(s) au niveau projet/hérité probablement attendue(s) pour la fonction du "
                    "compte (à confirmer)", ev, notes)
    return PASS("Aucune liaison ServiceAccountUser/TokenCreator au niveau projet", notes=notes)


@check("IAM-008", "iam", "Séparation des tâches : administration et utilisation des comptes de service", "medium",
       ["CIS 1.8"],
       rationale="Un même principal qui crée/administre les SA et peut les utiliser cumule les droits nécessaires "
                 "pour fabriquer puis exploiter un SA privilégié.",
       remediation="Ne pas attribuer roles/iam.serviceAccountAdmin et roles/iam.serviceAccountUser au même principal.")
def iam_sod_sa(c):
    by = collections.defaultdict(set)
    where = collections.defaultdict(set)
    for b in c.bindings():
        by[b["member"]].add(b["role"])
        where[b["member"]].add((b["role"], b["scope"]))
    sod = ("roles/iam.serviceAccountAdmin", "roles/iam.serviceAccountUser")
    ev = [{"membre": m, "rôles": "serviceAccountAdmin + serviceAccountUser",
           "autres rôles élevés": ", ".join(x for x in c.high_roles(m).split(", ") if x not in sod) or "—"}
          for m, r in by.items() if set(sod) <= r and not c.is_service_agent(m)]
    ev, counted, med, n = profiles.sift(ev, lambda e: profiles.combine(
        profiles.expectation(c, e["membre"], r, s) for r, s in sorted(where[e["membre"]]) if r in sod))
    cnt = profiles.counted_of(ev, med)
    ev = [profiles.with_function(c, e, "membre", verdict=profiles.worst_verdict(
        profiles.verdict(c, e["membre"], r, s)[1] for r, s in sorted(where[e["membre"]]) if r in sod)) for e in ev]
    notes = inherited_note(c) + profiles.relief_notes(n, [e["membre"].split(":", 1)[-1] for e in med])
    if counted:
        return FAIL(f"{len(counted)} principal(aux) cumulant les deux rôles", ev, notes, counted=[ev[i] for i in cnt])
    if med:
        return INFO(f"{len(med)} principal(aux) cumulant les deux rôles, probablement attendu pour leur fonction (à "
                    "confirmer)", ev, notes)
    return PASS("Aucun cumul serviceAccountAdmin / serviceAccountUser", notes=notes)


@check("IAM-009", "iam", "Comptes de service par défaut sans rôle Editor", "high",
       ["CIS 4.1 (esprit)", "iam.automaticIamGrantsForDefaultServiceAccounts"],
       rationale="Le SA Compute Engine par défaut (et App Engine) reçoit historiquement roles/editor. Toute VM, "
                 "fonction ou service Cloud Run qui l'utilise donne alors à un attaquant les droits Editor sur le projet.",
       remediation="gcloud projects remove-iam-policy-binding <PROJET> --member=serviceAccount:<N>-compute@"
                   "developer.gserviceaccount.com --role=roles/editor ; appliquer "
                   "iam.automaticIamGrantsForDefaultServiceAccounts.")
def iam_default_sa_editor(c):
    if not c.number:
        c.get("crm.project")
    defaults = {c.default_ce_sa: "Compute Engine", c.default_ae_sa: "App Engine"}
    ev = [{"compte de service": b["member"].split(":", 1)[1], "type": defaults[b["member"].split(":", 1)[1]],
           "rôle": b["role"], "portée": b["scope"], "condition": b["condition"]}
          for b in c.bindings() if b["member"].split(":", 1)[-1] in defaults and
          (b["role"] in PRIMITIVE or is_admin_role(b["role"]))]
    hard = [e for e in ev if not e["condition"]]
    if hard:
        return FAIL(", ".join(sorted({f"{e['type']} : {e['rôle']}" for e in hard})), ev)
    if ev:
        return INFO("Sous condition IAM (à vérifier) : " + ", ".join(sorted({f"{e['type']} : {e['rôle']}" for e in ev})),
                    ev, inherited_note(c))
    return PASS("Aucun rôle Editor/Owner/*Admin sur les SA par défaut", notes=inherited_note(c))


@check("IAM-010", "iam", "Pas de principaux supprimés dans les politiques IAM", "low", ["Hygiène IAM"],
       rationale="Les liaisons « deleted: » sont des reliquats ; un compte recréé avec le même nom ne les récupère pas, "
                 "mais elles traduisent une revue des accès absente.",
       remediation="Supprimer les liaisons deleted:* de la politique IAM.")
def iam_deleted(c):
    ev = [{"membre": b["member"], "rôle": b["role"], "portée": b["scope"]}
          for b in c.bindings() if b["member"].startswith("deleted:")]
    if ev:
        return FAIL(f"{len(ev)} liaison(s) vers des principaux supprimés", ev)
    return PASS("Aucun principal supprimé")


# émetteurs OIDC partagés entre clients : sans condition d'attribut, n'importe quel dépôt / organisation / compte
# du fournisseur obtient un jeton (Entra ID : points d'accès communs seulement, un locataire précis est propre au client)
MULTI_TENANT_IDP = ("token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io", "accounts.google.com")
AZURE_IDP = ("sts.windows.net", "login.microsoftonline.com")


def multi_tenant_issuer(iss: str) -> bool:
    u = (iss or "").strip().lower().split("://", 1)[-1].rstrip("/")
    host, _, path = u.partition("/")
    if host in AZURE_IDP:
        return path.split("/", 1)[0] in ("", "common", "organizations", "consumers")
    return host in MULTI_TENANT_IDP and not path  # GitHub Enterprise : émetteur propre (…/<entreprise>)


# revendications OIDC propres au locataire du fournisseur (dépôt, organisation, projet GitLab, organisation Terraform
# Cloud, sujet) : une liaison qui les exige n'accepte pas les autres locataires du même émetteur
TENANT_CLAIMS = ("sub", "repository", "repository_id", "repository_owner", "repository_owner_id", "job_workflow_ref",
                 "workflow_ref", "project_path", "project_id", "namespace_path", "namespace_id", "ci_config_ref_uri",
                 "terraform_organization_id", "terraform_organization_name")


def _tenant_attr(mapping, key) -> bool:
    """Vrai si l'attribut (google.subject, attribute.x) est la copie directe d'une revendication propre au locataire."""
    expr = str((mapping if isinstance(mapping, dict) else {}).get(key) or "").replace(" ", "")
    return expr.startswith("assertion.") and expr[len("assertion."):] in TENANT_CLAIMS


def wif_access(c, pool_name, mapping) -> str:
    """Accès accordés aux identités d'un pool dans les politiques lues (projet, dossiers, organisation, comptes de
    service) : « pool entier » (principalSet …/*), « attribut non spécifique au locataire », « inconnu »
    (politiques non lues), « restreint au locataire » (sujet ou attribut tiré d'une revendication propre au
    locataire), « aucun accès »."""
    members = [b["member"] for b in c.bindings()]
    unread = c.st("iam.service_accounts") != "ok"
    for _, r in c.sub("iam.sa_iam"):
        if r.get("status") != "ok":
            unread = True
            continue
        for b in (r.get("data") or {}).get("bindings", []) or []:
            members += b.get("members", []) or []
    tag = "/" + str(pool_name) + "/"
    kinds = set()
    for m in members:
        if not str(m).startswith(("principal://", "principalSet://")) or tag not in str(m):
            continue
        rest = str(m).split(tag, 1)[1]
        if rest == "*":
            kinds.add("pool entier")
        elif rest.startswith("subject/"):
            kinds.add("ok" if _tenant_attr(mapping, "google.subject") else "attribut non spécifique au locataire")
        elif rest.startswith("attribute."):
            name = rest[len("attribute."):].split("/", 1)[0]
            kinds.add("ok" if _tenant_attr(mapping, f"attribute.{name}") else "attribut non spécifique au locataire")
        else:  # groupes (google.groups) : origine non vérifiable
            kinds.add("attribut non spécifique au locataire")
    for bad in ("pool entier", "attribut non spécifique au locataire"):
        if bad in kinds:
            return bad
    if unread:
        return "inconnu"
    return "restreint au locataire" if kinds else "aucun accès"


@check("IAM-011", "iam", "Fédération d'identité (Workload Identity) restreinte par une condition d'attribut", "high",
       ["Google WIF best practices"],
       rationale="Un fournisseur OIDC multi-tenant (GitHub Actions, GitLab.com, Terraform Cloud...) sans "
                 "attributeCondition accepte les jetons de N'IMPORTE QUEL dépôt / organisation de ce fournisseur : "
                 "un attaquant peut alors obtenir les SA liés au pool.",
       remediation="gcloud iam workload-identity-pools providers update-oidc <PROVIDER> --location=global "
                   "--workload-identity-pool=<POOL> --attribute-condition=\"assertion.repository_owner=='<org>'\"")
def iam_wif(c):
    pools = c.get("iam.wif_pools")
    if not pools:
        return NA("Aucun pool Workload Identity")
    ev, total, off, unread = [], 0, 0, []
    for pl in pools:
        k = f"iam.wif_providers:{pl['name']}"
        if c.st(k) != "ok":
            unread.append(k)
            continue
        for pv in c.opt(k) or []:
            if pv.get("state") == "DELETED":
                continue
            if pv.get("disabled") or pl.get("disabled") or pl.get("state") == "DELETED":
                off += 1  # fournisseur ou pool désactivé : aucun échange de jeton possible
                continue
            total += 1
            iss = (pv.get("oidc") or {}).get("issuerUri", "") or ("AWS " + (pv.get("aws") or {}).get("accountId", "")
                                                                 if pv.get("aws") else "SAML" if pv.get("saml") else "")
            cond = pv.get("attributeCondition", "")
            if not cond:
                multi = bool((pv.get("oidc") or {}).get("issuerUri")) and multi_tenant_issuer(iss)
                ev.append({"pool": last(pl["name"]), "fournisseur": last(pv["name"]), "émetteur": iss,
                           "risque": "émetteur multi-tenant : tout locataire accepté" if multi
                           else "émetteur propre au client : toutes ses identités acceptées",
                           "mapping": ", ".join(f"{k}={v}" for k, v in (pv.get("attributeMapping") or {}).items()),
                           "accès accordés au pool": wif_access(c, pl["name"], pv.get("attributeMapping"))})
    if unread and len(unread) == len(pools):
        raise Missing(unread[0], c.st(unread[0]), c.res(unread[0]).get("error", ""))
    notes = []
    if off:
        notes.append(f"{off} fournisseur(s) désactivé(s) (fournisseur ou pool) : aucun jeton ne peut être obtenu, "
                     "non retenu(s)")
    if unread:
        notes.append(f"Fournisseurs illisibles pour {len(unread)} pool(s) sur {len(pools)} : verdict partiel")
    multi = [e for e in ev if e["risque"].startswith("émetteur multi-tenant")]
    if multi:
        return FAIL(f"{len(multi)}/{total} fournisseur(s) multi-tenant sans condition d'attribut", ev, notes)
    if ev:
        return INFO(f"{len(ev)}/{total} fournisseur(s) sans condition d'attribut, émetteur propre au client "
                    "(à restreindre aux identités attendues)", ev, notes)
    if total:
        return PASS(f"{total} fournisseur(s), tous restreints par une condition", notes=notes)
    return NA("Aucun fournisseur actif" if off else "Aucun fournisseur", notes=notes)


@check("IAM-012", "iam", "Recommandations IAM (permissions excédentaires)", "info", ["IAM Recommender"],
       rationale="Le recommandeur IAM identifie les rôles dont les permissions n'ont pas été utilisées depuis 90 jours.",
       remediation="Appliquer les recommandations après validation métier (gcloud recommender recommendations list "
                   "--recommender=google.iam.policy.Recommender --location=global --project=<PROJET>).")
def iam_recommender(c):
    if c.st("recommender.iam") == "api_off":  # API non activée dans le projet : recommandations non lues
        raise Missing("recommender.iam", "noapi", "Recommender non activé : recommandations IAM indisponibles")
    d = c.get("recommender.iam")
    act = [r for r in d if (r.get("stateInfo") or {}).get("state", "ACTIVE") == "ACTIVE"]
    if not act:
        return INFO("Aucune recommandation active")
    ev = [{"priorité": r.get("priority", ""), "sous-type": r.get("recommenderSubtype", ""),
           "description": r.get("description", "")} for r in act]
    return INFO(f"{len(act)} recommandation(s) active(s)", ev)


@check("IAM-013", "iam", "Pas de clés HMAC Cloud Storage actives", "low", ["Bonne pratique GCS"],
       rationale="Les clés HMAC sont des identifiants longue durée (interopérabilité S3) rattachés à un SA.",
       remediation="gcloud storage hmac update <ACCESS_ID> --deactivate puis gcloud storage hmac delete <ACCESS_ID>")
def iam_hmac(c):
    d = c.get("storage.hmac_keys")
    act = [k for k in d if k.get("state") == "ACTIVE"]
    ev = [{"access id": k.get("accessId", ""), "compte de service": k.get("serviceAccountEmail", ""),
           "créée": (k.get("timeCreated") or "")[:10], "état": k.get("state", "")} for k in d]
    if act:
        return FAIL(f"{len(act)} clé(s) HMAC active(s)", ev)
    return PASS("Aucune clé HMAC active", ev)


# ===================================================================== PRIVESC
# classe d'un droit pour une technique, au regard de la fonction du principal (profiles.verdict sur les seules
# permissions de la technique qu'il donne) : attendu, probablement attendu (fonction déduite avec une confiance
# moyenne), à vérifier (hors domaine, définition non lue), écart
OK, LIKELY, PROBABLE, GAP = "ok", "likely", "probable", "gap"
CLS_RANK = {GAP: 0, PROBABLE: 1, LIKELY: 2, OK: 3}
# état d'une capacité relevée (colonne « constat ») : écart, à confirmer, sous condition IAM seulement
STATE_MENTION = {GAP: "", PROBABLE: privesc.CONFIRM, "cond": privesc.CONDITIONAL}
STATE_ORDER = (GAP, PROBABLE, "cond")
# condition d'un droit qui limite les rôles qu'il permet d'accorder (privesc.grant_limit) : un rôle permis donne
# tout droit (rôle de base ou d'administration de l'IAM, modification de politique IAM), un rôle permis donne une
# permission d'élévation, la définition d'un rôle permis n'est pas lue, aucun rôle permis ne donne d'élévation
LIMIT_HIGH, LIMIT_ESC, LIMIT_UNKNOWN, LIMIT_SAFE = "high", "esc", "unknown", "safe"
TECH_PERMS = set(privesc.DANGEROUS) | set(privesc.ACTAS_COMBOS) | {privesc.ACTAS}


def grant_text(scope, role, cond) -> str:
    """Droit d'un principal : « dossier 22 : roles/x », « projet : roles/y (condition « titre ») »."""
    return f"{scope} : {role}" + (f" (condition « {cond} »)" if cond else "")


def limit_roles(c, roles):
    """(type, rôles en cause) des rôles qu'une condition permet d'accorder : LIMIT_HIGH, LIMIT_ESC, LIMIT_UNKNOWN
    (définitions des rôles connues : lues, sinon rôles prédéfinis courants), LIMIT_SAFE."""
    high, esc, unknown = [], [], []
    for r in roles:
        if r in HIGH_ROLES or r in profiles.ADMIN_ROLES:
            high.append(r)
            continue
        perms = c.role_perms(r)
        if perms is None:
            perms = set(sareach.KNOWN_PERMS.get(r, ())) | set(sareach.ROLE_CAPS.get(r, ())) or None
        if perms is None:
            unknown.append(r)
        elif set(perms) & set(privesc.POLICY_PERMS):
            high.append(r)
        elif set(perms) & TECH_PERMS:
            esc.append(r)
    if high:
        return LIMIT_HIGH, high
    if esc:
        return LIMIT_ESC, esc
    if unknown:
        return LIMIT_UNKNOWN, unknown
    return LIMIT_SAFE, []


def pe_grants(c, m, gs, breadth) -> list:
    """Droits d'un principal (rôle, portée, condition, expression) : [{role, scope, cond, perms, k (étendue : 0 projet,
    puis dossiers, organisation), limit ((type, rôles) d'une condition qui limite les rôles accordables, sinon None),
    v (verdicts par technique)}]."""
    out = []
    for role, scope, cond, expr in gs:
        lim = privesc.grant_limit(expr)
        out.append({"role": role, "scope": scope, "cond": cond, "perms": c.role_perms(role) or set(),
                    "k": breadth.get(scope, 0), "limit": None if lim is None else limit_roles(c, lim), "v": {}})
    return out


def pe_policy(g, p) -> bool:
    """Modification d'une politique IAM par un droit dont la condition limite les rôles accordables."""
    return g["limit"] is not None and p.endswith(".setIamPolicy")


def pe_carries(g, p) -> bool:
    """Le droit donne-t-il cette permission ? Une modification de politique limitée à des rôles sans élévation n'en
    est pas une."""
    return p in g["perms"] and not (pe_policy(g, p) and g["limit"][0] == LIMIT_SAFE)


def pe_cond(g, p) -> bool:
    """Permission donnée sous une condition IAM non évaluée : toute condition, sauf une condition qui limite les rôles
    accordables (les autres permissions passent la condition ; une modification de politique n'accorde que les rôles
    permis : non évaluée quand leurs définitions ne sont pas lues)."""
    if g["limit"] is None:
        return bool(g["cond"])
    return pe_policy(g, p) and g["limit"][0] == LIMIT_UNKNOWN


def pe_limited(g, p) -> bool:
    """Modification de politique limitée à certains rôles (élévation, ou définition non lue) : jamais un contrôle
    complet de la politique."""
    return pe_policy(g, p) and g["limit"][0] in (LIMIT_ESC, LIMIT_UNKNOWN)


def pe_class(c, m, g, need):
    """(classe, verdict) d'un droit pour une technique (ses permissions need) : jugé sur les seules permissions de la
    technique qu'il donne."""
    key = frozenset(p for p in need if pe_carries(g, p))
    if key not in g["v"]:
        lvl, label = profiles.verdict(c, m, g["role"], g["scope"], perms=key)
        if lvl == profiles.HIGH:
            cls = OK
        elif lvl == profiles.MEDIUM:
            cls = LIKELY if label in (profiles.PROBABLY_EXPECTED, profiles.NEUTRAL) else PROBABLE
        else:
            cls = GAP
        g["v"][key] = (cls, label)
    return g["v"][key]


# Prérequis des techniques au-delà des permissions du principal (documentation Google : Compute Engine, OS Login,
# Cloud Build, Deployment Manager) ; technique sans effet : motif de la note de PE-001
VM_SA_PERMS = ("compute.instances.setMetadata", "compute.instances.osAdminLogin")
PROJECT_META = "compute.projects.setCommonInstanceMetadata"
SKIP_VM, SKIP_BUILD, SKIP_DM = "vm", "build", "dm"


def vm_service_accounts(c):
    """Comptes de service des VM du projet (triés), None si les VM ne sont pas lues."""
    def compute():
        if c.st("compute.instances") not in ("ok", "api_off", "notfound"):
            return None
        out = set()
        for i in c.opt("compute.instances") or []:
            sas = i.get("serviceAccounts") or []
            sa = str((sas[0] or {}).get("email") or "") if sas else ""
            if sa:
                out.add(sa)
        return sorted(out)
    return c.cached("pe.vm_sas", compute)


def pe_prereq(c, m, t):
    """(état, motif) des prérequis d'une technique au-delà des permissions du principal : état "no" (technique sans
    effet, motif SKIP_VM, SKIP_BUILD ou SKIP_DM), "cond" (actAs détenu seulement sous condition IAM) ou "" (remplis, ou
    non vérifiables : VM, compte par défaut des builds, politique IAM d'un compte de service ou services activés non
    lus ; la technique est alors retenue).
      * métadonnées d'une VM, connexion OS Login administrateur : actAs sur le compte de service d'une VM du projet
        (Google l'exige pour une VM qui s'exécute avec un compte de service ; une VM sans compte ne donne aucun jeton) ;
      * métadonnées du projet : actAs au niveau du projet, et une VM qui s'exécute avec un compte de service ;
      * build lancé sans compte choisi : actAs sur le compte par défaut des builds, sauf compte Cloud Build hérité ;
      * Deployment Manager : API activée dans le projet."""
    if t in VM_SA_PERMS or t == PROJECT_META:
        sas = vm_service_accounts(c)
        if sas is None:
            return "", ""
        if not sas:
            return "no", SKIP_VM
        if t == PROJECT_META:
            hits, unread = [sareach.actas_project(c, m)], False
        else:
            hits = [sareach.actas_on(c, m, sa) for sa in sas]
            unread = not all(sareach.sa_policy_read(c, sa) for sa in sas)
        hits = [h for h in hits if h is not None]
        if unread or any(not h[0] for h in hits):
            return "", ""
        return ("cond", "") if hits else ("no", SKIP_VM)
    if t == privesc.BUILD_PERM:
        own = sareach.build_default_sa(c)
        if not own or own == f"{c.number}@cloudbuild.gserviceaccount.com":
            return "", ""
        h = sareach.actas_on(c, m, own)
        if h is None:
            return ("no", SKIP_BUILD) if sareach.sa_policy_read(c, own) else ("", "")
        return ("cond" if h[0] else ""), ""
    if t == privesc.DM_PERM:
        en = c.enabled_services()
        if en is not None and "deploymentmanager.googleapis.com" not in en:
            return "no", SKIP_DM
    return "", ""


def pe_capabilities(c, m, gl, own_build=False, skipped=None) -> list:
    """Capacités d'élévation d'un principal, de la plus grave à la moins grave : [{key, state, found (techniques
    relevées), likely (attendues si la fonction déduite est confirmée), ok (attendues), limits ({type: rôles} des
    droits en cause limités par leur condition), full (un droit en cause modifie une politique sans limite)}].
    Chaque droit est jugé sur les seules permissions de la technique qu'il donne. Une technique est relevée quand un
    droit qui lui donne une de ses permissions n'est pas attendu pour la fonction du principal et qu'aucun droit
    attendu sans condition ne donne cette permission au même endroit ou plus haut ; elle est probablement attendue
    quand ces droits le sont (fonction déduite avec une confiance moyenne). État : GAP (écart), PROBABLE (à vérifier),
    "cond" (seulement sous condition IAM, droit ou actAs exigé). Une technique dont un prérequis manque (pe_prereq :
    actAs, API) n'est pas retenue ; son motif est ajouté à skipped. own_build : le principal est le compte par défaut
    des builds (un build lancé sans compte choisi ne lui donne rien de plus)."""
    perms = {p for g in gl for p in g["perms"] if pe_carries(g, p)}
    caps = {}
    for t, _ in techniques(perms):
        if own_build and t == privesc.BUILD_PERM:
            continue
        pre, why = pe_prereq(c, m, t)
        if pre == "no":
            if skipped is not None:
                skipped.add(why)
            continue
        need = t.split(" + ")
        carriers = {p: [g for g in gl if pe_carries(g, p)] for p in need}

        def cls(g):
            return pe_class(c, m, g, need)[0]

        def above(g, p, classes):
            return any(cls(h) in classes and not pe_cond(h, p) and not pe_limited(h, p) and h["k"] >= g["k"]
                       for h in carriers[p])

        exc, likely = [], []
        for p in need:
            for g in carriers[p]:
                k = cls(g)
                if k == OK or above(g, p, (OK,)):
                    continue
                if k == LIKELY or above(g, p, (OK, LIKELY)):
                    likely.append((g, p))
                else:
                    exc.append((g, p))
        cap = caps.setdefault(privesc.capability(t), {"found": [], "likely": [], "ok": [], "state": None,
                                                       "limits": {}, "full": False})
        if not exc:
            cap["likely" if likely else "ok"].append(t)
            continue
        cap["found"].append(t)
        uncond = [g for g, p in exc if not pe_cond(g, p)]
        if uncond and all(any(not pe_cond(g, p) for g in carriers[p]) for p in need) and pre != "cond":
            state = GAP if any(cls(g) == GAP for g in uncond) else PROBABLE
        else:
            state = "cond"
        if cap["state"] is None or STATE_ORDER.index(state) < STATE_ORDER.index(cap["state"]):
            cap["state"] = state
        for g, p in exc:
            if pe_limited(g, p):
                cap["limits"].setdefault(g["limit"][0], set()).update(g["limit"][1])
            elif p.endswith(".setIamPolicy"):
                cap["full"] = True
    return [{"key": k, **caps[k]} for k in privesc.CAP_ORDER if k in caps]


def pe_limited_cap(x) -> bool:
    """Capacité « politique » donnée par les seuls droits limités par leur condition (rôles accordables)."""
    return x["key"] == "politique" and bool(x["limits"]) and not x["full"]


def pe_cap_text(key, techs, mention="", limits=None) -> str:
    """Phrase d'une capacité (colonne « constat », colonne « capacité » du détail) ; capacité « politique » des seuls
    droits limités par leur condition (limits : {type: rôles}) : rôles d'élévation permis, sinon rôles permis dont la
    définition n'est pas lue (la phrase dit déjà la condition : sans mention « sous condition IAM »)."""
    if key == "politique" and limits:
        esc = LIMIT_ESC in limits
        return privesc.limited_text(esc, sorted(limits[LIMIT_ESC if esc else LIMIT_UNKNOWN]),
                                    "" if mention == privesc.CONDITIONAL else mention)
    return privesc.capability_text(key, techs, mention)


def pe_reach(c, found_caps, own) -> str:
    """Pire cas d'un principal (colonne « pire cas ») : la plus grave des capacités relevées ; rôles permis par une
    condition quand seule la capacité « politique » de droits limités est relevée. Comptes de service atteints :
    comptes du projet (jeton, clé, rattachement à une ressource ; hors comptes détenus par Google, qui ne s'usurpent
    pas), compte par défaut des builds pour un build lancé sans compte choisi (own ; inconnu : comptes du projet et
    compte Cloud Build hérité), agent des API Google pour Deployment Manager."""
    techs = [t for x in found_caps if not pe_limited_cap(x) for t in x["found"]]
    if not techs:
        return privesc.REACH_LIMITED
    sa_techs = {t for t in techs if privesc.capability(t) in privesc.SA_REACH}
    priv, known = set(), True

    def add(sas):
        nonlocal known
        if sas is None:
            known = False
        else:
            priv.update(sas)

    def google(email):
        return ([email] if c.sa_privilege(email) else []) if c.number else None

    if sa_techs - {privesc.BUILD_PERM, privesc.DM_PERM} or (privesc.BUILD_PERM in sa_techs and not own):
        add(c.privileged_project_sas())
    if privesc.BUILD_PERM in sa_techs:
        add(([own] if c.sa_privilege(own) else []) if own else google(f"{c.number}@cloudbuild.gserviceaccount.com"))
    if privesc.DM_PERM in sa_techs:
        add(google(f"{c.number}@cloudservices.gserviceaccount.com"))
    return reach([(t, "") for t in techs], sorted(priv) if known else None)


def few(names, k=6) -> str:
    """Premiers noms d'une liste, suivis du nombre des autres : « a, b (+3) »."""
    return ", ".join(names[:k]) + (f" (+{len(names) - k})" if len(names) > k else "")


def pe_skip_notes(c, skipped) -> list:
    """Notes de PE-001 sur les techniques non retenues faute de prérequis (pe_prereq) : {motif: principaux}."""
    out = []
    if skipped[SKIP_VM]:
        n, who = len(skipped[SKIP_VM]), few(skipped[SKIP_VM])
        why = ("aucune VM du projet ne s'exécute avec un compte de service" if vm_service_accounts(c) == [] else
               "Google exige actAs sur le compte de service d'une VM pour modifier ses métadonnées ou s'y connecter en "
               "administrateur, et ils ne le détiennent sur aucun compte de service des VM du projet")
        out.append(f"Prise en main des VM non retenue pour {n} principal(aux) ({who}) : {why}.")
    if skipped[SKIP_BUILD]:
        n, who = len(skipped[SKIP_BUILD]), few(skipped[SKIP_BUILD])
        out.append(f"Builds Cloud Build non retenus pour {n} principal(aux) ({who}) : le compte par défaut des builds "
                   f"({sareach.build_default_sa(c)}) n'est pas le compte Cloud Build hérité, et Google exige alors "
                   "actAs sur ce compte pour lancer un build.")
    if skipped[SKIP_DM]:
        n, who = len(skipped[SKIP_DM]), few(skipped[SKIP_DM])
        out.append(f"Deployment Manager non retenu pour {n} principal(aux) ({who}) : l'API est désactivée dans le "
                   "projet.")
    return out


def perms_text(techs) -> str:
    """Permissions de techniques : seules, puis combinées à iam.serviceAccounts.actAs (« iam.serviceAccounts.actAs +
    run.services.create, run.jobs.create »)."""
    alone = sorted(t for t in techs if " + " not in t)
    combo = sorted(t.split(" + ")[1] for t in techs if " + " in t)
    return ", ".join(alone + ([f"{privesc.ACTAS} + {', '.join(combo)}"] if combo else []))


@check("PE-001", "privesc", "Principaux (hors Owner) disposant de permissions d'élévation de privilèges", "high",
       ["Rhino Security Labs GCP privesc", "MITRE ATT&CK T1098 / T1548"],
       rationale="Ces permissions donnent plus que le rôle attribué : modifier des droits d'accès, obtenir ceux d'un "
                 "compte de service, prendre la main sur des VM, lire des secrets… La colonne « pire cas » indique "
                 "jusqu'où mène chacune.",
       remediation="Retirer les rôles concernés ou les restreindre à des ressources précises (IAM au niveau SA / "
                   "ressource) ; ajouter des conditions IAM ; surveiller l'usage via les journaux d'audit.")
def pe_project(c):
    grants = collections.defaultdict(set)   # principal -> {(rôle, portée, condition, expression)}
    for b in c.bindings():
        if not c.is_service_agent(b["member"]) and b["member"] not in PUBLIC_MEMBERS:
            grants[b["member"]].add((b["role"], b["scope"], b["condition"] or "", b["expression"]))
    unknown, resolved = set(), 0
    for r in sorted({g[0] for gs in grants.values() for g in gs}):
        if c.role_perms(r) is None:
            unknown.add(r)
        else:
            resolved += 1
    breadth = {s: i for i, (s, _, _) in enumerate(c.policies())}
    own = sareach.build_default_sa(c).lower()
    ev_fail, ev_info, details, med, cond_only, n_high = [], [], [], [], [], 0
    skipped = {SKIP_VM: [], SKIP_BUILD: [], SKIP_DM: []}
    guard_only = []
    for m, gs in sorted(grants.items()):
        if any(r == "roles/owner" and not cond for r, _, cond, _ in gs):
            continue
        gl = pe_grants(c, m, sorted(gs, key=lambda g: (-breadth.get(g[1], 0), g[0], g[2], g[1], g[3])), breadth)
        sk = set()
        caps = pe_capabilities(c, m, gl, bool(own) and m.lower() == f"serviceaccount:{own}", sk)
        for k in sorted(sk):
            # VM : principaux qui ne gardent aucune technique sur les VM
            if k != SKIP_VM or not any(x["key"] == "vm" for x in caps):
                skipped[k].append(m.split(":", 1)[-1])
        # garde-fous seuls : pas une élévation (aucun rôle, aucune identité, aucune donnée) ; restent les capacités
        # attendues pour la fonction
        found = [x for x in caps if x["found"]]
        if found and all(x["key"] == privesc.GUARD_CAP for x in found):
            guard_only.append(m.split(":", 1)[-1])
            caps = [x for x in caps if not x["found"]]
        if not caps:
            continue
        row_techs = [t for x in caps for t in x["found"] + x["likely"] + x["ok"]]
        used = {p for t in row_techs for p in t.split(" + ")}
        carry = [g for g in gl if any(pe_carries(g, p) for p in used)]
        func = profiles.has_function(c, m)
        fn = profiles.function_text(c, m)
        who = {"principal": m, **({profiles.FUNCTION_COL: fn} if fn else {})}

        def techs_of(g, ts):
            return [t for t in ts if any(pe_carries(g, p) for p in t.split(" + "))]

        def label_of(g, ts):
            return profiles.worst_verdict(pe_class(c, m, g, t.split(" + "))[1] for t in techs_of(g, ts))

        for x in caps:
            for g in carry:
                ts = techs_of(g, x["found"] + x["likely"] + x["ok"])
                if ts:
                    lim = ({g["limit"][0]: g["limit"][1]} if x["key"] == "politique" and g["limit"] is not None
                           and g["limit"][0] in (LIMIT_ESC, LIMIT_UNKNOWN) else None)
                    details.append({**who, "accordé par": grant_text(g["scope"], g["role"], g["cond"]),
                                    "verdict": label_of(g, ts) if func else "—",
                                    "capacité": pe_cap_text(x["key"], ts, limits=lim),
                                    "permissions": ", ".join(sorted({p for t in ts for p in t.split(" + ")
                                                                     if pe_carries(g, p)}))})
        found_caps = [x for x in caps if x["found"]]
        expected = [x for x in caps if not x["found"]]
        if not found_caps and not any(x["likely"] for x in expected):
            n_high += 1
            continue
        carry.sort(key=lambda g: (min(CLS_RANK[pe_class(c, m, g, t.split(" + "))[0]] for t in techs_of(g, row_techs)),
                                  -g["k"], g["role"], g["cond"], g["scope"]))
        row = {**who, "pire cas": pe_reach(c, found_caps, own) if found_caps else "—",
               "constat": "\n".join(pe_cap_text(x["key"], x["found"], STATE_MENTION[x["state"]],
                                                x["limits"] if pe_limited_cap(x) else None)
                                    for x in found_caps) or "—",
               "attendu pour sa fonction": "\n".join(privesc.CAP_SHORT[x["key"]] + (privesc.LIKELY if x["likely"]
                                                                                     else "")
                                                      for x in expected) or "—",
               "accordé par": "\n".join(grant_text(g["scope"], g["role"], g["cond"])
                                        + (f" → {label_of(g, row_techs)}" if func else "") for g in carry),
               "rôles": ", ".join(sorted({g["role"] for g in carry})),
               "permissions": "\n".join(f"{privesc.CAP_SHORT[x['key']]} : "
                                        f"{perms_text(x['found'] or x['likely'] + x['ok'])}"
                                        for x in found_caps + expected)}
        states = {x["state"] for x in found_caps}
        if GAP in states:
            ev_fail.append(row)
        else:
            ev_info.append(row)
            (cond_only if states == {"cond"} else med).append(m)
    if not resolved and unknown:
        raise Missing(f"iam.role:{sorted(unknown)[0]}", c.st(f"iam.role:{sorted(unknown)[0]}"),
                      "définitions de rôles non lisibles")
    notes = [f"Définition non lisible pour {len(unknown)} rôle(s) : {', '.join(sorted(unknown)[:8])}"] if unknown else []
    notes += inherited_note(c)
    notes += profiles.relief_notes(n_high, [m.split(":", 1)[-1] for m in med])
    notes += pe_skip_notes(c, skipped)
    if guard_only:
        notes.append(f"Modification des garde-fous de l'organisation non retenue comme élévation pour {len(guard_only)} "
                     f"principal(aux) ({few(guard_only)}) : elle lève une protection sans donner de rôle, d'identité ni "
                     "de donnée ; détenue par un compte de service, elle est jugée par PE-006 (droits au-delà de sa "
                     "fonction) et IAM-006 (privilèges d'administration).")
    if ev_fail:
        if cond_only:
            notes = notes + [f"{len(cond_only)} autre(s) principal(aux) avec élévation possible uniquement sous "
                             "condition IAM (mention « sous condition IAM » de la colonne « constat »)."]
        return FAIL(f"{len(ev_fail)} principal(aux) avec au moins une technique d'élévation", ev_fail + ev_info,
                    notes, details, counted=ev_fail)
    if cond_only:
        return INFO(f"{len(cond_only)} principal(aux) avec élévation possible uniquement sous condition IAM (à "
                    "vérifier)", ev_info, notes, details)
    if med:
        return INFO(f"{len(med)} principal(aux) avec élévation possible probablement attendue pour leur fonction (à "
                    "confirmer)", ev_info, notes, details)
    return PASS("Aucun principal non-Owner avec permission d'élévation connue", notes=notes)


@check("PE-002", "privesc", "Droits d'impersonation sur des comptes de service privilégiés", "high",
       ["CIS 1.6 (extension)", "Rhino Security Labs GCP privesc"],
       rationale="TokenCreator, ServiceAccountUser, KeyAdmin ou WorkloadIdentityUser sur un SA privilégié permettent "
                 "d'obtenir ses droits (jeton, clé, rattachement à une ressource).",
       remediation="Restreindre la politique IAM des SA privilégiés à leurs seuls usages ; supprimer les accès "
                   "d'impersonation résiduels.")
def pe_sa_iam(c):
    # comptes du projet, puis comptes d'autres projets dotés de droits ici (Terraform, CI/CD d'un projet d'amorçage...)
    sas = c.get("iam.service_accounts")
    targets, unread, ext_unread = [], [], []
    for sa in sas:
        e = sa["email"]
        r = c.res(f"iam.sa_iam:{e}")
        if r.get("status") != "ok":
            unread.append(e)
            continue
        targets.append((e, r.get("data") or {}, True))
    for e, r in sorted(c.sub("iam.ext_sa_iam"), key=lambda x: x[0]):
        if r.get("status") != "ok":
            ext_unread.append(e)
            continue
        targets.append((e, r.get("data") or {}, False))
    ev_priv, ev_other, med, n_high = [], [], [], 0
    for e, pol, local in targets:
        priv = None
        for b in pol.get("bindings", []) or []:
            role = b.get("role", "")
            caps = sareach.role_caps(c, role)
            if not caps:
                continue
            cap = IMPERSONATION_ROLES.get(role) or "rôle comprenant " + ", ".join(
                p for p in sorted(caps) if p in IMPERSONATION_PERMS)
            cond = b.get("condition") or {}
            if cond and condition_expired(cond.get("expression"), c.now):
                continue  # liaison expirée : plus aucun droit
            for m in b.get("members", []) or []:
                if c.is_service_agent(m) or m == f"serviceAccount:{e}":
                    continue
                if priv is None:
                    priv = c.sa_privilege(e) or ""
                label, eff, kind = sareach.exploit(c, m, caps, local)
                ptext = priv
                if kind == "délégation":  # droits des comptes dont le compte cible obtient un jeton, pas les siens
                    dp = sareach.deleg_privilege(c, e)
                    ptext, eff = (dp["text"] if dp else ""), dp is not None
                if cond:
                    label, eff = sareach.EXPL_COND, False
                # accès attendu pour la fonction d'un compte (pipeline qui utilise le compte d'exécution d'un service
                # qu'il déploie...) : retiré, que le compte cible soit privilégié ou non
                lvl, why = profiles.access_verdict(c, m, e, role)
                row = profiles.with_target_function(c, profiles.with_function(c, {
                    "principal": m, "rôle": role, "capacité": cap, "exploitation": label, "SA cible": e,
                    "privilège du SA": ptext or "—", "rôles élevés": c.high_roles(m)}, "principal", verdict=why),
                    "SA cible")
                if lvl == profiles.HIGH:
                    n_high += 1
                    continue
                if lvl == profiles.MEDIUM and ptext and eff:
                    med.append(row)
                (ev_priv if ptext and eff and lvl is None else ev_other).append(row)
    if sas and len(unread) == len(sas):
        raise Missing(f"iam.sa_iam:{unread[0]}", c.st(f"iam.sa_iam:{unread[0]}"), c.res(f"iam.sa_iam:{unread[0]}").get("error", ""))
    notes = [f"Politique IAM illisible pour {len(unread)} SA"] if unread else []
    if ext_unread:
        notes.append(f"Politique IAM illisible pour {len(ext_unread)} compte(s) de service d'autres projets dotés de "
                     f"droits ici : {', '.join(ext_unread[:5])}" + (f" (+{len(ext_unread) - 5})" if len(ext_unread) > 5
                                                                    else ""))
    if c.st("crm.iam") == "ok":
        absent = sorted({b["member"].split(":", 1)[1] for b in c.bindings() if c.is_foreign_sa(b["member"])
                         and c.st(f"iam.ext_sa_iam:{b['member'].split(':', 1)[1]}") == "absent"})
        if absent:
            notes.append(f"Politique IAM non collectée pour {len(absent)} compte(s) de service d'autres projets dotés "
                         "de droits ici (collecte antérieure à gcpaudit 2.6 ou au-delà de la limite de collecte) : "
                         f"{', '.join(absent[:5])}" + (f" (+{len(absent) - 5})" if len(absent) > 5 else ""))
    notes += sareach.outside_notes(c, [e for e, _, _ in targets])
    notes += profiles.relief_notes(n_high, [r["SA cible"] for r in med])
    if not targets and not sas:
        return NA("Aucun compte de service")
    if ev_priv:
        return FAIL(f"{len(ev_priv)} accès d'impersonation vers des SA privilégiés", ev_priv + ev_other, notes,
                    counted=ev_priv)
    other = [r for r in ev_other if not any(r is x for x in med)]
    if other:
        return INFO(f"{len(other)} accès d'impersonation sans accès effectif à un SA privilégié", ev_other, notes)
    if med:
        return INFO(f"{len(med)} accès d'impersonation vers des SA privilégiés probablement attendu(s) pour la "
                    "fonction des comptes (à confirmer)", ev_other, notes)
    return PASS("Aucun droit d'impersonation au niveau des SA", notes=notes)


@check("PE-003", "privesc", "VM exécutées avec un compte de service privilégié et le scope cloud-platform", "high",
       ["CIS 4.2 (extension)", "MITRE ATT&CK T1552.005"],
       rationale="Le jeton du SA d'une VM est lisible par tout processus via le serveur de métadonnées "
                 "(169.254.169.254). Compromettre la VM (RCE applicative, SSH) donne les droits du SA.",
       remediation="Attacher un SA dédié à privilèges minimaux ; restreindre les scopes ; isoler les VM exposées.")
def pe_vm_sa(c):
    ev = []
    for i in c.instances(include_gke=True):
        for sa in i.get("serviceAccounts", []) or []:
            scopes = sa.get("scopes", []) or []
            if not any(s.endswith("/cloud-platform") for s in scopes):
                continue
            priv = c.sa_privilege(sa.get("email", ""))
            if priv:
                ev.append(profiles.with_function(c, {
                    "instance": i["name"], "zone": last(i.get("zone")), "compte de service": sa.get("email"),
                    "privilège": priv,
                    "IP publique": ", ".join(ac.get("natIP", "") for n in i.get("networkInterfaces", [])
                                             for ac in n.get("accessConfigs", []) or [] if ac.get("natIP")) or "—",
                    "nœud GKE": "oui" if c.is_gke_node(i) else "non"}, "compte de service"))
    if ev:
        return FAIL(f"{len(ev)} VM avec SA privilégié + cloud-platform", ev)
    return PASS("Aucune VM avec SA privilégié et scope complet")


@check("PE-004", "privesc", "Compte de service Cloud Build hérité non privilégié", "high",
       ["Cloud Build service account changes (2024)"],
       rationale="Le SA <N>@cloudbuild.gserviceaccount.com exécute les builds ; quiconque peut lancer un build "
                 "(cloudbuild.builds.create) obtient ses droits.",
       remediation="Utiliser un SA de build dédié à privilèges minimaux (--service-account) et retirer les rôles "
                   "élevés du SA Cloud Build hérité.")
def pe_cloudbuild(c):
    sa = f"{c.number}@cloudbuild.gserviceaccount.com"
    rows = [b for b in c.bindings() if b["member"] == f"serviceAccount:{sa}"]
    if not rows:
        return NA("SA Cloud Build hérité absent de la politique IAM")
    bad = [b for b in rows if b["role"] in PRIMITIVE or is_admin_role(b["role"])]
    ev = [{"rôle": b["role"], "portée": b["scope"]} for b in rows]
    dflt, notes = sareach.build_default_sa(c), []
    if c.st("cloudbuild.default_sa") == "ok":
        notes.append("Compte par défaut des builds : quiconque détient cloudbuild.builds.create l'utilise sans actAs "
                     "(voir PE-005)." if dflt == sa else
                     f"Le compte hérité n'est pas le compte par défaut des builds ({dflt}) : son usage exige actAs.")
    if bad:
        return FAIL(f"SA Cloud Build avec {', '.join(sorted({b['role'] for b in bad}))}", ev, notes)
    priv = c.sa_privilege(sa)
    if priv:
        return FAIL(f"SA Cloud Build privilégié : {priv}", ev, notes)
    return PASS("SA Cloud Build sans rôle d'administration", ev, notes)


@check("PE-005", "privesc", "Comptes de service privilégiés atteignables en contrôlant les ressources qui les exécutent",
       "high", ["Rhino Security Labs GCP privesc", "Google Cloud : rôle Service Account User (actAs)",
                "MITRE ATT&CK T1078.004"],
       rationale="Une VM, un nœud GKE, un build, un service Cloud Run, une fonction ou un cluster Dataproc s'exécute avec "
                 "un compte de service : prendre le contrôle de la ressource (métadonnées, OS Login, pods, script de "
                 "démarrage, build, nouvelle révision, job) donne le jeton de ce compte par rebond, parfois sans "
                 "détenir actAs sur lui (build du compte Cloud Build hérité, pods GKE, script de démarrage hébergé dans "
                 "Cloud Storage, VM Manager, Deployment Manager).",
       remediation="Retirer aux principaux concernés les droits de contrôle de ces ressources, ou rattacher aux "
                   "ressources un compte de service dédié au moindre privilège ; activer Workload Identity "
                   "(GKE_METADATA) sur GKE ; utiliser un compte de build dédié plutôt que le compte Cloud Build hérité "
                   "(contrainte cloudbuild.useBuildServiceAccount non appliquée) ; protéger en écriture les buckets des "
                   "scripts de démarrage.")
def pe_sa_reach(c):
    c.get("crm.iam")
    ws, unread, wnotes = sareach.workloads(c)
    if not ws:
        if unread:
            raise c.missing_from(unread)
        return NA("Aucune ressource exécutée avec un compte de service")
    fail, info, other = sareach.service_rows(c)
    fail, counted, med, n_high = profiles.sift(fail, lambda r: profiles.access_expectation(
        c, r["principal"], r["compte de service"]))
    info = [r for r in info if profiles.access_expectation(c, r["principal"], r["compte de service"]) is None]
    counted, med, info = ([profiles.with_target_function(c, profiles.with_function(
        c, r, "principal", verdict=profiles.access_verdict(c, r["principal"], r["compte de service"])[1]),
        "compte de service") for r in rows] for rows in (counted, med, info))
    fail = counted + med  # chemins probablement attendus : après les chemins comptés, sans être comptés
    notes = [f"Ressources non lues : {', '.join(unread)} (chemins correspondants non évalués)."] if unread else []
    notes += wnotes
    if any(t in ("gke-pods", "gke-hostnet") for w in ws for t in w["techs"]):
        notes.append("Droits Kubernetes (RBAC) non évalués : seuls les droits IAM sur les clusters GKE sont pris en "
                     "compte.")
    if other:
        notes.append(f"{other} autre(s) chemin(s) vers des comptes de service non privilégiés, ou dont le principal "
                     "détient déjà les rôles (non détaillés).")
    notes += sareach.outside_notes(c, sorted({w["sa"] for w in ws}))
    notes += inherited_note(c)
    notes += profiles.relief_notes(n_high, [r["compte de service"] for r in med])
    if counted:
        if info:
            notes.append(f"{len(info)} autre(s) chemin(s) sous condition (condition IAM, scopes limités ou pods "
                         "hostNetwork) : à vérifier.")
        return FAIL(f"{len({r['principal'] for r in counted})} principal(aux) peuvent obtenir "
                    f"{len({r['compte de service'] for r in counted})} compte(s) de service privilégié(s) en "
                    "contrôlant les ressources qui les exécutent", fail + info, notes, counted=counted)
    if med:
        return INFO(f"{len(med)} chemin(s) vers des comptes de service privilégiés probablement attendu(s) pour la "
                    "fonction des comptes (à confirmer)", med + info, notes)
    if info:
        return INFO(f"{len(info)} chemin(s) vers des comptes de service privilégiés, uniquement sous condition (à "
                    "vérifier)", info, notes)
    return PASS(f"Aucun chemin indirect vers un compte de service privilégié ({len(ws)} ressource(s) exécutée(s) avec un "
                "compte de service)", notes=notes)


@check("PE-006", "privesc", "Droits des comptes de service limités à leur fonction", "high",
       ["Moindre privilège", "MITRE ATT&CK T1078.004"],
       rationale="Un compte Terraform, un pipeline de déploiement ou un outil de sécurité a besoin de droits élevés "
                 "pour sa fonction, un compte d'exécution des seuls droits de son application : un droit au-delà (rôle "
                 "de base, portée plus large que nécessaire, compte de service privilégié qu'il ne déploie pas, droits "
                 "d'un compte hors production sur la production) ne sert qu'à l'attaquant qui compromet le pipeline, "
                 "le dépôt ou l'application.",
       remediation="Retirer les droits hors profil, restreindre au projet ou à la ressource ceux de portée excessive, "
                   "n'accorder actAs que sur les comptes d'exécution déployés ; déclarer dans la fiche de mission "
                   "(identity_profiles : profile, why, roles, projects, act_as) les droits supplémentaires justifiés.")
def pe_function_excess(c):
    c.get("crm.iam")
    xs = profiles.evaluated(c)
    if not xs:
        return NA("Aucun compte de service dont la fonction est identifiée (Terraform, CI/CD, exécution, outil)",
                  profiles.candidate_notes(c) + profiles.unmatched_notes(c))
    rows, n_ok = [], 0
    for x in xs:
        r, n = profiles.excess(c, x)
        rows += r
        n_ok += n
    notes = profiles.evaluated_notes(xs)
    if n_ok:
        notes.append(f"{n_ok} droit(s) attendu(s) pour la fonction des comptes, non détaillés (voir IAM-020).")
    hd = profiles.home_data(c, xs)
    if hd:
        notes.append(f"Lecture des objets Cloud Storage de leur propre projet par {len(hd)} compte(s) de pipeline, "
                     "attendue au niveau du projet (sources des builds, journaux, artefacts, état Terraform : fondation "
                     "de référence de Google) ; à restreindre aux buckets du pipeline si ce projet contient aussi des "
                     f"données métier : {', '.join(hd[:6])}" + (f" (+{len(hd) - 6})" if len(hd) > 6 else "") + ".")
    ef = profiles.entity_folders(c, xs)
    if ef:
        notes.append(f"Droits sur un dossier de {len(ef)} compte(s) Terraform d'entité, présumés porter sur le dossier "
                     "de leur entité : un droit sur le dossier d'une autre entité n'est pas jugé, à vérifier : "
                     f"{', '.join(ef[:6])}" + (f" (+{len(ef) - 6})" if len(ef) > 6 else "") + ".")
    out = profiles.outside(c, xs)
    if out:
        notes.append(f"{sum(n for _, n in out)} droit(s) de {len(out)} compte(s) d'autres projets, accordés hors de ce "
                     "projet et de ses ancêtres, non évalués ici (ils relèvent de l'audit de leur projet) : "
                     f"{', '.join(e for e, _ in out[:6])}" + (f" (+{len(out) - 6})" if len(out) > 6 else "") + ".")
    notes += profiles.candidate_notes(c) + profiles.unmatched_notes(c)
    notes += sareach.outside_notes(c, [x["email"] for x in xs])
    notes += inherited_note(c)
    fail = [r for r in rows if r["écart"] in profiles.FAIL_GAPS]
    if fail:
        return FAIL(f"{len(fail)} droit(s) au-delà de la fonction de {len({r['compte'] for r in fail})} compte(s) de "
                    "service", rows, notes, counted=fail)
    if rows:
        return INFO(f"{len(rows)} droit(s) à vérifier (condition IAM, domaine, définition de rôle non lue)", rows,
                    notes)
    return PASS(f"{len(xs)} compte(s) de service dont la fonction est identifiée, sans droit au-delà de leur fonction",
                notes=notes)


@check("PE-007", "privesc", "Comptes de déploiement obtenus uniquement par leur pipeline", "high",
       ["Poisoned pipeline execution", "Google Cloud : Workload Identity Federation", "MITRE ATT&CK T1078.004"],
       rationale="Le pipeline (déclencheur sur une branche protégée, identité fédérée restreinte au dépôt) est le seul "
                 "chemin prévu vers un compte de déploiement : un humain qui peut obtenir un jeton ou une clé du "
                 "compte ou lancer ses builds, un déclencheur sur toute branche ou sur une pull request sans "
                 "approbation, un pool d'identités fédérées entier, une clé ou une charge de travail qui s'exécute "
                 "avec le compte contournent la revue de code et donnent ses droits.",
       remediation="Retirer aux humains les droits d'usurpation et de build sur ces comptes (accès d'urgence par "
                   "Privileged Access Manager), restreindre les déclencheurs aux branches protégées et soumettre les "
                   "pull requests à approbation, restreindre l'identité fédérée au dépôt et à la branche, supprimer "
                   "les clés, ne pas attacher un compte de déploiement à une charge de travail ; déclarer les accès "
                   "prévus dans la fiche de mission (identity_profiles : access).")
def pe_function_access(c):
    c.get("crm.iam")
    xs = profiles.evaluated(c, privileged_only=True)
    if not xs:
        return NA("Aucun compte à privilèges légitimes identifié (Terraform, CI/CD, outil, compte d'urgence)",
                  profiles.candidate_notes(c) + profiles.unmatched_notes(c))
    rows, n_ok, admins, upol, ukeys = [], 0, 0, [], []
    for x in xs:
        a = profiles.access_paths(c, x)
        rows += a["rows"]
        n_ok += a["expected"]
        admins += a["admins"]
        if a["unread_policy"]:
            upol.append(x["email"])
        if a["unread_keys"]:
            ukeys.append(x["email"])
    notes = profiles.evaluated_notes(xs)
    if n_ok:
        notes.append(f"{n_ok} accès prévu(s) (déclencheurs sur branche désignée, identités fédérées, comptes de "
                     "pipeline, accès déclarés) : protection des branches et revue de code dans le dépôt non visibles, "
                     "à vérifier.")
    if admins:
        notes.append(f"{admins} accès d'administrateurs (Owner, administrateurs de l'IAM), qui peuvent déjà s'accorder "
                     "ces droits, non listés.")
    if upol:
        notes.append(f"Politique IAM non lue pour {len(upol)} compte(s) : {', '.join(upol[:5])}" +
                     (f" (+{len(upol) - 5})" if len(upol) > 5 else "") + ".")
    if ukeys:
        notes.append(f"Clés non lues pour {len(ukeys)} compte(s) (comptes d'autres projets ou clés illisibles) : "
                     f"{', '.join(ukeys[:5])}" + (f" (+{len(ukeys) - 5})" if len(ukeys) > 5 else "") + ".")
    notes += inherited_note(c)
    fail = [r for r in rows if r["écart"] in profiles.ACC_FAIL]
    if fail:
        return FAIL(f"{len(fail)} accès non prévu(s) à {len({r['compte'] for r in fail})} compte(s) à privilèges "
                    "légitimes, hors de leur pipeline", rows, notes, counted=fail)
    if rows:
        return INFO(f"{len(rows)} accès à vérifier (condition IAM, déclencheur Pub/Sub ou webhook)", rows, notes)
    return PASS(f"{len(xs)} compte(s) à privilèges légitimes obtenus uniquement par les accès prévus", notes=notes)


@check("IAM-020", "iam", "Fonction des comptes de service (classification)", "info",
       ["Revue des accès", "Moindre privilège"],
       rationale="Les droits élevés d'un compte Terraform, d'un pipeline ou d'un outil de sécurité sont attendus : "
                 "ils ne sont pas signalés comme des vulnérabilités. La fonction de chaque compte est déduite de "
                 "son usage (déclencheur, identité fédérée, déploiements, charges de travail), de la forme de ses "
                 "droits et de son nom ; cette classification doit être confirmée.",
       remediation="Vérifier la fonction déduite de chaque compte ; confirmer ou corriger dans la fiche de mission "
                   "(identity_profiles : profile, why), qui l'emporte sur la classification.")
def iam_sa_function(c):
    c.get("crm.iam")
    xs = profiles.accounts(c)
    priv = [x for x in xs if x["conf"] != profiles.CONF_LOW and profiles.PROFILES[x["profile"]]["privileged"]]
    low = [x for x in xs if x["conf"] == profiles.CONF_LOW]
    run = [x for x in xs if x["conf"] != profiles.CONF_LOW and x["profile"] == "runtime"]
    notes = []
    if run:
        notes.append(f"{len(run)} compte(s) d'exécution (charges de travail) : droits évalués par PE-006, sans retrait "
                     "dans les autres contrôles.")
    notes += profiles.unmatched_notes(c)
    if not priv and not low:
        return NA("Aucun compte à privilèges légitimes identifié (Terraform, CI/CD, outil, compte d'urgence)", notes)
    rows = [{"compte": x["email"], profiles.FUNCTION_COL: profiles.function_label(x, qualified=False),
             "confiance": profiles.conf_text(x), "indices": " ; ".join(x["reasons"]),
             "droits attendus": (", ".join(profiles.expected_rights(c, x)) or "—") if x in priv else "—"}
            for x in priv + low]
    return INFO(f"{len(priv)} compte(s) à privilèges légitimes identifié(s), {len(low)} à qualifier", rows, notes)
