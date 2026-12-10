"""Cloud Storage, Cloud SQL, BigQuery, KMS, Secret Manager."""
from __future__ import annotations

import collections
import re

from .. import lifecycle
from ..model import FAIL, INFO, NA, PASS, PUBLIC_MEMBERS, Missing, check, last, public_bindings


def per_resource(c, items, keyfmt, name):
    """Lit les sous-résultats ; lève Missing si tous illisibles, renvoie (ok: [(item, data)], notes)."""
    ok, bad = [], []
    for it in items:
        k = keyfmt(it)
        r = c.res(k)
        if r.get("status") == "ok":
            ok.append((it, r.get("data") or {}))
        else:
            bad.append((k, r))
    if items and not ok:
        k, r = bad[0]
        raise Missing(k, r.get("status", "absent"), r.get("error", ""))
    notes = [f"{name} illisible pour {len(bad)} ressource(s)"] if bad else []
    return ok, notes


# ===================================================================== CLOUD STORAGE
def website(b) -> str:
    """« oui » si le bucket est configuré en site web statique (page d'accueil ou page d'erreur), « non » sinon."""
    w = b.get("website")
    return "oui" if isinstance(w, dict) and (w.get("mainPageSuffix") or w.get("notFoundPage")) else "non"


# Site web statique : seule une lecture par allUsers est attendue (procédure Google « Host a static website »)
SITE_READ_ROLES = ("roles/storage.objectViewer", "roles/storage.legacyObjectReader", "roles/storage.legacyBucketReader",
                   "defaultObjectAcl READER")
SITE_NOTE = ("Site web statique (procédure Google « Host a static website ») : la lecture publique est voulue. CIS 5.1 proscrit tout accès public, y compris celui-ci. Le rôle Storage Object Viewer permet aussi de lister tous les objets : vérifier que le bucket ne contient que des fichiers destinés à être publiés.")
SITE_EXC = "site web statique (exception attendue)"


def _site_read(e) -> bool:
    """Ligne de GCS-001 qui relève d'un site web statique : bucket configuré en site web, lu par allUsers, sans
    écriture."""
    return e["site web"] == "oui" and e["membre"] == "allUsers" and e["rôle"] in SITE_READ_ROLES


@check("GCS-001", "storage", "Aucun bucket accessible publiquement", "high", ["CIS 5.1"],
       rationale="allUsers / allAuthenticatedUsers sur un bucket expose son contenu (et parfois l'écriture) à "
                 "Internet : fuite de données, hébergement de contenu malveillant.",
       remediation="gcloud storage buckets remove-iam-policy-binding gs://<B> --member=allUsers --role=<rôle> ; "
                   "gcloud storage buckets update gs://<B> --public-access-prevention")
def gcs_public(c):
    bk = c.get("storage.buckets")
    if not bk:
        return NA("Aucun bucket")
    ok, notes = per_resource(c, bk, lambda b: f"storage.iam:{b['name']}", "Politique IAM")
    # PAP effectif : « enforced » sur le bucket, ou « inherited » sous la contrainte d'organisation appliquée
    org_pap = c.orgpol("storage.publicAccessPrevention")
    ev = []
    for b, pol in ok:
        pap = (b.get("iamConfiguration") or {}).get("publicAccessPrevention", "inherited")
        blocked = pap == "enforced" or (pap in ("inherited", "unspecified") and org_pap is True)
        for role, m in public_bindings(pol):
            ev.append({"bucket": b["name"], "rôle": role, "membre": m,
                       "public access prevention": pap + (" (contrainte d'organisation appliquée)"
                                                          if pap != "enforced" and org_pap is True else ""),
                       "effectif": "bloqué par PAP" if blocked else "PUBLIC", "site web": website(b)})
    acl_unread = 0
    for b in bk:
        k = f"storage.default_acl:{b['name']}"
        if c.st(k) not in ("ok", "absent"):
            acl_unread += 1
        for a in (c.opt(k) or {}).get("items", []) or []:
            if a.get("entity") in ("allUsers", "allAuthenticatedUsers"):
                pap = (b.get("iamConfiguration") or {}).get("publicAccessPrevention", "")
                blocked = pap == "enforced" or (pap in ("inherited", "unspecified", "") and org_pap is True)
                ev.append({"bucket": b["name"], "rôle": f"defaultObjectAcl {a.get('role')}", "membre": a["entity"],
                           "public access prevention": pap, "effectif": "bloqué par PAP" if blocked else
                           "nouveaux objets publics", "site web": website(b)})
    if acl_unread:
        notes.append(f"ACL par défaut des objets illisibles pour {acl_unread} bucket(s).")
    if org_pap is None and any(e["effectif"] != "bloqué par PAP" for e in ev):
        notes.append("Contrainte storage.publicAccessPrevention illisible : un PAP imposé par l'organisation "
                     "neutraliserait ces liaisons (à vérifier).")
    real = [e for e in ev if e["effectif"] != "bloqué par PAP"]
    notes.append("ACL individuelles d'objets non évaluées (buckets en accès fin) : voir GCS-002.")
    # site web statique lu par allUsers sans écriture : publication voulue, à confirmer (modèle KMS-001) ; un bucket
    # dont une seule liaison sort de ce cadre (écriture, allAuthenticatedUsers) reste public
    pub = {e["bucket"] for e in real if not _site_read(e)}
    sites = {e["bucket"] for e in real} - pub
    site_obs = f"{len(sites)} bucket(s) de site web statique lisible(s) publiquement : publication à confirmer"
    if pub:
        return FAIL(f"{len(pub)} bucket(s) public(s)" + (f" ; {site_obs}" if sites else ""), ev,
                    notes + ([SITE_NOTE] if sites else []))
    if sites:
        return INFO(site_obs, ev, notes + [SITE_NOTE])
    return PASS(f"Aucun bucket public sur {len(bk)}", ev, notes)


@check("GCS-002", "storage", "Accès uniforme au niveau du bucket (uniform bucket-level access)", "medium", ["CIS 5.2"],
       rationale="Avec les ACL fines, un objet peut être rendu public individuellement sans que la politique IAM du "
                 "bucket ne le montre ; l'accès uniforme ne laisse que l'IAM.",
       remediation="gcloud storage buckets update gs://<B> --uniform-bucket-level-access ; appliquer "
                   "storage.uniformBucketLevelAccess.")
def gcs_ubla(c):
    bk = c.get("storage.buckets")
    if not bk:
        return NA("Aucun bucket")
    ev = [{"bucket": b["name"], "emplacement": b.get("location")} for b in bk
          if not (b.get("iamConfiguration") or {}).get("uniformBucketLevelAccess", {}).get("enabled")]
    if ev:
        return FAIL(f"{len(ev)}/{len(bk)} bucket(s) en ACL fines", ev)
    return PASS(f"Accès uniforme sur les {len(bk)} bucket(s)")


@check("GCS-003", "storage", "Prévention de l'accès public imposée au niveau organisation (état effectif)", "low",
       ["Bonne pratique GCS", "storage.publicAccessPrevention"],
       rationale="Public Access Prevention configuré bucket par bucket ne protège pas les buckets futurs ni ceux dont "
                 "le réglage est modifié : la contrainte d'organisation storage.publicAccessPrevention l'impose à tous.",
       remediation="gcloud resource-manager org-policies enable-enforce storage.publicAccessPrevention "
                   "--organization=<ORG_ID> (ou --project) ; à défaut gcloud storage buckets update gs://<B> "
                   "--public-access-prevention")
def gcs_pap(c):
    bk = c.get("storage.buckets")
    if not bk:
        return NA("Aucun bucket")
    op = c.orgpol("storage.publicAccessPrevention")
    # un site web statique ne peut pas avoir de PAP (il deviendrait inaccessible) : exception attendue
    ev = [{"bucket": b["name"], "publicAccessPrevention (bucket)": (b.get("iamConfiguration") or {}).get("publicAccessPrevention", "inherited"),
           "effectif": "imposé (contrainte)" if op else ("protégé (bucket)" if (b.get("iamConfiguration") or {}).get("publicAccessPrevention") == "enforced"
                                                         else SITE_EXC if website(b) == "oui" else "NON protégé")}
          for b in bk]
    unprot = [e for e in ev if e["effectif"] == "NON protégé"]
    sites = [e for e in ev if e["effectif"] == SITE_EXC]
    if op is True:
        return PASS("Contrainte storage.publicAccessPrevention appliquée : PAP effectif sur tous les buckets", ev)
    if op is False:
        if unprot:
            return FAIL(f"Contrainte d'organisation non appliquée ; {len(unprot)}/{len(bk)} bucket(s) sans PAP", ev)
        if sites:
            return INFO(f"Contrainte d'organisation non appliquée dans un projet qui héberge {len(sites)} site(s) web "
                        "statique(s) : exception attendue (la prévention de l'accès public rendrait le site inaccessible)",
                        ev)
        return FAIL(f"PAP configuré uniquement au niveau des {len(bk)} bucket(s) (contrainte d'organisation non "
                    "appliquée) : les nouveaux buckets ne sont pas protégés", ev)
    notes = ["Contrainte d'organisation illisible : évaluation sur la seule configuration des buckets."]
    if unprot:
        return FAIL(f"{len(unprot)}/{len(bk)} bucket(s) sans PAP", ev, notes)
    if sites:
        return INFO(f"{len(sites)} site(s) web statique(s) sans PAP (exception attendue)" +
                    (f", PAP sur les {len(bk) - len(sites)} autre(s) bucket(s)" if len(bk) > len(sites) else ""), ev, notes)
    return PASS(f"PAP au niveau des {len(bk)} bucket(s)", ev, notes)


@check("GCS-004", "storage", "Versioning des objets", "low", ["Prowler cloudstorage_bucket_versioning_enabled"],
       rationale="Le versioning conserve les versions écrasées ou supprimées (erreur, ransomware) ; le soft delete "
                 "(GCS-008) ne couvre que les suppressions et pour une durée limitée.",
       remediation="gcloud storage buckets update gs://<B> --versioning (avec règle de cycle de vie sur les "
                   "versions non courantes)")
def gcs_protect(c):
    bk = c.get("storage.buckets")
    if not bk:
        return NA("Aucun bucket")
    ev = [{"bucket": b["name"], "rétention": "oui" if (b.get("retentionPolicy") or {}).get("retentionPeriod") else "non"}
          for b in bk if not (b.get("versioning") or {}).get("enabled")]
    if ev:
        return FAIL(f"{len(ev)}/{len(bk)} bucket(s) sans versioning", ev)
    return PASS(f"Versioning actif sur les {len(bk)} bucket(s)")


# ===================================================================== CLOUD SQL
def sql_instances(c):
    return c.get("sql.instances") or []


def sql_row(i, **kw):
    return {"instance": i["name"], "moteur": i.get("databaseVersion", ""), "région": i.get("region", ""), **kw}


@check("SQL-001", "sql", "Instances Cloud SQL sans IP publique", "medium", ["CIS 6.6"],
       rationale="Une IP publique expose le moteur de base de données à Internet (filtré seulement par les réseaux "
                 "autorisés).",
       remediation="gcloud sql instances patch <I> --no-assign-ip --network=<VPC> (IP privée) ; appliquer "
                   "sql.restrictPublicIp.")
def sql_public_ip(c):
    ins = sql_instances(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    ev = [sql_row(i, **{"IP publique": ", ".join(a.get("ipAddress") for a in i.get("ipAddresses", []) or []
                                                 if a.get("type") == "PRIMARY")})
          for i in ins if (i.get("settings", {}).get("ipConfiguration") or {}).get("ipv4Enabled")]
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) avec IP publique", ev)
    return PASS(f"Aucune IP publique sur les {len(ins)} instance(s)")


@check("SQL-002", "sql", "Réseaux autorisés Cloud SQL sans 0.0.0.0/0", "high", ["CIS 6.5"],
       rationale="Un réseau autorisé 0.0.0.0/0 rend la base joignable par tout Internet (brute force, exploitation).",
       remediation="gcloud sql instances patch <I> --authorized-networks=<plages précises> ou --clear-authorized-networks")
def sql_any(c):
    ins = sql_instances(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    ev, idle = [], []
    for i in ins:
        ipc = i.get("settings", {}).get("ipConfiguration") or {}
        wide = []
        for n in ipc.get("authorizedNetworks", []) or []:
            v = n.get("value", "")
            pref = int(v.split("/")[1]) if "/" in v else 32
            if v in ("0.0.0.0/0", "::/0") or pref < 8:
                wide.append(n)
        if not wide:
            continue
        # réseaux autorisés sans effet : connecteurs Cloud SQL imposés (ils désactivent les réseaux autorisés) ou
        # pas d'IP publique (ils ne valent alors que pour l'IP privée, depuis des adresses non RFC 1918 du VPC)
        if _connectors_only(i) or not ipc.get("ipv4Enabled"):
            idle.append(i["name"])
            continue
        cert = "exigé" if ssl_mode(ipc) == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" else "non"
        ev += [sql_row(i, réseau=n.get("value", ""), nom=n.get("name", ""),
                       **{"IP publique": "oui", "certificat client": cert}) for n in wide]
    notes = [f"{len(idle)} instance(s) avec un réseau autorisé trop large mais sans effet (IP publique désactivée ou "
             f"connecteurs Cloud SQL imposés), à nettoyer : {', '.join(idle)}"] if idle else []
    if ev:
        return FAIL(f"{len({e['instance'] for e in ev})} instance(s) ouverte(s) à Internet", ev, notes)
    return PASS("Aucun réseau autorisé trop large", notes=notes)


def ssl_mode(ipc) -> str:
    """sslMode effectif : la valeur explicite, sinon requireSsl (hérité) qui impose aussi un certificat client."""
    return ipc.get("sslMode") or ("TRUSTED_CLIENT_CERTIFICATE_REQUIRED" if ipc.get("requireSsl") else
                                  "ALLOW_UNENCRYPTED_AND_ENCRYPTED")


def _connectors_only(i) -> bool:
    """connectorEnforcement=REQUIRED : seuls les connecteurs Cloud SQL (Auth Proxy, connecteurs de langage, chiffrés
    en TLS et autorisés par IAM) sont acceptés ; les réseaux autorisés sont désactivés."""
    return (i.get("settings") or {}).get("connectorEnforcement") == "REQUIRED"


@check("SQL-003", "sql", "Connexions chiffrées imposées (SSL/TLS)", "medium", ["CIS 6.4"],
       rationale="Sans obligation TLS, identifiants et données circulent en clair entre clients et base.",
       remediation="gcloud sql instances patch <I> --ssl-mode=ENCRYPTED_ONLY (ou TRUSTED_CLIENT_CERTIFICATE_REQUIRED)")
def sql_ssl(c):
    ins = sql_instances(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    ev, conn = [], []
    for i in ins:
        ipc = i.get("settings", {}).get("ipConfiguration") or {}
        mode = ssl_mode(ipc)
        if mode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED" and not ipc.get("requireSsl"):
            if _connectors_only(i):  # connecteurs imposés : connexions chiffrées (TLS) quel que soit sslMode
                conn.append(i["name"])
                continue
            ev.append(sql_row(i, sslMode=mode))
    notes = [f"{len(conn)} instance(s) en sslMode ALLOW_UNENCRYPTED_AND_ENCRYPTED mais avec connecteurs Cloud SQL "
             f"imposés (connexions chiffrées) : {', '.join(conn)}"] if conn else []
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) acceptant des connexions non chiffrées", ev, notes)
    return PASS(f"TLS imposé sur les {len(ins)} instance(s)", notes=notes)


@check("SQL-004", "sql", "Sauvegardes automatiques activées", "medium", ["CIS 6.7"],
       rationale="Sans sauvegarde automatique ni PITR, une suppression ou un chiffrement malveillant est définitif.",
       remediation="gcloud sql instances patch <I> --backup-start-time=02:00 --enable-point-in-time-recovery")
def sql_backup(c):
    ins = [i for i in sql_instances(c) if i.get("instanceType") not in ("READ_REPLICA_INSTANCE", "ON_PREMISES_INSTANCE")]
    if not ins:
        return NA("Aucune instance primaire Cloud SQL")
    ev = []
    for i in ins:
        bc = i.get("settings", {}).get("backupConfiguration") or {}
        if not bc.get("enabled"):
            ev.append(sql_row(i, sauvegarde="désactivée"))
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) sans sauvegarde automatique", ev)
    return PASS(f"Sauvegardes automatiques actives sur les {len(ins)} instance(s)")


# (flag, valeur attendue (fonction), défaut Cloud SQL, réf CIS, libellé attendu)
def _on(v):
    return str(v).lower() in ("on", "true", "1")


def _off(v):
    return str(v).lower() in ("off", "false", "0")


FLAGS = {
    "MYSQL": [
        ("skip_show_database", _on, "off", "CIS 6.1.2", "on"),
        ("local_infile", _off, None, "CIS 6.1.3", "off"),
    ],
    "POSTGRES": [
        ("log_error_verbosity", lambda v: str(v).lower() in ("default", "verbose"), "default", "CIS 6.2.1", "default|verbose"),
        ("log_connections", _on, "off", "CIS 6.2.2", "on"),
        ("log_disconnections", _on, "off", "CIS 6.2.3", "on"),
        ("log_statement", lambda v: str(v).lower() in ("ddl", "mod", "all"), "none", "CIS 6.2.4", "ddl"),
        ("log_min_messages", lambda v: str(v).lower() in ("warning", "error", "log", "fatal", "panic"), "warning", "CIS 6.2.5", "≥ warning"),
        ("log_min_error_statement", lambda v: str(v).lower() in ("error", "log", "fatal", "panic"), "error", "CIS 6.2.6", "≥ error"),
        ("log_min_duration_statement", lambda v: str(v) == "-1", "-1", "CIS 6.2.7", "-1"),
        ("cloudsql.enable_pgaudit", _on, "off", "CIS 6.2.8", "on"),
    ],
    "SQLSERVER": [
        ("external scripts enabled", _off, "off", "CIS 6.3.1", "off"),
        ("cross db ownership chaining", _off, "off", "CIS 6.3.2", "off"),
        ("user connections", lambda v: str(v) == "0", "0", "CIS 6.3.3", "0"),
        ("user options", lambda v: v in (None, ""), None, "CIS 6.3.4", "non défini"),
        ("remote access", _off, "on", "CIS 6.3.5", "off"),
        ("3625", _on, "off", "CIS 6.3.6", "on"),
        ("contained database authentication", _off, "off", "CIS 6.3.7", "off"),
    ],
}


def _flag_check(c, engine):
    ins = [i for i in sql_instances(c) if i.get("databaseVersion", "").startswith(engine)]
    if not ins:
        return NA(f"Aucune instance {engine}")
    ev = []
    for i in ins:
        flags = {f.get("name"): f.get("value") for f in i.get("settings", {}).get("databaseFlags", []) or []}
        ver = i.get("databaseVersion", "")
        for name, ok, default, ref, exp in FLAGS[engine]:
            if name in flags:
                val, src = flags[name], "défini"
            else:
                if name == "local_infile":  # défaut MySQL : ON en 5.x, OFF en 8.x
                    default = "on" if re.match(r"MYSQL_5", ver) else "off"
                val, src = default, "défaut"
            if name == "user options" and name not in flags:
                continue
            if not ok(val):
                ev.append(sql_row(i, paramètre=name, valeur=f"{val} ({src})", attendu=exp, réf=ref))
    if ev:
        return FAIL(f"{len(ev)} paramètre(s) non conforme(s) sur {len({e['instance'] for e in ev})}/{len(ins)} instance(s)", ev,
                    ["Les valeurs absentes sont évaluées sur la valeur par défaut Cloud SQL."])
    return PASS(f"Paramètres conformes sur les {len(ins)} instance(s) {engine}")


@check("SQL-005", "sql", "Paramètres de sécurité MySQL", "low", ["CIS 6.1.2", "CIS 6.1.3"],
       rationale="skip_show_database limite l'énumération des bases ; local_infile=off empêche la lecture de fichiers "
                 "client via LOAD DATA LOCAL.",
       remediation="gcloud sql instances patch <I> --database-flags=skip_show_database=on,local_infile=off "
                   "(attention : --database-flags remplace l'ensemble des flags)")
def sql_mysql(c):
    return _flag_check(c, "MYSQL")


@check("SQL-006", "sql", "Paramètres de journalisation PostgreSQL", "low", [f"CIS 6.2.{n}" for n in range(1, 9)],
       rationale="Les flags log_* et pgaudit tracent connexions, DDL et erreurs : indispensables à l'investigation.",
       remediation="gcloud sql instances patch <I> --database-flags=log_connections=on,log_disconnections=on,"
                   "log_statement=ddl,cloudsql.enable_pgaudit=on,...")
def sql_pg(c):
    return _flag_check(c, "POSTGRES")


@check("SQL-007", "sql", "Paramètres de sécurité SQL Server", "low", [f"CIS 6.3.{n}" for n in range(1, 8)],
       rationale="external scripts, cross db ownership chaining, remote access et contained database authentication "
                 "élargissent la surface d'attaque ; le trace flag 3625 masque les détails d'erreur.",
       remediation="gcloud sql instances patch <I> --database-flags=\"remote access\"=off,3625=on,...")
def sql_mssql(c):
    return _flag_check(c, "SQLSERVER")


@check("SQL-008", "sql", "Versions de moteur supportées", "medium", ["Cycle de vie Cloud SQL"],
       rationale="Les versions hors support communautaire ne reçoivent plus de correctifs de sécurité (support étendu "
                 "Cloud SQL payant au mieux).",
       remediation="Planifier la mise à niveau majeure (gcloud sql instances patch <I> --database-version=...)")
def sql_eol(c):
    ins = sql_instances(c)
    if not ins:
        return NA("Aucune instance Cloud SQL")
    now, ev, known = lifecycle.today(c), [], []
    for i in ins:
        d = lifecycle.cloudsql_date(i.get("databaseVersion", ""))
        if d is None:
            continue
        known.append((i.get("databaseVersion", ""), d))
        if d <= now:
            ev.append(sql_row(i, **{"support standard jusqu'au": d}))
    notes = ["Fin du support standard Cloud SQL = début du support étendu payant (calendrier Cloud SQL relevé le "
             "2026-12-04)."] + lifecycle.soon_note(c, known)
    if ev:
        return FAIL(f"{len(ev)}/{len(ins)} instance(s) sur une version hors support", ev, notes)
    return PASS("Versions supportées : " + ", ".join(sorted({i.get('databaseVersion', '') for i in ins})), notes=notes)


# ===================================================================== BIGQUERY
@check("BQ-001", "bigquery", "Aucun dataset BigQuery public", "high", ["CIS 7.1"],
       rationale="Un dataset partagé avec allUsers / allAuthenticatedUsers est lisible par n'importe qui.",
       remediation="Retirer l'entrée d'accès publique : bq update --source <dataset.json> <PROJET>:<DATASET> ; "
                   "appliquer iam.allowedPolicyMemberDomains.")
def bq_public(c):
    ds = c.get("bigquery.datasets")
    if not ds:
        return NA("Aucun dataset")
    ok, notes = per_resource(c, ds, lambda d: f"bigquery.dataset:{d['datasetReference']['datasetId']}", "Dataset")
    ev = []
    for d, full in ok:
        for a in full.get("access", []) or []:
            who = a.get("specialGroup") or a.get("iamMember") or ""
            if who in ("allAuthenticatedUsers",) or who in PUBLIC_MEMBERS:
                ev.append({"dataset": d["datasetReference"]["datasetId"], "rôle": a.get("role", ""), "membre": who})
    if ev:
        return FAIL(f"{len({e['dataset'] for e in ev})} dataset(s) public(s)", ev, notes)
    return PASS(f"Aucun dataset public sur {len(ds)}", notes=notes)


@check("BQ-002", "bigquery", "Chiffrement CMEK par défaut des datasets", "info", ["CIS 7.2", "CIS 7.3"],
       rationale="Une clé CMEK par défaut donne au client la maîtrise du chiffrement des tables créées.",
       remediation="bq update --default_kms_key=<KEY> <PROJET>:<DATASET>")
def bq_cmek(c):
    ds = c.get("bigquery.datasets")
    if not ds:
        return NA("Aucun dataset")
    ok, notes = per_resource(c, ds, lambda d: f"bigquery.dataset:{d['datasetReference']['datasetId']}", "Dataset")
    without = [d["datasetReference"]["datasetId"] for d, full in ok if not (full.get("defaultEncryptionConfiguration") or {}).get("kmsKeyName")]
    return INFO(f"{len(ok) - len(without)}/{len(ok)} dataset(s) avec CMEK par défaut",
                [{"dataset sans CMEK": n} for n in without], notes + ["Chiffrement table par table non évalué."])


# ===================================================================== KMS
def kms_keys(c):
    rings = c.get("kms.keyrings")
    keys, bad = [], []
    for kr in rings:
        r = c.res(f"kms.keys:{kr['name']}")
        if r.get("status") == "ok":
            keys += r.get("data") or []
        else:
            bad.append(kr["name"])
    if rings and len(bad) == len(rings):
        raise Missing(f"kms.keys:{bad[0]}", c.st(f"kms.keys:{bad[0]}"))
    notes = [f"Clés illisibles pour {len(bad)} trousseau(x)"] if bad else []
    fl = c.res("kms.keyrings").get("failed_locations")
    if fl:
        notes.append(f"{len(fl)} région(s) KMS non lues")
    return rings, keys, notes


@check("KMS-001", "kms", "Aucune clé ou trousseau KMS accessible publiquement", "high", ["CIS 1.9"],
       rationale="Une clé KMS publique permet à n'importe qui de chiffrer/déchiffrer ou d'en lire les métadonnées.",
       remediation="gcloud kms keys remove-iam-policy-binding <KEY> --keyring=<KR> --location=<L> --member=allUsers --role=<rôle>")
def kms_public(c):
    rings, keys, notes = kms_keys(c)
    if not rings:
        return NA("Aucun trousseau KMS")
    ev, unread = [], []
    pols = [(kr["name"], f"kms.ring_iam:{kr['name']}") for kr in rings] + \
           [(k["name"], f"kms.key_iam:{k['name']}") for k in keys]
    for name, key in pols:
        if c.st(key) != "ok":
            unread.append(key)
            continue
        for role, m in public_bindings(c.opt(key)):
            ev.append({"ressource": name, "rôle": role, "membre": m})
    if unread:
        notes = notes + [f"Politique IAM illisible pour {len(unread)}/{len(pols)} trousseau(x) ou clé(s)."]
    if ev and all(e["rôle"] == "roles/cloudkms.publicKeyViewer" for e in ev):
        # lecture de la seule clé publique d'une clé asymétrique (vérification de signature) : publication
        # souvent voulue, sans accès aux opérations de chiffrement ni de signature
        return INFO(f"{len(ev)} liaison(s) publique(s) limitée(s) à la lecture de clés publiques (publicKeyViewer) : "
                    "publication à confirmer", ev, notes + ["CIS 1.9 proscrit toute liaison publique, y compris celle-ci."])
    if ev:
        return FAIL(f"{len(ev)} liaison(s) publique(s)", ev, notes)
    if pols and len(unread) == len(pols):
        raise c.missing_from(unread)
    return PASS(f"Aucun accès public ({len(rings)} trousseau(x), {len(keys)} clé(s))", notes=notes)


@check("KMS-002", "kms", "Rotation automatique des clés symétriques ≤ 90 jours", "low", ["CIS 1.10"],
       rationale="La rotation limite le volume de données protégé par une même version de clé.",
       remediation="gcloud kms keys update <KEY> --keyring=<KR> --location=<L> --rotation-period=90d "
                   "--next-rotation-time=<date>")
def kms_rotation(c):
    rings, keys, notes = kms_keys(c)
    sym = [k for k in keys if k.get("purpose") == "ENCRYPT_DECRYPT" and (k.get("primary") or {}).get("state") == "ENABLED"]
    if not sym:
        return NA("Aucune clé symétrique active")
    ev = []
    for k in sym:
        rp = k.get("rotationPeriod")
        secs = int(rp.rstrip("s").split(".")[0]) if rp else None
        if secs is None or secs > 90 * 86400:
            ev.append({"clé": "/".join(k["name"].split("/")[-3::2]), "rotation": f"{secs // 86400} j" if secs else "aucune",
                       "protection": (k.get("versionTemplate") or {}).get("protectionLevel", "")})
    if ev:
        return FAIL(f"{len(ev)}/{len(sym)} clé(s) sans rotation ≤ 90 j", ev, notes)
    return PASS(f"Rotation ≤ 90 j sur les {len(sym)} clé(s) symétrique(s)", notes=notes)


@check("KMS-003", "kms", "Séparation des tâches KMS (administration / usage des clés)", "medium", ["CIS 1.11"],
       rationale="Un principal administrateur KMS et utilisateur des clés peut détourner ou détruire la protection "
                 "des données sans contrôle croisé.",
       remediation="Ne pas attribuer roles/cloudkms.admin avec roles/cloudkms.cryptoKey* au même principal.")
def kms_sod(c):
    by = collections.defaultdict(set)
    for b in c.bindings():
        by[b["member"]].add(b["role"])
    use = {"roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyEncrypter",
           "roles/cloudkms.cryptoKeyDecrypter"}
    ev = [{"membre": m, "rôles": ", ".join(sorted(r & (use | {"roles/cloudkms.admin"})))} for m, r in by.items()
          if "roles/cloudkms.admin" in r and r & use and not c.is_service_agent(m)]
    if ev:
        return FAIL(f"{len(ev)} principal(aux) cumulant administration et usage", ev)
    return PASS("Aucun cumul cloudkms.admin / cryptoKey* au niveau projet")


# ===================================================================== SECRET MANAGER
@check("SM-001", "kms", "Aucun secret Secret Manager accessible publiquement", "critical", ["Bonne pratique Secret Manager"],
       rationale="Une liaison publique sur un secret expose sa valeur (secretAccessor) ou ses métadonnées.",
       remediation="gcloud secrets remove-iam-policy-binding <SECRET> --member=allUsers --role=<rôle>")
def sm_public(c):
    s = c.get("secretmanager.secrets")
    if not s:
        return NA("Aucun secret")
    ok, notes = per_resource(c, s, lambda x: f"secretmanager.iam:{x['name']}", "Politique IAM")
    ev = [{"secret": last(x["name"]), "rôle": role, "membre": m} for x, pol in ok for role, m in public_bindings(pol)]
    if ev:
        return FAIL(f"{len(ev)} liaison(s) publique(s)", ev, notes)
    return PASS(f"Aucun accès public sur {len(s)} secret(s)", notes=notes)


@check("SM-002", "kms", "Accès aux secrets accordé au niveau projet", "medium", ["Moindre privilège Secret Manager"],
       rationale="roles/secretmanager.secretAccessor (ou admin) au niveau projet donne la lecture de TOUS les secrets.",
       remediation="Attribuer secretAccessor secret par secret : gcloud secrets add-iam-policy-binding <SECRET> ...")
def sm_project_access(c):
    roles = {"roles/secretmanager.secretAccessor", "roles/secretmanager.admin"}
    ev = [{"membre": b["member"], "rôle": b["role"], "portée": b["scope"], "condition": b["condition"]}
          for b in c.bindings() if b["role"] in roles and not c.is_service_agent(b["member"])]
    hard = [e for e in ev if not e["condition"]]
    if hard:
        return FAIL(f"{len(hard)} principal(aux) lisant tous les secrets", ev)
    if ev:
        return INFO(f"{len(ev)} accès aux secrets au niveau projet, tous sous condition IAM (à vérifier : la condition "
                    "peut restreindre les secrets lisibles)", ev)
    return PASS("Aucun accès global aux secrets au niveau projet")


@check("SM-003", "kms", "Rotation planifiée des secrets", "info", ["Bonne pratique Secret Manager"],
       rationale="Une rotation planifiée (topic Pub/Sub de rotation) limite la durée de validité d'un secret volé.",
       remediation="gcloud secrets update <SECRET> --next-rotation-time=<date> --rotation-period=90d --add-topics=<TOPIC>")
def sm_rotation(c):
    s = c.get("secretmanager.secrets")
    if not s:
        return NA("Aucun secret")
    without = [last(x["name"]) for x in s if not (x.get("rotation") or {}).get("rotationPeriod")]
    return INFO(f"{len(s) - len(without)}/{len(s)} secret(s) avec rotation planifiée",
                [{"secret sans rotation": n, "créé": next((x.get('createTime', '')[:10] for x in s if last(x['name']) == n), "")}
                 for n in without])
