"""Rapports : findings.json et report.html autonome (aucune ressource externe)."""
from __future__ import annotations

import collections
import html
import json
import re

from . import __version__
from .cvss import ENV31, ENV40, METRIC_LABEL, RATING_LABEL, metric_label, parse as cvss_parse, value_label
from .model import SECTIONS, SEV_LABEL, SEV_ORDER, STATUS_LABEL

MAX_ROWS = 500

COV_LABEL = {"denied": "accès refusé", "disabled": "API désactivée dans le projet audité",
             "qdisabled": "API désactivée côté projet de quota",
             "qdenied": "projet de quota refusé (serviceusage.services.use)", "notfound": "introuvable",
             "error": "erreur", "absent": "non collecté", "bug": "erreur d'analyse",
             "noapi": "API source non activée dans le projet"}


def partial_calls(calls) -> list:
    """Jeux de données lus en partie : pagination tronquée, emplacements injoignables ou en échec."""
    return sorted(k for k, v in calls.items() if isinstance(v, dict) and v.get("status") == "ok" and
                  (v.get("truncated") or v.get("unreachable") or v.get("failed_locations")))


def summary(results, coverage):
    st = collections.Counter(r["status"] for r in results)
    sev = collections.Counter(r["severity"] for r in results if r["status"] == "FAIL")
    evaluated = st["PASS"] + st["FAIL"]
    return {
        "controls": len(results) + len(coverage), "pass": st["PASS"], "fail": st["FAIL"], "info": st["INFO"],
        "na": st["NA"], "not_evaluated": len(coverage),
        "fail_by_severity": {k: sev.get(k, 0) for k in SEV_ORDER},
        "compliance_rate": round(100 * st["PASS"] / evaluated, 1) if evaluated else None,
    }


def write_json(path, ctx, results, coverage, extra_meta):
    out = {"meta": {**ctx.meta, **extra_meta, "report_version": __version__}, "summary": summary(results, coverage),
           "results": results, "coverage": coverage}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)


def e(x) -> str:
    return html.escape("" if x is None else str(x))


ID_CELL = " class='id'"  # colonne « id » : jamais coupée (CSS td.id)


def table(rows, max_rows=MAX_ROWS):
    if not rows:
        return ""
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    h = "".join(f"<th>{e(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td{ID_CELL if c == 'id' else ''}>{e(r.get(c, ''))}</td>" for c in cols)
                   + "</tr>" for r in rows[:max_rows])
    more = f"<p class='muted'>… {len(rows) - max_rows} ligne(s) supplémentaire(s) dans findings.json</p>" \
        if len(rows) > max_rows else ""
    return f"<div class='tw'><table><thead><tr>{h}</tr></thead><tbody>{body}</tbody></table></div>{more}"


def badge(sev, status="FAIL"):
    if status == "PASS":
        return "<span class='b pass'>Conforme</span>"
    if status == "NA":
        return "<span class='b na'>N/A</span>"
    if status == "INFO":
        return "<span class='b info'>Observation</span>"
    return f"<span class='b {sev}'>{e(SEV_LABEL[sev])}</span>"


def cvss_score_txt(c) -> str:
    """« 7.5 (Élevée) » ; « — » si absent."""
    if not c:
        return "—"
    return f"{c['score']:.1f} ({RATING_LABEL[c['rating']]})"


def cvss_badge(c) -> str:
    cls = "na" if c["rating"] == "none" else c["rating"]
    return f"<span class='b {cls}'>{c['score']:.1f} {e(RATING_LABEL[c['rating']])}</span>"


CVSS_ROWS = [("AV", "AV"), ("AC", "AC"), (None, "AT"), ("PR", "PR"), ("UI", "UI"), ("S", None),
             ("C", "VC"), ("I", "VI"), ("A", "VA"), (None, "SC"), (None, "SI"), (None, "SA")]


def cvss_block(cv) -> str:
    """Scores CVSS d'une non-conformité : badges, vecteurs, détail métrique par métrique, scénario, ajustements."""
    if not cv:
        return ""
    if not cv.get("applicable"):
        return f"<p class='muted'><b>CVSS :</b> non scoré. {e(cv.get('reason', ''))}</p>"
    a, b = cv["v3.1"], cv["v4.0"]
    m31, m40 = cvss_parse(a["vector"]), cvss_parse(b["vector"])
    rows = []
    for k31, k40 in CVSS_ROWS:
        label = METRIC_LABEL[k31 or k40] if k31 else METRIC_LABEL[k40]
        rows.append({"métrique": label,
                     "CVSS 3.1": f"{k31}:{m31[k31]} ({value_label(k31, m31[k31])})" if k31 else "—",
                     "CVSS 4.0": f"{k40}:{m40[k40]} ({value_label(k40, m40[k40])})" if k40 else "—"})
    adj = "".join(f"<li>{e(x)}</li>" for x in cv.get("adjustments") or [])
    env = cv.get("env")
    head = (f"<p><b>CVSS 3.1 :</b> {cvss_badge(a)} <code>{e(a['vector'])}</code><br>"
            f"<b>CVSS 4.0 :</b> {cvss_badge(b)} <code>{e(b['vector'])}</code></p>")
    ctx = ""
    if env:
        ea, eb = env["v3.1"], env["v4.0"]
        e31, e40 = cvss_parse(ea["vector"]), cvss_parse(eb["vector"])
        head = (f"<p><b>CVSS 3.1 environnemental :</b> {cvss_badge(ea)} <code>{e(ea['vector'])}</code><br>"
                f"<b>CVSS 4.0 (CVSS-BE) :</b> {cvss_badge(eb)} <code>{e(eb['vector'])}</code><br>"
                f"<span class='muted'>Score de base (majorant) : {a['score']:.1f} en 3.1, {b['score']:.1f} en "
                f"4.0.</span></p>")
        erows = []
        for k in dict.fromkeys(k for k in ENV31 + ENV40 if k in e31 or k in e40):
            erows.append({"métrique": metric_label(k),
                          "CVSS 3.1": f"{k}:{e31[k]} ({value_label(k, e31[k])})" if k in e31 else "—",
                          "CVSS 4.0": f"{k}:{e40[k]} ({value_label(k, e40[k])})" if k in e40 else "—"})
        facts = "".join(f"<li>{e(x)}</li>" for x in env.get("factors") or [])
        ctx = (f"<p><b>Contexte (score environnemental) :</b></p><ul>{facts}</ul>{table(erows)}")
    return (head
            + f"<details class='cv'><summary>Détail du calcul CVSS</summary><div class='cvd'>"
            f"<p><b>Scénario :</b> {e(cv.get('scenario', ''))}</p>{table(rows)}"
            + (f"<p><b>Ajustements selon les preuves :</b></p><ul>{adj}</ul>" if adj else
               "<p class='muted'>Aucun ajustement : vecteur de base du contrôle.</p>")
            + ctx
            + "<p class='muted'>Métriques de base (CVSS 3.1, CVSS-B 4.0)"
            + (" et environnementales (CVSS 3.1 environnemental, CVSS-BE 4.0)" if env else "")
            + " ; calcul identique aux calculateurs officiels FIRST. Méthode : annexe D.</p></div></details>")


def finding_block(r, open_=False):
    notes = "".join(f"<li>{e(n)}</li>" for n in r.get("notes") or [])
    refs = ", ".join(r.get("refs") or [])
    return f"""
<details class="f {r['severity'] if r['status'] == 'FAIL' else r['status'].lower()}" id="{e(r['id'])}"{' open' if open_ else ''}>
<summary>{badge(r['severity'], r['status'])} <b>{e(r['id'])}</b> {e(r['title'])}<span class="obs">{e(r['observed'])}</span></summary>
<div class="fb">
{f"<p><b>Constat :</b> {e(r['observed'])}</p>" if r['observed'] else ''}
{cvss_block(r.get('cvss')) if r['status'] == 'FAIL' else ''}
{table(r.get('evidence') or [])}
{f"<ul class='notes'>{notes}</ul>" if notes else ''}
{f"<p><b>Risque :</b> {e(r['rationale'])}</p>" if r.get('rationale') and r['status'] != 'PASS' else ''}
{f"<p><b>Recommandation :</b> <code>{e(r['remediation'])}</code></p>" if r.get('remediation') and r['status'] == 'FAIL' else ''}
{f"<p><b>Commande de preuve :</b> <code>{e(r['proof'])}</code></p>" if r.get('proof') and r['status'] != 'NA' else ''}
{f"<p class='muted'>Référentiel : {e(refs)}</p>" if refs else ''}
</div></details>"""


CSS = """
:root{--c:#7a0019;--h:#c2410c;--m:#b45309;--l:#1d4ed8;--i:#475569;--p:#15803d;--bg:#f8fafc;--bd:#e2e8f0}
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:var(--bg);color:#0f172a}
header{background:#0f172a;color:#fff;padding:24px 40px}header h1{margin:0 0 6px;font-size:22px}header .m{opacity:.8;font-size:13px}
main{max-width:1280px;margin:0 auto;padding:24px 40px}h2{border-bottom:2px solid #0f172a;padding-bottom:4px;margin-top:40px}
h3{margin:22px 0 8px;font-size:15px}.muted{color:#64748b;font-size:12px}td.id{white-space:nowrap}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}.card{background:#fff;border:1px solid var(--bd);border-radius:8px;padding:12px 18px;min-width:120px}
.card .n{font-size:26px;font-weight:700}.card.critical .n{color:var(--c)}.card.high .n{color:var(--h)}.card.medium .n{color:var(--m)}
.card.low .n{color:var(--l)}.card.pass .n{color:var(--p)}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;color:#fff;min-width:74px;text-align:center}
.b.critical{background:var(--c)}.b.high{background:var(--h)}.b.medium{background:var(--m)}.b.low{background:var(--l)}.b.info{background:var(--i)}
.b.pass{background:var(--p)}.b.na{background:#94a3b8}
details.f{background:#fff;border:1px solid var(--bd);border-left:4px solid var(--i);border-radius:6px;margin:6px 0}
details.f.critical{border-left-color:var(--c)}details.f.high{border-left-color:var(--h)}details.f.medium{border-left-color:var(--m)}
details.f.low{border-left-color:var(--l)}details.f.pass{border-left-color:var(--p)}
summary{cursor:pointer;padding:8px 12px;list-style:none}summary::-webkit-details-marker{display:none}
summary .obs{display:block;color:#475569;font-size:12px;margin-left:84px}.fb{padding:0 14px 12px}
.tw{overflow-x:auto;max-height:480px;overflow-y:auto;border:1px solid var(--bd);border-radius:4px;margin:8px 0}
table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}th{background:#f1f5f9;position:sticky;top:0;text-align:left}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;vertical-align:top;overflow-wrap:break-word}
td{white-space:pre-line}
code{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-size:12px;white-space:pre-wrap}
.syn{background:#fff;border:1px solid var(--bd);border-radius:6px;padding:10px 14px}ul.notes{color:#92400e;font-size:12px}
nav a{margin-right:12px;font-size:13px}.warn{background:#fff7ed;border:1px solid #fdba74;padding:10px 14px;border-radius:6px}
details.cv{margin:4px 0 8px}details.cv summary{padding:2px 0;font-size:12px;color:#334155}
@media print{details{break-inside:avoid}details:not([open]) .fb{display:block}details:not([open]) .cvd{display:block}.tw{max-height:none}}
"""


def cvss_of(r, version, base=False):
    """Score affiché d'une version (« v3.1 », « v4.0 ») : environnemental s'il existe, de base sinon (ou base=True)."""
    cv = r.get("cvss") or {}
    if not cv.get("applicable"):
        return None
    env = cv.get("env") if not base else None
    return (env or cv).get(version)


def cvss_pair(r) -> str:
    a, b = cvss_of(r, "v3.1"), cvss_of(r, "v4.0")
    if not a or not b:
        return "non scoré" if r.get("cvss") else ""
    return f"{a['score']:.1f} / {b['score']:.1f}"


CVSS_METHOD = (
    "Chaque non-conformité reçoit un score CVSS 3.1 et un score CVSS 4.0 (CVSS-B) de base. Le vecteur décrit le "
    "scénario d'attaque type du contrôle, selon la position de l'attaquant : Internet sans compte (AV:N, PR:N), "
    "identité disposant d'un droit ordinaire sur le projet (PR:L), ou compromission préalable d'une identité, d'une "
    "clé ou d'une charge de travail, avec laquelle l'attaquant agit ensuite (PR:L, et AV:L pour du code exécuté sur "
    "une VM, un pod ou une fonction ; la compromission elle-même reste une condition préalable : AC:H en 3.1, AT:P en "
    "4.0). Une exposition sans faiblesse démontrée (port d'administration à authentification forte, API "
    "authentifiée, CVE dont l'exploitabilité n'est pas vérifiée) garde un impact limité ; sinon, l'impact retenu est "
    "le pire cas réaliste. La portée est « modifiée » quand l'attaque atteint d'autres systèmes : secret qui ouvre "
    "une base, VM compromise qui donne un jeton sur le projet. Le vecteur est ajusté automatiquement quand la preuve "
    "change ce que permet l'écart lui-même (rôle public en écriture, CVE critique, certificat client exigé...). Pour "
    "les droits et les comptes (élévation de privilèges, comptes de service, identités externes), chaque ligne de la "
    "preuve (une identité, un droit, un endroit) est scorée seule et la plus grave fixe le score du contrôle : un "
    "compte de service n'agit que si ce qui l'utilise est compromis (AC:H, AT:P), un compte d'exécution depuis sa "
    "charge de travail (AV:L), une personne à volonté ; un droit limité aux garde-fous de l'organisation ou aux clés "
    "d'API garde un impact limité, la lecture des secrets un impact de confidentialité à portée modifiée ; une ligne "
    "probablement attendue pour la fonction du compte, sous condition IAM ou à vérifier est listée sans être comptée. "
    "Le score de base est un majorant : un score environnemental (CVSS 3.1 environnemental, CVSS-BE en 4.0) tient "
    "compte du contexte lorsque celui-ci le justifie, et devient le score affiché : exigences de sécurité basses pour "
    "un projet hors production (label ou nom du projet), joignabilité effective (aucune VM à IP publique derrière une "
    "règle, VM sans IP publique), privilèges déjà détenus par les identités concernées. Chaque "
    "raison est indiquée dans le détail du constat ; un projet de production ne reçoit aucune majoration "
    "automatique. Les défauts de détection, de gouvernance, de résilience et les mesures de conformité ou de "
    "défense en profondeur sans scénario d'exploitation directe ne sont pas scorés. Les scores sont identiques à "
    "ceux des calculateurs officiels FIRST pour le même vecteur. La maturité d'exploitation (métriques temporelles "
    "et de menace) n'est pas évaluée ; la sévérité contextuelle de l'outil reste la référence du tri.")


VEC_CELL = re.compile(r"<td>(CVSS:[0-9.]+/[^<]*)</td>")


def wrap_vectors(html: str) -> str:
    """Cellules de vecteur CVSS : coupure possible après chaque « / » (<wbr>, sans effet sur le copier-coller), pour
    que le tableau tienne dans la largeur de la page au lieu de cacher ses dernières colonnes."""
    return VEC_CELL.sub(lambda m: "<td>" + m.group(1).replace("/", "/<wbr>") + "</td>", html)


def cvss_annex(results) -> str:
    fails = [r for r in results if r["status"] == "FAIL" and r.get("cvss")]
    scored = [r for r in fails if r["cvss"].get("applicable")]
    scored.sort(key=lambda r: (-cvss_of(r, "v3.1")["score"], -cvss_of(r, "v4.0")["score"], r["id"]))
    out = [f"<h3>D. Scores CVSS des non-conformités</h3><p class='syn'>{e(CVSS_METHOD)}</p>"]
    if scored:
        rows = [{"id": r["id"], "contrôle": r["title"], "sévérité (outil)": SEV_LABEL[r["severity"]],
                 "CVSS 3.1": cvss_score_txt(cvss_of(r, "v3.1")), "vecteur 3.1": cvss_of(r, "v3.1")["vector"],
                 "CVSS 4.0": cvss_score_txt(cvss_of(r, "v4.0")), "vecteur 4.0": cvss_of(r, "v4.0")["vector"],
                 "base 3.1 / 4.0": (f"{r['cvss']['v3.1']['score']:.1f} / {r['cvss']['v4.0']['score']:.1f}"
                                    if r["cvss"].get("env") else "")}
                for r in scored]
        out.append(wrap_vectors(table(rows, 1000)))
    else:
        out.append("<p>Aucune non-conformité scorée.</p>")
    nos = [r for r in fails if not r["cvss"].get("applicable")]
    if nos:
        out.append("<p>Non-conformités non scorées (motif) :</p>" + table(
            [{"id": r["id"], "contrôle": r["title"], "sévérité (outil)": SEV_LABEL[r["severity"]],
              "motif": r["cvss"].get("reason", "")} for r in nos], 1000))
    return "".join(out)


def write_html(path, ctx, results, coverage, extra_meta):
    s = summary(results, coverage)
    m = {**ctx.meta, **extra_meta}
    by_sec = collections.defaultdict(list)
    for r in results:
        by_sec[r["section"]].append(r)
    cov_sec = collections.defaultdict(list)
    for cv in coverage:
        cov_sec[cv["section"]].append(cv)

    def sk(r):
        return (SEV_ORDER[r["severity"]], r["id"])

    fails = sorted([r for r in results if r["status"] == "FAIL"], key=sk)
    top = [r for r in fails if r["severity"] in ("critical", "high")]

    parts = [f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Audit GCP — {e(m.get('project'))}</title>
<style>{CSS}</style></head><body>
<header><h1>Audit de configuration Google Cloud — {e(m.get('project'))}</h1>
<div class="m">Projet n° {e(ctx.number)} · {e(m.get('project_name', ''))} · collecte {e(m.get('collected_at'))} ·
identité {e(m.get('identity', '?'))} ({e(m.get('auth', '?'))}) · gcpaudit {e(__version__)}</div></header><main>
<nav>{''.join(f'<a href="#sec-{k}">{e(v)}</a>' for k, v in SECTIONS if k in by_sec or k in cov_sec)}<a href="#annexe">Annexes</a></nav>
<h2>Synthèse</h2>
<div class="cards">
<div class="card critical"><div class="n">{s['fail_by_severity']['critical']}</div>Critiques</div>
<div class="card high"><div class="n">{s['fail_by_severity']['high']}</div>Élevées</div>
<div class="card medium"><div class="n">{s['fail_by_severity']['medium']}</div>Moyennes</div>
<div class="card low"><div class="n">{s['fail_by_severity']['low']}</div>Faibles</div>
<div class="card pass"><div class="n">{s['pass']}</div>Conformes</div>
<div class="card"><div class="n">{s['info']}</div>Observations</div>
<div class="card"><div class="n">{s['na']}</div>Non applicables</div>
<div class="card"><div class="n">{s['not_evaluated']}</div>Non évalués</div>
<div class="card"><div class="n">{e(s['compliance_rate'])}{'%' if s['compliance_rate'] is not None else ''}</div>Taux de conformité</div>
</div>
<p class="muted">Taux de conformité = conformes / (conformes + non conformes). Les contrôles non évalués (données non
collectées) n'ont reçu aucun verdict ; voir l'annexe « Couverture ».</p>"""]
    if m.get("show_secrets"):
        parts.append("<p class='warn'><b>Attention :</b> rapport généré avec --show-secrets, des secrets apparaissent en clair.</p>")
    if m.get("interrupted"):
        parts.append("<p class='warn'><b>Collecte interrompue</b> (Ctrl+C) : données partielles, les contrôles sans "
                     "donnée sont « non évalués ».</p>")
    if m.get("auth_failed"):
        parts.append(f"<p class='warn'><b>Jeton indisponible pendant la collecte</b> (session expirée ?) : données "
                     f"partielles. {e(m.get('auth_failed'))}</p>")
    trunc = partial_calls(ctx.calls)
    if trunc:
        parts.append(f"<p class='warn'><b>Données partielles</b> (plafond de pages, jeton de page répété, régions ou "
                     f"zones injoignables) pour {len(trunc)} jeu(x) de données : {e(', '.join(trunc[:20]))}"
                     f"{' …' if len(trunc) > 20 else ''}. Les verdicts qui en dépendent portent sur des données "
                     "partielles.</p>")
    if top:
        parts.append("<h3>Constats prioritaires (critiques et élevés)</h3>")
        parts.append(table([{"id": r["id"], "sévérité": SEV_LABEL[r["severity"]], "section": dict(SECTIONS)[r["section"]],
                             "contrôle": r["title"], "constat": r["observed"],
                             "CVSS 3.1": cvss_score_txt(cvss_of(r, "v3.1")),
                             "CVSS 4.0": cvss_score_txt(cvss_of(r, "v4.0"))} for r in top]))

    # synthèse par section
    rows = []
    for k, label in SECTIONS:
        rs = by_sec.get(k, [])
        if not rs and not cov_sec.get(k):
            continue
        c = collections.Counter(r["status"] for r in rs)
        rows.append({"section": label, "conformes": c["PASS"], "non conformes": c["FAIL"], "observations": c["INFO"],
                     "N/A": c["NA"], "non évalués": len(cov_sec.get(k, []))})
    parts.append("<h3>Par domaine</h3>" + table(rows))

    for k, label in SECTIONS:
        rs = by_sec.get(k, [])
        cv = cov_sec.get(k, [])
        if not rs and not cv:
            continue
        c = collections.Counter(r["status"] for r in rs)
        f = sorted([r for r in rs if r["status"] == "FAIL"], key=sk)
        ok = [r for r in rs if r["status"] == "PASS"]
        info = [r for r in rs if r["status"] == "INFO"]
        na = [r for r in rs if r["status"] == "NA"]
        sevs = collections.Counter(r["severity"] for r in f)
        syn = (f"{len(rs) + len(cv)} contrôle(s) : <b>{c['PASS']} conforme(s)</b>, <b>{c['FAIL']} non conforme(s)</b>"
               + (" (" + ", ".join(f"{n} {SEV_LABEL[sv].lower()}" for sv, n in sorted(sevs.items(), key=lambda x: SEV_ORDER[x[0]])) + ")" if f else "")
               + (f", {c['INFO']} observation(s)" if c["INFO"] else "") + (f", {c['NA']} non applicable(s)" if na else "")
               + (f", {len(cv)} non évalué(s) faute de données" if cv else "") + ".")
        if ok:
            syn += " Points conformes : " + "; ".join(e(r["title"]) for r in ok[:6]) + ("…" if len(ok) > 6 else "") + "."
        parts.append(f"<h2 id='sec-{k}'>{e(label)}</h2><p class='syn'>{syn}</p>")
        if f:
            parts.append("<h3>Non-conformités</h3>" + "".join(finding_block(r) for r in f))
        if info:
            parts.append("<h3>Observations</h3>" + "".join(finding_block(r) for r in info))
        if ok:
            parts.append("<h3>Points conformes</h3>" + table([{"id": r["id"], "contrôle": r["title"],
                                                                 "valeur observée": r["observed"],
                                                                 "réf.": ", ".join(r["refs"])} for r in ok]))
            parts.append("<p class='muted'>Détail et commande de preuve des points conformes :</p>" +
                         "".join(finding_block(r) for r in ok))
        if na:
            parts.append("<h3>Non applicables</h3>" + table([{"id": r["id"], "contrôle": r["title"], "motif": r["observed"]} for r in na]))
        if cv:
            parts.append("<h3>Non évalués</h3>" + table([{"id": x["id"], "contrôle": x["title"],
                                                           "cause": COV_LABEL.get(x["status"], x["status"]),
                                                           "donnée": x["key"], "détail": (x.get("error") or "")[:200]} for x in cv]))

    # annexes
    parts.append("<h2 id='annexe'>Annexes</h2>")
    parts.append("<h3>A. Couverture de la collecte</h3>")
    if coverage:
        by = collections.Counter(COV_LABEL.get(x["status"], x["status"]) for x in coverage)
        parts.append(f"<p>{len(coverage)} contrôle(s) non évalué(s) : " + ", ".join(f"{n} {k}" for k, n in by.items()) +
                     ". Aucun verdict n'est émis sans donnée collectée.</p>")
        parts.append(table([{"id": x["id"], "contrôle": x["title"], "cause": COV_LABEL.get(x["status"], x["status"]),
                             "donnée": x["key"], "détail": (x.get("error") or "")[:240]} for x in coverage]))
    else:
        parts.append("<p>Tous les contrôles ont pu être évalués.</p>")
    calls = ctx.calls
    st = collections.Counter(v.get("status") for v in calls.values())
    parts.append(f"<p>{len(calls)} jeu(x) de données collecté(s) : " + ", ".join(f"{k} : {n}" for k, n in st.most_common()) + ".</p>")
    denied = [{"donnée": k, "statut": v.get("status"), "HTTP": v.get("http", ""), "détail": (v.get("error") or "")[:200]}
              for k, v in calls.items() if v.get("status") in ("denied", "error", "disabled")]
    if denied:
        parts.append("<details class='f'><summary>Appels refusés / en erreur</summary><div class='fb'>" + table(denied, 2000) + "</div></details>")
    en = ctx.enabled_services()
    if en is not None:
        parts.append(f"<details class='f'><summary>API activées dans le projet ({len(en)})</summary><div class='fb'><p>"
                     + e(", ".join(sorted(en))) + "</p></div></details>")
    parts.append("<h3>B. Matrice des contrôles</h3>")
    sidx = {k: i for i, (k, _) in enumerate(SECTIONS)}
    allr = [((sidx[r["section"]], r["id"]), {
        "id": r["id"], "domaine": dict(SECTIONS)[r["section"]], "contrôle": r["title"], "statut": STATUS_LABEL[r["status"]],
        "sévérité": SEV_LABEL[r["severity"]] if r["status"] == "FAIL" else "",
        "CVSS 3.1 / 4.0": cvss_pair(r) if r["status"] == "FAIL" else "", "réf.": ", ".join(r["refs"]),
        "observé": r["observed"]}) for r in results]
    allr += [((sidx[x["section"]], x["id"]), {
        "id": x["id"], "domaine": dict(SECTIONS)[x["section"]], "contrôle": x["title"], "statut": "Non évalué",
        "sévérité": "", "CVSS 3.1 / 4.0": "", "réf.": ", ".join(x["refs"]),
        "observé": COV_LABEL.get(x["status"], x["status"])}) for x in coverage]
    parts.append(table([row for _, row in sorted(allr, key=lambda t: t[0])], 1000))
    from .prowler_map import NOT_COVERED, PROWLER_GCP
    st_by = {r["id"]: (STATUS_LABEL[r["status"]] + (f" ({SEV_LABEL[r['severity']]})" if r["status"] == "FAIL" else ""))
             for r in results}
    st_by.update({x["id"]: "Non évalué" for x in coverage})
    prow = [{"contrôle Prowler": k, "gcpaudit": v or "—", "statut sur ce projet": st_by.get(v, "") if v else NOT_COVERED.get(k, "")}
            for k, v in PROWLER_GCP.items()]
    parts.append(f"<h3>C. Correspondance avec Prowler ({len(PROWLER_GCP)} contrôles GCP)</h3>"
                 "<details class='f'><summary>Afficher la correspondance</summary><div class='fb'>" + table(prow, 200) + "</div></details>")
    parts.append(cvss_annex(results))
    parts.append("<p class='muted'>Références CIS : CIS Google Cloud Platform Foundation Benchmark v3.x et CIS GKE "
                 "Benchmark — numérotation indicative, à vérifier contre la version de référence de la mission.</p>")
    parts.append("</main></body></html>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
