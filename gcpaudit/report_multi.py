"""Rapport consolidé multi-projets : index.html + consolidated.json."""
from __future__ import annotations

import collections
import json
import os

from . import __version__
from .lateral import lateral
from .model import SECTIONS, SEV_LABEL, SEV_ORDER
from .report import CSS, cvss_of, cvss_score_txt, e, summary, table

CELL_CSS = """
td.c{text-align:center;font-weight:700;white-space:nowrap}td.c.critical{background:#7a0019;color:#fff}
td.c.high{background:#c2410c;color:#fff}td.c.medium{background:#f59e0b}td.c.low{background:#bfdbfe}
td.c.PASS{background:#dcfce7;color:#15803d}td.c.NA{color:#94a3b8}td.c.INFO{color:#475569}td.c.NE{background:#f1f5f9;color:#64748b}
"""


def write_index(outdir, entries):
    """entries : [{project, ctx, results, coverage, report (chemin relatif)}]."""
    os.makedirs(outdir, exist_ok=True)
    edges = lateral([x["ctx"] for x in entries])
    projects = [x["project"] for x in entries]

    rows = []
    for x in entries:
        s = summary(x["results"], x["coverage"])
        fs = s["fail_by_severity"]
        rows.append({"projet": x["project"], "critiques": fs["critical"], "élevées": fs["high"], "moyennes": fs["medium"],
                     "faibles": fs["low"], "conformes": s["pass"], "non évalués": s["not_evaluated"],
                     "conformité": f"{s['compliance_rate']} %" if s["compliance_rate"] is not None else "—"})
    links = "".join(f"<li><a href='{e(x['report'])}'>{e(x['project'])}</a></li>" for x in entries)

    top = []
    for x in entries:
        for r in x["results"]:
            if r["status"] == "FAIL" and r["severity"] in ("critical", "high"):
                top.append({"_k": (SEV_ORDER[r["severity"]], r["id"], x["project"]), "sévérité": SEV_LABEL[r["severity"]],
                            "projet": x["project"], "id": r["id"], "contrôle": r["title"], "constat": r["observed"],
                            "CVSS 3.1": cvss_score_txt(cvss_of(r, "v3.1")),
                            "CVSS 4.0": cvss_score_txt(cvss_of(r, "v4.0"))})
    top.sort(key=lambda t: t.pop("_k"))

    # matrice contrôles x projets
    status = collections.defaultdict(dict)
    titles = {}
    for x in entries:
        for r in x["results"]:
            titles[r["id"]] = (r["section"], r["title"])
            status[r["id"]][x["project"]] = (r["status"], r["severity"])
        for cv in x["coverage"]:
            titles[cv["id"]] = (cv["section"], cv["title"])
            status[cv["id"]][x["project"]] = ("NE", cv["severity"])
    sidx = {k: i for i, (k, _) in enumerate(SECTIONS)}

    def worst(cid):
        fails = [SEV_ORDER[sv] for st, sv in status[cid].values() if st == "FAIL"]
        return (min(fails) if fails else 9, sidx[titles[cid][0]], cid)

    head = "".join(f"<th>{e(p)}</th>" for p in projects)
    body = []
    for cid in sorted(titles, key=worst):
        cells = []
        for p in projects:
            st, sv = status[cid].get(p, ("", ""))
            if st == "FAIL":
                cells.append(f"<td class='c {sv}'>{e(SEV_LABEL[sv])}</td>")
            elif st == "PASS":
                cells.append("<td class='c PASS'>✓</td>")
            elif st == "NE":
                cells.append("<td class='c NE' title='non évalué'>?</td>")
            elif st:
                cells.append(f"<td class='c {st}'>{'N/A' if st == 'NA' else 'obs.'}</td>")
            else:
                cells.append("<td></td>")
        body.append(f"<tr><td class='id'>{e(cid)}</td><td>{e(titles[cid][1])}</td>{''.join(cells)}</tr>")
    matrix = (f"<div class='tw' style='max-height:900px'><table><thead><tr><th>id</th><th>contrôle</th>{head}</tr></thead>"
              f"<tbody>{''.join(body)}</tbody></table></div>")

    org = sorted({x["ctx"].org_domain or x["ctx"].safe_org_id() or "" for x in entries} - {""})
    html_ = f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Audit GCP — synthèse multi-projets</title>
<style>{CSS}{CELL_CSS}</style></head><body>
<header><h1>Audit de configuration Google Cloud — synthèse de {len(entries)} projet(s)</h1>
<div class="m">Organisation : {e(', '.join(org) or '—')} · identité {e(entries[0]['ctx'].meta.get('identity', '?'))} ·
gcpaudit {e(__version__)}</div></header><main>
<h2>Synthèse par projet</h2>{table(rows)}<p>Rapports détaillés :</p><ul>{links}</ul>
<h2>Mouvements latéraux entre projets</h2>
<p class="syn">Comptes de service d'un projet disposant de droits dans un autre projet audité. Risque élevé : droits
d'administration ou d'élévation dans la cible ET SA exposé dans son projet d'origine (VM publique, service public,
clé JSON, déclencheur de build, impersonation). Les liaisons héritées de l'organisation/dossiers ne sont pas comptées ici.</p>
{table(edges) if edges else "<p>Aucun compte de service d'un projet audité n'a de droits dans un autre projet audité.</p>"}
<h2>Constats critiques et élevés, tous projets</h2>{table(top, 2000) if top else "<p>Aucun.</p>"}
<h2>Matrice contrôles × projets</h2>
<p class="muted">✓ conforme · N/A non applicable · obs. observation · ? non évalué (donnée non collectée). Tri : pire
sévérité constatée.</p>{matrix}
</main></body></html>"""
    with open(os.path.join(outdir, "index.html"), "w", encoding="utf-8") as f:
        f.write(html_)
    with open(os.path.join(outdir, "consolidated.json"), "w", encoding="utf-8") as f:
        json.dump({"projects": rows, "lateral_movement": edges, "top_findings": top}, f, ensure_ascii=False, indent=2)
    return os.path.join(outdir, "index.html"), edges
