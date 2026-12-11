#!/usr/bin/env python3
"""Cas de parité du rapport Word (sous-commande report), produits par le gcpaudit Python, pour
wordreport/wordreport_test.go.

Écrit internal/wordreport/testdata/cases.json :
  template : parties d'un modèle .docx synthétique (base64) et son ordre : page de garde avec lien hypertexte,
             logos, jeton surligné réparti sur plusieurs runs, champ DATE ; pied de page avec marquage de
             classification ; propriétés liées, identifiants SharePoint, étiquettes MSIP ; section paysage
  template_pptx : parties d'un modèle PowerPoint synthétique (.potm, base64) et son ordre : dispositions nommées
             comme dans un modèle de cabinet, diapositive d'exemple et macro à retirer
  image    : image de remplacement (PNG, base64)
  cases    : [{name, raws, post, mission, options, template, expected}] où expected donne l'empreinte SHA-256 de
             chaque partie du .docx produit (et leur ordre), le niveau global, les VLN, les avertissements, --explain,
             les points forts et les textes non traduits, l'empreinte de l'export CSV et de chaque partie du
             classeur Excel et des classeurs annexes (listes complètes : preuves des tableaux tronqués, détails) ; options.lang :
             langue du rapport (fr, en), options.annex : préfixe des classeurs annexes ; expected.deck : empreinte de chaque
             partie du support de restitution intermédiaire (report --pptx), sur le modèle synthétique si deck_template
  init     : fiches de mission (--init-mission) attendues, sans et avec le modèle synthétique

Les collectes d'entrée sont celles embarquées dans l'édition Go (internal/demo/raw_{prod,dev}.json), transformées
de la même façon des deux côtés (renommage du projet, droits refusés, résultats tous conformes).

Usage (depuis gcpaudit/) :
  python3 go/internal/wordreport/testdata/gen_wordreport.py
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PYSRC = os.path.dirname(GO)
sys.path.insert(0, PYSRC)

from gcpaudit import docx, export, pptx  # noqa: E402
from gcpaudit.lateral import lateral  # noqa: E402
from gcpaudit.model import run_checks  # noqa: E402
from gcpaudit.report_deck import Deck  # noqa: E402
from gcpaudit.report_word import Report, init_mission  # noqa: E402

PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000""1f15c4890000000d49444154789c636000"
                    "0002000154a24f5d0000000049454e44ae426082")
JPEG = b"\xff\xd8\xff\xe0 logo client \xff\xd9"


def raw_of(base):
    with open(os.path.join(GO, "internal", "demo", f"raw_{base}.json"), encoding="utf-8") as f:
        return json.load(f)


CTRL = "\x0b\x1b[31m\x00\ufffe"  # caractères interdits en XML 1.0 (saut de ligne manuel Word, ANSI, NUL)


def make_raw(spec):
    """{"base": prod|dev, "file": collecte de go/testdata, "rename": id, "deny": bool, "ctrl": bool, "partial": bool,
    "editors": n (membres ajoutés au rôle Editor du projet)} -> collecte."""
    if spec.get("file"):
        with open(os.path.join(GO, "testdata", f"raw_{spec['file']}.json"), encoding="utf-8") as f:
            raw = json.load(f)
    else:
        raw = raw_of(spec["base"])
    if spec.get("ctrl"):
        for k in raw["calls"]["apikeys.keys"]["data"]:
            k["displayName"] = (k.get("displayName") or "clé") + CTRL + " fin"
    if spec.get("partial"):
        raw["meta"]["auth_failed"] = "invalid_grant: session expirée"
        raw["calls"]["compute.firewalls"]["truncated"] = True
    if spec.get("editors"):
        for b in raw["calls"]["crm.iam"]["data"]["bindings"]:
            if b["role"] == "roles/editor":
                b["members"] += [f"user:ops-{k}@example.com" for k in range(spec["editors"])]
    if spec.get("rename"):
        raw = json.loads(json.dumps(raw).replace(raw["meta"]["project"], spec["rename"]))
    if spec.get("deny"):
        raw["calls"] = {k: (c if k == "crm.project" else {"status": "denied", "error": "403 PERMISSION_DENIED"})
                        for k, c in raw["calls"].items()}
    return raw


def entries_of(case):
    out = []
    for spec in case["raws"]:
        ctx, res, cov = run_checks(make_raw(spec))
        if case.get("post") == "allpass":
            for r in res:
                if r["status"] in ("FAIL", "INFO"):
                    r["status"] = "PASS"
                    r.pop("cvss", None)
            cov = []
        out.append({"ctx": ctx, "results": res, "coverage": cov})
    return out, lateral([e["ctx"] for e in out])


def template_parts():
    parts = {n: v.encode("utf-8") for n, v in docx.builtin_parts().items()}
    order = list(parts)
    ns_extra = ('xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" ')
    cover = (
        '<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t>Assessment report</w:t></w:r></w:p>'
        '<w:p><w:r><w:rPr><w:highlight w:val="yellow"/></w:rPr><w:t>[APP</w:t></w:r><w:r><w:rPr>'
        '<w:highlight w:val="yellow"/></w:rPr><w:t xml:space="preserve">NAME] – </w:t></w:r><w:r><w:t>[CLIENT]</w:t>'
        '</w:r><w:r><w:br/></w:r><w:r><w:t>Cloud configuration review</w:t></w:r></w:p>'
        '<w:p><w:hyperlink r:id="rId30"><w:r><w:t>john.doe@corp.example</w:t></w:r></w:hyperlink></w:p>'
        '<w:p><w:fldSimple w:instr=" DATE \\@ &quot;d MMMM yyyy&quot; "><w:r><w:t>28 May 2026</w:t></w:r>'
        '</w:fldSimple></w:p>'
        '<w:p><w:r><w:drawing><wp:inline><a:graphic><a:graphicData><a:blip r:embed="rId20"/></a:graphicData>'
        '</a:graphic></wp:inline></w:drawing></w:r><w:r><w:drawing><wp:inline><a:graphic><a:graphicData>'
        '<a:blip r:embed="rId21"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
    landscape = ('<w:p><w:pPr><w:sectPr><w:headerReference w:type="default" r:id="rId6"/><w:pgSz w:w="16838" '
                 'w:h="11906" w:orient="landscape"/><w:pgMar w:top="1134" w:right="1418" w:bottom="1134" '
                 'w:left="1418" w:header="567" w:footer="425" w:gutter="0"/><w:type w:val="nextPage"/>'
                 '<w:titlePg/></w:sectPr></w:pPr></w:p>')
    body = (cover + '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Old chapter</w:t></w:r></w:p>'
            '<w:p><w:r><w:t>Old body text</w:t></w:r></w:p>' + landscape)
    doc = parts["word/document.xml"].decode("utf-8")
    doc = doc.replace("<w:document ", "<w:document " + ns_extra, 1).replace("<w:body>", "<w:body>" + body, 1)
    parts["word/document.xml"] = doc.encode("utf-8")
    footer = parts["word/footer1.xml"].decode("utf-8").replace(
        "[APPNAME] – ", "Assessment – [APPNAME] | ").replace(
        "<w:p><w:pPr>", '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> DATE \\@ "d MMMM yyyy" '
                        '</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>28 May 2026'
                        '</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r><w:r><w:t xml:space="preserve"> | '
                        'Internal use</w:t></w:r><w:r><mc:AlternateContent><w:drawing><wp:docPr '
                        'descr="classificationOutcomeType"/></w:drawing></mc:AlternateContent><w:t>Restricted'
                        '</w:t></w:r></w:p><w:p><w:pPr>', 1)
    parts["word/footer1.xml"] = footer.encode("utf-8")
    parts["word/header1.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:hdr xmlns:w="' + docx.W_NS + '"><w:p><w:r>'
        '<w:t>[CLIENT] – Audit</w:t></w:r></w:p></w:hdr>').encode("utf-8")
    rels = parts["word/_rels/document.xml.rels"].decode("utf-8")
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    rels = rels.replace("</Relationships>",
                        f'<Relationship Id="rId6" Type="{R}header" Target="header1.xml"/>'
                        f'<Relationship Id="rId20" Type="{R}image" Target="media/image1.jpeg"/>'
                        f'<Relationship Id="rId21" Type="{R}image" Target="media/image2.png"/>'
                        f'<Relationship Id="rId30" Type="{R}hyperlink" Target="mailto:john.doe@corp.example" '
                        'TargetMode="External"/></Relationships>')
    parts["word/_rels/document.xml.rels"] = rels.encode("utf-8")
    ct = parts["[Content_Types].xml"].decode("utf-8").replace(
        '<Default Extension="xml"', '<Default Extension="jpeg" ContentType="image/jpeg"/><Default Extension="xml"')
    parts["[Content_Types].xml"] = ct.encode("utf-8")
    parts["word/media/image1.jpeg"] = JPEG
    parts["word/media/image2.png"] = PNG
    parts["customXml/item1.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<CoverPageProperties '
        'xmlns="http://schemas.microsoft.com/office/2006/coverPageProps"><PublishDate/><Abstract>Assessment – '
        '[APPNAME]</Abstract><CompanyAddress/></CoverPageProperties>').encode("utf-8")
    parts["customXml/item2.xml"] = (
        '<?xml version="1.0" encoding="utf-8"?><p:properties xmlns:p="http://schemas.microsoft.com/office/2006/'
        'metadata/properties"><documentManagement><_dlc_DocId xmlns="x">PREV-123-456</_dlc_DocId><_dlc_DocIdUrl '
        'xmlns="x"><Url>https://previous.sharepoint.example/_layouts/DocIdRedir.aspx?ID=PREV-123</Url>'
        '<Description>PREV-123-456</Description></_dlc_DocIdUrl><_dlc_DocIdPersistId xmlns="x">true'
        '</_dlc_DocIdPersistId></documentManagement></p:properties>').encode("utf-8")
    parts["docProps/custom.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Properties xmlns="http://schemas.openxmlformats.org/'
        'officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/'
        'docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" '
        'name="MSIP_Label_1234_Enabled"><vt:lpwstr>true</vt:lpwstr></property><property '
        'fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="3" name="Projet"><vt:lpwstr>garder</vt:lpwstr>'
        '</property></Properties>').encode("utf-8")
    core = parts["docProps/core.xml"].decode("utf-8").replace(
        "<dc:title></dc:title>", "<dc:title>Assessment – [APPNAME]</dc:title><dc:creator>Ancien auteur</dc:creator>"
                                 "<cp:lastPrinted>2025-01-01T00:00:00Z</cp:lastPrinted>")
    parts["docProps/core.xml"] = core.encode("utf-8")
    order += ["word/header1.xml", "word/media/image1.jpeg", "word/media/image2.png", "customXml/item1.xml",
              "customXml/item2.xml", "docProps/custom.xml"]
    return parts, order


def dotx_parts():
    """Variante .dotm du modèle : type de contenu « modèle » et projet de macros."""
    parts, order = template_parts()
    ct = parts["[Content_Types].xml"].decode("utf-8")
    ct = ct.replace("wordprocessingml.document.main+xml", "wordprocessingml.template.main+xml").replace(
        '<Default Extension="xml"', '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
                                   '<Default Extension="xml"')
    parts["[Content_Types].xml"] = ct.encode("utf-8")
    rels = parts["word/_rels/document.xml.rels"].decode("utf-8").replace(
        "</Relationships>", '<Relationship Id="rId40" Type="http://schemas.microsoft.com/office/2006/relationships/'
                            'vbaProject" Target="vbaProject.bin"/></Relationships>')
    parts["word/_rels/document.xml.rels"] = rels.encode("utf-8")
    parts["word/vbaProject.bin"] = b"VBA project"
    order.append("word/vbaProject.bin")
    st = parts["word/settings.xml"].decode("utf-8")
    parts["word/settings.xml"] = st.replace("</w:settings>", '<w:attachedTemplate r:id="rId1"/></w:settings>').encode()
    parts["word/_rels/settings.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/'
        'package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/'
        '2006/relationships/attachedTemplate" Target="file:///C:\\Users\\jdoe\\Downloads\\Corp.dotm" '
        'TargetMode="External"/></Relationships>').encode("utf-8")
    order.append("word/_rels/settings.xml.rels")
    return parts, order


def pptx_template_parts():
    """Modèle PowerPoint synthétique (.potm) : dispositions nommées comme dans un modèle de cabinet (couverture, agenda,
    intercalaire, titre seul, rappel du contexte, contacts, page de fin), une diapositive d'exemple et ses notes, une
    macro : retirées du support produit."""
    parts = dict(pptx.builtin_parts())
    E = pptx.EMU
    rename = {"slideLayout1": ("Title Slide", "Cover full blue without picture"),
              "slideLayout2": ("Section Header", "Chapter gradient blue"),
              "slideLayout3": ("Title Only", "Headline only")}
    for n, (a, b) in rename.items():
        k = f"ppt/slideLayouts/{n}.xml"
        parts[k] = parts[k].replace(f'name="{a}"', f'name="{b}"', 1)

    def ph(i, ph_attrs, x, y, w, h, prompt):
        return (f'<p:sp><p:nvSpPr><p:cNvPr id="{i}" name="Text Placeholder {i}"/><p:cNvSpPr><a:spLocks noGrp="1"/>'
                f'</p:cNvSpPr><p:nvPr><p:ph {ph_attrs}/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="{x}" y="{y}"/>'
                f'<a:ext cx="{w}" cy="{h}"/></a:xfrm></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr '
                f'lang="en-US"/><a:t>{prompt}</a:t></a:r></a:p></p:txBody></p:sp>')

    def layout(name, typ, shapes):
        return (f'{pptx.HEAD}<p:sldLayout {pptx.NS} type="{typ}" preserve="1"><p:cSld name="{name}"><p:spTree>'
                '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>'
                f'{shapes}</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>')
    m = E * 46 // 100
    top = ph(2, 'type="body" sz="quarter" idx="13"', m, E * 16 // 100, E * 852 // 100, E * 28 // 100, "Top title")
    title = ph(3, 'type="title"', m, E * 44 // 100, E * 1240 // 100, E * 102 // 100, "Title")
    agenda = title + "".join(
        ph(10 + 2 * k, f'type="body" sz="quarter" idx="{38 + k}"', m, E * (150 + 70 * k) // 100, E, E // 2, f"0{k + 1}")
        + ph(11 + 2 * k, f'type="body" sz="quarter" idx="{15 + 2 * k}"', m + E * 13 // 10, E * (150 + 70 * k) // 100 + 9,
             E * 8, E // 2, f"Chapter {k + 1}") for k in range(6))
    context = (top + title + ph(4, 'type="body" sz="quarter" idx="18"', E * 103 // 100, E * 173 // 100, E * 5, E // 4,
                                "Context")
               + ph(5, 'type="body" sz="quarter" idx="19"', E * 744 // 100, E * 173 // 100 + 3, E * 5, E // 4,
                    "Stakes & Objectives")
               + ph(6, 'type="body" sz="quarter" idx="56"', E * 686 // 100, E * 231 // 100 + 2, E * 6, E * 233 // 100,
                    "Right text")
               + ph(7, 'type="body" sz="quarter" idx="55"', m, E * 231 // 100, E * 6, E * 233 // 100, "Left text")
               + ph(8, 'type="body" sz="quarter" idx="27"', E * 459 // 100, E * 549 // 100, E * 828 // 100,
                    E * 133 // 100, "Value proposition"))
    contacts = "".join(
        ph(2 + 4 * k, f'type="body" sz="quarter" idx="{10 + 4 * k}"', E * 383 // 100, E * (277 + 73 * k) // 100,
           E * 35 // 10, E // 4, "First Name LAST NAME")
        + ph(3 + 4 * k, f'type="body" sz="quarter" idx="{11 + 4 * k}"', E * 853 // 100, E * (277 + 73 * k) // 100,
             E * 433 // 100, E // 4, "M +33 (0)6 00 00 00 00")
        + ph(4 + 4 * k, f'type="body" sz="quarter" idx="{12 + 4 * k}"', E * 383 // 100, E * (301 + 73 * k) // 100,
             E * 35 // 10, E // 4, "Level")
        + ph(5 + 4 * k, f'type="body" sz="quarter" idx="{13 + 4 * k}"', E * 853 // 100, E * (301 + 73 * k) // 100,
             E * 433 // 100, E // 4, "firstname.lastname@example.com") for k in range(3))
    extra = {4: ("Agenda - 1 to 6 chapters", "obj", agenda), 5: ("Context, Stakes &amp; Objectives", "obj", context),
             6: ("Contacts blue", "obj", contacts), 7: ("End page blue", "obj", "")}
    ct = parts["[Content_Types].xml"]
    mx = parts["ppt/slideMasters/slideMaster1.xml"]
    mrels = parts["ppt/slideMasters/_rels/slideMaster1.xml.rels"]
    lrels = parts["ppt/slideLayouts/_rels/slideLayout1.xml.rels"]
    for i, (name, typ, shapes) in extra.items():
        parts[f"ppt/slideLayouts/slideLayout{i}.xml"] = layout(name, typ, shapes)
        parts[f"ppt/slideLayouts/_rels/slideLayout{i}.xml.rels"] = lrels
        ct = ct.replace("</Types>", f'<Override PartName="/ppt/slideLayouts/slideLayout{i}.xml" ContentType="application/'
                                    'vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/></Types>')
        mx = mx.replace("</p:sldLayoutIdLst>", f'<p:sldLayoutId id="{2147483648 + i}" r:id="rId{i + 10}"/>'
                                               "</p:sldLayoutIdLst>")
        mrels = mrels.replace("</Relationships>", f'<Relationship Id="rId{i + 10}" Type="{pptx.REL}slideLayout" '
                                                  f'Target="../slideLayouts/slideLayout{i}.xml"/></Relationships>')
    parts["ppt/slideMasters/slideMaster1.xml"] = mx
    parts["ppt/slideMasters/_rels/slideMaster1.xml.rels"] = mrels
    # diapositive d'exemple (avec notes) et macro, à retirer ; modèle .potm
    parts["ppt/slides/slide1.xml"] = (f'{pptx.HEAD}<p:sld {pptx.NS}><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" '
                                      'name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>'
                                      '</p:sld>')
    parts["ppt/slides/_rels/slide1.xml.rels"] = (
        f'{pptx.HEAD}<Relationships xmlns="{pptx.PKG_REL}"><Relationship Id="rId1" Type="{pptx.REL}slideLayout" '
        f'Target="../slideLayouts/slideLayout3.xml"/><Relationship Id="rId2" Type="{pptx.REL}notesSlide" '
        'Target="../notesSlides/notesSlide1.xml"/></Relationships>')
    parts["ppt/notesSlides/notesSlide1.xml"] = f"{pptx.HEAD}<p:notes {pptx.NS}/>"
    parts["ppt/vbaProject.bin"] = "macro"
    ct = ct.replace(pptx.PRES_MAIN, "application/vnd.ms-powerpoint.template.macroEnabled.main+xml")
    ct = ct.replace("</Types>", '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
                                '<Override PartName="/ppt/slides/slide1.xml" ContentType="' + pptx.SLIDE_CT + '"/>'
                                '<Override PartName="/ppt/notesSlides/notesSlide1.xml" ContentType="application/vnd.'
                                'openxmlformats-officedocument.presentationml.notesSlide+xml"/></Types>')
    parts["[Content_Types].xml"] = ct
    prels = parts["ppt/_rels/presentation.xml.rels"]
    parts["ppt/_rels/presentation.xml.rels"] = prels.replace(
        "</Relationships>", f'<Relationship Id="rId6" Type="{pptx.REL}slide" Target="slides/slide1.xml"/>'
                            '<Relationship Id="rId7" Type="http://schemas.microsoft.com/office/2006/relationships/'
                            'vbaProject" Target="vbaProject.bin"/></Relationships>')
    pres = parts["ppt/presentation.xml"]
    parts["ppt/presentation.xml"] = pres.replace("<p:sldSz", '<p:sldIdLst><p:sldId id="256" r:id="rId6"/>'
                                                              "</p:sldIdLst><p:sldSz", 1)
    order = list(parts)
    return {n: v.encode("utf-8") for n, v in parts.items()}, order


def write_template(path, parts, order):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n in order:
            z.writestr(n, parts[n])


FULL_MISSION = {
    "client": "ACME", "scope": "la plateforme « e-commerce » & <API>", "auditor_company": "Cabinet X",
    "report_date": "2026-12-10", "start": "2026-12-01", "end": "2026-12-05", "version": "1.1",
    "authors": [{"name": "Alice Martin", "role": "Auditrice", "email": "alice@example.com"}, {"name": ""}],
    "versions": [{"version": "1.0", "date": "2026-12-08", "author": "A. M.", "change": "Version initiale"},
                 {"version": "1.1", "date": "pas une date", "author": "A. M.", "change": "Relecture"}],
    "distribution": [{"company": "ACME", "name": "RSSI", "purpose": "Diffusion"}],
    "context": ["Premier paragraphe avec **mise en valeur**.", "", "Second paragraphe."],
    "workstation": "un poste dédié", "source_ip": "203.0.113.10", "identity": "auditor@example.com",
    "limits": ["Pas d'accès à l'organisation.", "Collecte **partielle** du projet dev."],
    "environments": {"demo-shop-dev": "production"}, "exclude_checks": ["GKE-001", "NET-011"],
    "themes": {"PATCH": {"decision": "info"}, "HYGIENE": {"decision": "exclude"},
               "CONTACTS": {"decision": "vln", "title": "Contacts de sécurité", "rec": "Déclarer des contacts",
                            "priority": "+++", "effort": [3, "2", 1.9]}},
}


def cases():
    base_m = {"client": "ACME", "scope": "la plateforme", "report_date": "2026-12-10"}
    multi = [{"base": "prod" if i % 2 == 0 else "dev", "rename": f"acme-{'prod' if i % 2 == 0 else 'dev'}-{i:02d}"}
             for i in range(5)]
    same = [{"base": "prod", "rename": f"acme-prod-{i:02d}"} for i in range(4)]
    # constats : plus de deux constats différents d'un projet à l'autre (ligne de synthèse, puis le tableau des
    # constats), listes d'éléments coupées dans le rapport
    summary = [{"base": "prod", "rename": "acme-prod-00", "editors": 1}, {"base": "prod", "rename": "acme-prod-01", "editors": 3},
               {"base": "prod", "rename": "acme-prod-02", "editors": 6}, {"base": "dev", "rename": "acme-dev-03"}]
    # blocs « qui × quoi × où » (2.10.0) : mêmes principaux dans plusieurs projets (une ligne, projets listés), plus de
    # 20 principaux sur une ligne (écriture compacte du classeur annexe)
    crowd = [{"base": "prod", "rename": "acme-prod-00", "editors": 24}, {"base": "prod", "rename": "acme-prod-01", "editors": 24},
             {"base": "dev", "rename": "acme-dev-02"}]
    # plus de 8 projets : périmètre de chaque vulnérabilité et synthèse en liste complète (2.8.0)
    many = [{"base": "prod" if i % 2 == 0 else "dev", "rename": f"acme-{'prod' if i % 2 == 0 else 'dev'}-{i:02d}"}
            for i in range(10)]
    tmpl_m = {"scope": "Plateforme X", "client": "acme", "report_date": "2026-12-10",
              "cover": {"Assessment report": "Rapport d'audit", "john.doe@corp.example": "a.b@c.example",
                        "[DATE] | Internal use": "[DATE] | Usage interne", "Cloud configuration review": "Cloud configuration review",
                        "Assessment – [APPNAME] |": "Rapport – [APPNAME] |", "ignoré": 3},
              "cover_images": {"word/media/image1.jpeg": "@IMAGE@", "word/media/image2.png": ""}}
    # score environnemental : exigences de sécurité et surcharges justifiées de la fiche de mission (2.5.0)
    ctx_m = {**base_m,
             "security_requirements": {"demo-shop-prod": "CR:H/IR:H/AR:M", "demo-shop-dev": "cr:m", "absent": "AR:L"},
             "trusted_identities": {"partner-agency.fr": "agence sous contrat, MFA imposée",
                                    "gmail.com": "comptes personnels des associés (test)",
                                    "absent.example": "déclaration sans effet"},
             "cvss_overrides": [
                 {"check": "GCS-001", "project": "demo-shop-prod", "resources": ["demo-shop-assets"], "metrics": "CR:L",
                  "why": "bucket de site web : contenu publié volontairement"},
                 {"check": "NET-005", "metrics": "MAV:X", "why": "VM base de données exposée par un NAT 1:1 (vérifié)"},
                 {"check": "BQ-001", "resources": ["autre-dataset"], "metrics": "MC:L", "why": "sans effet : ressource"},
                 {"check": "SRV-002", "project": "autre-projet", "metrics": "AV:A", "why": "sans effet : projet"},
                 {"check": "PE-001", "metrics": "MPR:H/MAV:A/IR:L", "why": "accès réservé au réseau d'administration"}]}
    return [
        {"name": "context", "raws": [{"base": "prod"}, {"base": "dev"}], "mission": ctx_m, "options": {}},
        {"name": "context_en", "raws": [{"base": "prod"}, {"base": "dev"}], "mission": ctx_m, "options": {"lang": "en"}},
        {"name": "context30", "raws": [{"base": "dev"}], "mission": base_m, "options": {"cvss": "3.0"}},
        # synthèse managériale : niveau pondéré (élevé aggravé hors production seulement), niveau fixé par l'auditeur
        {"name": "level_nonprod", "raws": [{"base": "dev"}], "mission": base_m, "options": {}},
        {"name": "level_forced_en", "raws": [{"base": "prod"}], "mission": {**base_m, "global_level": "Correct"},
         "options": {"lang": "en"}},
        {"name": "context40_en", "raws": [{"base": "dev"}], "mission": ctx_m, "options": {"cvss": "4.0", "lang": "en"}},
        {"name": "demo", "raws": [{"base": "prod"}, {"base": "dev"}], "mission": base_m, "options": {}},
        {"name": "full", "raws": [{"base": "prod"}, {"base": "dev"}], "mission": FULL_MISSION,
         "options": {"max_vln": 3, "threshold": 6.0, "max_rows": 3}, "deck_template": True},
        {"name": "prod_only", "raws": [{"base": "prod"}], "mission": {"report_date": "2026-12-10",
                                                                       "global_level": "Correct"}, "options": {}},
        {"name": "denied", "raws": [{"base": "prod", "deny": True}], "mission": base_m, "options": {}},
        {"name": "denied_partial", "raws": [{"base": "prod"}, {"base": "dev", "deny": True}], "mission": base_m,
         "options": {}},
        {"name": "multi", "raws": multi, "mission": base_m, "options": {"max_rows": 4}},
        # classeurs annexes nommés d'après le rapport Word (caractères à échapper dans la note du rapport)
        {"name": "many", "raws": many, "mission": base_m, "options": {"annex": "Audit « ACME » & <co> v1.0"}},
        {"name": "many_en", "raws": many, "mission": base_m, "options": {"lang": "en", "max_rows": 2}},
        {"name": "same", "raws": same, "mission": base_m, "options": {}},
        {"name": "summary", "raws": summary, "mission": base_m, "options": {"annex": "audit-acme"}},
        {"name": "summary_en", "raws": summary, "mission": base_m, "options": {"lang": "en", "max_rows": 3}},
        {"name": "crowd", "raws": crowd, "mission": base_m, "options": {"max_rows": 3}},
        {"name": "crowd_en", "raws": crowd, "mission": base_m, "options": {"lang": "en"}},
        {"name": "clean", "raws": [{"base": "prod"}], "post": "allpass", "mission": base_m, "options": {}},
        {"name": "template", "raws": [{"base": "prod"}], "mission": tmpl_m, "options": {}, "template": True},
        {"name": "demo_en", "raws": [{"base": "prod"}, {"base": "dev"}], "mission": base_m, "options": {"lang": "en"},
         "deck_template": True},
        # --cvss : classement et risque affiché en CVSS 4.0 (ou 3.0 : métriques de base de 3.1, vecteur CVSS:3.0)
        {"name": "cvss40", "raws": [{"base": "prod"}, {"base": "dev"}], "mission": base_m, "options": {"cvss": "4.0"}},
        {"name": "cvss40_en", "raws": [{"base": "prod"}], "mission": tmpl_m, "options": {"cvss": "4.0", "lang": "en"},
         "template": True},
        {"name": "cvss30", "raws": [{"base": "prod"}], "mission": base_m, "options": {"cvss": "3.0", "max_vln": 5}},
        {"name": "full_en", "raws": [{"base": "prod"}, {"base": "dev"}],
         "mission": {**FULL_MISSION, "deck_layouts": {"content": "Chapter gradient blue", "end": "Headline only"}},
         "options": {"max_vln": 3, "threshold": 6.0, "max_rows": 3, "lang": "en"}, "deck_template": True},
        {"name": "denied_en", "raws": [{"base": "prod", "deny": True}], "mission": {"report_date": "2026-12-10"},
         "options": {"lang": "en"}},
        {"name": "multi_en", "raws": multi, "mission": base_m, "options": {"max_rows": 4, "lang": "en"}},
        {"name": "clean_en", "raws": [{"base": "dev"}], "post": "allpass", "mission": base_m, "options": {"lang": "en"}},
        {"name": "template_en", "raws": [{"base": "prod"}], "mission": tmpl_m, "options": {"lang": "en"},
         "template": True},
        {"name": "template_keep", "raws": [{"base": "dev"}], "options": {}, "template": True,
         "mission": {"report_date": "2026-12-10", "title": "Titre « imposé »",
                     "cover_images": {"word/media/image1.jpeg": "garder"}}},
        # corrections 2.3.2
        {"name": "limites", "raws": [{"file": "limites"}], "mission": {"report_date": "2026-12-01"}, "options": {}},
        {"name": "limites_en", "raws": [{"file": "limites"}], "mission": {"report_date": "2026-12-01"},
         "options": {"lang": "en"}},
        {"name": "ctrl", "raws": [{"base": "prod", "ctrl": True}], "mission": base_m, "options": {}},
        {"name": "partial", "raws": [{"base": "prod", "partial": True}, {"base": "dev"}],
         "mission": {**base_m, "environments": {"demo-shop-dev": "recette", "demo-shop-prod": "xyz"}}, "options": {}},
        {"name": "nulls", "raws": [{"base": "dev"}], "options": {}, "template": True,
         "mission": {"report_date": "2026-12-01", "versions": [{"version": None, "date": "2026-12-01", "author": None,
                                                                "change": "Création"}],
                     "distribution": [{"company": None, "name": "RSSI", "purpose": None}]}},
        {"name": "dotx", "raws": [{"base": "prod"}], "options": {}, "template_dotx": True,
         "mission": {**tmpl_m, "cover_images": {"word/media/image1.jpeg": "", "word/media/image2.png": "@IMAGE@"}}},
    ]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    tparts, torder = template_parts()
    dparts, dorder = dotx_parts()
    out = {"template": {"order": torder, "parts": {n: base64.b64encode(tparts[n]).decode() for n in torder}},
           "template_dotx": {"order": dorder, "parts": {n: base64.b64encode(dparts[n]).decode() for n in dorder}},
           "image": base64.b64encode(PNG).decode(), "cases": [], "init": {}}
    pparts, porder = pptx_template_parts()
    out["template_pptx"] = {"order": porder, "parts": {n: base64.b64encode(pparts[n]).decode() for n in porder}}
    with tempfile.TemporaryDirectory() as d:
        tpath = os.path.join(d, "t.docx")
        write_template(tpath, tparts, torder)
        dpath = os.path.join(d, "t.dotm")
        write_template(dpath, dparts, dorder)
        ppath = os.path.join(d, "t.potm")
        write_template(ppath, pparts, porder)
        img = os.path.join(d, "logo.png")
        with open(img, "wb") as f:
            f.write(PNG)
        for case in cases():
            ent, edges = entries_of(case)
            mission = json.loads(json.dumps(case["mission"]).replace("@IMAGE@", img.replace("\\", "\\\\")))
            o = case["options"]
            tpl = dpath if case.get("template_dotx") else tpath if case.get("template") else None
            rep = Report(ent, edges, mission, tpl,
                         threshold=o.get("threshold", 5.0), max_vln=o.get("max_vln", 0), max_rows=o.get("max_rows", 10),
                         lang=o.get("lang", "fr"), cvss=o.get("cvss", "3.1"), annex=o.get("annex"))
            parts = rep.build()
            # export CSV / Excel (export.py) : avant le relevé des textes non traduits, qui couvre aussi l'export
            xparts, xorder = export.xlsx_parts(rep)
            xlsx = {"order": xorder, "parts": {n: sha(xparts[n]) for n in xorder}}
            csv = sha(export.csv_bytes(rep))
            annexes = []
            for v in export.annex_vlns(rep):
                aparts, aorder = export.annex_parts(rep, v)
                annexes.append({"file": rep.annex_file(v), "order": aorder,
                                "parts": {n: sha(aparts[n]) for n in aorder}})
            # support de restitution intermédiaire (report --pptx) : modèle intégré ou synthétique
            kparts, korder = Deck(rep, ppath if case.get("deck_template") else None).parts()
            deck = {"order": korder, "parts": {n: sha(kparts[n]) for n in korder}}
            names = [n for n in rep.tpl.order if n in parts] + [n for n in parts if n not in rep.tpl.order]
            names.sort(key=lambda n: n != "[Content_Types].xml")
            exp = {"order": names, "parts": {n: sha(parts[n]) for n in names}, "level": rep.level,
                   "vlns": [f"{v['ref']}|{v['decision']}|{v['capped']}|{v['score']}|{v['title']}" for v in rep.vlns],
                   "warnings": [w.replace(img, "@IMAGE@") for w in rep.warnings()], "explain": rep.explain(),
                   "strengths": rep.strengths(), "untranslated": sorted(rep.tr.missing), "csv": csv, "xlsx": xlsx,
                   "annexes": annexes, "deck": deck}
            out["cases"].append({**copy.deepcopy(case), "expected": exp})
        for name, t in (("builtin", None), ("template", tpath)):
            p = os.path.join(d, f"m_{name}.json")
            init_mission(p, t)
            with open(p, "rb") as f:
                out["init"][name] = f.read().decode("utf-8")
    with open(os.path.join(HERE, "cases.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(f"{len(out['cases'])} cas -> {os.path.join(HERE, 'cases.json')}")


if __name__ == "__main__":
    main()
