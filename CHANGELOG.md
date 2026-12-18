# Changelog

## 2.25.1 — 2026-12-18

The interim debrief deck (`report --pptx`) becomes exhaustive: the vulnerabilities reported for information appear
alongside the retained ones, and no list is cut any more. Hide in PowerPoint the slides you do not present. Python and
Go produce identical files.

### Changed
- **Informative vulnerabilities in the deck**: counted in the bars (an *Info* bar when there are some) and in the
  title (*11 vulnérabilités relevées à ce stade, dont 7 retenues*), listed after the retained ones, each with its own
  slide and its evidence; their title is marked *(à titre informatif)*. Their measure is a *mesure envisageable*:
  priority « — », designated by the vulnerability's reference in the gain × cost matrix, after the recommended
  measures in the action table. The footnote recalls that they do not count in the overall level.
- **Every control of a vulnerability on its slide**: smaller text, then two columns, before *et N autres points de
  contrôle*.
- **Whole evidence tables in the appendix**: every control and every row of its Word table, continued on *(suite)*
  slides with the table header repeated, instead of *Autres points de contrôle de cette vulnérabilité : …*.

## 2.25.0 — 2026-12-18

The interim debrief deck (`report --pptx`) shows every retained vulnerability, so that the risk levels set in the
mission file (`cvss_overrides`, `security_requirements`, `themes`) are all reflected in it. Python and Go produce
identical files.

### Changed
- **One slide per retained vulnerability**, instead of the three most severe: risk tag with its CVSS score, projects
  and items concerned, finding, risk, recommendation.
- **Whole list of vulnerabilities**: when it does not fit under the bars, it goes on to a *(suite)* slide instead of
  ending with *Les N autres vulnérabilités sont détaillées au rapport*.
- **Every measure in the action table**, the highest priority first (`+++`, `++`, `+`, then in the order of the
  vulnerabilities), continued on *(suite)* slides; it used to stop at eight. The title counts both (*11 mesures
  prioritaires à engager en premier, sur 21 mesures recommandées*).
- **Gain × cost matrix**: the text gets smaller (11 down to 8 pt) before a measure is replaced by *et N autres
  recommandations*.

## 2.24.1 — 2026-12-16

### Changed
- **No blank verdict.** In a control that judges its rows (`IAM-006`, `IAM-014`, `PE-002`, `PE-005`, `CB-002`…), a
  counted row whose account and target have no function with legitimate privileges (Terraform, CI/CD, tool,
  break-glass), or whose account is a person, used to leave the *verdict* cell empty next to *non prévu* or *hors
  profil*. It now reads *non justifié* (*unjustified*): no function justifies the right. It is red, like the other
  confirmed gaps, in the Word report, the appendix workbook and the deck. Context rows are unchanged.

## 2.24.0 — 2026-12-16

The Word report's tables show what is wrong; the appendix workbooks, delivered with the report, keep everything else.
Body text is justified and no longer repeats itself. Python and Go produce identical files.

### Changed
- **Confirmed gaps only in the Word tables.** A row is shown when its judgment is red (*hors profil*, *portée
  excessive*, *hors périmètre*, *cible privilégiée*, *non prévu*, *garde-fou absent*) or when it is counted without a
  judgment. Rows to check (*hors domaine*, *sous condition IAM*, role definition not read) and context rows (*attendu*,
  *probablement attendu*, *non sensible*, *prévu*, or not counted) stay in the appendix workbook; the grey rows and
  their legend are gone. The items the text cites (*par exemple, …*, *en commençant par …*) come from the shown rows.
- **Ten rows per table** by default (`--max-rows`, default 10 instead of 0; 0 still shows all), the most severe first,
  spread across the projects, production first.
- **At most four columns**: who, what, where and the judgment. The privilege of the target account (`PE-002`,
  `PE-005`), the resources of `PE-005`, the reason of `PE-006` and the services of `NET-005` move to the workbook;
  beyond four columns, the judgment and the first columns are kept. Tables are written in 9 pt (8 before).
- **Projects as a row**: when the rows of a table belong to different projects, a shaded row spanning the table names
  them (*Le projet acme-prod*, *Les 16 projets audités*) before their rows, instead of a *projets* column.
- **One sentence per vulnerability** cites its appendix workbook, after the findings, and counts what the tables leave
  out (*… dont trois constats à vérifier et neuf lignes de contexte que les tableaux ne reprennent pas.*). It replaces
  the notes under each table (rows beyond the limit, grey legend, *donne en outre …* columns, detailed list) and the
  verification-commands sentence; the methodology says once what every workbook holds. The *PROJECT_ID* reading note
  is written once per vulnerability. A control whose rows are all to check or context says so in one line.
- **No « À terme » paragraph** in the recommendation: it repeated the measures above it. A vulnerability without a
  control-specific measure gets the theme's target model as its recommendation.
- **Justified text**: body paragraphs and bullets are justified, whatever the *Normal* style of the `--template`.
- The deck's evidence slides (`--pptx`) show the same rows.

## 2.23.0 — 2026-12-11

`report --pptx FILE` writes an interim debrief deck (PowerPoint) for a midpoint meeting, on the company template
given with `--pptx-template` or on a neutral built-in one. Python and Go produce identical files.

### Added
- **Deck structure**, one message per slide carried by its title: cover (title, client, *Restitution
  intermédiaire*, date, *Document provisoire*), agenda, numbered chapter dividers; *Contexte et avancement* (*Une revue
  de la configuration de sécurité de 1 projet de production et 1 projet hors production, menée en lecture seule*:
  scope with each project's environment, objectives; *172 points de contrôle sur 173 ont pu être évalués à ce stade*:
  collection, analysis and reporting phases, each with its key figure); *Premiers constats* (*À ce stade, le niveau de
  sécurité global est jugé insuffisant*: provisional level tag, strengths, the three most severe vulnerabilities as
  areas of improvement, scale footnote with the reason of the level; *21 vulnérabilités retenues à ce stade, dont 10
  de risque élevé*: bars by risk level and by environment concerned, list coloured by risk; one slide for each of the
  three main vulnerabilities: risk tag with the CVSS score, projects and items concerned, finding and its controls,
  risk, recommendation with priority and effort); *Plan d'action* (*21 mesures recommandées, dont 9 gains rapides*:
  gain × cost matrix — *Quick wins*, *Projets importants*, *Actions mineures*, *Actions à considérer en dernier lieu*;
  *11 mesures prioritaires à engager en premier*: measure, vulnerability addressed, risk, priority, effort);
  *Prochaines étapes* (steps to the final report, points to confirm: missing read rights, inferred service account
  functions, inferred project environments); contacts; *Annexes : preuves* (rows of the Word tables for each
  vulnerability, with a pointer to the report and its appendix workbook).
- **Template** (`--pptx-template`, `.pptx` / `.potx` / `.potm`): master, theme colours and fonts, and layouts
  recognised by name or type (cover, agenda, chapter, title only / headline only, context, stakes & objectives,
  contacts, end page); the placeholder above the title takes the chapter name; drawn shapes use the theme colours.
  Sample slides, their notes and media, sections and macros are removed. `deck_layouts` in the mission file names a
  layout per role when needed.
- English deck with `--lang en`.

## 2.22.0 — 2026-12-11

The executive summary of the Word report becomes one page of high-level, impersonal prose, in the template's
structure: no bullet lists, no vulnerability or recommendation reference.

### Changed
- **Strengths** (Word): chained in one or two sentences instead of a bullet list (*Aucune identité extérieure à
  l'organisation ne dispose de droits, les services serverless exigent une authentification et les charges de
  travail n'utilisent pas les comptes de service par défaut. Par ailleurs, …*). Without any: *Aucun point fort n'a
  été relevé sur l'ensemble du périmètre.*, or the domains that call for no comment, and where compliant controls are
  detailed.
- **Areas of improvement** (Word): the *Titre (VLN01) : écart, écart et N autres écarts* bullets are replaced by the
  message of the three most severe themes, linked (*En premier lieu, des identités peuvent obtenir des droits qui ne
  leur ont pas été attribués… Par ailleurs, … Enfin, …*), the number of other retained vulnerabilities (*Les 18 autres
  vulnérabilités retenues sont détaillées au chapitre 4.*), then one sentence of priority measures (*Il est
  recommandé en priorité de supprimer les chemins d'élévation de privilèges, d'appliquer le moindre privilège aux
  rôles IAM et …*) and up to two low-effort measures (*D'autres mesures, qui visent à …, demandent un effort limité
  pour un gain important et peuvent être engagées rapidement.*).
- **Introduction** (Word): no sentence starts with a figure (*Au total, 21 vulnérabilités ont été retenues (10 de
  risque élevé et 11 de risque moyen)*, *Par ailleurs, 4 points de contrôle n'ont pas pu être évalués…, si bien que
  …*); the template's closing sentence that announces strengths and areas of improvement is kept.
- **Level footnote** (Word): gives the number and nature of the vulnerabilities that set the level, without their
  references (*Niveau retenu au vu de huit vulnérabilités de risque élevé aggravées par le contexte sur un
  environnement de production ou non déterminé.*).
- English follows the same structure (*Overall, … First, … In addition, … Finally, …*, *As a priority, it is
  recommended to …*).

## 2.21.0 — 2026-12-10

Each vulnerability of the Word report is now written as linked, impersonal sentences, in French and English: no key
takeaway box, no *Label: content* lines, never *nous*/*vous* or *we*/*you*. Title, summary table, findings tables and
annex workbooks are unchanged.

### Changed
- **Opening paragraph** (Word): replaces the *À retenir* box. Its first sentence, in bold, is the theme's message
  (*Des identités peuvent obtenir des droits qui ne leur ont pas été attribués, en passant par des comptes de service
  privilégiés, par les ressources qui les exécutent ou par des secrets.*); then the gaps of the three most severe
  controls, linked (*En particulier, … Par ailleurs, … De plus, …*), each with up to two examples from the findings
  tables in parentheses (*par exemple, le groupe devops@example.com sur cloudbuild-ui@app-prod et toutes les
  identités du pool gh sur sa-iam-org-terraform@org-seed*), the number of other gaps (*Les trois autres écarts sont
  détaillés plus bas.*) and the risk. An example is cited once per vulnerability.
- **Normal operation** (Word): the *Fonctionnement attendu :* paragraph becomes a sentence, *En fonctionnement
  normal, une identité n'obtient jamais plus de droits que ceux qui lui ont été attribués…* (*In normal operation,
  …*).
- **Detailed findings** (Word): each failed control has its gap as a short bold title, then one paragraph: the
  expected situation, *Or,* the gap found with its projects and finding (*Or, dans le projet app-prod, des identités
  peuvent se faire passer pour des comptes de service privilégiés (3 accès …).*; across projects, *Or, … dans le
  projet a (…) et dans le projet b (…)*), then *En effet,* its reason. The *Attendu :* and *Constat (…) :* lines are
  gone.
- **Recommendation** (Word): one impersonal measure per control, from the most to the least severe — *Il est
  recommandé en priorité de …, en commençant par …*, *Il convient ensuite de …*, *Par ailleurs, il convient de …*,
  *Enfin, il est recommandé de …* (*As a priority, it is recommended to …, starting with …*) —, then *À terme,
  l'objectif est de …* (*In the longer term, the aim is to …*) with the theme's target model. An informational
  vulnerability says *Il peut toutefois être envisagé de …*. *Actions prioritaires*, *En priorité :* and *Modèle
  cible :* are gone.
- **Hand-written sentences for every control**: the gap, the expected situation and the measure of each of the 173
  controls are written in French and English (`themes.PROSE`, `i18n_en.PROSE`), checked against Google Cloud
  documentation, the CIS benchmark and Google's reference foundations; they replace the 34 *Attendu* texts.
- **Table notes as sentences** (Word): *Ce tableau porte sur le projet …*, *PROJECT_ID et PROJECT_NUMBER désignent
  …*, *Les lignes en gris sont listées pour le contexte … et sont sans effet sur le risque.*, *Le classeur annexe …
  donne en outre les adresses exactes des comptes ainsi que les colonnes …*, *La liste détaillée (17 lignes) figure
  dans le classeur annexe …*, *3 autres constats figurent dans le classeur annexe …*, *Un constat de ce point de
  contrôle figure déjà dans le tableau … et n'est donc pas repris ici.*

## 2.20.0 — 2026-12-10

Each vulnerability of the Word report now leads with its message: what was found, what normal looks like, what to do
first. The details stay, below; the verification commands move to the annex workbook.

### Changed
- **Key takeaway box** (Word): the *Observation* opens on a shaded box with an accent bar, *À retenir* (*Key
  takeaway*): the theme's message in one sentence (*identities can obtain rights that were not granted to them,
  through privileged service accounts, the resources that run them or secrets…*), then the three most severe gaps, each with its finding and two examples taken from the findings tables
  (*bob@example.com → sa-iam-org-terraform@org-seed*), the number of other gaps, and the risk.
- **Expected operation** (Word): a *Fonctionnement attendu* (*What normal looks like*) paragraph answers "what is the
  normal way?" for each theme, after Google's reference foundations — a service account authenticates without a
  downloaded key; common security rules are enforced by organization policy constraints that every project inherits…
  —, with an added paragraph for a failed control that needs its own: a deployment account (Terraform, CI/CD) used
  only by its pipeline, no standing right for anyone to impersonate it, no key, emergency access through Privileged
  Access Manager; KMS administration separate from its use; a secret granted secret by secret…
- **Detailed findings** (Word): one block per failed control, headed by its gap in plain words, then *Attendu*
  (*Expected*: the control's norm, for 34 controls), the finding, the rationale and the findings table.
- **Verification commands in the annex** (Word, annex workbooks): the `gcloud` commands leave the report for a last
  sheet *Vérification* (*Verification*) of the vulnerability's workbook — one row per control and command, the
  projects it applies to, one command per line; a note under the detailed findings points to it. A workbook is now
  written for every vulnerability with a verification command, even when its tables are complete.
- **Priority actions** (Word): the *Recommendation* lists one action per control, from the most to the least severe,
  with *En priorité* (*Start with*): the first three rows of its table to fix, by name; then the theme's **target
  model**. An informational vulnerability keeps its introduction and has no target model.
- **Plural agreement** (Word, annex workbooks, exports): the plural marks of findings agree with their number —
  *1 clé active*, *4 principaux*, *1 principal peut obtenir*, *3 external identities*, *13 unexpected accesses*.
- **English headings** follow the usual audit report layout: *Document control form*, *Releases*, *Diffusion list*,
  *Document organization*, *Summary of observations*, *Summary of audit vulnerabilities*, *Summary of
  recommendations*, *Vulnerability mapping*, *Non-vulnerability observations*.

## 2.19.0 — 2026-12-10

The Word evidence tables stay short in columns but become whole: every row of the annex workbook is in the report,
every element of a list, and the judgment stands out. The annex workbook drops the account function and gives each
account attribute its own column.

### Changed
- **Every row in the report** (Word): one row per annex row, context rows included (they were in the workbook only in
  2.18.0); rows are no longer grouped by account, and a cell lists every element — no *… (+N)*, no text cut at 240
  characters, all the projects of a row. Only rows the report would write identically (they differ by a
  workbook-only column, such as the role of `PE-002`) make one row, and a right already shown by an earlier table of
  the vulnerability is still not repeated. On the four-project test estate, the `IAM-006` table goes from 2 rows to 11.
- **Judgment highlighted** (Word, annex workbooks): the *verdict* or *écart* cell is bold on a coloured background —
  light red for a right beyond the function or a missing safeguard (*hors profil*, *portée excessive*, *hors
  périmètre*, *cible privilégiée*, *non prévu*, *garde-fou absent*), light orange for one to check (*hors domaine (à
  vérifier)*, *sous condition IAM (à vérifier)*, *à vérifier…*), light grey for an expected right (*attendu*,
  *probablement attendu*, *non sensible*, *prévu*).
- **Context rows in grey** (Word): a row listed without being counted is written in grey, with a legend under the
  table (*Lignes en gris : listées pour le contexte (droit probablement attendu pour la fonction du compte, accordé
  sous condition IAM ou à vérifier), sans effet sur le risque.*); the method paragraph says so. The workbook still
  marks them *non* in its *prise en compte* column.
- **Bulleted lists** (Word, annex workbooks): a cell with two elements or more (accounts, projects, capabilities…) is
  a bulleted list, one element per line; in Word the bullet hangs, so a long element wraps under its text. The compact
  writing of long workbook lists (*sa-prod-{alpha, beta}-terraform@…*) is gone: every element is written out.
- **Account attributes in their own columns** (annex workbooks): the privilege of a targeted service account, the
  elevated roles of a principal and the origin project move out of the parenthesis after the account into a column
  right after it — the value once when every account of the cell shares it, otherwise one line per account
  (*sa@p.iam.gserviceaccount.com : roles/owner*). The **account function** is no longer written, neither as an
  attribute nor as a column (`PE-003`, `CB-002`), except for `PE-006`, whose gap is judged against it; it still drives
  every judgment.
- **Notes**: the table note names the workbook columns the report leaves out (*Détail dans le classeur annexe …
  (feuille PE-002) : adresses exactes des comptes, « privilège du SA », « rôle », « exploitation ».*); *listes
  complètes* and *fonction et droits des comptes* are gone with the cuts and the function.

No status, score or vulnerability changes. Python and Go editions produce identical reports and workbooks.

## 2.18.0 — 2026-12-10

The Word report keeps its template (`--template`) and its structure; its evidence tables get short. Each table shows
what a reader needs to act — who, what, how, where, the judgment — in four or five columns, with accounts written
short and no score per row: the CVSS is the vulnerability's. The annex workbook keeps every column, every row and the
exact values. On the demonstration and the test sets, the evidence tables carry 44 to 94 % less text, every counted
row shown, and no table has more than 6 columns (10 before).

### Changed
- **No score per row** (Word, annex workbooks): the *criticité* column is gone; the report gives the CVSS of the
  vulnerability, still set by its most severe counted row, and the rows stay ordered most severe first. Context rows
  — probably expected for the account's function, under an IAM condition or to be checked — are left out of the Word
  tables and counted in a note (*9 lignes listées pour le contexte (…), sans effet sur le risque : classeur annexe …
  (feuille IAM-006).*); the annex sheet keeps them, marked *non* in a *prise en compte* column (present only when a
  sheet has such a row). The method paragraph of the introduction says so.
- **Four or five columns per control** (Word): secondary columns move to the annex workbook only — IAM condition and
  role type (`IAM-002/006/007/009/014`, *niveau* of `IAM-014`), key ID, expiry, state and origin (`IAM-004`), `actAs`
  and token scope (`PE-005`), role and exploitation (`PE-002`, `PE-007`), *attendu pour sa fonction* and *accordé
  par* (`PE-001`), network, target tags, priority and logging of a firewall rule (`NET-003/004/005/006/013`), trigger
  event, account function and state (`CB-002`), account function of `PE-003`, URL and generation (`SRV-001/002`),
  engine and reference of a Cloud SQL flag, issuer of a workload identity provider, public access prevention and
  website of a bucket, class of a Security Command Center finding, main CVEs (`CE-020`, `AR-004`, also in their
  detail sheet). A column empty on every row is left out (an absent IAM condition, for instance).
- **Accounts written short** (Word): no type prefix (*erin@example.com*, *groupe devs@example.com*), a service account
  without `.iam.gserviceaccount.com` (*ci-deployer@demo-prod*), Google's default accounts of the row's project named
  (*Compute Engine par défaut*, *Cloud Build hérité*, *App Engine par défaut*; another project's keep their address),
  federated identities in words (*toutes les identités du pool gh*, *identités du pool ext dont repository =
  acme/app*). Account attributes — function, privilege of the service account, elevated roles, origin project — are
  in the annex workbook; `PE-006`, which judges accounts on their function, keeps it next to the account. Place and
  state of a resource stay next to it.
- **Rows grouped** (Word): rows that differ only by their accounts — same report columns, same target, same projects
  — make one row listing the accounts. In the demonstration, `PE-005` goes from 9 rows to 5 and `PE-001` from 9 to 6.
  The annex workbook keeps one row per right.
- **Projects**: the *projets* column appears only when the rows' projects differ; otherwise *Projets de ce tableau :
  …* above the table, when the finding does not already name them.
- **Every row shown**: `--max-rows` now defaults to 0, all rows (10 before); `--max-rows N` still caps a table at N.
- **One note per table** says what the annex workbook adds (*Détail dans le classeur annexe … (feuille PE-005) :
  adresse exacte, fonction et droits des comptes, « droit d'utiliser le compte (actAs) », « portée du jeton ».*); it
  replaces *Listes complètes…* and *Preuve technique…*. An annex workbook is written whenever a table is not the
  complete proof, and the console names it *(preuve complète)*.

No status, score or vulnerability changes: only the Word evidence tables, their notes, the method paragraph, the
annex sheets' *criticité* column and the set of annex workbooks (more vulnerabilities get one). Text of the evidence
tables: 28,192 → 15,767 characters on the two-project demonstration, 11,959 → 4,328 and 1,805 → 648 on two test
sets, 2,736 → 163 on a four-project estate whose nine other rows are context. No new data is collected: an existing `raw.json` gives the new report. Go edition
byte-identical (1,108 + 2,680 check parity cases, 37 Word report parity cases, 18 collection parity scenarios; end to
end identical on four multi-project sets: Word report, appendix workbooks, CSV and Excel tables, in French and
English, with every row and with `--max-rows 4`).

## 2.17.0 — 2026-12-10

The Word report and its annex workbooks now say each thing once. A service account of another project whose function
is identified is judged by `PE-006` alone; the rows of one cause make one line across projects; a project's own
identifiers are written `PROJECT_ID` / `PROJECT_NUMBER`, so the same right in several projects is one row; a right
already shown by an earlier control of the same vulnerability is not repeated; and *les 4 projets audités* replaces
the list when every project is concerned.

### Changed
- **`IAM-014`, one row per account and place**: a row held one account with all its roles, wherever granted
  (project, folder, organization, another service account). It is now one row per account, scope and verdict, with
  its own *niveau*, *types de rôle* and *criticité*, in a new *portée* column (project first, then service account,
  folder, organization): `roles/editor` on a folder and a read role on the project no longer share one level.
- **`IAM-014` no longer counts the accounts `PE-006` judges**: the rows of another project's service account whose
  function is identified (Terraform, deployment pipeline, read-only tool; declared in the mission file or classified
  by `IAM-020`) are listed *non comptée*, since `PE-006` judges and counts its rights beyond that function. The
  observation and a note name them (*4 SA externe(s), dont 1 compte(s) à privilèges légitimes dont les droits élevés
  sont jugés par PE-006*; *Droits de comptes à privilèges légitimes (Terraform, CI/CD, outils) au-delà de leur
  fonction, jugés et comptés par PE-006 ; listés ici sans être comptés : …*). A foundation Terraform account holding
  `roles/editor` on a folder was counted twice, in *Identités externes* and in *Privilèges IAM excessifs*.
- **One cause, one line** (Word tables, annex workbooks): exact blocks of the same cause that share their who
  elements, or their what elements, now make one line even when they were found in different projects. An element
  found in only some projects of the line is followed by them (*runner@ci.iam.gserviceaccount.com (projets :
  acme-prod-01, acme-prod-02)*); every combination listed still holds in every project named.
- **`PROJECT_ID` and `PROJECT_NUMBER`**: a project's own identifiers — its service accounts, `projects/<id>`, its App
  Engine and workload identity accounts, its Compute Engine default account and service agents by number — are
  written in the notation of the Google Cloud documentation when the row so written is found in several projects.
  The same role granted to each project's own backup account is one row, not one per project. A note under the table
  and on the annex sheet gives the meaning; a row found in a single project keeps its values. This reverses the
  2.10.0 choice of no relative notation: the note keeps the row exact.
- **No repeat within a vulnerability** (Word): a finding whose every right is already shown by an earlier control of
  the same vulnerability is not repeated. "Already shown" means same account, same right, same place, same judgment,
  and a criticality at least equal. A note names that table (*1 constat de ce point de contrôle figure déjà dans le
  tableau « … » (même compte, même droit, même endroit) : il n'est pas repris ici.*). The control keeps its status
  and score, and the annex workbook keeps every row with its *aussi dans* column. A `PE-006` row that carries its own
  judgment (*hors profil*, *hors périmètre*) stays.
- ***les N projets audités***: when every audited project (more than one) is concerned, the summary table, the scope,
  the findings, the context sentences and the evidence tables read *les 4 projets audités* instead of the list.

### Fixed
- **Mission file `environments` in the judgments**: the environment declared for a project now also decides the
  *hors périmètre* judgment (an account of a non-production project with rights on a production project) of
  `PE-006` and of the identity controls' *verdict* column. These judgments used only the labels, ID and name, so a
  project declared production but not named as such was missed. `audit`, `analyze` and `consolidate` read it too
  (`--mission`).

Statuses change only for `IAM-014`, and only from *FAIL* to *INFO*. This happens on 1,776 of the 3,788 parity cases:
the development demo and the *conforme* and *limites* collections, whose only elevated account from another project
is the foundation Terraform account that `PE-006` already reports. Four new cases cover the declared environments. On
the 84 test collections and two multi-project sets, the *Identités externes* vulnerability disappears where `IAM-014`
was its only control (*conforme*, *profiles-entities*, *unicode*, two domain collections, a synthetic four-project
estate). It drops where `IAM-002` remains (development demo 6.9 → 5.9, *limites* 7.8 → 6.7). No other vulnerability
or score changes. Findings rows on the synthetic estate fall from 26 to 7, with no annex workbook (one before); on
the other sets 225 → 221 (demo), 440 → 428 and 17 → 13. No new data is collected: an existing `raw.json` gives the
new report. Go edition byte-identical (1,108 + 2,680 check parity cases, 37 Word report parity cases, 18 collection
parity scenarios; end to end identical on four multi-project sets: HTML report, Word report, appendix workbooks, CSV
and Excel tables, in French and English).

## 2.16.0 — 2026-12-10

A right now counts in `PE-001` only for what Google actually lets it do. Taking over a VM that runs with a service
account, or launching a build with the default build account, requires `actAs` on that account; Deployment Manager
needs its API; the accounts Google owns cannot be impersonated; an OIDC token and an HMAC key give much less than the
rights of a service account; changing the organization guardrails gives no right at all. A principal who cannot use
a right to escalate in the project no longer appears able to, and a note says why.

### Fixed
- **Taking over a VM requires `actAs`** (`PE-001`): changing the metadata of a VM (SSH key, startup script) or
  logging in to it as administrator with OS Login counted for any principal holding the permission, such as
  `roles/compute.instanceAdmin.v1`. Google requires `iam.serviceAccounts.actAs` on the service account of the VM for
  both (project metadata: `actAs` on the project), and a VM without a service account gives no token. Without it the
  technique is set aside and a note names the principals (*Prise en main des VM non retenue pour 1 principal(aux)
  (ops@…) : Google exige actAs sur le compte de service d'une VM pour modifier ses métadonnées ou s'y connecter en
  administrateur, et ils ne le détiennent sur aucun compte de service des VM du projet.*); `actAs` held only under an
  IAM condition makes the capability *sous condition IAM*.
- **Builds launched with the default build account** (`PE-001`): when the account builds use by default is not the
  legacy Cloud Build account (`<number>@cloudbuild.gserviceaccount.com`) — the Compute Engine default account of
  recent projects, or the one the organization chose —, Google requires `actAs` on it to launch a build.
  `cloudbuild.builds.create` without it no longer counts (note *Builds Cloud Build non retenus pour …*).
- **Accounts Google owns** (`PE-001`, `IAM-007`): the Google APIs Service Agent (`<number>@cloudservices…`) and the
  legacy Cloud Build account are not resources of the project, and no role of the project lets anyone impersonate
  them: they leave the *SA privilégiés atteignables* of `IAM-007` and are no longer the privileged account that a
  token, a key or a resource of `PE-001` reaches. Deployment Manager (the agent) and builds (the legacy account) still
  reach them.
- **Deployment Manager** (`PE-001`): `deploymentmanager.deployments.create` counts only when the Deployment Manager
  API is enabled in the project (note *Deployment Manager non retenu pour … : l'API est désactivée dans le projet.*).
- Data that could not be read sets nothing aside: an unread VM list, service account policy or list of enabled
  services keeps the technique, as before.

### Changed
- **OIDC identity tokens** (`PE-001`): `iam.serviceAccounts.getOpenIdToken`
  (`roles/iam.serviceAccountOpenIdTokenCreator`) is a capability of its own, *Peut obtenir des jetons d'identité
  (OIDC) de comptes de service pour appeler les services qui leur font confiance (Cloud Run, Cloud Functions, IAP),
  sans accès aux API Google*: such a token calls the services that trust the account, not Google's APIs. Its worst
  case, *services appelés au nom de comptes de service (jeton OIDC)*, is the least severe: `C:L/I:L/A:N` (5.4 for a
  person, instead of 8.8 when the project has a privileged service account).
- **HMAC keys** (`PE-001`): `storage.hmacKeys.create` (`roles/storage.hmacKeyAdmin`, `roles/storage.admin`) is a
  capability of its own, *Peut créer des clés HMAC pour les comptes de service et accéder à Cloud Storage avec leurs
  droits*: an HMAC key only authenticates to Cloud Storage. Its worst case, *données Cloud Storage (clés HMAC de
  comptes de service)*, comes after the secrets: `C:H/I:L/A:N` (7.1 for a person, as `IAM-013`).
- **Guardrails alone are not an escalation** (`PE-001`): `orgpolicy.policy.set` (`roles/orgpolicy.policyAdmin`)
  lifts a preventive protection but gives no role, identity or data. A principal whose only capability beyond its
  function is changing the organization guardrails is no longer a `PE-001` row; a note names it (*Modification des
  garde-fous de l'organisation non retenue comme élévation pour … : elle lève une protection sans donner de rôle,
  d'identité ni de donnée ; détenue par un compte de service, elle est jugée par PE-006 (droits au-delà de sa
  fonction) et IAM-006 (privilèges d'administration).*). An entity Terraform account holding that role at the
  organization was counted three times, as an escalation besides `PE-006` and `IAM-006`. Next to other techniques
  the capability stays in *constat* — lifting a constraint can unblock them — but no longer sets *pire cas* (2.15.0
  scored it 6.3 for a person, 5.0 for a service account).
- **`PE-001` in plain words**: the rationale now reads *Ces permissions donnent plus que le rôle attribué : modifier
  des droits d'accès, obtenir ceux d'un compte de service, prendre la main sur des VM, lire des secrets… La colonne
  « pire cas » indique jusqu'où mène chacune.*

Statuses change only for `PE-001`, and only to *PASS*: on the development demo (357 parity cases), whose runtime
account administers VMs without `actAs` on their account, and on 15 cases built from other collections (a group
that only held a conditional right on VMs, without `actAs`; a deployment account whose only right beyond its
function is `roles/orgpolicy.policyAdmin`). On the 77 test collections of 2.15.0, no score changes and `PE-001`
passes on the development demo; the seven new cases cover each rule. The demo keeps 8.8 for `PE-001` and `IAM-007`:
a person can still escalate there, and `IAM-007` still reaches privileged accounts of the project, now without
the accounts Google owns. No new data is collected: an existing `raw.json` gives the new report. Go edition
byte-identical (1,108 + 2,676 check parity cases, 37 Word report parity cases, 18 collection parity scenarios; end
to end identical on the demo collections, the profiles collections and the new cases: HTML report, Word report,
appendix workbooks, CSV and Excel tables, in French and English).

## 2.15.0 — 2026-12-10

Rights and accounts are scored row by row: each row of a finding — an identity, a right, a place — gets its own CVSS
score, shown first in the findings tables (*criticité*), and the most severe row sets the control's score. A service
account, which acts only once what uses it is compromised, no longer weighs as much as a person who acts at will, and
a right that only reaches the organization's guardrails or API keys no longer weighs as much as an administration
right.

### Changed
- **One row, one score** (`IAM-002`, `IAM-004`, `IAM-005`, `IAM-006`, `IAM-007`, `IAM-008`, `IAM-014`, `IAM-016`,
  `IAM-017`, `PE-001`, `PE-002`, `PE-003`, `PE-005`, `PE-006`, `PE-007`, `CB-002`, `SM-002`): each counted evidence
  row is scored on its own with the control's rules, and the control takes the score, adjustments and environmental
  reasons of its most severe row (3.1 first, then 4.0; the first row on a tie). The rules used to apply to the finding
  as a whole: a rule that lowers a score needed every row to justify it, so one row kept the others at its level, and
  the metrics of different rows could add up to an attack no single identity can carry out. The CVSS User Guide rates
  individual vulnerabilities; two rows are two of them. The `cvss` block of `findings.json` gains `rows` (the score
  shown for each row, in 3.1 and 4.0; `null` for a row not counted), and a result gains `counted` (indices of the
  counted rows) when its control tells them apart.
- **Who holds the right**: a service account principal (`IAM-007`, `PE-001`, `PE-002`, `PE-005`, `PE-007`) gets `AC:H`
  (`AT:P` in 4.0): its rights are only obtained by compromising what uses it — pipeline, workload, key —, a
  precondition, and the ways a person obtains it are scored by `PE-002`, `PE-005` and `PE-007` (full control: 8.8 →
  7.5). A runtime account (*fonction du compte*: *compte d'exécution*; also `IAM-006`, `IAM-014`, `PE-006`) gets
  `AV:L`, its token being read from inside its workload (7.0). Users, groups and federated identities keep `AC:L`.
- **What the right reaches**: the organization guardrails (`roles/orgpolicy.policyAdmin`, or a role whose only
  escalation permission changes organization policies) are a sixth administration role type, *garde-fous de
  l'organisation*, with a limited impact `C:L/I:L/A:L` (`IAM-002`, `IAM-006`, `IAM-014`, `PE-006`: 5.0 for a service
  account): lifting a constraint removes a preventive protection without giving any data or role, tightening one can
  block deployments, and each exposure a constraint would have blocked is scored by its own control. In `PE-001`, a
  worst case of guardrails or API keys keeps a limited impact (6.3 for a person, 5.0 for a service account), and the
  project secrets a confidentiality impact with a changed scope (`S:C/C:H/I:N/A:N`, as `SM-002`: 7.7 for a person).
  `IAM-014` no longer calls a guardrails-only role *élévation possible*: its level is *plan de contrôle*, still a
  finding.
- **`PE-001` worst case** (*pire cas*): a privileged service account, or one whose privileges are not read, now comes
  before GKE clusters, secrets, guardrails and API keys, and secrets before guardrails and API keys: with these scored
  lower, the worst case named is the most severe.
- **Rows not counted**: rows probably expected for the account's function (`IAM-006`, `IAM-007`, `IAM-008`, `IAM-014`,
  `CB-002`), granted under an IAM condition (`IAM-006`, `IAM-007`), to be checked (`PE-006`, `PE-007`), towards a
  service account without privilege (`PE-002`) or whose techniques are all expected or conditional (`PE-001`,
  `PE-005`) stay listed and no longer weigh on the score: they read *non comptée*.
- **Word report and appendix workbooks**: the findings tables of these controls start with a *criticité* column
  (`7.5 (Élevée)`; English *severity*, `7.5 (High)`), in the report's CVSS version, most severe first, so the rows
  that set the risk come first; a note explains *non comptée*, the method section says how rows are scored, and so do
  appendix D of the HTML report and the annex sheet titles.
- **Mission file**: on these controls, `trusted_identities` and `cvss_overrides` with `resources` apply row by row: a
  declared partner lowers its own row instead of needing every identity of the finding declared.

Statuses are unchanged on every test collection (the 3,770 parity cases give the same verdicts), and so are the
findings but for three values: the role type of `roles/orgpolicy.policyAdmin` (`IAM-006`, `IAM-014`) and the `IAM-014`
level of an account whose only high role is that one. Scores only go down, and only on these controls: of the 77 test
collections, 15 see a control score drop, 24 scores in all, none rises. `PE-001` (14 collections): 7.5 instead of 8.8
when only service accounts can escalate (5.7 instead of 6.9 out of production), 7.7 when a group only reaches the
secrets, 6.6 for a service account that already holds a high role, 5.6 for a runtime account that reaches the
secrets; `PE-005` (7): 7.5 instead of 8.8 (5.7 instead of 6.9 out of production); `IAM-014`: 5.0 instead of 7.5 for
entity Terraform accounts holding `roles/orgpolicy.policyAdmin` at the organization; `IAM-006`: 7.0 instead of 7.5 for
a runtime account; `IAM-007`: 5.3 instead of 6.9, the binding under an IAM condition no longer counting and the other
principal already holding an IAM administration role. The demo keeps its 8.8 for `PE-001`: a person can escalate
there. No new data is collected: an existing `raw.json` gives the new report. Go edition byte-identical (1,108 + 2,662
check parity cases, 37 Word report parity cases, 18 collection parity scenarios; end to end identical on the demo
collections and the profiles collections, with and without a mission file: HTML report, Word report, appendix
workbooks, CSV and Excel tables, in French and English).

## 2.14.0 — 2026-12-10

An entity's Terraform account no longer passes for the organization's: a Terraform account that only the name of an
entity (country, subsidiary, tenant) sets apart from other accounts of its project is judged as that entity's, and its
unconditional rights at the organization are findings again; a non-production organization Terraform account is
outside the perimeter of production.

### Fixed
- **Entity Terraform accounts** (`PE-001`, `PE-006`, `IAM-014`, `IAM-020`): a Terraform account holding rights on
  guardrails, IAM or structure at the organization was classified *Terraform de fondation (probable)* from that very
  shape, even when its name designates one entity (`sa-prod-uk-terraform`, `sa-prod-fr-terraform` next to
  `sa-prod-org-terraform`): `PE-006` found nothing beyond the function and, since 2.11.1, `PE-001` put
  `roles/orgpolicy.policyAdmin` at the organization on the expected side (*probablement attendu*, not counted), though
  it lets one entity's pipeline lift the guardrails of every other. Such an account is now *Terraform d'entité*: the
  only word that sets it apart from another account of the same project (same number of words) names neither the
  organization (`org`, `root`, `seed`…), nor a stage or domain of Google's reference foundations (`bootstrap`, `env`,
  `net`, `proj`, `resman`, `pf`, `iam`, `security`…), nor an environment, a function or an access mode (`rw`, `ro`,
  `plan`, `apply`), and the other account's word names another entity or the organization. Its rights are expected on
  its folder, projects and resources; at the organization they are *portée excessive* (`PE-006` FAIL, counted in
  `PE-001` and `IAM-014`), *sous condition IAM (à vérifier)* under a condition. This follows Google's reference
  foundations: terraform-example-foundation grants `roles/orgpolicy.policyAdmin` at the organization to its `org`
  stage account only, and in Cloud Foundation Fabric FAST's tenant factory tenants cannot operate at the organization
  level, organization policy administration being granted to them only under a condition on the tag bound to their
  folder. `IAM-020` gives the entity and the accounts it was told apart from (*entité déduite du nom : uk ; comptes du
  même projet nommés de même à ce mot près : …*). Its rights on a folder are presumed to be on its own entity's folder,
  which a `PE-006` note says: telling one entity's folder from another's needs the entities declared. A mission-file
  declaration still prevails; `iac-entite` can be declared.
- **Non-production organization Terraform** (`PE-006`, `PE-001`, `IAM-014`): the rule that a non-production account
  holds no right on a production project, directly or through a folder or the organization, now applies to the
  foundation and entity Terraform too: *hors périmètre*. Their home project is the seed project, which serves every
  environment, so only the account's name counts (`sa-dev-org-terraform`). A role declared for the account in the
  mission file still makes it expected.

Statuses, rows and scores are unchanged on every existing test collection (the 3,767 parity cases of 2.13.0, the
demo included, give identical results): the demo's foundation account keeps *hors profil* for `roles/editor` although
its seed project is named `demo-seed`, since only the account's name counts. The new `profiles-entities` collection
(entity, organization, domain and non-production Terraform accounts of one seed project, with and without mission-file
declarations) covers the change. No new data is collected: an existing `raw.json` gives the new report. Go edition
byte-identical (1,108 + 2,662 check parity cases, 37 Word report parity cases, 18 collection parity scenarios; end to
end identical on the demo collections, the profiles collection and the new one, with and without a mission file: HTML
report, Word report, appendix workbooks, CSV and Excel tables, in French and English).

## 2.13.0 — 2026-12-10

Every control's judgment reviewed against Google's documentation, the CIS benchmark and Google's reference foundation:
controls no longer fail what Google does or recommends by design (a Secret Manager reference, a static website, a
service reachable only from internal networks, encryption with Google-managed keys, a context-dependent organization
constraint), no longer pass what only looks restricted (an API key restricted to `*`, a rule open on ports 1-65535, an
audit-log exemption on one service), and the deliverables no longer carry any character of a detected secret.

### Changed
- **Secrets detected by their name** (VM metadata and startup scripts, Cloud Run / Functions / App Engine variables,
  Cloud Build triggers): a name designates a secret when a keyword (`password`, `pwd`, `secret`, `token`, `api_key`,
  `private_key`, `credentials`, `access_key`, `client_secret`, `connection_string`, `dsn`, `auth`…) ends one of its
  words and no qualifier follows it (`…_DOMAIN`, `…_ID`, `…_ALGO`, `…_PROVIDER`, `…_ISSUER`, `…_URL`, `…_NAME`,
  `…_VERSION`, `…_PATH`, `…_FILE`…): `AUTHOR`, `AUTHORIZED_NETWORKS`, `FTP_PASSIVE_MODE`, `TOKENIZER`,
  `FIREBASE_AUTH_DOMAIN`, `OAUTH_CLIENT_ID` or `PASSWORD_HASH_ALGO` are no longer reported. For such a name, a value is
  not reported when it is a domain with a common extension, under a `…SECRET` name the name of a Secret Manager secret
  that says what it holds (`DB_PASSWORD_SECRET=db-password`; `--secret=db-password` in a startup script, the practice
  the remediation recommends, was reported as a cleartext secret), or under a `…HEADER` name the name of a header
  (`x-api-key`). `DB_PASSWORD=…`, a header value (`Bearer …`), `client_secret=s3cr3t-value-xyz` and the typed patterns
  (private keys, known token formats) are still reported.
- **No character of a secret in the deliverables**: the excerpt of a detected secret showed its first four characters (4
  of the 7 characters of a short password); it now shows its length only (`…(16 car.)`), plus the public prefix of a
  known token format (`ghp_`, `sk_live_`, `glpat-`, `AIza`, `AKIA`, `eyJ`, PEM header…), which tells the token type. The
  location (source, key, variable) identifies the secret; no hash is shown, since the hash of a weak password can be
  checked offline. `--show-secrets` still shows the full value. `PS-002` masks the query string of push endpoints
  (`?token=…`) the same way.
- **CMEK is information** (`SQL-009`, `BQ-003`, `DP-002`, severity *info*), like `GCS-007`, `BQ-002` and `CE-010`:
  Google encrypts all data at rest by default, and CMEK is a key-control choice (CIS level 2). The three controls report
  *x/n … en CMEK*, with a note: CMEK is required only when an organization constraint imposes it
  (`gcp.restrictNonCmekServices`, not collected yet). `BQ-003` no longer counts views or external tables, which store no
  data.
- **Static website** (`GCS-001`, `GCS-003`): a bucket configured as a website that `allUsers` can only read (object
  viewer, legacy readers, default object ACL `READER`) is what Google's *Host a static website* procedure sets up.
  `GCS-001` is *INFO* (*publication à confirmer*), with a note recalling that CIS 5.1 forbids any public access and that
  object viewer also lists every object. A write role, `allAuthenticatedUsers` or a public bucket without website
  configuration still fails; when both kinds exist, the FAIL counts the real public buckets and names the websites.
  `GCS-003` treats a website bucket without public access prevention as the expected exception.
- **Internal ingress** (`SRV-001`, `SRV-002`): a function or a Cloud Run service open to `allUsers` behind ingress
  `internal` cannot be reached from the internet (Cloud Run, *Restrict network ingress*). It is no longer counted as
  public: *INFO* when it is the only one, otherwise a note in the FAIL (require IAM against lateral movement from the
  network). Ingress `internal-and-cloud-load-balancing` is reachable through an external load balancer and still fails;
  *effectif* says *via load balancer*. The `SRV-002` remediation no longer recommends that ingress: remove `allUsers`,
  or use ingress `internal` for internal services (IAP or Cloud Armor behind an external load balancer). The
  environmental `MAV:A` adjustment for internal ingress, which no FAIL can meet any longer, is removed.
- **`GOV-002` baseline**: the control fails only on the 16 constraints that Google's reference foundation
  (terraform-example-foundation, `1-org`) enforces across the organization. The 11 context-dependent ones (trusted image
  projects, resource locations, Cloud Run and Cloud Functions ingress, App Engine code download, Shielded VM, OS Config,
  key expiry, cross-project service account use, guest attributes, HTTPS-only storage) come after them with a *niveau*
  column, and a note names those not enforced, without failing the control. A PASS now requires the whole baseline to be
  read: an unreadable baseline constraint gives *non évalué*, where one readable constraint out of 27 gave *1
  contrainte(s) de sécurité appliquée(s)*.

### Fixed
- **`LOG-001` matches CIS 2.1**: `DATA_READ` and `DATA_WRITE` on `allServices` with no exempted member pass, and a
  missing `ADMIN_READ` becomes a recommendation in a note (a configuration matching CIS failed, labelled *CIS 2.1*). An
  exemption on a single service (a backup account exempted from Cloud Storage reads) now fails the control; a PASS notes
  when a parent policy could not be read.
- **`GKE-015`**: Google removed GKE workload vulnerability scanning (standard tier on 2025-07-31, Advanced Vulnerability
  Insights on 2026-06-16), yet the control failed every cluster on `vulnerabilityMode` and recommended an obsolete flag.
  It now judges the posture mode only (*Audit de posture des workloads GKE*): it fails an explicitly disabled posture
  and notes clusters that leave it to the GKE default. Image vulnerabilities belong to Artifact Analysis (`AR-004`) or
  Security Command Center.
- **`CE-011` on GKE nodes**: the bootstrap metadata of GKE nodes and node-pool templates (`kube-env`, `configure-sh`,
  `kubelet-config`) gave nine false *potential secrets* at 8.5 per node (binary hashes, versions, YAML keys, shell
  expansions). On the keys GKE manages, only the typed patterns (private keys, known token formats) are kept; other VMs
  are scanned as before.
- **`SQL-008`**: a MySQL instance pinned to a minor version (`MYSQL_8_0_31`) follows its major version in the Cloud SQL
  calendar. It passed with no note, and would have stayed PASS after MySQL 8.0 enters extended support on 2027-01-01.
- **`IAM-003`**: `deleted:` principals (a default service account deleted during hardening, a deleted user) are not
  human Owners or Editors; `IAM-010` already reports them.
- **`KEY-001`, `KEY-002`** judge the effective restriction (CIS 1.13, 1.14): a referrer `*` (or `*.TLD`), an allowed IP
  `0.0.0.0/0` or `::/0`, the *Google Cloud APIs* target (`cloudapis.googleapis.com`) or an empty list restrict nothing.
  A *motif* column says why.
- **`NET-006`, `NET-020`**: `tcp:1-65535` counts as all ports (TCP port 0 is reserved). Such a rule from the internet
  passed `NET-006` while `NET-005` listed its services as handled by `NET-006`; it now fails `NET-006`, and `NET-005`
  leaves it there.
- **Expired service account keys** (`IAM-004`, `IAM-005`, `IAM-016`): a key past its expiry (for instance under
  `iam.serviceAccountKeyExpiryHours`) was counted as active, older than 90 days and unused, and raised `IAM-004` to the
  privileged-account level. Google blocks an expired key but keeps it on the account until it is deleted: `IAM-004`
  lists it as *désactivée : expirée*, without the raise, and `IAM-005` and `IAM-016` no longer count it.

On the test collections of 2.12.0 (58 collections, 3,597 results), only these controls change status: `SQL-009`,
`BQ-003` and `DP-002` (12 FAIL and 8 PASS → INFO), `GKE-015` (5 FAIL → PASS, the demo included), and `GOV-002` (4 PASS →
*non évalué*, on crafted collections that hold part of the baseline only); 18 new collections cover the other changes.
Every score (3.1, 4.0 and environmental) of a finding that stays FAIL is unchanged. On the demo, `GOV-002` still fails
(*9/12 contrainte(s) du socle non appliquée(s)* instead of *10/13*) and the compliance rate goes from 14.0 % to 14.9 %.
In the Word report, *Vulnérabilités connues et versions en fin de support* loses its `GKE-015` row (11.4 → 11.3 on the
demo) and comes after *Privilèges IAM excessifs* again (`VLN02` and `VLN03` swap), and the informational *Chiffrement
sans clés gérées par le client* goes from 4.4 to 4.2. No new data is collected: an existing `raw.json` gives the new
report. Go edition byte-identical (1,108 + 2,659 check parity cases, 10,052 + 5,037 secret-detection differential cases,
37 Word report parity cases, 18 collection parity scenarios; end to end identical on 22 test collections, the demo and
the new ones included: HTML report, Word report, appendix workbooks, CSV and Excel tables, in French and English).

## 2.12.0 — 2026-12-10

`PE-006` judges each right where it applies, calibrated on Google's reference CI/CD pipeline: rights an account of
another project holds elsewhere no longer appear in every audited project, a pipeline that reads the Cloud Storage
objects of its own project is expected, and a non-production account with rights on a production project through a
folder or the organization is *hors périmètre*.

### Changed
- **Where a right is judged** (`PE-006`): a project judges the rights that apply to it (its policy, its ancestors, its
  resources and accounts), and every right of its own accounts and of the accounts that run in it (Cloud Build trigger,
  workload), since their rights elsewhere start from it. The other rights of an account of another project (in its own
  project, on another folder) belong to the audit of that project: they are counted in a note (*N droit(s) de M
  compte(s) d'autres projets, accordés hors de ce projet et de ses ancêtres, non évalués ici*). Before, they were listed
  in, and failed `PE-006` for, every audited project whose policy or ancestors cite the account; the appendix *projets*
  column now names only the projects where the right applies.
- **Data of the pipeline project** (calibrated on terraform-example-foundation, `app_infra_pipeline_cb`:
  `storage.objectAdmin` and `cloudbuild.builds.builder` on the pipeline project): an application pipeline that reads the
  Cloud Storage objects of its own project at project level is expected (build sources, logs, artifacts, state). This
  covers a build role that also reads every object of its project, which 2.11.1 still reported as *portée excessive*,
  and the role Google grants the legacy Cloud Build account (`<numéro>@cloudbuild.gserviceaccount.com`), which `PE-004`
  already passed. A note names these accounts: restrict them to the pipeline buckets if the project also holds business
  data. Other data (secrets, BigQuery…) and data of other projects stay *portée excessive*; for a role that reads both,
  the *motif* keeps only the other data. `IAM-020` lists these roles in *droits attendus*.
- **Non-production account on production** (`PE-006`; *verdict* of `IAM-014` and the other controls): a right on a
  folder or the organization above a production project is now *hors périmètre* too; only a right on the project itself
  was checked. When the account's home project says nothing about its environment, the account's name decides
  (*sa-dev-…*, *…-uat*), with the *motif* *compte hors production d'après son nom et doté de droits sur ce projet de
  production*.
- **Code execution in words**: the category *déploiement et contrôle des charges de travail* becomes *exécution de
  code : déploiement et contrôle des charges de travail* (*code execution: …*): what `aiplatform.customJobs.create` (a
  Vertex AI custom job), `run.services.update` or `compute.instances.setMetadata` give an account.

On the test collections only `PE-006` changes status, twice: a reference-foundation domain whose only rows were rights
of other projects' accounts (`FAIL` → `INFO`), and a project whose only rows were its pipelines reading their own
project's objects (`FAIL` → `PASS`). On the demo and the other domains, rights of other projects' accounts move to the
note; `IAM-014` and `IAM-020` follow the new verdicts. In the Word report, the *Privilèges IAM excessifs* vulnerability,
with fewer `PE-006` rows, gets a smaller breadth bonus (0.1 less on the demo, 11.5 → 11.4), and now comes after a
vulnerability of equal score (*Vulnérabilités connues…*: `VLN02` and `VLN03` swap). Every other status, finding and
score (3.1, 4.0 and environmental) is unchanged. No new data is collected: an existing `raw.json` gives the new report.
Go edition byte-identical (1,108 + 2,623 check parity cases, two new collections, every new Python line and branch
exercised; 37 Word report parity cases, 18 collection parity scenarios; end to end identical on the new collections:
HTML report, Word report and appendix workbooks, in French and English).

## 2.11.1 — 2026-12-10

`PE-001` judged right by right: what the account's function probably explains is on the expected side, each right is
judged on the permissions that give the capability, the default build account no longer escalates through its own
builds, and an IAM condition that limits the roles a principal can grant is read.

### Fixed
- **Probably expected, on the expected side**: a capability given by rights *probablement attendus* (function inferred
  with medium confidence: *Terraform de projet (probable)*…) is now in *attendu pour sa fonction*, marked *(fonction à
  confirmer)*, instead of *constat* marked *(à confirmer)*; *pire cas* only weighs what goes beyond the function. A row
  with only such capabilities stays in the report and the appendix, not counted, with *pire cas* and *constat* « — ».
  *(à confirmer)* in *constat* now only marks a right to check (outside the account's domain, role definition not
  read).
- **Each capability judged on its own permissions**: a right is judged against the function on the permissions that
  give the capability only, not on its whole role: a pipeline's build role that also reads every object of the project
  no longer turns launching builds into *portée excessive*. That broad read is still reported by `PE-006`.
- **Default build account**: the account Cloud Build runs builds as by default (declared by Cloud Build, else the
  legacy `<number>@cloudbuild.gserviceaccount.com`) no longer gets *Peut exécuter du code avec l'identité d'un compte
  de service : Cloud Build* for its own builds. For a principal whose only way to another account is launching builds,
  *pire cas* is the privilege of that default account (*compte de service privilégié* or *comptes de service sans rôle
  élevé*), not that of any account of the project.
- **IAM conditions that limit grantable roles**
  (`api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly([…])`, Google's limits on granting roles):
  the expression is read, not only the condition's title. The principal's other permissions count as unconditional
  (the condition only filters policy changes). Changing the IAM policy becomes *Peut s'attribuer des rôles d'élévation
  permis par une condition IAM : roles/…* when an allowed role carries an escalation permission (*pire cas* « rôles
  permis par une condition IAM »), *Peut s'attribuer les seuls rôles permis par une condition IAM (définitions non
  lues) : …*, under condition, when their definitions are unknown, nothing when no allowed role escalates, and still
  full control (*… n'importe quel rôle, propriétaire compris*) when an allowed role is a basic or IAM administration
  role or itself changes IAM policies. The collection reads the definitions of the roles such a condition allows.
- **`PE-001` environmental score**: rows without escalation beyond the function (« — ») no longer prevent the
  adjustment for principals that only reach *comptes de service sans rôle élevé*.

Statuses, counts and scores (3.1, 4.0 and environmental) are unchanged on every test collection (5,044 results, 2,990
scorings); 15 `PE-001` rows of the test collections change their columns. An existing `raw.json` gives the new report;
collect again a project whose IAM policy limits grantable roles by condition, to read the definitions of the allowed
roles. Go edition byte-identical (1,108 + 2,619 check parity cases, 37 Word report parity cases, 18 collection parity
scenarios; end to end identical on the demo, with account functions declared in the mission file, on a 22-project
simulation and on a collection of the new cases, in French and English).

## 2.11.0 — 2026-12-09

Written for the client, provable for the auditor: every control reads in plain words in the report, the exact technical
proof stays in the appendix workbook, and each right is judged against the function of the account that holds it.

### Changed
- **`PE-001` in words**: one row per principal with *pire cas* (the worst of what its rights beyond its function
  reach: IAM policy, VMs, custom roles, organization guardrails, GKE clusters, API keys, secrets, service accounts),
  *constat* (what it can do, one capability per line: *Peut modifier les droits d'accès et s'attribuer n'importe quel
  rôle, propriétaire compris*; *Peut exécuter du code avec l'identité d'un compte de service : Cloud Build, Cloud
  Run*), marked *(à confirmer)* or *(sous condition IAM)*, *attendu pour sa fonction*, *accordé par* (each right that
  gives a capability, its condition and its verdict: *organisation 111 : roles/orgpolicy.policyAdmin → hors profil*),
  then *rôles* and *permissions*. The detail sheet *PE-001 détail* has one row per right and capability, with its
  verdict and the permissions it gives. Replaces *portée*, *techniques*, *conditions* and *atteint*. A capability counts
  only when a right beyond the function gives it and no expected right without condition gives the same permission at
  the same place or higher.
- **Account function and verdict in every control**: a classified service account carries its function next to it
  (*fonction du compte : Terraform de projet (probable)*; *(fiche de mission)*, *(à qualifier)*, *(attaché à une charge
  de travail)*) in `IAM-004/005/006/007/008/014/016/017`, `PE-001/002/003/005`, `CB-002`; the account targeted by
  `PE-002` and `PE-005` too. The controls that remove expected rights (`IAM-006/007/008/014`, `PE-001/002/005`,
  `CB-002`) add a *verdict* column: the right judged against the function (*attendu*, *probablement attendu*, *hors
  profil*, *portée excessive*, *non prévu*…). `PE-006`, `PE-007` and `IAM-020`: column *profil* becomes *fonction du
  compte* (`IAM-020` keeps the confidence in its own column).
- **Plain-language layer** (Word report and appendix workbooks; `findings.json` and scores stay raw): lists one element
  per line (roles, reachable accounts, clues, access paths, CVEs…); coded values in words, the code kept in
  parentheses for a setting (*connexions chiffrées uniquement (ENCRYPTED_ONLY)*; *en marche* for `RUNNING`); technical
  column names explained (*chiffrement des connexions (sslMode)*, *OS Login (enable-oslogin)*).
- **Technical columns in the appendix only**: `PE-001` *rôles* and *permissions*, `IAM-011` attribute mapping, key
  `uid`s of `KEY-001/002/003`. The report names them under the table (*Preuve technique dans le classeur annexe
  rapport-audit-gcp-VLN01.xlsx, feuille PE-001 : « rôles », « permissions ».*), and a vulnerability with such a
  column gets its workbook. A report cell shows 10 lines of a cause at most, then *… (+N)*.

### Fixed
- **Complete values in the appendix**: no more cut at the source — `IAM-014` roles (240 characters), firewall rules of
  exposed VMs (300), open ports (15 per service), roles of the default compute account (160), log sink and exclusion
  filters (120, 160), workload identity attribute mapping (200), custom role descriptions (220), regions (300), App
  Engine handlers (200), SSH key comments (80), VPN tunnel state (120), cross-project rights (300). The report still
  cuts its cells; the appendix has every value.
- **English report**: generic forms of state values (*appliquée (…)*, *… sans auto-repair*, *verrouillé, 400 j*, GKE
  pools) are translated for any value, not only those of the test data.
- **Service without configuration**: a service listed without its configuration (`config` null) among the enabled
  services is read by its name, in both editions; it stopped the controls that read the enabled services or the
  function of the accounts (`GOV-003`, `GOV-013`, `KEY-005`, `AR-002/003/004`, `PE-001`…).

Statuses, findings, counts and scores (3.1, 4.0 and environmental) are unchanged on every test collection (5,044
results, 2,990 scorings); only the wording of the `PE-001` note on conditional rights changes. No new data is
collected: an existing `raw.json` gives the new report as is. Go edition byte-identical (1,108 + 2,617 check parity
cases, 37 Word report parity cases; end to end identical on the demo, with account functions declared in the mission
file, and on a 22-project simulation, in French and English).

## 2.10.0 — 2026-12-09

One row, one cause, in the control sheets themselves: the evidence of every control (`PE-001`, `PE-002`… and every
other vulnerability) is grouped where it is read, in the report's tables and in the control's own sheet of the
appendix workbook, instead of a separate *Constats* sheet.

### Changed
- **Exact blocks *who × what × where***: an evidence row links, in a project, at most two elements — *who*
  (principal, member, user, group) and *what* (targeted service account, deployment account, instance, bucket, rule,
  dataset, secret…) — and its other columns are the cause. Rows with the same cause are gathered into rows listing the
  who elements, the what elements and the projects, such that **every combination listed holds in every project of
  the row**; otherwise the row is cut into complete blocks, as few as possible. The Terraform accounts of several
  entities holding the same roles on the same folder and organization are one `PE-001` row; a group that can
  impersonate several deployment accounts is one `PE-002` row; a right inherited from a folder, seen in every audited
  project under it, is one row with its projects. Applied to every control of every vulnerability, and to the detail
  lists (CVEs of `CE-020` and `AR-004`).
- **Exact values**: the `PROJECT_ID` / `PROJECT_NUMBER` notation of 2.9.0 is gone; a project's own account stays its
  own element. `projet <number>` of an audited project is written with its ID (*projet demo-shop-prod : roles/editor*).
- **Attributes next to their element**, out of the cause: zone, region, location, state, public IP, GKE node, image
  version and deployment, service account privilege, deployment account profile, home project, elevated roles of a
  principal. A value that differs from one project of the row to another is preceded by its projects (*rôles élevés :
  acme-dev : roles/owner ; acme-prod : roles/editor*); a service account's privilege seen from several projects is
  written once per place (*acme-dev, acme-prod : roles/editor ; dossier 22 : roles/owner*). An attribute that depends
  on the pair *who × what* stays in the cause.
- **`PE-001` scope**: the *portée* column says where the roles carrying the techniques are granted (*dossier 22,
  organisation 11*; *dossier 22 : roles/a ; projet : roles/b* when the places grant different roles), no longer every
  place where the principal holds any role.
- **Appendix workbooks**: one sheet per control with the same rows as the report's table, complete — *projets* first,
  the evidence columns, then *aussi dans* (*also in*): the other controls of the vulnerability that report the same
  fact (same project, same principal, and same targeted account or resource or same scope: `PE-001` and `IAM-007`,
  `SM-002`; `PE-002` and `PE-007`…). Beyond 20 elements or projects in a cell, those sharing a start and an end are
  written once (*serviceAccount:sa-prod-{alpha, beta}-terraform@seed.iam.gserviceaccount.com*), so that a row stays
  within Excel's maximum row height. The *Constats* and *Constat par projet* sheets are removed; the notes under the
  tables point to the control's sheet (*(feuille PE-001)*), and the per-project summary line to the table below it.
  A workbook is written when a table is incomplete (findings beyond `--max-rows`, lists cut at 5, texts cut at 240
  characters) or when a control has a detail list.

### Fixed
- **Complete evidence lists**: `PE-001` techniques (were cut after a few with *(+N)*), roles and conditions;
  `IAM-007` reachable privileged accounts; `PE-005` resources (were cut at 3); `IAM-015` members (cut at 40); exposed
  VMs of the network checks. The report still cuts its cells; the appendix has every value.
- **Translation of values with parentheses**: a value whose parentheses hold commas
  (*… (clés de SA, domaines, IP publiques...)*) is translated as a whole in the English report, no longer half in
  French.

On the two demonstration projects, the 49 evidence rows of the privilege escalation vulnerability are 32 rows; on a
22-project simulation, 5,015 evidence rows are 998 rows. Ranking, scores and the number of items of each
vulnerability are unchanged. No new data is collected: an existing `raw.json` gives the new report as is. Go edition
byte-identical (37 Word report parity cases, 2 of them new: elements shared by several projects, more than 20 elements
in a row).

## 2.9.0 — 2026-12-09

One row, one finding: the evidence tables of the Word report and the appendix workbooks no longer repeat the same
finding once per principal, per resource or per project.

### Changed
- **Findings tables** (Word report): evidence rows that differ only by their element (principal, member, instance,
  bucket, service account…) are one row: the cause — the other columns: roles, scope, techniques… — and the elements
  concerned, listed in the element's column, with their own attributes next to them (zone, state, public IP, GKE
  node, elevated or other elevated roles, `actAs`, and for `PE-002` the exploitation path: *web-1 (europe-west1-b ;
  IP publique : 34.77.10.11)*). Thirty principals holding the same roles on the same scope with the same techniques
  (`PE-001`) are one row listing them, not thirty rows. A cell lists 5 elements or projects at most, then *… (+N)*.
- **Same finding in several projects**: written once, with the list of its projects, when every element is concerned
  in every project listed (a right inherited from a folder or the organization, a group granted the same role in
  every project, the default Compute account editor of its project). To recognise it from one project to the next,
  the project's own ID and number are written `PROJECT_ID` and `PROJECT_NUMBER`, the notation of Google's
  documentation (`app@PROJECT_ID.iam.gserviceaccount.com`, `PROJECT_NUMBER-compute@developer.gserviceaccount.com`,
  `projects/PROJECT_ID/roles/deployer`), explained under the table; a finding of a single project keeps its exact
  values. On the two demonstration projects, the privilege escalation vulnerability goes from 49 evidence rows to
  33 rows in the *Constats* sheet.
- **Per-project findings**: when the projects' findings differ in more than two ways, the *Constat par projet* table
  (one row per project and per control, hundreds of rows on a large scope) becomes one line — the projects, the
  number of distinct findings in the table below — and moves to the appendix workbook.
- `--max-rows` (10) now counts findings, spread over the projects as before (production first, exposed or privileged
  resources at the top).
- **Appendix workbooks**: a new first sheet *Constats* (*Findings*): one row per finding of every control of the
  vulnerability, with its controls, projects, cause (column by column), item type, count, items (one per line, with
  their attributes) and the number of evidence rows behind it. Findings of different controls about the same
  elements, in the same projects and at the same place share one row, with the cause of each control: same scope of
  the rights (`PE-001`, `IAM-007`, `SM-002`, `IAM-003`, `IAM-006`, `PE-006`; `IAM-008` and `KMS-003` at the project),
  same targeted service account (`PE-002` and `PE-007` when the principal reaches the deployment account through its
  IAM policy). A sheet *Constat par projet* (*Findings per project*) follows when the report summarises the
  per-project findings. The evidence sheets (one per control, every row, exact values) and the detail sheets are
  unchanged. A workbook is written when a findings table is incomplete (findings beyond `--max-rows`, lists cut),
  when the per-project findings are summarised, or when a control has a detail list; the notes under the tables
  point to the *Constats* sheet (*… et 3 autres constats dans le classeur annexe rapport-audit-gcp-VLN01.xlsx
  (feuille Constats).*, *Listes complètes dans le classeur annexe … (feuille Constats).*).

Nothing is dropped: every element listed is concerned in every project listed, and the evidence sheets keep every
row. Ranking, scores and the number of items of each vulnerability are unchanged. No new data is collected: an
existing `raw.json` gives the new report as is. Go edition byte-identical (35 Word report parity cases, 2 of them
new: per-project findings summarised, lists cut).

## 2.8.1 — 2026-12-09

Terraform accounts named after a domain (`network`, `security`…) are judged against what Google's own reference
foundations give the same accounts: far fewer *outside the domain inferred from the name* rows, each one saying what
is outside.

### Fixed
- **Domain inferred from the name (`PE-006`)**: a Terraform account whose name carries a domain was flagged *outside
  the domain (to be verified)* for rights that Google's reference foundations give the same account
  (terraform-example-foundation `sa-terraform-net`, Cloud Foundation Fabric FAST `iac-networking-rw` and
  `iac-security-rw`). Now expected:
  - every sensitive permission of the domain's predefined roles: Service Directory (`roles/compute.networkAdmin`,
    flagged until now for every network account) and Cloud IDS for `network`; firewall policies and rules, Cloud
    Armor policies, SSL policies and certificates, Security Command Center management, Security Posture, Cloud
    Security Compliance, Model Armor… for `security`; Observability for `logging`; private log entries for
    `logging`, `security`, `iam` and `billing`; the IAM policy of any resource for `iam`;
  - the rights of any Terraform account: creating projects (`resourcemanager.projectCreator`), attaching billing,
    binding tags (`resourcemanager.tagUser`);
  - its Terraform state: storage on its home project and its buckets (`storage.objectAdmin`, `storage.admin`);
  - Shared VPC administration as Google documents it: `resourcemanager.projectIamAdmin` at a folder or the
    organization for an account that holds `compute.xpnAdmin`;
  - its own projects: any right on a project whose ID or name carries the domain word (`prj-net-hub`,
    `prod-net-landing-0`: network appliances, project IAM, service accounts), and on the folder above it where the
    account creates projects (FAST Networking and Security folders: `folderAdmin`, `logging.admin`, `tagUser`).
- **Rights on other projects or folders** (Cloud Asset) are judged in the audit of the projects they apply to, where
  the project name is known, instead of being repeated with a project number in every audited project.
- `hub` no longer sets the `network` domain (Analytics Hub, API hub, data hub: a BigQuery Terraform account named
  `…-data-hub` was judged as a network account); `svpc` does.
- The reason names what is outside the domain: *outside the domain inferred from the name: network; IAM access
  administration (resourcemanager.projects.setIamPolicy)*.

Still reported, as Google's guidance and the CIS benchmark expect: basic roles (`roles/owner` on a stage folder, as
FAST grants it: *outside the profile*), data access outside the domain (secrets, KMS decryption, objects of another
project), use of other service accounts, IAM administration of the organization or of a project outside the domain,
project IAM at a folder for an account that does not administer the Shared VPC.

No new data is collected: an existing `raw.json` gives the new result as is (`analyze`, `consolidate`, `report`). Go
edition byte-identical (3 725 parity cases, 14 of them on 7 collections modelled on Google's reference foundations;
every line of the new Python and Go code exercised).

## 2.8.0 — 2026-12-09

CVE findings keep what matters — fixable or actively exploited, where it runs —, long evidence tables no longer
lose rows, and every project concerned by a vulnerability is named.

### Added
- **Appendix workbooks**: `report` writes, next to the Word report and named after it (`rapport-audit-gcp-VLN03.xlsx`;
  `<name>-VLN03.xlsx` with `-o <name>.docx`), one Excel workbook per vulnerability whose evidence table is cut by
  `--max-rows` or that has a detail list (below): one sheet per control of the vulnerability, named after the control
  ID, with every evidence row —
  project first, projects in report order, exposed or privileged resources first —, complete values (the report cuts
  cells at 240 characters) translated like the report (`--lang`), the control title on the first line and a frozen
  header with an autofilter. The note under a truncated table names the workbook and the sheet (*… and 25 other items
  in the appendix workbook rapport-audit-gcp-VLN03.xlsx (sheet IAM-006).*) instead of the former "detailed results
  export", which `report` did not produce; the command lists the workbooks written, and reports (never deletes) the
  workbooks left by an earlier report of the same name that the new one no longer cites.
- **Detail lists**: a result can carry a detail list outside its evidence table (`details` in `findings.json`): the
  retained CVEs of CE-020 and AR-004, one row per CVE (CVE, severity, CVSS score, attack vector, actively exploited,
  package → fix). In the Word report it goes to the vulnerability's appendix workbook, sheet `<ID> détail`, whatever
  `--max-rows`, cited under the table (*Liste détaillée (14 lignes) dans le classeur annexe … (feuille CE-020
  détail).*).
- **Embedded CISA KEV catalogue** (`gcpaudit/kev.py`, Go `internal/kev`): identifiers of the actively exploited CVEs,
  dated (1,815 CVEs, catalogue of 2026-12-08; the date is in the notes of CE-020 and AR-004), refreshed before each
  release by `packaging/update_kev.py` (CISA feed or a downloaded copy).
- **Registry image listing**: when Artifact Analysis reports vulnerabilities, the collector lists the versions of the
  Docker repositories (`dockerImages`: digest, tags, upload date; virtual repositories skipped) so that AR-004 knows
  the latest version and resolves the tags of the deployed images.

### Changed
- **CVEs that matter (CE-020, AR-004)**: a finding no longer adds up every CVE known for every package. Only critical
  or high CVEs that are **fixable** (a fix is available for the VM or the image) or **actively exploited** (CISA KEV
  catalogue, or Artifact Analysis's own `cisaKev` flag) are retained, on **running VMs** and on the image versions
  that **run** (Cloud Run services and functions of the project, tag resolved to its digest), otherwise the **latest
  version** of each image. Counted apart in the observation, outside the finding: CVEs without a fix, earlier image
  versions, remote-repository caches, Linux kernel CVEs in an image (the container runs on the host's kernel), CVEs
  declared not applicable (VEX), stopped VMs (named in a note: patch before restarting). A CVE reported for several
  packages counts once; a VM Manager report older than 30 days is flagged. Evidence: one row per VM or image version
  (critical, high, actively exploited, top three CVEs with score, attack vector and KEV flag; version tags and
  deployment for images). Collections made before 2.8.0 (no registry listing) are judged on the latest analysed
  version of each image, with a note. The CVSS scenario is unchanged (8.1 at most, `AC:H`, even for a KEV CVE).
- **Every project named**: the scope of a vulnerability's mapping table lists all its projects (one per line up to
  eight, then on one line) instead of "… and N other projects", and the vulnerability summary table lists the
  projects concerned instead of counting them beyond three. The appendix of controls not evaluated still counts them.

Go edition byte-identical (33 Word report cases, two of them with ten projects, each with its appendix workbooks;
same files and console output for `report` in both editions; 13 crafted CE-020 / AR-004 collections covering every
branch of the new Python code, error paths included; registry listing in the collector parity). The vulnerability
export (`--csv`, `--xlsx`) is unchanged.

## 2.7.0 — 2026-12-08

Service accounts judged by their function: a Terraform account, a deployment pipeline or a security tool needs high
privileges, so only what goes beyond its function — and any way to obtain it outside its pipeline — is reported.

### Added
- **Classification of every service account** (`gcpaudit/profiles.py`): organization Terraform, project Terraform,
  application pipeline, read-only tool, break-glass account or runtime account, from converging signals — **usage**
  first (Cloud Build trigger that runs with it and what it runs, federated identity or GKE Workload Identity allowed to
  impersonate it and the repository or namespace it is restricted to, Cloud Run services it created or last modified,
  workloads that run with it, pipeline account that impersonates it), then the **shape** of its rights (IAM,
  guardrails or structure at the organization or a folder; project IAM; deployment without access administration;
  read-only at the organization) and its home project (seed, CI/CD), the **name** (account, display name,
  description) only confirming. Confidence: high (usage confirmed by shape, name or home project), medium (usage
  alone, or shape and name without usage), low (name or shape alone: *to qualify*). Roles are classified by their
  permissions into categories (basic, IAM administration, use of other service accounts, guardrails, structure,
  data read, deployment, service administration), never by an `*Admin` suffix alone; each function allows categories
  at levels (organization, folder, project, resource); a Terraform account whose name carries a domain (`iam`,
  `network`, `security`, `logging`, `billing`, `factory`) is expected to stay in it.
- **`PE-006` — service account permissions limited to their function** (high): every right beyond the function —
  outside the profile (basic role, guardrails for an application pipeline, IAM administration for a runtime
  account), excessive scope (organization or folder instead of project, project instead of resource), outside the
  perimeter (declared projects; non-production account on a production project), privileged target (`actAs` on a
  privileged account it does not deploy, or on a runtime account that itself exceeds its function); outside the
  domain inferred from the name, IAM condition and unread role definition are listed to be checked.
- **`PE-007` — deployment accounts only obtainable through their pipeline** (high): for every legitimately privileged
  account, who can obtain it outside its pipeline — humans with token, key, policy or `actAs` rights, control of a
  resource that runs it, a trigger on any branch or tag or on a pull request without approval or comment control, a
  whole federated identity pool, a user-managed key, a workload running with it; triggers on designated branches,
  federated identities restricted to a repository, compatible pipeline accounts and declared access are expected
  (counted in a note: branch protection and code review are not visible); organization or project administrators,
  who can already grant themselves these rights, are counted, not listed. One row per account and principal.
- **`IAM-020` — service account function (classification)** (info): function, confidence, signals and expected
  rights of every legitimately privileged account, and the accounts to qualify.
- **Mission file `identity_profiles`**: `{"account or *@project…": {"profile", "why", "roles"?, "projects"?,
  "act_as"?, "access"?}}`, which takes precedence over the classification; `why` is mandatory for the declaration to
  apply (otherwise ignored, with a warning); `access` is the exhaustive list of who may obtain the account.
  `report … --init-mission FILE` with collections proposes the accounts classified with a medium or low confidence.
  Declarations that match no account are reported.
- **`--mission` / `-m` for `audit`, `analyze` and `consolidate`**: declared functions (`identity_profiles`) and corporate
  domains (`domains`) in the HTML / JSON reports too; an invalid mission file is refused before anything is
  collected.

### Changed
- **Expected rights leave the other controls.** Rows of `IAM-006`, `IAM-007`, `IAM-008`, `IAM-014`, `PE-001`,
  `PE-002`, `PE-005` and `CB-002` that are expected for the function of an account classified with a high confidence
  (or declared) are removed and counted in a note; those of a medium confidence are kept without being counted
  (*probably expected, to be confirmed*). Runtime accounts, accounts to qualify and deployment accounts attached to a
  workload keep every row. A Terraform account with `iam.denyAdmin` and `orgpolicy.policyAdmin` at the organization,
  a pipeline with `actAs` on the runtime accounts of the services it deployed or the trigger of a Terraform account
  are no longer reported; a pipeline with `orgpolicy.policyAdmin`, an account named Terraform attached to a VM or a
  human able to impersonate the Terraform account are.
- `PE-001`: the *rôles* column only lists the roles that carry the escalation techniques (a runtime account's
  inventory or Privileged Access Manager viewer roles no longer appear next to `secretAccessor`).
- CVSS: `PE-006` (`AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H`, `AV:L` when only runtime accounts are concerned, `I:N/A:N`
  when the excess only reads data), `PE-007` (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, `AC:H` for keys only,
  `AV:L/AC:H` for workloads only); `IAM-020` is not scored. Word report: `PE-006` in *Droits IAM trop larges*,
  `PE-007` in *Chemins d'élévation de privilèges*, new strength *deployment accounts only hold the permissions of
  their function and can only be obtained through their pipeline*; English catalogue updated.

### Fixed
- Go edition: the accounts and principals of a failed `PE-005` were left out of the Word report's privilege-chain
  factor (theme ranking, resources listed first in the evidence tables), unlike the Python edition.

No mission file is needed: the classification applies on its own, `identity_profiles` only confirms or corrects it.
No new data is collected: a `raw.json` collected by 2.6.0 can be reanalysed as is (`analyze`, `consolidate`,
`report`). Go edition byte-identical (3 707 parity cases, plus 50 reference cases for the mission-file checks and the
`--init-mission` proposals; every line of the new Python code exercised).

## 2.6.0 — 2026-12-08

Service accounts: who can really obtain them — directly or through the resources that run them — and what they
really give, inside and outside the project.

### Added
- **`PE-005` — privileged service accounts reachable by controlling the resources that run them** (high). For every
  VM, GKE node pool, Cloud Run service, function, Dataproc cluster, App Engine version, default build account,
  Cloud Build trigger and Deployment Manager: the principals able to take control of the resource, hence to obtain
  its service account, with the technique (VM or project metadata, OS Login, startup script hosted in Cloud Storage,
  VM Manager patch job or OS policy, pods on GKE nodes that expose the metadata server, hostNetwork pods, new Cloud Run
  revision, function redeployment, Dataproc job, App Engine deployment, build, trigger), the `actAs` requirement —
  held on the project, a folder, the organization or the account itself, or **not required** (legacy Cloud Build
  account used by default, pods, Cloud Storage startup scripts, VM Manager, Deployment Manager) — the token scope and
  the high roles already held. Bucket, Cloud Run and function policies are taken into account. Conditional paths,
  limited OAuth scopes and hostNetwork pods are listed without failing the control alone; Kubernetes RBAC is not
  evaluated.
- **Effective privilege of a service account**, used wherever a control shows the privilege of a service account
  (`PE-001` / `IAM-007` *atteint*, `PE-002`, `PE-003`, `PE-004`, `PE-005`, `IAM-004`, `CB-002`…): basic,
  administration or escalation role in the project and its readable ancestors, then **rights elsewhere in the
  organization** read by Cloud Asset (`projet 555555555555 : roles/owner`), else the **shortest chain** to a privileged
  account (`via x@… → dossier 333 : roles/owner`: token, key or IAM policy of the account, control of a resource that
  runs it, implicit delegation). A permission that only gives the rights of one of the project's service accounts
  (token creation, key, build) is no longer a privilege by itself: it counts through the chain.
- **Service accounts of other projects** granted a role on the project or its ancestors (Terraform or CI/CD accounts
  of a seed project…): their IAM policy is collected (`iam.ext_sa_iam:`, 100 accounts at most) and `PE-002` evaluates
  who can impersonate them.
- **Collection**: Cloud Asset `searchAllIamPolicies` at the organization scope for the project's service accounts, the
  legacy Cloud Build account and the other projects' accounts (`asset.sa_iam:`, 200 at most), then for the accounts of
  other projects they can impersonate (second level, 50 at most); definitions of the roles cited by these results and
  by bucket, Cloud Run and function policies. New preflight probe *Cloud Asset (droits des SA dans l'organisation)*
  (`roles/cloudasset.viewer` on the organization): 42 probes.
- `CB-002`: *déclenchement* column (pull request or push on a branch or tag, Pub/Sub, webhook, manual).
- Notes when the rights of service accounts outside the project could not be read, naming the accounts whose name
  suggests deployment or administration (`terraform`, `cloudbuild`, `ci`, `deploy`, `admin`…) to check by hand.

### Changed
- **`PE-002` shows the real exploitation** of each grant (*exploitation* column): access token, change of the
  account's IAM policy, key (or creation blocked by `iam.disableServiceAccountKeyCreation`), attachment to a resource
  with the deployment permission held, attachment in another project (or impossible: no deployment right here and
  `iam.disableCrossProjectServiceAccountUsage` enforced), delegation (privilege of the accounts the target can itself
  impersonate), OIDC token only (no Google API access), IAM condition. Only effective access to a privileged account
  fails the control; the other grants are reported as *accès d'impersonation sans accès effectif à un SA privilégié*.
- **`PE-004`**: the legacy Cloud Build account also fails when its privilege comes from outside the project or from a
  chain; a note says whether it is the default build account (usable **without `actAs`** by anyone holding
  `cloudbuild.builds.create`, see `PE-005`) or not.
- Escalation techniques with `actAs`: Cloud Run job update, `compute.instances.setServiceAccount`, build with a chosen
  service account, App Engine version, Workflows.

### Fixed
- `PE-002` counted as access to a privileged account grants that give none (OIDC token only, key creation blocked by
  the organization, `actAs` without any deployment right) and missed chains through other accounts, the Terraform and
  CI/CD accounts of other projects and their rights outside the project.
- A service account whose only "dangerous" permissions target the project's own service accounts (project-level
  Token Creator, `cloudbuild.builds.create` of `roles/cloudbuild.builds.builder` held by the legacy Cloud Build
  account) was reported as privileged by itself (`CB-002`, `PE-003`, `PE-004`).

A `raw.json` collected by an earlier version can still be analysed: the new data is absent and the notes of `PE-002`
and `PE-005` say so. Go edition byte-identical (3 399 parity cases, every line of the new Python code exercised).

## 2.5.2 — 2026-12-07

### Fixed
- HTML report, appendix D (CVSS scores): the CVSS vectors now wrap after each `/`, so the eight columns fit in the
  page. Since 2.5.0 the *base 3.1 / 4.0* column (base score of a finding shown with an environmental score) was pushed
  beyond the right edge and only visible by scrolling the table. Copying a vector is unchanged.
- README screenshots recaptured with this version.

## 2.5.1 — 2026-12-07

### Changed
- Word report **executive summary** back to the template layout: introduction (scope with its production and
  non-production projects, vulnerabilities, coverage) ending with "the following strengths and areas of improvement
  have been highlighted", **strengths** and **areas of improvement** as bullet lists, then the global level. The
  *Main risks* section is removed; each area of improvement gives the vulnerability, its reference and its first two
  gaps (five vulnerabilities at most, the others are referred to chapter 4), followed by the low-effort measures. The
  reasons for the global level (vulnerabilities that set it, non-production weighting) move to the footnote of the
  level, without scores. English heading *Areas of improvement*, as in the template.
- The template's **sensitivity label** is kept: its visible markings in the headers and footers (cover page included)
  and its MSIP properties were removed since 2.3.0. `report` now names the label so it can be changed in Word when it
  does not match the client. SharePoint document IDs are still removed.

## 2.5.0 — 2026-12-07

Context-aware CVSS: an **environmental score** (CVSS 3.1 environmental, CVSS 4.0 CVSS-BE) weighs the base score with
the context of the project and of the resources concerned, and becomes the risk shown when it exists. The base score
stays an upper bound and is always given next to it, with the reason for each difference
(see [docs/cvss.md](docs/cvss.md)).

### Added
- **Environmental score.** Non-production project (label `env` / `environment`…, else project ID or name) →
  `CR:L/IR:L/AR:L`; no VM with a public IP behind an internet firewall rule (`NET-003`…`NET-006`), internal-only ingress
  (`SRV-001`, `SRV-002`), no public IP on the VMs with a critical CVE (`CE-020`) → `MAV:A`; every principal already
  holds a basic or IAM administration role (`PE-001`, `IAM-007`, `PE-002`) → `MPR:H`. No automatic increase: a
  production project leaves the security requirements undefined. Shown in `findings.json` (`cvss.env`), in the HTML
  report (badges, environmental metrics and their reasons, appendix D), in the Word report and in the export.
- **Mission file**: `security_requirements` (`{"project" or "*": "CR:H/IR:M/AR:L"}`) and `cvss_overrides` (environmental
  metrics in CVSS 3.1 notation applied to a finding, optionally limited to a project or to listed resources, with a
  **mandatory justification** quoted in the report); invalid values are refused, overrides that match nothing are
  reported.
- **Administration role types** (`IAM-006`, new *type de rôle* column): basic role, IAM administration, service
  administration, access or service blocking (`iam.denyAdmin`, `serviceusage.serviceUsageAdmin`), logging and
  monitoring (`logging.admin`, `monitoring.admin`, `cloudtrace.admin`, `errorreporting.admin`,
  `securitycenter.admin`). Service accounts whose only administration roles are blocking or logging roles score 5.0
  to 6.4 instead of 7.5; one basic, IAM or service administration role keeps 7.5.
- **External identities and privilege escalation in context.** `IAM-002` and `IAM-014` are scored by role type
  (an external `logging.admin` is 5.0, not 7.5; an external Token Creator is now 7.5, not 3.1); `IAM-011` keeps 8.1
  only when a binding accepts the whole pool, an attribute common to every tenant or a group (bindings limited to a
  repository, an organization or a subject: 4.8); `PE-001` shows what the techniques reach (IAM policy, VMs, secrets,
  service accounts) and `PE-001` / `IAM-007` drop to 5.4 when they only reach service accounts without a
  high-privilege role; `IAM-008` drops to 2.2 when the principal already holds a wider role; a public bucket
  configured as a static website drops to 5.3. Mission file `trusted_identities` (partners, deployment projects):
  `MPR:H` when every identity of the finding is declared, justification quoted.
- **Executive summary**: scope (production / non-production projects), share of environmental scores, the three main
  risks with their scenario and aggravating context, low-effort measures, and the reasons for the global level with
  the vulnerabilities that set it. **Weighted global level**: a high risk aggravated only in non-production projects
  gives *Faible*, not *Insuffisant*; three medium risks aggravated by the context give *Faible*.
- Evidence columns used by the scores: *VM exposées* (`NET-003`…`NET-006`: VMs with a public IP targeted by the rule,
  `aucune`, or `inconnu` when the inventory is incomplete or the project is a Shared VPC host), *certificat client*
  (`SQL-002`), *rôles élevés* (`IAM-007`, `PE-002`), *type de rôle* (`IAM-002`, `IAM-006`), *types de rôle*
  (`IAM-014`), *accès accordés au pool* (`IAM-011`), *atteint* (`PE-001`), *SA privilégiés atteignables*
  (`IAM-007`), *autres rôles élevés* (`IAM-008`), *site web* (`GCS-001`).
- Word report: *Base score adjustment* and *Environmental CVSS score* paragraphs on each vulnerability, base score in
  the mapping table, methodology and global-level footnote updated. Export: *Base score*, *CVSS adjustments* and
  *CVSS context* columns, effective metric values (`Adjacent (MAV:A)`) and the `CR` / `IR` / `AR` requirements.

### Changed
- `SQL-002` (Cloud SQL open to `0.0.0.0/0`): 5.6 instead of 8.1 when every instance requires a client certificate.
- `SQL-013` (no password policy nor IAM authentication): 6.8 → 4.2, no weak password being demonstrated.
- The `PE-001` "already privileged" rule (`PR:H`) and the `CE-020` "no public IP" rule (`AV:A`) are now environmental
  (`MPR:H`, `MAV:A`): the base score of those findings is the upper bound again, the score shown is unchanged.
  "Already privileged" now means a basic or IAM administration role only (a `compute.admin` or `logging.admin`
  principal no longer lowers `PE-001`).
- Word report **global level** anchored on the risk shown (see above). It no longer comes from the uncapped ranking
  score, which only orders, selects and sets the priority; the non-production ranking
  malus now applies only to risks that come from the control severity.
- An evidence-based adjustment is listed only when it changes the vector.

## 2.4.0 — 2026-12-07

CVSS scores and severities recalibrated (they were too severe), CSV / Excel export of the Word report's
vulnerabilities with every CVSS component, CVSS version choice for the Word report. 2.3.4 was never released: its
changes are part of this version.

### Added
- `report --cvss 3.1|4.0|3.0`: CVSS version used by the Word report to rank the vulnerabilities and to show their
  risk (score, rating, vector), the global level and the methodology paragraph. Default `3.1`, unchanged. `4.0` is
  written "CVSS 4.0 (CVSS-B)", the FIRST name of a base-only score; `3.0` uses the 3.1 base metrics and equations
  (identical base scores) with a `CVSS:3.0/` vector. The HTML reports keep both 3.1 and 4.0.
- `report --csv FILE` / `--xlsx FILE`: export of the vulnerabilities next to the Word report, one row per
  vulnerability in report order, with scope, affected items, risk, CVSS version, score and vector, **one column per
  CVSS base metric of the `--cvss` version** (8 in 3.0 / 3.1, 11 in 4.0, values with their label), the control that
  carries the score, the affected controls, the recommendation and its priority. CSV ready for Excel (UTF-8 with BOM;
  `;` and decimal comma in French, `,` and decimal point in English; formula injection guarded); workbook with a
  frozen, filterable header, numeric scores and the report colours. Identical output in the Go edition.

### Changed — CVSS scores and severities recalibrated
The scores were too severe: in the demo project, 6 findings were Critical in 3.1 and 23 in 4.0, and `CE-020` scored
9.8 while the CVE it reported (CVE-2024-6387, rated 8.1) is lower. They are now 0 and 8 (see [docs/cvss.md](docs/cvss.md)).
- **Unpatched CVEs** (`CE-020`, `AR-004`): a critical CVE no longer turns `AC:H` into `AC:L` (9.8). Base 5.6
  (exploitability not verified), 8.1 when a critical CVE is present, 7.5 when none of the VMs carrying one has a
  public IP. The `AV:A` rule of `CE-020` is now evaluated on those VMs only (a clean VM with a public IP kept `AV:N`).
  End of support: `CE-019` 8.1 → 5.6 (deduced from the image name), `SQL-008` 7.5 → 5.0.
- **Exposure is not compromise**: SSH open to the internet (`NET-003`, Google images accept keys only), the public
  Kubernetes API (`GKE-001`) and the Kubernetes dashboard / alpha clusters (`GKE-010`) 8.1 → 5.6. RDP, data and
  administration ports, every port and Cloud SQL open to `0.0.0.0/0` keep 8.1.
- **Prior compromise is not an anonymous attacker**: the attacker acts with what they compromised (`PR:L`, `AV:L` for
  code running on a VM, pod or function). VM with a privileged service account and the `cloud-platform` scope
  (`PE-003`, `CE-002`) 9.0 → 7.8; admin service accounts (`IAM-006`, `IAM-009`) 8.1 → 7.5; service account keys
  4.8 → 4.2 (7.5 instead of 8.1 for an active key of a privileged account); project SSH keys (`CE-003`, `CE-012`) and
  static cluster credentials (`GKE-003`, 7.5 with basic authentication) 8.1 → 4.2; default service account on
  workloads (`CE-001`, `GKE-005`, `SRV-004`, `DP-003`, `NB-002`) 5.4 → 4.2; no Workload Identity (`GKE-004`) 8.2 → 4.2.
- **Hardening**: no OS Login (`CE-004`), serial port (`CE-005`) and separation of duties (`IAM-008`) 7.5 / 7.2 → 6.6
  (`PR:H`); second factor for OS Login (`CE-021`) is no longer scored (defence in depth). Also `CB-002` 8.5 → 7.5
  (same project: scope unchanged), `CB-003` 9.0 → 6.5, `SM-002` 7.7 → 6.3, `IAM-013` 6.5 → 5.9.
- **Severities**: critical → high for `GCS-001`, `BQ-001`, `KMS-001`, `NET-006`, `SQL-002` (critical stays for
  `IAM-001` and `SM-001`); high → medium for `NET-003`, `GKE-001`, `IAM-002`; medium → high for `PE-004` and `CB-002`,
  whose CVSS was already High.

### Fixed
- `PE-001`: the `S:C` adjustment (9.9) applied as soon as a principal had any inherited binding, even when the
  escalation came from a project role, and combined with `PR:L` from another principal into a score no principal
  reached alone. It is removed; the score is lowered to `PR:H` (7.2) when every principal concerned already holds an
  admin or basic role.
- `IAM-004`: the privileged service account adjustment also counted disabled keys.
- Go edition: the `--domain` help says that the domains are added to the organization's domain (behaviour
  unchanged since 2.3.2).

## 2.3.3 — 2026-12-07

### Fixed
- `--project` (`audit`, `preflight`) and the project prompt of the guided mode accept project numbers: each one is
  resolved to the project ID with Resource Manager (`projects.get`) before anything is collected, and the audit is
  stopped if a number cannot be resolved. A project given twice (number and ID) is audited once.
- `--project` values are cleaned before validation: quotes passed through by `cmd.exe` (`-p 'proj-a,proj-b'`),
  typographic quotes, invisible characters left by a copy-paste (zero-width space, BOM, soft hyphen, direction
  marks), surrounding spaces, upper case. An invalid value is now explained (ID or number expected,
  `gcpaudit projects` lists them), and `preflight` rejects it before signing in, as `audit` does.
- Go edition: every DNS resolution failure stops the call with the "proxy required?" hint, as in the Python
  edition. A DNS server that does not answer (Windows error 11002, frequent on a workstation that must go through a
  proxy) was retried with growing pauses and reported without the hint.

## 2.3.2 — 2026-12-07

Fixes from a full review of 2.3.1 (control logic against the Google Cloud API references, collection with a
Workforce Identity Federation identity, Word report, Windows behaviour).

### Fixed — false positives and verdicts without data
- `NET-006` (critical): an allow-all rule fully shadowed by higher-priority Internet deny rules is no longer reported.
- `SQL-002` (critical) / `SQL-003`: authorized networks have no effect when Cloud SQL connectors are enforced
  (`connectorEnforcement=REQUIRED`) or when the instance has no public IP; reported as a note, not as an instance
  open to the internet. Connector enforcement also guarantees TLS.
- `NET-013` (high): based on the effective firewall decisions; only policy rules that actually open an
  administration or data port (or every port) on an analysed interface are reported. Rules limited to application
  ports such as 443, or shadowed by a higher-priority rule, become a note.
- `IAM-011` (high): disabled providers and providers of disabled pools are ignored; unreadable provider lists make
  the control not evaluated; a provider without attribute condition fails only for a multi-tenant issuer (GitHub,
  GitLab.com, Terraform Cloud, Google, Entra ID common endpoints), a customer-specific issuer is an observation.
- `PE-001` (high, and the controls built on service-account privilege): `run.services.update` and
  `cloudscheduler.jobs.create` require `iam.serviceAccounts.actAs`; `cloudfunctions.functions.sourceCodeSet` alone
  is no longer an escalation technique.
- IAM conditions: bindings whose condition can no longer be true (`request.time < timestamp(...)` in the past) grant
  nothing and are ignored everywhere; `IAM-006`, `IAM-007`, `IAM-009` and `SM-002` report bindings that only exist
  under a condition as observations to verify.
- `CE-002`: CVSS lowered when the default service account has no role.
- `GOV-007` no longer duplicates `CE-015` for public images.
- `IAM-016`: keys created less than 90 days ago are not reported as unused for 90 days.
- `CE-019`: Ubuntu Pro images use their expanded security maintenance dates (20.04 until 2030).
- `CE-003` / `CE-004` (false negatives): OS Login follows the `enable-oslogin` metadata read by the guest agent
  (the `compute.requireOsLogin` constraint only applies to new projects); `block-project-ssh-keys` is read at
  instance level only.
- `GOV-011`: not applicable to test / non-production projects.
- `IAM-002`: `--domain` now adds to the organization domain instead of replacing it, group members without an
  address are ignored, and the domains judged external are listed with a hint to pass them with `--domain`.
- No verdict without data: `SRV-001` (IAM policy of the Cloud Run service behind a 2nd gen function),
  `SRV-004`, `GOV-010` (unreadable hierarchy) and `IAM-012` (Recommender not enabled) are now *not evaluated*.
- `GKE-001` (DNS-only control plane), `DP-001` (`internalIpOnly` default of 2.2 images), `CE-020` (distribution
  severities such as RHEL *Important*), `KMS-001` (public `publicKeyViewer` is an observation), `SQL-004`
  (on-premises replicas), `LOG-007` (negated audit-log filters), `CB-003` (Bitbucket Server triggers).

### Fixed — collection, quota project, preflight
- Not-evaluated causes: an API disabled in the audited project is no longer described as disabled in the quota
  project; quota-project refusals (`qdisabled`, `qdenied`) are reported as such (HTML and Word reports).
- Regional Cloud Build triggers are listed even when the Compute Engine API is disabled or unreadable.
- OS Config reports are not evaluated (instead of "no agent") when the VM inventory cannot be read.
- `403 rateLimitExceeded` is retried like a 429; a 429 or an older-format refusal naming the shared gcloud OAuth
  client switches to the quota project; a quota project learned for a host is dropped for a call it breaks.
- An expired token that cannot be refreshed (`ACCESS_TOKEN_EXPIRED`) stops the collection like an expired session
  instead of being reported as missing permissions.
- Unreachable locations (`unreachable`, `missingZones`) are flagged as partial data in the report banner.

### Fixed — Word report
- Characters that XML 1.0 forbids (control characters copied from Word, ANSI sequences) are removed: Word no longer
  refuses the document.
- Go edition: empty evidence cells no longer show `None`.
- Interrupted collections (Ctrl+C, expired session) and partial data are stated in the report limits and in the
  warnings; a complete collection is preferred to a more recent interrupted one.
- Template leftovers removed from the package: images replaced or removed from the cover page, hyperlink
  relationships, the template's attached-template path, SharePoint item id; cover publish date set to the report
  date; warning when template cover texts are kept because the mission file has no `cover`.
- `.dotx` / `.dotm` templates produce a real `.docx` (document content type, no macros).
- Mission file: UTF-8 with BOM and UTF-16 accepted, other encodings refused clearly; dates, `themes` overrides and
  tables validated; `environments` accepts synonyms (`dev`, `test`, `recette`, `hors production`...) and warns about
  unknown values; cover image paths are relative to the mission file.
- "Compliant" lists use positive titles for controls whose title describes the gap; French typography (non-breaking
  spaces, *1er*); `null` values in versions and distribution tables are empty.
- `report <folder>` accepts the folder of a multi-project audit and `out/*` keeps only collections.

### Fixed — Windows and command line
- Guided mode, preflight then audit: reconnection is offered again when the federated session expires.
- `raw.json` is written atomically, stays protected by the Ctrl+C handler until written, and a warning is shown
  when its owner-only ACL cannot be set (FAT/exFAT, network shares); resuming a single-project audit rewrites the
  same folder.
- Closing the console window saves the partial collection like Ctrl+C; Ctrl+C at a prompt no longer skips the final
  "press Enter" pause; mouse selection is restored while signing in again.
- An unusable PAC script is reported with its WinHTTP error code.
- The token pasted in guided mode is no longer placed in the environment inherited by the browser.
- Proof commands use `;` (PowerShell and bash) instead of `&`.

## 2.3.1 — 2026-12-04

### Fixed
- `preflight`: the Policy Analyzer key-activity probe now names the control that uses it, IAM-016 (unused service account keys), instead of "IAM-004 (dernière auth.)".

## 2.3.0 — 2026-12-04

### Added
- **`gcpaudit report`: pre-filled Word report** (`.docx`, French or English with `--lang en`) from existing
  collections, offline, on a company template (styles, cover page, footers kept) or a neutral built-in one.
  Non-conformities are grouped into 23 root-cause themes and ranked with the collected context (internet exposure,
  chaining with privileged service accounts / privilege escalation / lateral movement, production vs
  non-production, hosted data, breadth); the risk shown stays the CVSS 3.1 base score or the control severity.
  Themes under the threshold become informational entries (`--max-vln` optionally caps the vulnerabilities, the
  capped ones keep their risk). Observations list exactly the gaps found and titles adapt to them; across projects
  a control is compliant only if compliant and evaluated everywhere. Controls that could not be read are listed in
  an appendix with their cause, never reported as compliant or not applicable, and make the global level *Non
  déterminé* beyond a quarter of the evaluations; *INFO* results are kept as additional observations. Mission file
  (`--mission`, `--init-mission`) for the client, scope, authors, distribution list, cover texts and images,
  environments and per-theme overrides; `--explain` shows the ranking. English report: wording, themes, controls,
  findings, evidence headers and values translated from the French reference (`gcpaudit/i18n_en.py`). Both
  editions produce the same document, part for part, in both languages.

## 2.2.1 — 2026-12-04

Fixes found by two real preflights with a Workforce Identity Federation identity.

### Fixed
- **Quota project sent only to the APIs that require it.** `--quota-project` (or the ADC `quota_project_id`) was
  sent with every request, which made the quota project the consumer of every call: any API not enabled in it
  (Essential Contacts, Cloud SQL Admin, API Keys, Cloud Asset, Policy Analyzer, Access Context Manager…) was refused
  there and reported as disabled, so a single quota project for a multi-project audit produced false "API not
  enabled" results. The header is now added only after an API refuses for lack of a quota project ("requires a
  quota project", `billing/quota_project`, Google OAuth client as consumer), then sent to that API from the start
  for the rest of the session. Errors obtained with the quota project carry a `quota_project` field in `raw.json`.
- **Security Command Center findings (GOV-006) collected through the v2 API**: Google retired v1 ("This API is no
  longer available. Please use API V2").
- **Preflight causes**: `QUOTA REQUIS` (quota project missing), API not enabled *in the quota project*,
  `serviceusage.services.use` missing on the quota project, and `NON SUPPORTÉ` for an API that refuses the token
  type (HTTP 401 while other calls succeed, e.g. Cloud Identity and App Engine with a federated identity) instead of
  "denied" with a role to request. An API disabled in the audited project now says there is nothing to request; the
  summary counts them separately.

## 2.2.0 — 2026-12-04

First public release. The Python reference engine and the Go port now share one version number.

### Added
- **CVSS 3.1 and CVSS 4.0 (CVSS-B) scores** on every non-conformity: one attack-scenario vector per control,
  evidence-based adjustments, metric-by-metric detail in the report, CVSS columns, appendix D (method + ranking),
  `cvss` object in `findings.json`. Scores identical to the FIRST calculators (checked on every base vector).
- **Windows proxy resolution like Windows itself**: PAC script, WPAD auto-detection and static settings through
  WinHTTP; order `--proxy` > `HTTPS_PROXY`/`ALL_PROXY` > system proxy > direct. Clear message when the proxy requires
  NTLM/Kerberos (not supported).
- **Workforce Identity Federation session handling**: when the pool session expires, collection stops cleanly,
  partial data is kept and flagged, and the guided mode offers to reconnect and resume.
- `--user-agent`, `gcpaudit.log` (console transcript), owner-only `raw.json` (protected Windows ACL / mode 600),
  partial `raw.json` on Ctrl+C, QuickEdit disabled during collection, dated end-of-support calendars
  (OS images, Cloud SQL, Cloud Run functions and App Engine runtimes) with a 180-day warning.
- Control catalogue (`docs/checks.md`) generated from the engine.

### Fixed — audit logic
- `GCS-001` ignored the organisation-level public-access-prevention constraint (critical false positive).
- "No data, no verdict" enforced on a dozen controls that concluded without reading their data (LOG-003, LOG-008,
  KMS-001, KEY-005, CE-017, CE-020, CE-022, NET-016/017, SRV-007, GOV-010, IAM-019…).
- GOV-009 generic contacts matched substrings (`petit` → `it`); IAM-016/017 recent service accounts never excluded;
  PE-001 conditional bindings; PE-002 `OpenIdTokenCreator` and custom roles; IAM-002 group members.
- Firewall analysis: IPv4/IPv6 families, deny wins at equal priority, Shared VPC service projects reported as not
  applicable, deterministic merged port ranges.
- Secrets detection: case-sensitive `-p`, PowerShell `ConvertTo-SecureString`, linear-time scanning (a crafted
  256 KB value could stall the scan for minutes).

### Fixed — network and authentication
- Python: `--proxy` was silently overridden by `HTTPS_PROXY` or the Windows registry proxy, and
  `REQUESTS_CA_BUNDLE` overrode `--insecure` (requests behaviour); the chosen proxy / direct connection is now enforced.
- An unusable CA bundle variable (DER, UTF-16, corrupt PEM, not a certificate) never blocks connections anymore.
- Permanent token errors stop all calls instead of retrying each request; `tokeninfo` uses POST (no token in URLs);
  the User-Agent is also sent on token exchanges; non-UTF-8 proxy pages are decoded correctly.
- Go: per-read network timeouts (instead of a total timeout), retries on token endpoints, `consolidate` writes
  relative links, `--oauth-client` fixed, ADC quota project dropped after `--impersonate`, numeric options validated.

### Parity
- The Go engine is checked against the Python engine on ~3 000 synthetic collections, 6 000 secret-detection texts,
  byte-identical reports, identical HTTP requests on a fake API server, and differential fuzzing (0 differences).
- Exact Python semantics in Go for `int()`, `str.lower()` / `str.upper()` (full Unicode tables, final sigma) and
  `re.IGNORECASE` (Turkish dotted/dotless i).

## Earlier versions (private)
- 2.1.x — Go port: single static executable, no dependencies.
- 1.x — Python reference implementation: collection, 169 controls, HTML/JSON reports, multi-project synthesis.
