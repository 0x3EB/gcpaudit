# gcpaudit

**Read-only security audit of Google Cloud projects, built for pentesters and auditors.** One static executable
(or a Python package) that collects the configuration of your GCP projects through the official REST APIs,
evaluates **173 controls** — CIS GCP Foundations, Google best practices, privilege-escalation paths, lateral movement
between projects — scores every finding with **CVSS 3.1 and CVSS 4.0**, and writes a self-contained **HTML report**
and a **JSON** export.

[![release](https://img.shields.io/github/v/release/0x3EB/gcpaudit)](https://github.com/0x3EB/gcpaudit/releases)
[![ci](https://github.com/0x3EB/gcpaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/0x3EB/gcpaudit/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![go](https://img.shields.io/badge/Go-stdlib%20only-00ADD8?logo=go&logoColor=white)
![python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)

Drop `gcpaudit.exe` on a locked-down Windows workstation: no installation, no admin rights, no Python, no DLL, no
temporary files. Double-click it, sign in with your browser (or a federated identity), pick the projects, read the
report.

```console
> gcpaudit.exe --auth browser -p all
```

![HTML report — summary and priority findings](docs/images/report-overview.png)

> [!NOTE]
> The command-line interface and the reports are in **French** (the tool was born on French engagements). This
> README, the [control catalogue](docs/checks.md) and the [CVSS method](docs/cvss.md) are in English.

> [!WARNING]
> **Authorised use only.** gcpaudit is meant for security assessments of Google Cloud environments you own or are
> explicitly mandated to audit. Every request is logged by Google Cloud under the identity you use. `raw.json`
> contains the raw configuration of the audited projects (metadata, environment variables): handle it as sensitive
> data. See [Legal](#legal).

---

## Table of contents

- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [Install](#install)
- [Quick start](#quick-start)
- [Authentication](#authentication)
- [Permissions to request](#permissions-to-request)
- [Usage & recipes](#usage--recipes)
- [Command & flag reference](#command--flag-reference)
- [Output](#output)
- [Word report](#word-report)
- [What is checked](#what-is-checked)
- [CVSS scoring](#cvss-scoring)
- [How the analysis works](#how-the-analysis-works)
- [Network, proxy & TLS](#network-proxy--tls)
- [OPSEC notes](#opsec-notes)
- [Go and Python editions](#go-and-python-editions)
- [Build from source & development](#build-from-source--development)
- [Limitations](#limitations)
- [Legal](#legal)
- [License](#license)

## Highlights

- **Read-only by design.** Only `GET` requests and read-only `POST`s (`getIamPolicy`, `getAncestry`,
  `getEffectiveOrgPolicy`…). `--readonly-scope` requests the `cloud-platform.read-only` OAuth scope: a technical
  guarantee that nothing can be written, even by mistake.
- **173 controls in 16 domains**: governance and organization policies, IAM, privilege escalation, VPC & Internet
  exposure, Compute Engine, Cloud Storage, Cloud SQL, BigQuery, KMS & Secret Manager, logging & monitoring, GKE,
  serverless, Cloud Build & Artifact Registry, Pub/Sub, Dataproc & Vertex AI Workbench, API keys —
  **117 of the 118 Prowler GCP checks** covered ([catalogue](docs/checks.md)).
- **Effective state, not just policies**: IAM inherited from folders and the organization, effective organization
  constraints, **effective firewall** of every public interface (hierarchical policies → VPC rules → network
  policies), instance-over-project metadata, Cloud SQL engine defaults, public-access prevention neutralizing a
  public binding.
- **Attack paths**: privilege-escalation techniques per principal (`setIamPolicy`, `actAs` + create, token creation,
  VM metadata…), **who can obtain a service account by controlling a resource that runs it** (VM metadata or OS
  Login, GKE pods, Cloud Build builds and triggers, Cloud Run revisions, functions, Dataproc jobs, startup scripts in
  Cloud Storage…, with or without `actAs`), the **effective privilege of every service account** (project and
  ancestors, rights elsewhere in the organization read by Cloud Asset, chains of impersonation), Internet exposure map
  of the VMs, **lateral movement between audited projects** (a service account of project A that administers
  project B and is exposed in A).
- **Service accounts judged by their function, not by their roles.** A Terraform account, a deployment pipeline or a
  security tool *needs* high privileges: the function of every service account is inferred from what it does (Cloud
  Build trigger and what it runs, federated identity and the repository it is restricted to, Cloud Run services it
  deployed, workloads it runs), the shape of its rights and its name, with a confidence level. The rights its
  function expects leave the other controls; what is reported is what goes **beyond the function** (basic role,
  scope wider than needed, privileged account it does not deploy, non-production account on production) and **any
  way to obtain the account outside its pipeline** (human impersonation, trigger on any branch or unapproved pull
  request, whole federated pool, key, workload). No mission file is needed: the mission file (`identity_profiles`,
  optional) only confirms the accounts classified with a medium or low confidence, or corrects the classification.
- **CVSS 3.1 + 4.0 on every finding**, with the attack scenario, evidence-based adjustments and a **context-aware
  environmental score** (non-production project, effective exposure, privileges already held, mission-file
  requirements and justified overrides) ([method](docs/cvss.md)).
- **Offline secret detection** in VM metadata and startup scripts, Cloud Run / Functions / App Engine environment
  variables and Cloud Build triggers. Nothing is ever validated online; secrets are masked unless `--show-secrets`.
- **"No data, no verdict."** A control whose data could not be read (403, disabled client API, error) gets no
  verdict: it is listed as *not evaluated* with the cause and the role to request.
- **Preflight**: one lightweight request per capability (42) tells you what is readable, denied or disabled — and
  which role to ask for — before the audit.
- **Multi-project**: `-p all` audits every visible project, organization-wide data is collected once, and an
  `index.html` consolidates the results.
- **Evidence you can replay**: every control carries the `gcloud` / `bq` command that proves it (PowerShell and
  bash), for failed and passed controls alike.
- **Made for locked-down Windows boxes**: single ~11 MB executable (Go standard library only), guided mode on
  double-click, Windows proxy resolution (PAC / WPAD) and Windows certificate store, partial save on Ctrl+C.
- **Two editions, one engine**: the Go executable and the Python package produce byte-identical reports; a `raw.json`
  collected by one can be re-analysed by the other.

## Screenshots

All screenshots use fictional data (`gcpaudit demo` and the test fixtures).

| Collection and console summary | Preflight: what is readable, what to request |
|---|---|
| ![audit run](docs/images/terminal-audit.png) | ![preflight](docs/images/terminal-preflight.png) |

**A finding**: observation, evidence table, risk, remediation, proof command, references.

![finding](docs/images/report-finding.png)

**CVSS detail**: the environmental score when the context justifies it (here no VM with a public IP behind the
rule: `MAV:A`), the base score as the upper bound, the metric-by-metric breakdown in 3.1 and 4.0, the attack scenario
and the reason for each adjustment.

![CVSS detail](docs/images/report-cvss.png)

| Appendix D: findings ranked by CVSS score | Multi-project index with lateral movement |
|---|---|
| ![appendix D](docs/images/report-annex-cvss.png) | ![index](docs/images/report-index.png) |

## Install

### Release binaries (recommended)

Download from the [latest release](https://github.com/0x3EB/gcpaudit/releases/latest):

| Asset | Platform | Notes |
|---|---|---|
| `gcpaudit.exe` | Windows x64 | **Recommended.** Go edition, single file, no dependency |
| `gcpaudit-arm64.exe` | Windows ARM64 | Go edition |
| `gcpaudit-linux` / `gcpaudit-linux-arm64` | Linux x64 / ARM64 | Go edition (Cloud Shell, audit VM) |
| `gcpaudit-darwin-arm64` / `gcpaudit-darwin-amd64` | macOS | Go edition, cross-compiled (not tested on macOS) |
| `gcpaudit-python.exe` | Windows x64 | Python edition, one-file PyInstaller build (unpacks to `%TEMP%` at each start) |
| `gcpaudit-2.17.0-python-portable-win64.zip` | Windows x64 | Python edition with the official embedded Python (signed by the PSF): unzip, double-click `gcpaudit.cmd` |
| `SHA256SUMS` | — | checksums of all assets |

```powershell
Get-FileHash .\gcpaudit.exe                # compare with SHA256SUMS
Unblock-File .\gcpaudit.exe                # file downloaded with a browser: drop the Mark of the Web (no admin)
```

```bash
sha256sum -c SHA256SUMS --ignore-missing
chmod +x gcpaudit-linux && ./gcpaudit-linux --version
```

The binaries are not code-signed. Nothing is installed: no service, no registry key, no listening port (except the
temporary `localhost` callback of the browser sign-in); the tool only makes outbound HTTPS requests to Google.

### Python package

Python ≥ 3.10, dependencies `google-auth` and `requests` (+ `truststore` on Windows / macOS).

```bash
pipx install git+https://github.com/0x3EB/gcpaudit       # or: pip install --user git+https://github.com/0x3EB/gcpaudit
gcpaudit --help
```

Without installing: `pip install google-auth requests`, then `python -m gcpaudit` from the repository.

## Quick start

```bash
gcpaudit demo                                # sample report on fictional data (no credentials needed)
gcpaudit                                     # guided mode: menus for action, authentication, proxy, projects
gcpaudit --auth browser                      # sign in with Google in your browser, choose projects interactively
gcpaudit preflight -p my-project             # which permissions / APIs are missing, and which role to request
gcpaudit -p my-project -y                    # collect + analyse one project, no confirmation
gcpaudit -p all                              # every visible project + multi-project index.html
gcpaudit analyze gcpaudit-my-project-*/raw.json --domain corp.com     # re-analyse offline
gcpaudit consolidate out/gcpaudit-*          # multi-project synthesis from existing collections
```

**Guided mode.** Run the executable without arguments (or double-click it): it asks for the action (audit,
preflight, demo), the authentication (browser by default, JSON key, pasted token; gcloud and ADC are offered when
present), an optional impersonation and the proxy, then lists the visible projects. Selection accepts numbers
(`3`), lists (`1,4`), ranges (`2-5`), a text filter (`prod`) or `tout` (all). After a preflight, the audit can
follow without signing in again. The report opens in the browser at the end and the window stays open.

## Authentication

| Mode | Command | Preparation | Notes |
|---|---|---|---|
| `browser` | `gcpaudit --auth browser` | nothing (system browser) | Google sign-in + MFA in the browser, loopback redirect on `localhost:8085-8184`, PKCE; tokens **kept in memory only**. Uses the public OAuth client of gcloud, or your own with `--oauth-client client_secret.json` |
| `workforce` | `gcpaudit --workforce "<sign-in URL>"` | the console sign-in URL of the customer (`https://auth.cloud.google/signin/locations/global/workforcePools/…`) | **Federated identity** (Entra ID, Okta, ADFS… through Workforce Identity Federation), same flow as `gcloud auth login --login-config`; also accepts `locations/global/workforcePools/<pool>/providers/<provider>` or a gcloud login-config JSON. Add `--quota-project` |
| `adc` | `gcpaudit --auth adc` | `gcloud auth application-default login` | Application Default Credentials, including federated ADC and GCE / Cloud Shell metadata |
| `gcloud` | `gcpaudit --auth gcloud` | `gcloud auth login` | reuses the active gcloud account (`gcloud auth print-access-token`) |
| `key` | `gcpaudit --auth key --key-file sa.json` | service-account JSON key | add `--readonly-scope`; **revoke the key after the engagement** |
| `impersonate` | `gcpaudit --impersonate audit@prj.iam.gserviceaccount.com` | `roles/iam.serviceAccountTokenCreator` on that SA | combines with `adc`, `browser`, `gcloud` or `key` |
| `token` | `GCPAUDIT_TOKEN=ya29… gcpaudit --auth token` | an existing access token | not refreshed (~1 h) |

Without `--auth`: `adc` when ADC exist (file, Cloud Shell, GCE VM), otherwise `browser`.

**Workforce Identity Federation, things to know:**

- some client APIs (Recommender, Security Command Center…) require a **quota project**:
  `--quota-project <project where the identity has serviceusage.services.use>`. gcpaudit sends it **only to the
  APIs that ask for it** (learned from their first refusal): sent everywhere, the quota project would become the
  consumer of every call, and any API not enabled in it would be refused there and look disabled in the audited
  project. The preflight shows `QUOTA REQUIS` when it is missing, and points at the quota project when an API is
  not enabled in it or `serviceusage.services.use` is missing there;
- some products do not support federated identities
  ([list](https://cloud.google.com/iam/docs/federated-identity-supported-services), e.g. Cloud Identity, App Engine
  Admin API): the related controls are reported as *not evaluated*, and the preflight shows them upfront as
  `NON SUPPORTÉ` (no role will fix them);
- the pool **session duration** (`sessionDuration`, 1 h by default) bounds the audit: when it expires the collection
  stops cleanly, partial data is kept and flagged in the report, and the guided mode offers to sign in again and
  resume. For a long multi-project audit, ask for a longer session or split the projects.

`--readonly-scope` (modes `key`, `browser`, `impersonate`) requests `cloud-platform.read-only`; it has no effect with
`workforce`, `gcloud` and `token`, whose scope is fixed by the token (a warning says so).

## Permissions to request

Minimum: **`roles/viewer` + `roles/iam.securityReviewer`** on the project. For full coverage, add:

| Role | Brings |
|---|---|
| `roles/iam.securityReviewer` on the **folders / organization** | inherited IAM, inherited audit-log config (LOG-001), contacts |
| `roles/cloudasset.viewer` | public resources of every type (GOV-007), inventory (GOV-008); on the **organization**: rights of the service accounts outside the project (other projects, folders, organization), used for their effective privilege (PE-002, PE-005, IAM-004, CB-002…) |
| `roles/orgpolicy.policyViewer` | effective organization constraints (GOV-002 and the controls that depend on them) |
| `roles/logging.viewer` (organization) | aggregated sinks (LOG-002) |
| `roles/securitycenter.findingsViewer` | Security Command Center findings (GOV-006) |
| `roles/recommender.iamViewer`, `roles/policyanalyzer.activityAnalysisViewer` | excess permissions, last use of keys and service accounts |
| `roles/osconfig.vulnerabilityReportViewer`, `roles/osconfig.inventoryViewer`, `roles/osconfig.patchDeploymentViewer` | OS vulnerabilities, agent, patching (CE-020, CE-022) |
| `roles/containeranalysis.occurrences.viewer` | container image CVEs (AR-004) |
| `roles/accesscontextmanager.policyReader` (organization) | VPC Service Controls perimeters (GOV-010) |
| Google Workspace / Cloud Identity *Groups Reader* admin role | members of the groups used in IAM (IAM-002, IAM-015) |

```bash
for r in roles/viewer roles/iam.securityReviewer roles/cloudasset.viewer; do
  gcloud projects add-iam-policy-binding <PROJECT> --member=user:auditor@<domain> --role=$r; done
```

Run `gcpaudit preflight -p <PROJECT>` first: it shows every capability as OK, DENIED or API NOT ENABLED, with the
role to request and the controls concerned.

## Usage & recipes

```bash
# federated identity of the customer (Entra ID / Okta…), every project, quota billed to a project you can use
gcpaudit --workforce "https://auth.cloud.google/signin/locations/global/workforcePools/acme/providers/entra" \
         --quota-project acme-sec-tools -p all

# service-account key with a technical read-only guarantee, through Burp
gcpaudit --auth key --key-file audit-sa.json --readonly-scope -p prj-prod \
         --proxy http://127.0.0.1:8080 --insecure

# low and slow, only some services
gcpaudit -p prj-prod --delay 0.5 --jitter 0.5 --threads 1 --only iam,compute,storage

# corporate identity domains (external identities = anything else)
gcpaudit analyze gcpaudit-prj-prod-*/raw.json --domain acme.com --domain acme.fr

# declared function of the service accounts (Terraform, CI/CD...): see identity_profiles in the mission file
gcpaudit analyze gcpaudit-prj-prod-*/raw.json --mission mission.json

# consolidate collections made separately (wildcards are expanded by the tool, also in PowerShell / cmd)
gcpaudit consolidate out\gcpaudit-* --out synthesis

# pre-filled Word report from existing collections (offline), with your company template
gcpaudit report --init-mission mission.json --template company-template.docx   # once per engagement, then edit it
gcpaudit report out/gcpaudit-* --init-mission mission.json -o draft.docx          # same, with the service accounts to qualify
gcpaudit report out/gcpaudit-* --template company-template.docx --mission mission.json -o report.docx
```

## Command & flag reference

| Command | Purpose |
|---|---|
| `gcpaudit` *(no argument)* | guided mode (menus) — also what a double-click does |
| `gcpaudit audit` | collect then analyse one or more projects (default command when only flags are given) |
| `gcpaudit projects` | list the projects visible to the identity |
| `gcpaudit preflight` | test permissions / APIs before the audit (one request per capability) |
| `gcpaudit analyze RAW` | re-analyse a `raw.json` offline |
| `gcpaudit consolidate INPUTS…` | multi-project synthesis from existing `raw.json` files or `gcpaudit-<project>-*` folders |
| `gcpaudit report INPUTS…` | pre-filled Word report (`.docx`) from existing collections — see [Word report](#word-report) |
| `gcpaudit list-checks [--prowler]` | list the controls (and the Prowler mapping) |
| `gcpaudit demo [--out DIR]` | generate sample reports on fictional data |

| Flag | Description |
|---|---|
| `-p`, `--project` | project ID or project number, comma-separated list, or `all`; interactive selection otherwise. Numbers are resolved to IDs (Resource Manager); quotes kept by `cmd.exe` and invisible characters from a copy-paste are removed |
| `--only`, `--skip` | services to collect / not to collect, among `iam, groups, governance, compute, storage, sql, bigquery, kms, secretmanager, logging, dns, gke, functions, run, appengine, cloudbuild, artifactregistry, pubsub, dataproc, notebooks, osconfig, apikeys, asset, scc` |
| `-y`, `--yes` | no interactive confirmation |
| `--auth` | `adc`, `browser`, `workforce`, `gcloud`, `key`, `impersonate`, `token` |
| `--workforce URL\|PROVIDER\|FILE` | Workforce Identity Federation sign-in |
| `--oauth-client gcloud\|FILE` | OAuth client for `--auth browser` (desktop-app `client_secret.json`) |
| `--key-file` | service-account JSON key (`--auth key`) |
| `--impersonate SA_EMAIL` | service account to impersonate |
| `--token` | OAuth access token (`--auth token`; prefer the `GCPAUDIT_TOKEN` variable) |
| `--quota-project` | quota project (`x-goog-user-project` header), sent only to the APIs that require it |
| `--readonly-scope` | request the `cloud-platform.read-only` scope |
| `--proxy URL` | HTTP(S) proxy, e.g. `http://127.0.0.1:8080` |
| `--insecure` | do not verify TLS certificates (interception proxy, last resort) |
| `--ca-file PEM` | *(Go)* additional CA certificate(s), PEM or DER |
| `--no-system-ca` | *(Python)* do not use the Windows / macOS certificate store |
| `--user-agent` | HTTP User-Agent (default `gcpaudit/<version>`; keep it identifiable for a declared audit) |
| `--delay`, `--jitter` | minimum delay between requests and random extra delay (seconds) |
| `--threads` | parallel requests for sub-resources (default 4) |
| `--timeout` | network read timeout in seconds (default 60) |
| `--max-effective-fw` | max number of public interfaces whose effective firewall is read (default 300) |
| `--domain` | corporate identity domain(s) in addition to the organization's domain, repeatable (secondary domains, subsidiaries) |
| `-m`, `--mission JSON` | mission file (`audit`, `analyze`, `consolidate`): declared function of the service accounts (`identity_profiles`), environment of the projects (`environments`) and corporate domains (`domains`); an invalid file is refused before anything is collected |
| `--show-secrets` | show detected secrets in clear in the report |
| `--out DIR` | output folder |
| `--no-color`, `--version` | global flags |

Exit codes: `0` success · `1` runtime error (authentication, inaccessible project, collection stopped) · `2` invalid
usage · `130` interrupted (Ctrl+C).

## Output

One folder per project, `gcpaudit-<project>-<date>/` (never overwritten: `-2`, `-3`… are appended):

| File | Content |
|---|---|
| `report.html` | self-contained report: summary, priority findings, one section per domain (non-conformities with evidence, remediation and proof command; **passed controls with the observed value**; observations; not applicable; not evaluated), appendices: coverage, matrix, CVSS ranking |
| `findings.json` | structured results: id, status, severity, references, observed value, evidence, notes, proof command, CVSS |
| `raw.json` | every raw API response = the evidence. **Sensitive**: written owner-only (protected Windows ACL, mode 600 elsewhere) |
| `gcpaudit.log` | transcript of the console, to keep a trace once the window is closed |

With several projects the output is `gcpaudit-<date>/`: one sub-folder per project plus `index.html` (per-project
synthesis, **lateral movement between projects**, critical and high findings across projects, controls × projects
matrix) and `consolidated.json`.

## Word report

`gcpaudit report` turns one or more collections into a pre-filled Word deliverable, offline, in French
(default) or English (`--lang en`); the tool is never named in the document.

**Structure.** Document control (versions, distribution list) · table of contents · 1 Introduction (context and
scope with the audited projects and their environment, logistics, identity used, method, limits) · 2 Executive
summary (prose, strengths, areas of improvement, global security level) · 3 Summary tables, landscape
(vulnerabilities, recommendations with complexity / workload / cost and priority) · 4 Detailed vulnerabilities,
each in three parts — *Observation*, *Recommendation*, *Vulnerability mapping* (scope, CVSS and priority) — described
below · 5 Observations per domain (*Non-vulnerability observations* in English: compliant controls and status for
**every** domain, including those without findings) · 6 Appendices: controls not evaluated (missing read rights or
data, with the cause) and additional observations (*INFO* results: Security Command Center findings, VM
vulnerability reports, effective Internet exposure, inventories). Empty chapters are left out and the chapter list
follows. The English headings follow the usual audit report layout (*Document control form*, *Releases*, *Diffusion
list*, *Summary of observations*, *Summary of audit vulnerabilities*, *Summary of recommendations*).

**A vulnerability, written for its reader.** Each vulnerability reads as linked, impersonal prose: no box, no
*Label: content* lines, never *we* or *you*. The *Observation* opens on a paragraph whose first sentence, in bold, is
the theme's message a decision-maker can act on (*Des identités peuvent obtenir des droits qui ne leur ont pas été
attribués…*); it goes on with the gaps of the three most severe controls, linked (*En particulier, … Par ailleurs, …
De plus, …* / *In particular, … In addition, … Moreover, …*), each with up to two examples taken from the findings
tables in parentheses (*par exemple, le groupe devops@example.com sur cloudbuild-ui@app-prod*), the number of other
gaps, then the risk. An example is cited once per vulnerability. A paragraph *En fonctionnement normal, …* (*In
normal operation, …*) follows: what the theme looks like when it is done right, after Google's references, plus one
paragraph per failed control that needs its own (a deployment account used only by its pipeline, emergency access
through Privileged Access Manager…). Then the scoring context and the **detailed findings**, one block per failed
control: its gap as a short bold title, then a paragraph that states the expected situation, the gap found, with its
projects and finding (*Or, dans le projet app-prod, des identités peuvent…* / *However, in project app-prod, …*), and
the reason (*En effet, …* / *Indeed, …*); then the findings table: confirmed gaps only, the ten most severe, at most
four essential columns, accounts written short, no score per row (the CVSS is the vulnerability's). One sentence after
the findings cites the vulnerability's appendix workbook and counts what the tables leave out (*Le classeur annexe
rapport-audit-gcp-VLN02.xlsx donne le détail complet de ces constats, dont trois constats à vérifier et neuf lignes de
contexte que les tableaux ne reprennent pas.*). The `gcloud` verification commands are in the appendix workbook (sheet
*Vérification*), not in the report. Body text is justified, whatever the template's *Normal* style. The
*Recommendation* gives one measure per control, from the most to the least severe, impersonal and linked (*Il est
recommandé en priorité de …, en commençant par …*, *Il convient ensuite de …*, *Enfin, il est recommandé de …* / *As a
priority, it is recommended to …, starting with …*), with the first three items of its table to fix; no closing
paragraph repeats these measures. The gap, expected situation and
measure of each of the 173 controls are written by hand, in French and English (`themes.PROSE`). Plural marks of the
findings agree with their number (*1 clé active*, *4 principaux*, *13 unexpected accesses*).

**The text follows the data.** A theme's title and observation only state what was found: the opening paragraph and
the detailed findings name only the gaps actually raised, normal operation adds a paragraph only for a failed control
that needs one, and a more specific title is used only when a control that justifies it failed (a public IP alone is not an "exposed administration service"). Across several
projects a control is compliant only if it is compliant wherever it applies, and was evaluated everywhere; the same
rule governs the strengths of the executive summary. Projects with the same finding share one line, a findings
table has one finding per row (see *One finding per row* below), its rows are spread over the projects (production
first, exposed or privileged resources at the top) and the complete lists are in the vulnerability's appendix
workbook; the summary table and the mapping table of each
vulnerability name every project concerned (one per line up to eight, then on one line). A control that could not be read gives no finding at all: its domain is marked
*Non évalué* or *Évaluation partielle*, it is listed in the appendix, and when more than a quarter of the
evaluations are missing the global level becomes *Non déterminé* (a negative level found on the evaluated part
still stands).

**How vulnerabilities are chosen.** Non-conformities are grouped by root cause (23 themes, every control belongs to
exactly one). Each theme gets a risk: its highest CVSS score — version 3.1 by default, 4.0 or 3.0 with `--cvss` —,
**environmental** when the context defines one (non-production project, no effective internet exposure, privileges
already held by the principals concerned, security requirements or justified overrides of the mission file, see
[cvss.md](docs/cvss.md)) and base otherwise, or the control severity when the control has no exploitation scenario.
That risk is what the report shows. The ranking score starts from it and is adjusted by the collected context —

| Factor | Effect | Source |
|---|---|---|
| Internet exposure | +1, on themes it aggravates (patching, VM hardening, default SA, privilege escalation…) | effective firewall (NET-011), public services and resources |
| Chaining | +1, on themes it aggravates | privileged SA attached to a resource, privilege-escalation findings, lateral movement to another audited project |
| Environment | +0.5 production; −1 non-production when the risk is a control severity (a CVSS risk already carries the non-production security requirements) | `--mission` → project labels (`env`, `environment`…) → project ID / name |
| Data and breadth | +0.5 data themes when SQL / buckets / datasets / secrets exist; up to +1 for many resources or several projects; −0.5 data themes inside a VPC Service Controls perimeter | collection |

Themes scoring at least `--threshold` (5.0) become vulnerabilities, ordered by score; the others are kept as
**informational** entries (no recommendation number, no priority). `--max-vln N` caps the number of
vulnerabilities (none by default): themes above the threshold but past the cap become informational yet keep their
risk in every table, and the command warns about them. The score only orders, selects and sets the priority: the
risk shown is the CVSS score of the chosen version (environmental or base), or the control severity; an
environmental score is followed by the base score and the reason for each difference. Every factor that applied is
written in the vulnerability's *Context* paragraph; `--explain` prints the computation. The **global level** follows
the risk of the retained vulnerabilities: *Insuffisant* when one is critical, or high and aggravated by internet
exposure, chaining or lateral movement on a production or undetermined project; *Faible* when one is high (or
aggravated in non-production projects only) or when at least three medium ones are aggravated by the context;
*Correct* otherwise. The **executive summary** follows the usual report layout on one page, written as high-level,
impersonal prose: no bullet lists and no vulnerability or recommendation reference. An introduction (scope with its
production / non-production projects, number of vulnerabilities, coverage) announces the **strengths**, chained in
one or two sentences, and the **areas of improvement**: the message of the three most severe themes, linked (*En
premier lieu, … Par ailleurs, … Enfin, …*), the number of other retained vulnerabilities, then *Il est recommandé en
priorité de …* with their measures and up to two low-effort measures. The global level closes it; its footnote gives
the scale and the number and nature of the vulnerabilities that set the level (*Niveau retenu au vu de huit
vulnérabilités de risque élevé aggravées par le contexte …*).

**CSV / Excel export.** `--csv FILE` and `--xlsx FILE` write, next to the Word report, one row per vulnerability in
report order: reference, title, status (retained / informational), scope (projects), number of affected items, risk,
risk basis (environmental CVSS, CVSS or control severity), CVSS version, score and vector, base score, the
adjustments of the base score and the reasons of the environmental score, then **one column per CVSS base metric of the chosen version** — `AV AC PR UI S C I A`
in 3.0 / 3.1, `AV AC AT PR UI VC VI VA SC SI SA` in 4.0, each effective value written with its label (`Réseau (N)`,
`Network (N)`; a value modified by the context reads `Adjacent (MAV:A)`) — and the security requirements `CR IR AR`,
the control that carries the score, the affected controls, the recommendation and its priority. Informational entries carry no risk, like in the report. Texts follow `--lang`.
The CSV is UTF-8 with a BOM and opens directly in Excel: `;` separator and decimal comma in French, `,` and decimal
point in English; cells starting with `=`, `+`, `-` or `@` are prefixed with an apostrophe (formula injection), except
the `+` priorities. The workbook has a frozen, filterable header, numeric scores and the report's risk and priority
colours, and prints on A4 landscape at the page width.

**Interim debrief deck.** `--pptx FILE` also writes a PowerPoint deck for a midpoint meeting, in the report language,
one message per slide carried by its title (*23 vulnérabilités relevées à ce stade, dont 21 retenues*). The deck is
exhaustive: every vulnerability, retained or reported for information (marked *(à titre informatif)*), has its place in
the list, its own slide, its measure and its evidence, and nothing is cut: a list or table that does not fit goes on
to *(suite)* slides; hide the slides you do not present. Cover (marked as a draft), agenda, numbered chapter
dividers; *context and progress* (scope with each project's environment, objectives; approach by phase — collection,
analysis, reporting — each with its key figure: projects collected, controls evaluated, vulnerabilities retained);
*initial findings* (provisional global level, strengths, the most severe vulnerabilities as areas of improvement,
scale footnote; all the vulnerabilities by risk level and by environment concerned, then their whole list in their
risk colour; one slide for **each** vulnerability: risk tag with its CVSS score, projects and items concerned, finding
and every control behind it — smaller text, then two columns —, risk, recommendation with its priority and effort, or
for an informative one the possible measure, priority « — »); *action plan* (gain × cost matrix of all the measures —
risk reduction from the priority, cost from complexity + workload + cost; smaller text before any measure is left
out —, then every measure: the recommended ones, the highest priority first, then the possible ones of the
informative vulnerabilities; vulnerability addressed, risk, priority, effort); *next steps* (steps to the final
report, points to confirm: missing read rights, inferred service account functions and project environments);
contacts (the mission file's `authors`); in appendix, the evidence of each vulnerability: for each control, every row
of its Word table, the header repeated on the *(suite)* slides (rows kept for the appendix workbook are counted).
`--pptx-template MODEL` uses a company template (`.pptx`, `.potx`, `.potm`): its master, theme colours and fonts, and
its layouts, recognised by name or type — cover, agenda, chapter, *title only* / *headline only* (the placeholder
above the title gets the chapter name), *context, stakes & objectives*, contacts, end page; drawn content takes the
theme colours (`bg2` main colour, `accent3` dark, `accent1` vivid, `accent6` light grey) except the risk levels. The
template's sample slides, their notes and media, and its macros are removed. The mission file's `deck_layouts` names
a layout per role when its name is not recognised. Without a template, a neutral built-in one is used. The template is
read locally and never embedded in the tool.

**One finding per row.** An evidence row links, in a project, at most two elements: *who* (principal, member, user,
group) and *what* (targeted service account, deployment account, instance, bucket, rule…); its other columns are the
cause — what has to be fixed: the right and where it is granted, how it is exploited, the faulty setting. Rows with the
same cause are gathered into exact blocks *who × what × where*: a row lists the who elements, the what elements and
the projects, and **every combination listed holds in every project of the row**. One cause makes one line: blocks
of the same cause that share their who elements (or their what elements) are joined, and an element found in only
some projects of the row is followed by them (*runner@ci.iam.gserviceaccount.com (projets : acme-prod-01,
acme-prod-02)*); otherwise the row is cut into complete blocks, as few as possible. Thirty principals holding the same
roles on the same scope with the same techniques make one row, not thirty; a group that can impersonate several
deployment accounts makes one row; a right inherited from a folder, seen in every audited project under it, is
written once, with its projects. Values stay exact: a project's own identifiers are written in the notation of the
Google Cloud documentation when the same row is found in several projects — `PROJECT_ID`
(`app@PROJECT_ID.iam.gserviceaccount.com`, `projects/PROJECT_ID/…`) and `PROJECT_NUMBER`
(`PROJECT_NUMBER-compute@developer.gserviceaccount.com`, `service-PROJECT_NUMBER@…`), each standing for every project
of the row, as the note under the table says —; a row found in one project keeps its values. When every audited
project is concerned, the report reads *les 4 projets audités* instead of their list. A right already shown by an
earlier control of the same vulnerability — same account, same right, same place, same judgment, a criticality at
least equal — is not repeated: a note points to that table (*1 constat de ce point de contrôle figure déjà dans le
tableau « … » (même compte, même droit, même endroit) : il n'est pas repris ici.*); the annex workbook keeps every
row, with its *aussi dans* column. An element's own
attributes are written next to it, out of the cause (*web-1 (europe-west1-b ; IP publique : 34.77.10.11)*,
*group:devs@example.com (rôles élevés : roles/editor)*, *deploy@seed.iam.gserviceaccount.com (privilège du SA :
acme-dev, acme-prod : roles/editor ; dossier 22 : roles/owner)*); a value that differs from one project of the row to
another is preceded by its projects, and `projet <number>` of an audited project is written with its ID. Nothing is
dropped: evidence values are complete (capabilities, roles, reachable accounts, exposed VMs, members, filters), and
every evidence row is in a row of the appendix workbook.

**Short tables in the report.** The Word report keeps the template passed with `--template`; its tables show what is
wrong, with what a reader needs to act — who, what, where, the judgment —; the appendix workbook, delivered with it,
keeps the exact and complete proof:
- *Confirmed gaps only.* A row is in the report when its judgment is red (*hors profil*, *portée excessive*, *hors
  périmètre*, *cible privilégiée*, *non prévu*, *garde-fou absent*, *non justifié*) or when it is counted without a
  judgment. Rows to
  be checked (*hors domaine*, *sous condition IAM*, role definition not read) and context rows (*attendu*,
  *probablement attendu*, *non sensible*, *prévu*, or not counted) stay in the workbook.
- *Ten rows per table* (`--max-rows N`, 0 for all), the most severe first, spread across the projects (production
  first).
- *At most four columns.* Secondary columns go to the workbook only: IAM condition, role type, key ID and origin,
  `actAs`, token scope, resources and privilege of the target account of `PE-005`, privilege of the target account of
  `PE-002`, reason of `PE-006`, network, target tags, priority, logging and services of a firewall rule, URL of a
  service, engine and reference of a Cloud SQL flag, `PE-001` *attendu pour sa fonction*, *accordé par*, roles and
  permissions… A column empty on every row is left out; beyond four, the judgment and the first columns are kept.
- *Accounts written short*, without the type prefix: *erin@example.com*, *groupe devs@example.com*,
  *ci-deployer@demo-prod* (service account without `.iam.gserviceaccount.com`), *Compute Engine par défaut*, *Cloud
  Build hérité*, *App Engine par défaut* (Google's default accounts of the row's project), *toutes les identités du
  pool gh*, *identités du pool ext dont repository = acme/app* (federated identities). Account attributes — privilege
  of the service account, elevated roles, origin project — are in the workbook, each in its own column right after
  the account; place and state of a resource stay next to it. The account's function is written only for `PE-006`,
  which judges accounts on it.
- *Whole lists*: a cell lists every element, one per line, as a bulleted list when there are two or more. Rows the
  report would write identically (they differ by a workbook-only column) make one row, and a right already shown by
  an earlier table of the vulnerability is not repeated (a note names that table).
- *Judgment highlighted*: the *verdict* or *écart* cell is bold on a coloured background — light red for a right
  beyond the function or a missing safeguard (*hors profil*, *portée excessive*, *non prévu*, *garde-fou absent*…),
  light orange for one to check (*… (à vérifier)*), light grey for an expected right — in the workbook; the report
  only has red ones. A counted row of a judging control is never left blank: when neither the account nor its target
  has a function with legitimate privileges (Terraform, CI/CD, tool, break-glass), or the account is a person, no
  function justifies the right and the cell reads *non justifié* (*unjustified*), in red.
- *No score per row*: the CVSS is the vulnerability's. The workbook marks context rows *non* in a *prise en compte*
  column.
- *Projects*: when the rows' projects differ, a shaded row spanning the table names them (*Les projets acme-prod et
  acme-uat*, *Les 16 projets audités*) before their rows; otherwise the table's projects are named above it when the
  finding does not already name them.
- *One sentence per vulnerability* cites its workbook, after the findings, with what the tables leave out (other
  gaps beyond ten rows, findings to check, context rows, detail list); the methodology says once what every workbook
  holds (every column, exact account addresses, verification commands). The *PROJECT_ID* reading note is written
  once per vulnerability.
- *Workbook lists*: every element on its own line, bulleted when a cell has two or more; an account attribute shared
  by every account of a cell is written once, otherwise one line per account (*sa@p.iam.gserviceaccount.com :
  roles/owner*).

When the projects' findings differ in more than two ways, the
per-project findings become one line (*Constat (22 projets, dont 5 en production) : 69 constats distincts dans le
tableau ci-dessous.*) instead of a table with one row per project.

**Written for the client, provable for the auditor.** The report and its workbooks are read by people who do not know
GCP and checked by the auditor: the plain-language layer is added when the report is written, the data
(`findings.json`, scores) stays raw. Lists are written one element per line (roles, reachable accounts, clues, access
paths, CVEs…); coded values are written in words, with the code kept in parentheses for a setting (*connexions
chiffrées uniquement (ENCRYPTED_ONLY)*; *en marche* for `RUNNING`); technical column names are explained (*chiffrement
des connexions (sslMode)*, *OS Login (enable-oslogin)*). Columns only an auditor reads — `PE-001` roles and
permissions, `IAM-011` attribute mapping, key `uid`s — and secondary columns are in the appendix workbook only, and
the report names them under the table (see *Short tables in the report*). The function of a classified service
account drives the judgment but is written only for `PE-006`, in the report and the workbook (*fonction du compte :
Terraform de projet (probable)*; *(fiche de mission)* when declared, *(attaché à une charge de travail)* for a
deployment account that runs a workload); the controls that
remove expected rights (`IAM-006/007/008/014`, `PE-001/002/005`, `CB-002`) add a *verdict* column: the right judged
against the function (*attendu*, *probablement attendu*, *hors profil*, *portée excessive*, *non prévu*…; *non
justifié* in the report and the workbook for a counted row that no function covers).

**`PE-001` in words.** One row per principal: *pire cas* (the worst of what its rights beyond its function reach: IAM
policy, VMs, custom roles, GKE clusters, API keys, secrets, Cloud Storage data through HMAC keys, service accounts,
services called with an OIDC token); *constat* (what
it can do, one capability per line: *Peut modifier les droits d'accès et s'attribuer n'importe quel rôle, propriétaire
compris*, *Peut exécuter du code avec l'identité d'un compte de service : Cloud Build, Cloud Run*), marked *(à
confirmer)* when a right to check gives it (outside the account's domain, role definition not read) and *(sous
condition IAM)* when only conditional rights give it; *attendu pour sa fonction* (the capabilities its function
explains, marked *(fonction à confirmer)* when the function is inferred with medium confidence: a row with only such
capabilities stays in the table, not counted, with *pire cas* and *constat* « — »); *accordé par* (each right that
gives a capability, with its condition and, for an account with a legitimate function, its verdict: *organisation
111 : roles/orgpolicy.policyAdmin → hors profil*); then the technical *rôles* and *permissions*. Each right is judged
on the permissions that give the capability, not on its whole role. A capability counts only when a right beyond the
function gives it and no expected right without condition gives the same permission at the same place or higher. The
account that builds run as by default does not escalate by launching its own builds, and for a principal that only
launches builds, *pire cas* is the privilege of that account. A technique counts only when the principal meets what
Google requires beyond the permission: `iam.serviceAccounts.actAs` on the service account of a VM to change its
metadata or log in as its administrator, on the default build account when it is not the legacy Cloud Build account,
and an enabled Deployment Manager API; the techniques set aside are counted in a note (*Prise en main des VM non
retenue pour 2 principal(aux) (…) : Google exige actAs…*), and data that could not be read keeps them. The accounts
Google owns (Google APIs Service Agent, legacy Cloud Build account) cannot be impersonated: only Deployment Manager and
builds reach them. Changing the organization guardrails alone is not an escalation — it gives no role, identity or
data —: a principal with only that capability is named in a note (*Modification des garde-fous de l'organisation non
retenue comme élévation…*), `PE-006` and `IAM-006` judging that right for a service account; next to other
techniques it stays in *constat* (lifting a constraint can unblock them) without setting *pire cas*. An IAM condition that limits the roles a principal can
grant (`api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly([…])`) is read: the principal's
other permissions count as unconditional, and changing the IAM policy is reported only for the escalation roles the
condition allows (*Peut s'attribuer des rôles d'élévation permis par une condition IAM : …*), or for allowed roles
whose definition is not read. The sheet *PE-001 détail* has one row per right and capability, with its verdict and
the permissions it gives: the values to check one by one.

**Appendix workbooks.** A findings table shows the confirmed gaps, the ten most severe (`--max-rows N`, 0 for all).
When a control has a verification command (nearly all), when a table is incomplete (gaps beyond `--max-rows`, rows to
check or of context, rows written
identically merged, accounts written short or without their attributes, columns kept for the workbook) or when a
control has a detail list, `report` writes a workbook per vulnerability next to the Word report, named after it (`rapport-audit-gcp-VLN03.xlsx`, `<name>-VLN03.xlsx` with
`-o <name>.docx`): one sheet per control, named after its ID, with **the report's rows, ungrouped and complete** —
projects first, then every evidence column, exact values, exposed or privileged resources first —, and
`<ID> détail` for a control with a detail list (the retained CVEs of `CE-020` and `AR-004`, grouped the same way),
whatever `--max-rows`, and a last sheet *Vérification* (*Verification*): the read-only `gcloud` commands that
reproduce each finding, one row per control and command, with the projects it applies to and one command per line. Elements and projects are one per line, as a bulleted list (*• …*) when a cell has two or more;
each account attribute (privilege of the service account, elevated roles, origin project) has its own column right
after the account, and the verdict or gap cell is coloured like the report's. A last column *aussi dans* (*also in*)
names the other controls of the
vulnerability that report the same fact — same project, same principal, and same targeted account or resource or same
scope (`PE-001` and `IAM-007`, `SM-002`; `PE-002` and `PE-007`…).

Values are translated like the report; each sheet has its title on the first line (*PE-001 : … — une ligne par cause :
chaque combinaison des éléments listés est vérifiée dans chaque projet de la ligne (un élément suivi de ses projets :
dans chacun de ceux-ci).*, followed by the meaning of `PROJECT_ID` and `PROJECT_NUMBER` when the sheet uses them) and
a frozen, filterable header.
The notes under the tables name the workbook and the sheet (*… et 25 autres constats dans le classeur annexe
rapport-audit-gcp-VLN03.xlsx (feuille PE-001).*, *Liste détaillée (14 lignes) dans le classeur annexe
rapport-audit-gcp-VLN03.xlsx (feuille CE-020 détail).*), and the command lists the workbooks written: deliver them
with the report. Workbooks left by an earlier report of the same name and no longer cited (vulnerability numbering
changed) are reported, never deleted.

**Template.** `--template` takes a company `.docx` (a `.dotx` / `.dotm` is converted into a `.docx`, macros
removed): its styles, cover page (everything before the first *Heading 1*), headers and footers are kept, the rest of
the body is generated. The template's **sensitivity label** is kept, as Word does for a document created from a
labelled template: its markings in the headers and footers and its MSIP properties stay consistent, and `report` names
it so it can be changed in Word (*Home > Sensitivity*) when the report is for another client. SharePoint document IDs,
hyperlinks of the cover, the attached-template path and every image or relationship the new document no longer uses
(a previous client's logo, the template author's e-mail) are removed; `DATE` fields and the cover publish date become the report
date. Without a template, a neutral built-in one is used. Templates and generated reports are ignored by git
(`*.docx`).
Typography follows the Aptos family whatever the template's cell or code styles say: body and tables inherit the
template text font, key phrases are emphasised in **Aptos bold, in the accent colour `451DC7`**, commands use Aptos Mono.

**Mission file** (`--mission`, JSON; `--init-mission FILE [--template T]` writes one to fill in):

| Key | Use |
|---|---|
| `client`, `scope`, `auditor_company`, `title` | wording of the introduction, cover and footers (`[APPNAME]`, `[CLIENT]` tokens) |
| `report_date`, `start`, `end`, `version`, `versions` | dates (default: collection dates, today), version table |
| `authors`, `distribution` | document control tables |
| `context` (list of paragraphs), `workstation`, `source_ip`, `identity`, `limits` | introduction |
| `cover` | template texts → replacement (cover, headers, footers, bound cover properties); `[DATE]` = report date |
| `cover_images` | template image → new image path (relative to the mission file), `""` to remove it (e.g. a previous client's logo), `"garder"` to keep it |
| `environments` | `{"project-id": "prod" \| "nonprod"}` (synonyms accepted: `production`, `dev`, `test`, `recette`, `preprod`, `hors production`…), overrides the detection; unknown values are reported. A non-production project gets low CVSS security requirements (`CR:L/IR:L/AR:L`); `PE-006` reads it too: a service account of a non-production project with rights on a production project is *hors périmètre* |
| `trusted_identities` | `{"partner.fr" or "user:x@y" or "ci-project": "justification"}`: external identities (`IAM-002`) or other projects' service accounts (`IAM-014`) known to be governed (contractor with MFA, deployment project of the organization); the row of a declared identity is scored like an internal one (`MPR:H`) and the justification is quoted. Declarations that match nothing are reported |
| `identity_profiles` | `{"sa@project.iam.gserviceaccount.com" or "*@seed-project.iam.gserviceaccount.com": {"profile", "why", "roles"?, "projects"?, "act_as"?, "access"?}}`: declared function of service accounts, which **takes precedence over the classification** (`IAM-020`); optional: without it the classification applies on its own, a declaration confirms a medium or low confidence, corrects a function or states the expected rights and access. `profile`: `iac-fondation` (organization Terraform), `iac-entite` (Terraform of an entity or tenant: rights on its folder, at the organization only under a condition on that folder's tag), `iac-projet` (project Terraform), `cicd-app` (application pipeline), `inventaire-securite` (read-only tool), `break-glass`, `runtime`, `personnalise` (only the declared `roles`); `why`: mandatory justification, quoted in the report (a declaration without it is ignored, with a warning); `roles`: additional expected roles (`*` allowed); `projects`: projects the account may hold rights on; `act_as`: service accounts it may use; `access`: the **exhaustive** list of who may obtain it (federated principal, trigger-less account, `VM name`…). `report … --init-mission` with collections proposes the accounts classified with a medium or low confidence, `why` left empty. Declarations that match no account are reported |
| `security_requirements` | `{"project-id" or "*": "CR:H/IR:M/AR:L"}`: CVSS security requirements of the project (environmental score), overriding the non-production default; `X` leaves one undefined |
| `cvss_overrides` | list of `{"check", "metrics", "why", "project"?, "resources"?}`: environmental metrics in CVSS 3.1 notation (`MAV:A`, `MC:L`, `CR:L`…; `MAV:X` restores the base value) applied to a finding, with a **mandatory justification** quoted in the report; with `resources`, only when every resource of the finding is listed (each row on its own for the controls scored row by row). Overrides that match nothing are reported |
| `exclude_checks` | control IDs left out of the whole report (findings, strengths, observations, coverage) |
| `themes` | per theme ID (see `--explain`): `decision` (`vln`, `info`, `exclude`), `title`, `rec`, `effort` (`[1-3, 1-3, 1-3]`), `priority` (`+`, `++`, `+++`) |
| `global_level`, `domains` | force the global level; corporate identity domains |
| `deck_layouts` | `{"cover" \| "agenda" \| "divider" \| "context" \| "content" \| "contacts" \| "end": "layout name"}`: layout of the PowerPoint template used for each role of the `--pptx` deck, when its name is not recognised |

| Flag | Description |
|---|---|
| `-t`, `--template DOCX` | company template (default: neutral built-in template) |
| `-m`, `--mission JSON` | mission file |
| `--init-mission FILE` | write a mission file to fill in (with `--template`: its cover texts and images; with collections: the service accounts whose function is to be confirmed, in `identity_profiles`) |
| `-o`, `--out DOCX` | output file (default `rapport-audit-gcp.docx`, never overwritten) |
| `--max-vln N` | maximum number of vulnerabilities, the next ones become informational with their risk (default 0: no limit) |
| `--threshold X` | minimum ranking score of a vulnerability (default 5.0) |
| `--max-rows N` | confirmed gaps shown per control in the report, most severe first (default 10; 0: all); beyond, and for the rows to check or of context, see the vulnerability's appendix workbook `<report>-VLN03.xlsx` (sheet named after the control) |
| `--explain` | print the ranking computation of each theme |
| `--cvss 3.1\|4.0\|3.0` | CVSS version of the ranking and of the risk shown (default `3.1`); `4.0` is written CVSS-B (base metrics) or CVSS-BE (with environmental metrics), `3.0` uses the 3.1 base metrics and equations with a `CVSS:3.0/` vector (and the 3.0 environmental equation) |
| `--csv FILE` | also export the vulnerabilities as CSV, with the CVSS components of the `--cvss` version (see *CSV / Excel export* above) |
| `--xlsx FILE` | also export the vulnerabilities as an Excel workbook (same columns) |
| `--pptx FILE` | also write the interim debrief deck (PowerPoint, see *Interim debrief deck* above) |
| `--pptx-template FILE` | PowerPoint template of the deck (`.pptx`, `.potx`, `.potm`; default: neutral built-in template) |
| `--domain` | corporate identity domain(s) in addition to the organization's domain, repeatable |
| `--lang fr\|en` | report language (default `fr`) |

**English.** Every text of the report is translated from the French reference: fixed wording, themes, control
titles, rationales and remediations, findings (the one-line summaries the controls produce, matched against their
templates), evidence column headers and the usual cell values, domain names and dates. The catalogue is
`gcpaudit/i18n_en.py` (generated into the Go edition); a control, theme or finding added without its translation
fails the tests. Mission-file texts (context, limits, cover replacements) are used as written: write them in the
report language.

The mission file may be saved in UTF-8 (with or without BOM, as Notepad writes it) or UTF-16 (PowerShell 5.1
redirection); dates use `YYYY-MM-DD`, and invalid `themes` overrides or tables are refused with a clear message.

**Inputs.** `raw.json` files, collection folders, the output folder of a multi-project audit (its `gcpaudit-*`
subfolders are used) or a wildcard such as `out/*` (only collections are kept). When the same project appears twice,
a complete collection wins over an interrupted one, then the most recent. An interrupted collection (Ctrl+C, expired
federated session) and partially read data (page cap, unreachable regions or zones) are stated in the report limits
and in the command warnings.

Open the result in Word and accept the field update: it builds the table of contents and page numbers.

## What is checked

| Domain | Controls | Examples |
|---|---:|---|
| Governance & organization policies | 13 | effective org constraints, essential contacts, Access Approval, VPC Service Controls, public resources (Cloud Asset), SCC findings |
| IAM & service accounts | 20 | public bindings, external identities, primitive roles, SA keys and rotation, default SA with Editor, Workload Identity conditions, unused SAs, function of the service accounts (Terraform, CI/CD, runtime, tool) |
| Privilege-escalation paths | 7 | principals able to escalate, impersonation of privileged SAs (Terraform / CI accounts of other projects included), privileged VMs with `cloud-platform` scope, privileged SAs reachable through the resources that run them, service-account rights beyond their function, deployment accounts obtainable outside their pipeline |
| VPC network & Internet exposure | 22 | SSH / RDP / databases / all ports open to the Internet, effective firewall, default network, flow logs, DNSSEC |
| Compute Engine | 25 | public IPs, serial port, OS Login, Shielded VM, secrets in metadata, public images, end-of-support OS, unpatched CVEs |
| Cloud Storage | 8 | public buckets, uniform access, public-access prevention, versioning, retention |
| Cloud SQL | 13 | public IP and `0.0.0.0/0`, SSL, backups, database flags, end-of-support versions |
| BigQuery | 3 | public datasets, CMEK |
| Cloud KMS & Secret Manager | 6 | public keys / secrets, rotation, separation of duties |
| Logging & monitoring | 9 | audit-log config, sinks, log metrics and alerts, retention |
| Google Kubernetes Engine | 17 | public control plane, private nodes, Workload Identity, metadata protection, legacy ABAC, versions |
| Serverless | 10 | unauthenticated Cloud Run / functions / App Engine, secrets in environment variables, deprecated runtimes |
| Cloud Build & Artifact Registry | 7 | secrets in triggers, builds on pull requests, public repositories, image CVEs |
| Pub/Sub | 2 | public topics / subscriptions |
| Dataproc & Vertex AI Workbench | 6 | public IPs, default service account, root access, downloads |
| API keys | 5 | unrestricted keys, Gemini-capable keys, rotation |

The full list, with severity, references and base CVSS vectors, is in **[docs/checks.md](docs/checks.md)**
(generated from the engine). End-of-support calendars (OS images, Cloud SQL versions, Cloud Run functions and App
Engine runtimes) are dated tables compared to the collection date; anything ending within 180 days is flagged.

## CVSS scoring

Every non-conformity gets a **CVSS 3.1** and a **CVSS 4.0 (CVSS-B)** base score, as a complement to the tool's own
contextual severity (which stays the reference for sorting):

- the vector describes the **typical attack scenario** of the control from the attacker's position — anonymous
  Internet (`AV:N/PR:N`), identity with an ordinary right on the project (`PR:L`), or prior compromise of an
  identity, a key or a workload, which the attacker then acts with (`PR:L`, `AV:L` on a VM, the compromise itself
  being a precondition: `AC:H` / `AT:P`); impact = worst realistic case, but an exposure without a demonstrated
  weakness (SSH with keys, authenticated API, CVEs whose exploitability is not verified) keeps a limited impact;
  scope *changed* when the attack reaches other systems;
- it is **adjusted from the evidence** on the finding itself (public role that also allows writing → `I:H`, critical
  CVE on a VM → `C:H/I:H/A:H`, client certificate required by the database → `C:L/I:L/A:L`, service accounts whose
  only administration roles are deny policies, API activation, logging or monitoring → 5.0 to 6.4 instead of 7.5…),
  and every adjustment is shown, in the HTML and Word reports and in the export; in 3.1 only anonymous access through
  a public binding reaches Critical. Administration roles are classified into six types (basic, IAM administration,
  service administration, access or service blocking, logging and monitoring, organization guardrails), listed role
  by role in [cvss.md](docs/cvss.md#administration-roles); external identities and other projects' service accounts
  are scored by role type, and identity federation without an attribute condition only keeps 8.1 when a binding
  accepts the whole pool or an attribute common to every tenant;
- **rights and accounts are scored row by row** (privilege escalation, admin, external and unused service accounts,
  keys, secrets: 17 controls): each row — an identity, a right, a place — is scored on its own and the most severe
  sets the control's score, hence the vulnerability's CVSS; a row's own score is not shown. It
  weighs **who holds the right** — a person acts at will (8.8 for full control), a service account only once what
  uses it is compromised (`AC:H`, 7.5), a runtime account from inside its workload (`AV:L`, 7.0) — and **what the
  right reaches** — organization guardrails or API keys keep a limited impact (5.0 for a service account), project
  secrets a confidentiality impact. Rows probably expected for the account's function, under an IAM condition or to
  be checked are not counted — context rows, kept for the appendix workbook —; so are the `IAM-014` rows of another
  project's account whose function is identified (Terraform, pipeline, tool), whose rights beyond that function
  `PE-006` judges and counts;
- the base score is an upper bound; an **environmental score** (CVSS 3.1 environmental, CVSS-BE in 4.0) takes the
  context into account when there is one, and becomes the risk shown, with the base score and the reason for each
  difference: non-production project (label or project name) → `CR:L/IR:L/AR:L`; no VM with a public IP behind a
  firewall rule, no public IP on the VMs with a critical CVE → `MAV:A`; the principal of the row already holds a basic
  or IAM administration role → `MPR:H`; privilege escalation that only reaches service accounts without a high-privilege
  role (`PE-001`, `IAM-007`) → `MC:L/MI:L/MA:N`; separation of duties redundant with a wider role (`IAM-008`); public
  bucket configured as a static website and also writable or open to every Google account (`GCS-001`) → `MC:L`; in the
  Word report, security requirements and justified overrides from the mission file. A production project gets no
  automatic increase;
- detection, governance, resilience, compliance and defence-in-depth gaps without a direct exploitation scenario are
  not scored (the reason is shown);
- scores are identical to the official FIRST calculators for the same vector (checked on every base vector).

Details in **[docs/cvss.md](docs/cvss.md)**.

## How the analysis works

- **No data, no verdict.** Anything that could not be read leads to *not evaluated*, with the cause, instead of a
  guess. Truncated lists (page cap, repeated page token), interrupted collections and expired sessions are flagged at
  the top of the report.
- **Disabled API = not applicable.** Without the API, no resource of that type can exist (read through Service
  Usage).
- **One finding per control.** The affected resources are the evidence rows.
- **Effective state.** IAM inherited from folders and the organization; effective organization constraints (OS
  Login, serial port, public-access prevention…); instance metadata over project metadata over defaults; Cloud SQL
  flags missing from the instance evaluated at the **engine default**; a public-access-prevention setting that
  neutralizes a public binding; a higher-priority deny rule masking an allow.
- **Effective firewall** (`getEffectiveFirewalls` on every interface with a public IP, capped by
  `--max-effective-fw`): hierarchical policies (allow / deny / goto_next) → VPC rules → network policies, in the
  order given by `networkFirewallPolicyEnforcementOrder`; IPv4 and IPv6 are evaluated separately, deny wins at equal
  priority, and a restricted deny (geolocation, FQDN, tags) is conservatively not counted as blocking. A Shared VPC
  service project without its own network gets *not applicable* on firewall controls (rules live in the host project).
- **Expected rights are not vulnerabilities.** Each service account gets a function (organization, entity or project
  Terraform, application pipeline, read-only tool, break-glass, runtime) from converging signals: **usage** first
  (Cloud Build trigger and what it runs, federated identity or GKE Workload Identity allowed to impersonate it, Cloud
  Run services it created or last modified, workloads that run with it, pipeline account that impersonates it), then
  the **shape** of its rights (IAM, guardrails or structure at the organization or a folder; project IAM; deployment
  without access administration; read-only at the organization) and its home project, the **name** (account,
  display name, description) only confirming. Roles are classified by their permissions (basic, IAM
  administration, use of other service accounts, guardrails, structure, data read, code execution through
  deployment, service administration), never by an `*Admin` suffix alone. A Terraform account whose name carries a
  domain (`iam`, `network`, `security`, `logging`, `billing`, `factory`) is expected to stay in it outside its own
  projects (ID or name carrying the domain word, such as `prj-net-hub` or `prod-net-landing-0`, and the folder above
  them where it creates projects). Domains are calibrated on Google's predefined roles and on the stage accounts of
  Google's reference foundations (terraform-example-foundation, Cloud Foundation Fabric FAST): creating projects,
  attaching billing, binding tags, its Terraform state in its home project and Shared VPC administration
  (`compute.xpnAdmin` with project IAM at a folder or the organization) are expected; what remains of the domain is
  *to be verified* (info). A Terraform account that only the name of an entity (country, subsidiary, tenant) sets
  apart from other accounts of its project (`sa-prod-uk-terraform` next to `sa-prod-fr-terraform` or
  `sa-prod-org-terraform`; a word that names the organization, a stage or domain of the reference foundations, an
  environment or a function is not an entity) is that entity's Terraform: its rights are expected on its folder, and
  at the organization only under a condition on that folder's tag, as for a tenant of Cloud Foundation Fabric FAST; an
  unconditional right at the organization is *excessive scope* (terraform-example-foundation grants
  `roles/orgpolicy.policyAdmin` at the organization to its `org` stage account only). An application pipeline reads the Cloud Storage objects of its own project at project level
  (build sources, logs, artifacts, state: `storage.objectAdmin` and `cloudbuild.builds.builder` on the pipeline
  project of terraform-example-foundation), which also covers the role Google grants the legacy Cloud Build account;
  the accounts concerned are named in a note (restrict to the pipeline buckets if the project also holds business
  data), other data and data of other projects stay findings. A non-production account (home project, otherwise its
  name, such as `sa-dev-…`) holding a right on a production project, directly or through a folder or the organization,
  is *outside the perimeter*; for an organization or entity Terraform account, whose home project is the seed project
  serving every environment, only its name counts (`sa-dev-org-terraform`). **Where a right is judged:** a project judges the rights that apply to it (its policy,
  its ancestors, its resources and accounts) and every right of its own accounts and of the accounts that run in it
  (trigger, workload: their rights elsewhere start from it); the other rights of an account of another project belong
  to the audit of its project, counted in a note, not repeated in every project.
  **High confidence** (usage confirmed by shape, name or home project) or a mission-file declaration: the expected
  rights and access leave `IAM-006/007/008/014`, `PE-001/002/005` and `CB-002` (counted in a note); **medium** (usage
  alone, or shape and name without usage): kept but not counted (*probably expected, to be confirmed*); **low** (name
  or shape alone): listed as *to qualify*, nothing removed. Never expected: basic roles (except break-glass), keys,
  humans able to obtain a deployment account, a whole federated pool, a trigger on any branch or an unapproved pull
  request, a deployment account attached to a workload (none of its rights is removed). `PE-006` reports the rights
  beyond the function, `PE-007` the ways to obtain a legitimately privileged account outside its pipeline, `IAM-020`
  the classification; the other controls write the function next to the account and the verdict of each right.
- **CVEs that matter, where it runs.** VM Manager (`CE-020`) and Artifact Analysis (`AR-004`) report every CVE known
  for every package; a finding only keeps the **critical or high** CVEs that are **fixable** (a fix is available for
  the VM or the image) or **actively exploited** — listed in the CISA KEV catalogue, embedded and dated
  (`gcpaudit/kev.py`), or flagged by Artifact Analysis itself. VMs: running ones only (a stopped VM with such CVEs is
  named in a note: patch it before restarting it), a report older than 30 days is flagged. Images: the version that
  **runs** is judged — Cloud Run services and functions of the project, a tag resolved to its digest through the
  registry listing (`artifactregistry.dockerimages.list`) — otherwise the **latest version** of each image (without
  the listing: the latest analysed version, noted). Counted apart, outside the finding: CVEs without a fix, earlier
  image versions, remote-repository caches, Linux kernel CVEs in an image (a container runs on the host's kernel),
  CVEs declared not applicable (VEX). The evidence table has one row per VM or image version (counts, actively
  exploited, top three CVEs); the full list — CVE, severity, CVSS, attack vector, KEV, package → fix — is the detail
  of the result (`findings.json`, appendix workbook of the Word report).
- What the tool **does not** check is stated in the notes of the relevant control (individual object ACLs,
  table-level encryption, `cloudbuild.yaml` files in repositories, group nesting beyond the first level).

## Network, proxy & TLS

- **Proxy order:** `--proxy` > `HTTPS_PROXY` / `ALL_PROXY` > **Windows system proxy** > direct. The Windows proxy is
  resolved like Windows does (WinHTTP: static settings, **PAC script**, **WPAD** auto-detection, bypass list). The
  proxy in use is printed (credentials masked), with the WinHTTP error code when a configured PAC script cannot be
  used (unreachable outside the VPN, invalid). The choice is enforced on every request, token exchanges included.
- **Proxy authentication:** Basic credentials in the URL (`http://user:pass@host:port`) work; NTLM / Kerberos proxy
  authentication (407) is not supported and is reported explicitly, without useless retries.
- **TLS inspection:** the Windows certificate store is used, so the CA of a corporate interception proxy already
  deployed on the workstation is trusted without configuration. Otherwise point `REQUESTS_CA_BUNDLE` /
  `SSL_CERT_FILE` (or `--ca-file` in the Go edition) to the CA in PEM or DER; an unusable CA file is ignored with a
  warning rather than breaking every connection. `--insecure` only as a last resort.
- **Windows console:** QuickEdit selection is disabled during the collection (a click would otherwise freeze it);
  **Ctrl+C** saves the partial collection (`raw.json` flagged as interrupted) before exiting.

## OPSEC notes

- Every read shows up in the customer's *Admin Read* / *Data Access* audit logs under the identity used, with the
  User-Agent `gcpaudit/<version>` (also on token exchanges). `--user-agent` changes it; keep it identifiable for a
  declared audit.
- The access token never appears in a URL (`tokeninfo` is called with `POST`): nothing usable leaks into the logs of
  an inspection proxy.
- Typical volume: 200 to 2,000 requests depending on the size of the project. `--delay` / `--jitter` spread them,
  `--threads 1` serializes them, `--only` targets services.
- No detected secret is ever validated online. In the report and the workbooks, a secret shows only its length and, for
  a known token format, its public prefix (`…(16 car.)`, `ghp_…(40 car.)`): no character of a password; the full value
  only with `--show-secrets`.
- Prowler's `compute_public_address_shodan` is deliberately not reproduced: it sends the customer's IP addresses to
  a third-party service.
- Output files: `raw.json` and the reports contain the customer's configuration — store and delete them according to
  your engagement rules.

## Go and Python editions

|  | Go edition (`go/`) | Python edition (`gcpaudit/`) |
|---|---|---|
| Distribution | single static executable, standard library only | `pip` / `pipx`, or PyInstaller exe, or portable zip |
| Role | **recommended** for field use | **reference engine** — every control is written here first |
| Certificates | Windows / macOS system store + `--ca-file` | `truststore` (system store) + `REQUESTS_CA_BUNDLE` |
| Network fingerprint | Go TLS stack, HTTP/2 | Python `requests`, HTTP/1.1 |

The Go engine is a line-by-line port held to the Python reference by `go test ./...`: about 3,000 synthetic
collections (each data set in turn denied, emptied, missing or with its API disabled), 11,000 secret-detection texts,
byte-identical `report.html` / `findings.json` / `index.html` / `consolidated.json` / `raw.json`, identical HTTP
requests on a fake API server, exact CVSS digests, plus differential fuzzing. Known differences only concern data
that a real collection cannot produce (e.g. a `null` where a list is expected: Python reports the control as not
evaluated where Go concludes on an empty value) and the source location quoted in an internal-error message.

## Build from source & development

```bash
# Go edition (Go ≥ 1.23): vet + tests (parity with the Python engine included), then cross-compilation
bash packaging/build_go.sh                    # → dist-go/: Windows, Linux, macOS (x64, ARM64) + SHA256SUMS
cd go && go test ./...

# Python edition
pip install -e .            # or: pip install google-auth requests && python -m gcpaudit
python -m unittest discover -s tests -v      # offline tests: engine, CVSS, effective firewall, lateral movement,
                                             # full collector on a fake HTTP client, browser sign-in, guided mode

# Windows builds of the Python edition (Docker + Wine, no Windows machine needed)
bash packaging/build_windows.sh                            # dist/gcpaudit.exe + portable zip, tested under Wine
GCPAUDIT_BUILD_OFFLINE=1 bash packaging/build_windows.sh   # same without network (existing image)

# regenerate the control catalogue
python packaging/gen_docs.py

# refresh the embedded CISA KEV catalogue (actively exploited CVEs, CE-020 / AR-004) before a release,
# then regenerate the Go tables (go/PORTING.md)
python packaging/update_kev.py                # or: python packaging/update_kev.py known_exploited_vulnerabilities.json
```

Project layout:

```
gcpaudit/            Python reference engine: collector, 173 checks, CVSS, reports, CLI
  checks/            controls by domain
go/                  Go port (stdlib only) + parity tests; go/PORTING.md documents the port and the generators
tests/               Python unit tests
packaging/           build scripts (Go, Windows/Wine), docs generator
docs/                control catalogue, CVSS method, screenshots
```

When changing a control: change the Python engine first, regenerate the Go tables and parity data (see
`go/PORTING.md`), port the change, then run both test suites.

## Limitations

- NTLM / Kerberos proxy authentication is not supported (use a proxy without authentication, Basic credentials, or
  run from Cloud Shell).
- Individual object ACLs, table-level encryption and `cloudbuild.yaml` files stored in repositories are not
  analysed; group membership is resolved one level deep.
- `AR-004` identifies the image versions that run on Cloud Run (services and functions) only: images deployed on GKE,
  Compute Engine or Cloud Run jobs are judged on their latest version. The KEV catalogue is the one embedded at
  release time (its date is in the notes of `CE-020` and `AR-004`).
- Paths to service accounts (`PE-005`) do not cover Kubernetes RBAC, Cloud Run jobs, Cloud Composer, Dataflow,
  Cloud Scheduler or Workflows; rights outside the project need `roles/cloudasset.viewer` on the organization.
- Windows-specific behaviour (PAC / WPAD, Ctrl+C in a double-clicked console, owner-only ACL on `raw.json`, Windows
  certificate store) is tested under Wine only — feedback from real workstations is welcome.
- The macOS builds are cross-compiled and untested.
- The interface and the reports are in French only.

## Legal

gcpaudit is provided for **authorised security assessments only**: Google Cloud environments you own, or that you
are explicitly mandated in writing to audit. It is read-only, but it reads sensitive configuration, and its requests
are logged by the audited organization. You are responsible for complying with your engagement rules and the
applicable laws. The authors accept no liability for misuse.

## License

[MIT](LICENSE) © 2026 0x3EB
