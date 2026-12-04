# gcpaudit

**Read-only security audit of Google Cloud projects, built for pentesters and auditors.** One static executable
(or a Python package) that collects the configuration of your GCP projects through the official REST APIs,
evaluates **169 controls** — CIS GCP Foundations, Google best practices, privilege-escalation paths, lateral movement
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
- **169 controls in 16 domains**: governance and organization policies, IAM, privilege escalation, VPC & Internet
  exposure, Compute Engine, Cloud Storage, Cloud SQL, BigQuery, KMS & Secret Manager, logging & monitoring, GKE,
  serverless, Cloud Build & Artifact Registry, Pub/Sub, Dataproc & Vertex AI Workbench, API keys —
  **117 of the 118 Prowler GCP checks** covered ([catalogue](docs/checks.md)).
- **Effective state, not just policies**: IAM inherited from folders and the organization, effective organization
  constraints, **effective firewall** of every public interface (hierarchical policies → VPC rules → network
  policies), instance-over-project metadata, Cloud SQL engine defaults, public-access prevention neutralizing a
  public binding.
- **Attack paths**: privilege-escalation techniques per principal (`setIamPolicy`, `actAs` + create, token creation,
  VM metadata…), Internet exposure map of the VMs, **lateral movement between audited projects** (a service account
  of project A that administers project B and is exposed in A).
- **CVSS 3.1 + 4.0 on every finding**, with the attack scenario and evidence-based adjustments
  ([method](docs/cvss.md)).
- **Offline secret detection** in VM metadata and startup scripts, Cloud Run / Functions / App Engine environment
  variables and Cloud Build triggers. Nothing is ever validated online; secrets are masked unless `--show-secrets`.
- **"No data, no verdict."** A control whose data could not be read (403, disabled client API, error) gets no
  verdict: it is listed as *not evaluated* with the cause and the role to request.
- **Preflight**: one lightweight request per capability (41) tells you what is readable, denied or disabled — and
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

**CVSS detail**: vectors, metric-by-metric breakdown in 3.1 and 4.0, attack scenario and the adjustments derived
from the evidence.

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
| `gcpaudit-2.2.1-python-portable-win64.zip` | Windows x64 | Python edition with the official embedded Python (signed by the PSF): unzip, double-click `gcpaudit.cmd` |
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
| `roles/cloudasset.viewer` | public resources of every type (GOV-007), inventory (GOV-008) |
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

# consolidate collections made separately (wildcards are expanded by the tool, also in PowerShell / cmd)
gcpaudit consolidate out\gcpaudit-* --out synthesis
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
| `gcpaudit list-checks [--prowler]` | list the controls (and the Prowler mapping) |
| `gcpaudit demo [--out DIR]` | generate sample reports on fictional data |

| Flag | Description |
|---|---|
| `-p`, `--project` | project ID, comma-separated list, or `all`; interactive selection otherwise |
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
| `--domain` | corporate identity domain(s), repeatable (default: the organization's domain) |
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

## What is checked

| Domain | Controls | Examples |
|---|---:|---|
| Governance & organization policies | 13 | effective org constraints, essential contacts, Access Approval, VPC Service Controls, public resources (Cloud Asset), SCC findings |
| IAM & service accounts | 19 | public bindings, external identities, primitive roles, SA keys and rotation, default SA with Editor, Workload Identity conditions, unused SAs |
| Privilege-escalation paths | 4 | principals able to escalate, impersonation of privileged SAs, privileged VMs with `cloud-platform` scope |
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
  Internet (`AV:N/PR:N`), identity with read access on the project (`PR:L`), or prior compromise of an account, a
  key or a workload (`AC:H` / `AT:P`); impact = worst realistic case; scope *changed* when the attack reaches other
  systems;
- it is **adjusted from the evidence** (public role that also allows writing → `I:H`, critical CVE → `AC:L`,
  permission inherited from the organization → `S:C`…), and every adjustment is shown;
- detection, governance, resilience and compliance gaps without a direct exploitation scenario are not scored (the
  reason is shown);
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
- What the tool **does not** check is stated in the notes of the relevant control (individual object ACLs,
  table-level encryption, `cloudbuild.yaml` files in repositories, group nesting beyond the first level).

## Network, proxy & TLS

- **Proxy order:** `--proxy` > `HTTPS_PROXY` / `ALL_PROXY` > **Windows system proxy** > direct. The Windows proxy is
  resolved like Windows does (WinHTTP: static settings, **PAC script**, **WPAD** auto-detection, bypass list). The
  proxy in use is printed (credentials masked). The choice is enforced on every request, token exchanges included.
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
- No detected secret is ever validated online. In the report, secrets are masked (`abcd…(N chars)`) unless
  `--show-secrets`.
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
```

Project layout:

```
gcpaudit/            Python reference engine: collector, 169 checks, CVSS, reports, CLI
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
