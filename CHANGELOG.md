# Changelog

## 2.3.4 — 2026-12-07

### Added
- `report --cvss 3.1|4.0|3.0`: CVSS version used by the Word report to rank the vulnerabilities and to show their
  risk (score, rating, vector), the global level and the methodology paragraph. Default `3.1`, unchanged. `4.0` is
  written "CVSS 4.0 (CVSS-B)", the FIRST name of a base-only score; `3.0` uses the 3.1 base metrics and equations
  (identical base scores) with a `CVSS:3.0/` vector. The HTML reports keep both 3.1 and 4.0.

### Fixed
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
