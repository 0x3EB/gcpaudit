# Changelog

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
