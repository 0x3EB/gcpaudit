# Changelog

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
