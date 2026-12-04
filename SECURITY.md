# Security policy

## Reporting a vulnerability

Please report security issues in gcpaudit itself (for example a way to make the tool write to Google Cloud, leak
the access token, execute code from collected data, or break the HTML report escaping) **privately**, through
GitHub's [private vulnerability reporting](https://github.com/0x3EB/gcpaudit/security/advisories/new).
Do not open a public issue for them.

Please include the version (`gcpaudit --version`), the edition (Go executable or Python package), the platform and,
if possible, a minimal `raw.json` (with any customer data removed) that reproduces the problem.

## Scope

gcpaudit is a read-only audit tool. Findings about the audited Google Cloud environments are not vulnerabilities of
gcpaudit; false positives and false negatives of a control are welcome as regular issues.
