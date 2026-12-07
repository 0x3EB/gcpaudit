# CVSS scoring

Every **failed** control (non-conformity) gets a **CVSS 3.1** and a **CVSS 4.0 (CVSS-B)** base score, computed
offline. The scores *complement* the tool's own contextual severity, which stays the reference for sorting and
counters.

![CVSS block of a finding](images/report-cvss.png)

## Doctrine

- **Base metrics only.** No temporal / threat metrics, no environmental metrics: the scores are upper bounds to be
  weighted by the context of the audited organisation.
- **One attack scenario per control.** The vector describes the typical attack enabled by the misconfiguration,
  from the attacker's position:
  - anonymous Internet attacker — `AV:N/PR:N` (public bucket, unauthenticated Cloud Run service, open SSH/RDP), with
    `AC:H` when the attack needs a weakness outside the attacker's control (weak or leaked credential, vulnerable
    service);
  - identity holding an ordinary right on the project — `PR:L` (privilege-escalation paths, `actAs`, `setIamPolicy`,
    plaintext secrets readable with Viewer);
  - prior compromise of an identity, a key or a workload — the attacker then acts with what they compromised: `PR:L`,
    and `AV:L` for code running on a VM, a pod or a function, whose token can only be read from inside; the
    compromise itself stays a precondition, `AC:H` in 3.1, `AT:P` in 4.0 (service account with an admin role,
    default service account with the `cloud-platform` scope, user-managed SA keys);
  - identity that already holds high privileges (VM or IAM administration) — `PR:H` (no OS Login, serial port,
    separation of duties).
- **Exposure is not compromise.** An exposure without a demonstrated weakness keeps a limited impact
  (`C:L/I:L/A:L`, 5.6 in 3.1): SSH (Google images accept keys only), the Kubernetes API (every request is
  authenticated), CVEs whose exploitability is not verified, end-of-support software. Full impact is kept for
  password-based or unauthenticated services (RDP, database and administration ports, every port, Cloud SQL open to
  `0.0.0.0/0`) and for evidence that justifies it.
- **Worst realistic impact** for the audited project. The scope is *changed* (`S:C`, and `SC/SI/SA` in 4.0) when the
  attack reaches other systems: a secret that opens a database, a compromised VM that yields a project-wide token.
- **Evidence-based adjustments.** Declarative rules raise or lower metrics when the collected evidence changes the
  impact, and every applied adjustment is listed in the report with its reason. A rule that lowers a score applies
  only when every affected resource justifies it. Examples:

  | Control | Evidence | Adjustment |
  |---|---|---|
  | `GCS-001` public bucket | the public role also allows writing (`objectAdmin`, `legacyBucketWriter`…) | `I:H` |
  | `CE-020` unpatched CVEs | at least one VM has a critical CVE | `C:H/I:H/A:H` (8.1; `AC` stays `H`) |
  | `CE-020` unpatched CVEs | none of the VMs with a critical CVE has a public IP | `AV:A` (7.5) |
  | `IAM-004` SA keys | an active key belongs to a privileged service account | `C:H/I:H/A:H` |
  | `PE-001` privilege escalation | every principal concerned already holds an admin or basic role | `PR:H` |

- **What reaches Critical.** In 3.1, a score of 9.0 or more is reserved to anonymous, at-will access through a
  public (`allUsers` / `allAuthenticatedUsers`) binding: an admin role on the project, a public resource that can
  also be written (bucket, dataset, repository, topic, KMS key), a public secret. An aggregate of scanner results
  (`CE-020`, `AR-004`) stays at 8.1 or below, whatever the vendor rating of a CVE.
- **Not scored**, with the reason shown: detection and logging gaps, governance and hygiene issues, resilience
  (backups, HA, deletion protection), compliance or defence-in-depth measures (CMEK, rotation, second factor for SSH),
  inventory or summary observations, and guardrails whose effective exposures are scored by another control.

## 3.1 → 4.0 mapping

Before control-specific overrides: `AV` and `PR` are kept; `AC:L` → `AC:L/AT:N`; `AC:H` → `AC:L/AT:P` (our `AC:H`
describes preconditions, not the bypass of a protection); `UI:R` → `UI:P`; `VC/VI/VA` = `C/I/A`; `SC/SI/SA` =
`C/I/A` when the scope is changed, `N` otherwise.

CVSS 4.0 rates every anonymous network vector with full impact (`AV:N/PR:N/UI:N`, `VC:H/VI:H`) at 9.2 or more, even
with `AT:P`, whereas 3.1 gives 8.1 with `AC:H`: the exposed password-based services and the critical CVE case of
`CE-020` are High in 3.1 and Critical in 4.0. Conversely, 4.0 rates a `PR:L` scenario with `AT:P` and a limited
impact around 2, where 3.1 gives about 4.2. The Word report uses 3.1 unless `--cvss 4.0` is given.

## Exactness

- CVSS 3.1: formulas of the FIRST specification (round-up as specified, no floating-point `pow`).
- CVSS 4.0: algorithm and lookup tables of the FIRST reference calculator (BSD-2), same rounding.
- The Python and Go implementations are checked against each other by a SHA-256 digest of the scores of **every**
  base vector (2 592 in 3.1, 104 976 in 4.0).

## Where to find it

- **HTML report**: badges and vectors on each non-conformity, collapsible metric-by-metric detail (3.1 and 4.0
  labels, scenario, adjustments), CVSS columns in the priority findings and in the matrix, and **appendix D**
  (method + findings ranked by score).
- **`findings.json`**: a `cvss` object on each `FAIL` result:

```json
"cvss": {
  "applicable": true,
  "v3.1": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "score": 9.9, "rating": "critical"},
  "v4.0": {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "score": 9.4, "rating": "critical"},
  "scenario": "…",
  "adjustments": ["3.1 S:C : …"]
}
```

  or `{"applicable": false, "reason": "…"}` for controls that are not scored.
- **Vector table**: [`gcpaudit/cvss_map.py`](../gcpaudit/cvss_map.py); per-control base vectors are listed in
  [checks.md](checks.md).
