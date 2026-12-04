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
  - anonymous Internet attacker — `AV:N/PR:N` (public bucket, unauthenticated Cloud Run service, open SSH/RDP);
  - identity holding a simple read right on the project — `PR:L` (privilege-escalation paths, `actAs`, `setIamPolicy`);
  - prior compromise of an account, a key or a workload — `AC:H` in 3.1, `AT:P` in 4.0 (default service account with
    `cloud-platform` scope, user-managed SA keys, plaintext secrets).
- **Worst realistic impact** for the audited project. The scope is *changed* (`S:C`, and `SC/SI/SA` in 4.0) when the
  attack reaches other systems: a secret that opens a database, a compromised VM that yields a project-wide token,
  a permission inherited from the organisation.
- **Evidence-based adjustments.** Declarative rules raise or lower metrics when the collected evidence changes the
  impact, and every applied adjustment is listed in the report with its reason. Examples:

  | Control | Evidence | Adjustment |
  |---|---|---|
  | `GCS-001` public bucket | the public role also allows writing (`objectAdmin`, `legacyBucketWriter`…) | `I:H` |
  | `CE-020` unpatched CVEs | at least one critical CVE | `AC:L` (4.0: `AT:N`) |
  | `CE-020` unpatched CVEs | none of the affected VMs has a public IP | `AV:A` |
  | `PE-001` privilege escalation | the permission is inherited from a folder or the organisation | `S:C` |

- **Not scored**, with the reason shown: detection and logging gaps, governance and hygiene issues, resilience
  (backups, HA, deletion protection), compliance or defence-in-depth measures (CMEK, rotation), inventory or summary
  observations, and guardrails whose effective exposures are scored by another control.

## 3.1 → 4.0 mapping

Before control-specific overrides: `AV` and `PR` are kept; `AC:L` → `AC:L/AT:N`; `AC:H` → `AC:L/AT:P` (our `AC:H`
describes preconditions, not the bypass of a protection); `UI:R` → `UI:P`; `VC/VI/VA` = `C/I/A`; `SC/SI/SA` =
`C/I/A` when the scope is changed, `N` otherwise.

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
