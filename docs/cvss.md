# CVSS scoring

Every **failed** control (non-conformity) gets a **CVSS 3.1** and a **CVSS 4.0 (CVSS-B)** base score, computed
offline, and an **environmental score** (CVSS 3.1 environmental, CVSS 4.0 CVSS-BE) when the context of the project or
of the resources concerned justifies one. The scores *complement* the tool's own severity, which stays the reference
for sorting and counters of the HTML report.

![CVSS block of a finding](images/report-cvss.png)

## Doctrine

- **Base, then environment.** The base score describes the misconfiguration itself and is an upper bound; the
  environmental score weighs it with the context (see [Environmental score](#environmental-score)). No temporal /
  threat metrics: exploit maturity is not assessed.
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
- **Evidence-based adjustments.** Declarative rules raise or lower base metrics when the collected evidence changes
  what the misconfiguration itself allows, and every adjustment that changes the vector is listed with its reason —
  in the HTML report, in the Word report (*Base score adjustment* paragraph of the vulnerability) and in the CSV /
  Excel export (*CVSS adjustments* column). A rule that lowers a score applies only when every affected resource
  justifies it (for the controls scored row by row, below: when the row justifies it). Examples:

  | Control | Evidence | Adjustment |
  |---|---|---|
  | `GCS-001` public bucket | the public role also allows writing (`objectAdmin`, `legacyBucketWriter`…) | `I:H` |
  | `CE-020` unpatched CVEs | at least one running VM has a retained critical CVE (fixable or actively exploited) | `C:H/I:H/A:H` (8.1; `AC` stays `H`) |
  | `AR-004` image CVEs | at least one deployed or latest image version has a retained critical CVE | `C:H/I:H/A:H` (8.1; `AC` stays `H`) |
  | `IAM-004` SA keys | an active key belongs to a privileged service account | `C:H/I:H/A:H` |
  | `SQL-002` Cloud SQL open to `0.0.0.0/0` | every instance requires a client certificate | `C:L/I:L/A:L` (5.6) |
  | `IAM-002` external identities | type of the role of each row (column *type de rôle*): logging and monitoring `C:L/I:L/A:L` (5.0), organization guardrails `I:L/A:L` (5.0), blocking `I:L/A:H`, read `C:H` (5.3), basic / IAM / service administration or a role allowing privilege escalation `C:H/I:H/A:H` (7.5) | base `C:L` (3.1) raised to the type of the row's role |
  | `IAM-011` federation without attribute condition | bindings that accept the pool (column *accès accordés au pool*): none, or only a subject or an attribute copied from a tenant-specific claim (`repository`, `repository_owner`, `sub`, `project_path`, `namespace_path`, `terraform_organization_*`…) in the provider mapping | `C:L/I:L/A:N` (4.8 instead of 8.1); the whole pool (`principalSet://…/*`), an attribute common to every tenant (event, branch), a group or an unreadable policy keep 8.1 |
  | `IAM-014` service accounts of other projects | role types of the row — one account at one place (column *types de rôle*): logging and monitoring or organization guardrails `A:L` (5.0), blocking `A:H` (6.4), administration or escalation `C:H/I:H/A:H` (7.5) | base `C:L/I:L/A:N` (4.2) raised to the row's widest role |
  | `IAM-006` admin service accounts | type of the role of the row (see [Administration roles](#administration-roles)) | *access or service blocking*: `C:N/I:L/A:H` (5.9); *logging and monitoring* or *organization guardrails*: `C:L/I:L/A:L` (5.0) |
  | `PE-001` escalation techniques | worst case of the row (column *pire cas*): project secrets | `S:C/C:H/I:N/A:N` (7.7 for a person; as `SM-002`) |
  | `PE-001` escalation techniques | worst case of the row: API keys | `C:L/I:L/A:L` (6.3 for a person, 5.0 for a service account) |
  | `PE-001` escalation techniques | worst case of the row: Cloud Storage data through HMAC keys of service accounts (an HMAC key only authenticates to Cloud Storage, as `IAM-013`) | `C:H/I:L/A:N` (7.1 for a person) |
  | `PE-001` escalation techniques | worst case of the row: services called on behalf of service accounts (OIDC identity token: services that trust the account, such as Cloud Run, Cloud Functions or IAP; no access to Google APIs) | `C:L/I:L/A:N` (5.4 for a person) |
  | `PE-006` rights beyond the function | the right only reads data (column *motif*: *lecture de données*) | `I:N/A:N` (5.3 for a service account) |
  | `PE-006` rights beyond the function | the right is `roles/orgpolicy.policyAdmin` and only changes the organization guardrails (column *motif*) | `C:L/I:L/A:L` (5.0) |
  | `PE-007` access outside the pipeline | the access is a key of the account (*détenteur de la clé*) | `AC:H` (stealing the key is a precondition) |
  | `PE-007` access outside the pipeline | the access is a workload running with the account | `AV:L/AC:H` |
  | `IAM-007`, `PE-001`, `PE-002`, `PE-005`, `PE-007` | the principal of the row is a service account | `AC:H` (7.5 instead of 8.8) |
  | `IAM-006`, `IAM-007`, `IAM-014`, `PE-001`, `PE-002`, `PE-005`, `PE-006` | the account of the row is a runtime account (column *fonction du compte*: *compte d'exécution*) | `AV:L` (the token is read from inside the workload) |

  Rows of `IAM-006`, `IAM-007`, `IAM-008`, `IAM-014`, `PE-001`, `PE-002`, `PE-005` and `CB-002` that are **expected
  for the function** of a legitimately privileged service account (Terraform, deployment pipeline, read-only tool,
  break-glass account; see `IAM-020`) are removed before scoring, and those *probably expected* (medium confidence)
  are listed without counting (*non comptée*): a finding is scored on the rights that go beyond the function, which
  `PE-006` reports. Rows granted under an IAM condition (`IAM-006`, `IAM-007`), to be checked (`PE-006`, `PE-007`),
  towards a service account without privilege (`PE-002`) or whose techniques are all expected or conditional
  (`PE-001`, `PE-005`) are listed without counting as well. `IAM-014` lists without counting every row of an
  account whose function is identified (Terraform, deployment pipeline, tool): `PE-006` judges and counts its rights
  beyond that function, so an account is not counted twice; the observation names those accounts.

- **Rights and accounts: one row, one score.** The CVSS User Guide rates *individual* vulnerabilities: two rows of a
  finding are two vulnerabilities, and combining the metrics of different rows would describe an attack nobody can
  perform. `IAM-002`, `IAM-004`, `IAM-005`, `IAM-006`, `IAM-007`, `IAM-008`, `IAM-014`, `IAM-016`, `IAM-017`,
  `PE-001`, `PE-002`, `PE-003`, `PE-005`, `PE-006`, `PE-007`, `CB-002` and `SM-002` score **each counted row on its
  own** (an identity, a right, a place), with the same rules; the most severe row sets the control's score (3.1
  first, then 4.0; the first row on a tie), and its adjustments and environmental reasons are the ones shown. The
  score of a row is never shown — the report gives the CVSS of the vulnerability —: it orders the rows, most severe
  first. Rows that are not counted are context: the Word tables leave them out (they show confirmed gaps only), and
  the annex workbook keeps them, marked *non* in a *prise en compte* column. Two things weigh on a row:
  - **who holds the right** — a person (user, group, federated identity) acts at will (`AC:L`); a service account
    only when what uses it is compromised — pipeline, workload, key — a precondition (`AC:H` in 3.1, `AT:P` in 4.0),
    and the ways a person obtains that account are scored by `PE-002`, `PE-005` and `PE-007`; a runtime account only
    from inside its workload (`AV:L`);
  - **what the right reaches** — organization guardrails (`roles/orgpolicy.policyAdmin`, organization policies) and
    API keys keep a limited impact: lifting a constraint removes a preventive protection without giving any data or
    role, tightening one can block deployments, and every exposure a constraint would have blocked is scored by its
    own control (public bucket, external IP, service account key…); an API key calls the APIs that accept it, billed
    to the project, without any IAM role. Reading the project's secrets is a confidentiality impact whose scope
    changes, as in `SM-002`.

  | Row (3.1 base, production project) | Person | Service account | Runtime account |
  |---|---|---|---|
  | full control: IAM policy, VMs, custom roles, a privileged service account | 8.8 | 7.5 | 7.0 |
  | project secrets | 7.7 | 6.3 | 5.6 |
  | organization guardrails, API keys | 6.3 | 5.0 | 4.5 |
  | already holds a basic or IAM administration role (`MPR:H`) | 7.2 | 6.6 | 6.4 |

- **What reaches Critical.** In 3.1, a score of 9.0 or more is reserved to anonymous, at-will access through a
  public (`allUsers` / `allAuthenticatedUsers`) binding: an admin role on the project, a public resource that can
  also be written (bucket, dataset, repository, topic, KMS key), a public secret. An aggregate of scanner results
  (`CE-020`, `AR-004`) stays at 8.1 or below, whatever the vendor rating of a CVE, and even when a CVE is actively
  exploited (CISA KEV): the aggregate combines different CVEs, and each one's own score is in the detail list.
- **Not scored**, with the reason shown: detection and logging gaps, governance and hygiene issues, resilience
  (backups, HA, deletion protection), compliance or defence-in-depth measures (CMEK, rotation, second factor for SSH),
  inventory or summary observations, and guardrails whose effective exposures are scored by another control.

## Administration roles

A role whose name ends in `Admin` is not necessarily an administrator of the project. gcpaudit classifies every
administration role into one of six **role types**, shown in the *type de rôle* column of `IAM-006` (one row per
service account and role) and used everywhere a score depends on the privileges of a principal:

| Role type (column value) | Roles | What a compromise gives | `IAM-006` impact | "Already high privileges" (`MPR:H` of `PE-001`, `IAM-007`, `PE-002`, `PE-005`) |
|---|---|---|---|---|
| *rôle de base* (basic role) | `roles/owner`, `roles/editor` | full control of the project | `C:H/I:H/A:H` (7.5) | yes |
| *administration de l'IAM* (IAM administration) | `roles/iam.securityAdmin`, `roles/iam.serviceAccountAdmin`, `roles/iam.serviceAccountKeyAdmin`, `roles/iam.workloadIdentityPoolAdmin`, `roles/iam.roleAdmin`, `roles/iam.organizationRoleAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/resourcemanager.folderAdmin`, `roles/resourcemanager.folderIamAdmin`, `roles/resourcemanager.organizationAdmin` | grant roles, change what a role contains, or obtain the identity of a service account (keys, federation): equivalent to any right | `C:H/I:H/A:H` (7.5) | yes |
| *administration d'un service* (service administration) | every other `*Admin` / `*admin` role: `roles/storage.admin`, `roles/compute.admin`, `roles/cloudsql.admin`, `roles/bigquery.admin`, `roles/secretmanager.admin`, `roles/container.admin`…, and custom roles named `…Admin` (their permissions are not inspected) | the data and workloads of the service | `C:H/I:H/A:H` (7.5) | no |
| *blocage d'accès ou de services* (access or service blocking) | `roles/iam.denyAdmin`, `roles/serviceusage.serviceUsageAdmin` | deny policies or API activation: lock users and workloads out of the project, disable its services; no data read, no role granted | availability: `C:N/I:L/A:H` (5.9) | no |
| *journalisation et supervision* (logging and monitoring) | `roles/logging.admin`, `roles/monitoring.admin`, `roles/cloudtrace.admin`, `roles/errorreporting.admin`, `roles/securitycenter.admin` | read logs, traces and findings, erase traces or silence alerts; no access to the services' data, no role granted | limited: `C:L/I:L/A:L` (5.0) | no |
| *garde-fous de l'organisation* (organization guardrails) | `roles/orgpolicy.policyAdmin`, and any role whose only escalation permission changes organization policies | lift or tighten organization policy constraints: removes a preventive protection, or blocks deployments; no data read, no role granted, every exposure the constraint would have blocked scored by its own control | limited: `C:L/I:L/A:L` (5.0) | no |

- **Each row is scored on its own.** In `IAM-006`, a basic, IAM or service administration role keeps 7.5 for its
  row, a blocking role 5.9, a logging and monitoring or guardrails role 5.0, and a runtime account `AV:L` (7.0 for an
  administration role); the most severe row sets the score. Scores are CVSS 3.1 base scores (`AV:N/AC:H/PR:L`: the
  compromise of the workload or key that uses the service account remains a precondition).
- **Adjustments shown**: `C:L/I:L/A:L` (control-plane role), `C:N` and `A:H` (blocking role); each is listed only
  when it changes the vector.
- For any other role (`IAM-002`, `IAM-014`), three more types apply: *élévation possible* (the role grants a known
  privilege-escalation permission: `setIamPolicy`, token creation, `actAs` with a create permission… — full impact),
  *lecture* (`*viewer`, `*reader`, `*accessor`, `browser`, `*getter` — confidentiality), *autre rôle* (anything
  else — low impact).
- The *rôles élevés* column of `IAM-007`, `PE-002` and `PE-005` lists the basic and IAM administration roles the
  principal holds without condition (project and readable ancestors); `—` when it holds none. `PE-001` reads the
  roles that carry the techniques (column *rôles*).

## Environmental score

The context changes neither the misconfiguration nor its base score, but it changes how reachable it is and what is
at stake. gcpaudit expresses it with the **environmental metrics** of the specification — modified base metrics
(`MAV`, `MPR`…) and security requirements (`CR`, `IR`, `AR`) — appended to the base vector, e.g.
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L` (6.9 instead of 8.8). The environmental score exists
only when at least one environmental metric is defined; it is then **the risk shown** (finding block, tables,
Word report, CSV / Excel), with the base score and the reason for each difference.

| Source | Condition | Metrics |
|---|---|---|
| Project environment | non-production project: project label `env` / `environment` / `stage`…, else project ID or name (`dev`, `test`, `recette`, `sandbox`…); `environments` in the mission file wins | `CR:L/IR:L/AR:L` |
| `NET-003` … `NET-006` | no VM with a public IP (of the rule's address family) is targeted by any of the rules; the inventory must be complete (not a Shared VPC host project, instance list fully read) | `MAV:A` |
| `CE-020` | none of the VMs with a critical CVE has a public IP | `MAV:A` |
| `PE-001` | the worst of what the escalation techniques beyond the principal's function reach (column *pire cas*), from the most to the least severe: IAM policy, VMs, custom roles, a privileged service account (or one whose privileges are not read), GKE clusters, project secrets, Cloud Storage data (HMAC keys), API keys, **service accounts without a high-privilege role** (none of the service accounts the techniques reach has an effective privilege: basic, admin or dangerous role in the project, its folders or organization, rights elsewhere in the organization read by Cloud Asset, or a chain of access to such a service account), or services called with an OIDC token. The service accounts reached are those of the project for a token, a key or a resource run with an account; the default build account for a build launched without choosing one; the Google APIs Service Agent for Deployment Manager. The accounts Google owns (Google APIs Service Agent, legacy Cloud Build account) cannot be impersonated. A technique Google subjects to a further prerequisite counts only when the principal meets it: `iam.serviceAccounts.actAs` on the account of a VM to change its metadata or log in as administrator (project metadata: `actAs` on the project), on the default build account when it is not the legacy Cloud Build account, and an enabled Deployment Manager API; an unreadable VM list, service account policy or service list keeps the technique. Changing the organization guardrails alone is not an escalation (it gives no role, identity or data): such a principal is named in a note, a service account holding that right beyond its function being judged by `PE-006` and `IAM-006`; next to other techniques the capability stays listed but never sets the worst case. The roles an IAM condition lets it grant are their own worst case | `MC:L/MI:L/MA:N` (5.4) for a row that only reaches service accounts without a high-privilege role |
| `IAM-007` | project-level Service Account User / Token Creator and no privileged service account in the project (column *SA privilégiés atteignables* = `aucun`); inherited bindings (folder, organization) are not evaluated | `MC:L/MI:L/MA:N` (5.4) |
| `IAM-008` | the principal of the row already holds a wider basic or IAM administration role (column *autres rôles élevés*): the combination adds no right | `MC:N/MI:L/MA:N` (2.2) |
| `GCS-001` | every public bucket is configured as a static website (column *site web*); a website bucket that `allUsers` can only read is *INFO* (publication to confirm), so this applies when the public can also write or when every Google account can read | `MC:L` (8.2 instead of 9.1 with public write) |
| Mission file (`report`) | `trusted_identities`: `{"partner.fr": "contractor, MFA enforced", "ci-project": "deployment project of the organization"}`, the identity of an `IAM-002` / `IAM-014` row declared (domain, address or project); the other rows keep their score | `MPR:H`, the justification quoted (e.g. external Owner 7.5 → 6.6) |
| `PE-001`, `IAM-007`, `PE-002`, `PE-005` | the principal of the row already holds a *basic* or *IAM administration* role (see [Administration roles](#administration-roles)); a service, blocking or logging administration role (`compute.admin`, `iam.denyAdmin`, `logging.admin`…) does not count | `MPR:H` |
| Mission file (`report`) | `security_requirements`: `{"project-id" or "*": "CR:H/IR:M/AR:L"}` | requirements given |
| Mission file (`report`) | `cvss_overrides`: `[{"check": "GCS-001", "project": "…", "resources": ["www-assets"], "metrics": "CR:L", "why": "static website bucket, public by design"}]`; with `resources`, every resource of the finding must be listed (each row on its own for a control scored row by row) | metrics given, **justification mandatory** and quoted |

- **No automatic increase.** A production or unknown project leaves the requirements undefined (`X`, neutral in
  3.1, worst case in 4.0 as the specification defines it), so the environmental score of a production finding is the
  base score unless evidence lowers it. Higher requirements (`CR:H`…) come only from the mission file: a public
  bucket of sensitive data then scores 9.3, a plaintext secret 10.0.
- **Overrides** use CVSS 3.1 notation (`MAV:A`, `MPR:H`, `MC:L`, `CR:L`; a bare `AV:A` means `MAV:A`; `MAV:X`
  restores the base value, `CR:X` leaves a requirement undefined); the 4.0 metrics are derived with the mapping
  below. With `resources`, an override applies only when every resource of the finding is listed, so that an
  unlisted resource keeps driving the score. An override that matches no finding is reported.
- **Global level** (Word report): *Insuffisant* when a retained vulnerability is critical, or high and aggravated by
  internet exposure, chaining or lateral movement on at least one production or undetermined project; *Faible* when
  one is high (not aggravated, or aggravated in non-production projects only), or when at least three medium ones
  (≥ 4.0) are aggravated by the context; *Correct* otherwise. The footnote of the global level in the executive
  summary names the vulnerabilities that set it and says when non-production findings were weighted down.
- **Ranking.** The Word report ranks themes from this risk; the non-production malus of the ranking only applies to
  risks that come from the control severity (a CVSS risk already carries the requirements). The global level follows
  the risk of the retained vulnerabilities (see *Global level* above).
- **CVSS 4.0.** In 4.0, lowering the requirements weighs less than in 3.1 when the impact is low (the requirement
  only matters with a high impact), and `MPR:H` barely changes a network-reachable full-impact vector (8.7 → 8.6):
  these are properties of the 4.0 equations, not of gcpaudit.

## 3.1 → 4.0 mapping

Before control-specific overrides: `AV` and `PR` are kept; `AC:L` → `AC:L/AT:N`; `AC:H` → `AC:L/AT:P` (our `AC:H`
describes preconditions, not the bypass of a protection); `UI:R` → `UI:P`; `VC/VI/VA` = `C/I/A`; `SC/SI/SA` =
`C/I/A` when the scope is changed, `N` otherwise.

CVSS 4.0 rates every anonymous network vector with full impact (`AV:N/PR:N/UI:N`, `VC:H/VI:H`) at 9.2 or more, even
with `AT:P`, whereas 3.1 gives 8.1 with `AC:H`: the exposed password-based services and the critical CVE case of
`CE-020` are High in 3.1 and Critical in 4.0. Conversely, 4.0 rates a `PR:L` scenario with `AT:P` and a limited
impact around 2, where 3.1 gives about 4.2. The Word report uses 3.1 unless `--cvss 4.0` is given.

## Exactness

- CVSS 3.1: formulas of the FIRST specification, base (section 7.1) and environmental (section 7.3), round-up as
  specified, no floating-point `pow`; with `--cvss 3.0`, the environmental score uses the 3.0 equation of the
  modified impact (it differs from 3.1 when the scope is changed).
- CVSS 4.0: algorithm and lookup tables of the FIRST reference calculator (BSD-2), environmental metrics resolved as
  the calculator does (modified value when defined, `E:X` → `A`, `CR/IR/AR:X` → `H`), same rounding.
- The Python and Go implementations are checked against each other by a SHA-256 digest of the scores of **every**
  base vector (2 592 in 3.1, 104 976 in 4.0) and of a fixed sample of environmental vectors. The environmental
  scores were also compared with an independent implementation (Red Hat `cvss` 3.6) on 120 000 random vectors: no
  difference other than the known 4.0 rounding ties, where gcpaudit follows the FIRST JavaScript calculator.

## Where to find it

- **HTML report**: badges and vectors on each non-conformity (environmental score first when there is one, with the
  base score), collapsible metric-by-metric detail (3.1 and 4.0 labels, scenario, adjustments, environmental metrics
  and their reasons), CVSS columns in the priority findings and in the matrix, and **appendix D** (method + findings
  ranked by score).
- **Word report and CSV / Excel export** (`gcpaudit report`): the risk shown, its vector, the base score and the
  context; the export splits every metric (effective value, `(MAV:A)` when modified) and the requirements.
- **`findings.json`**: a `cvss` object on each `FAIL` result (`env` only when an environmental metric is defined):

```json
"cvss": {
  "applicable": true,
  "v3.1": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "score": 9.9, "rating": "critical"},
  "v4.0": {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "score": 9.4, "rating": "critical"},
  "scenario": "…",
  "adjustments": ["3.1 S:C : …"],
  "env": {
    "v3.1": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H/CR:L/IR:L/AR:L", "score": 8.3, "rating": "high"},
    "v4.0": {"vector": "CVSS:4.0/…/SA:H/CR:L/IR:L/AR:L", "score": 8.8, "rating": "high"},
    "factors": ["CR:L/IR:L/AR:L : projet hors production (nom du projet), exigences de sécurité basses"]
  }
}
```

  or `{"applicable": false, "reason": "…"}` for controls that are not scored.
- **Vector table**: [`gcpaudit/cvss_map.py`](../gcpaudit/cvss_map.py); per-control base vectors are listed in
  [checks.md](checks.md).
