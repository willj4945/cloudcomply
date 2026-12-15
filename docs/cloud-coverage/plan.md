# Full cloud coverage: plan

> **Status:** Strategy decided (2026-12-07, see [Decisions](#decisions)). Phase 0 recon done
> (2026-12-08, see [phase0-recon.md](phase0-recon.md)), with items left for Phase 1 listed there.
> Next: roadmap #6 (the JSON format lock) and STIG/SRG Phases 1–2, then Phase 1 here (see the
> Order decision). Nothing is built yet.
> Internal planning doc, excluded from the docs site.
>
> Work phase by phase. Record decisions and phase completion here as they happen.

## Goal

cloudcomply should report on everything Prowler checks, across the whole AWS estate, containers
and Kubernetes. It does this by **reading in other tools' results, not by rewriting their checks**.
Each result is reported through what cloudcomply adds on top:
- NIST SP 800-53 Rev 5 controls, DoD Cloud Computing SRG impact levels and RMF steps,
- a single score,
- ATO evidence and drift over time.

Breadth comes from reading in results. Our engineering effort goes into compliance depth:
- the control mappings and where each one comes from,
- IAM escalation paths,
- AI controls,
- evidence export,
- drift.

A short, fixed list of built-in checks covers controls that matter for an ATO, so cloudcomply is
useful in orgs that run neither Security Hub nor Prowler.

### What "done" means

A pinned Prowler release has a parity sheet with one row per check, for AWS and Kubernetes. Every
row has one of these dispositions:

| Disposition | Meaning |
|---|---|
| `ingest` | Covered by reading Prowler's output. The default. |
| `securityhub` | Covered by a Security Hub control that cloudcomply already reads |
| `native` | Covered by a built-in check. Only allowed if the row meets the [criteria for built-in checks](#criteria-for-built-in-checks) and says which one. |
| `wont` | Not reported, with a reason (for example, it's a threat-detection alert or not a control) |

### Non-goals

- **Rewriting all of Prowler's checks.** Prowler has a company and a large community behind it, so
  that race can't be won. Being Prowler in Go also isn't why anyone would choose cloudcomply.
- **Running checks inside Kubernetes clusters ourselves.** In-cluster results are read from
  Prowler's Kubernetes provider (or kube-bench). cloudcomply never needs cluster credentials.
- **Building Azure, GCP, M365 or GitHub checks.** Those results come from reading Prowler's
  output only.
- **Embedding Python or Prowler.** The binary stays static with `CGO_ENABLED=0`, and nothing is
  installed in the account.
- **Remediation, our own vulnerability or SBOM scanner, or threat alerts as compliance results.**
  Image CVEs come from Amazon Inspector. Checking that GuardDuty is enabled is a control. Its
  alerts are not.

## Where we are

- The data model already handles results from several sources. Each source produces
  `nist.CheckResult`s, `RollUp` aggregates them, and `ERROR` and `NOT_APPLICABLE` are already
  scored correctly.
- Security Hub is the only live source. `GetNISTFindings` filters on the NIST 800-53 r5 standard
  (`internal/awsclient/findings.go`).
- The `Scan` engine already runs across accounts and regions, but nothing calls it yet from
  `cmd/fetch.go`. Connecting it is Phase 0b, which the AI and IAM plans share.
- The crosswalk has no entries yet.
- A `Collector` both calls AWS and evaluates the results in the same place.

## Three sources, one result stream

| Source | Role | Who runs it |
|---|---|---|
| **Prowler output** (new, Phase 1) | **Main source of breadth.** All of Prowler's AWS and Kubernetes checks, plus other clouds as a bonus, mapped to controls through a crosswalk cloudcomply maintains. Prowler's own NIST mapping covers only 15% of its AWS checks (Phase 0). | The user runs Prowler (pip or container; CloudShell works) and gives cloudcomply the OCSF JSON file |
| **Security Hub** (exists) | Org-wide view of AWS's own evaluated NIST controls | Already enabled in many orgs |
| **Built-in checks** (new, Phases 3–5) | A short, fixed list. Works when neither of the other two is available, and has mappings whose provenance we control. | cloudcomply itself, through the assessor role |

When the same problem arrives from more than one source, it is merged into one result. Results
match on `(canonical check, account, region, resource)` through each check's `References`, and
are merged before `RollUp`, following the precedence chosen in D3. `accounts_affected` and the
score never count a problem twice. The TUI and `--detail` output name the source that produced
each result.

## Criteria for built-in checks

A check is built in only if at least one of these holds, and its parity-sheet row records which:

1. **It's a foundation control for an ATO, and must work without Security Hub or Prowler.** This
   covers layers 1, 2, 7, 8 and 9 in the [domain map](#domain-map).
2. **cloudcomply adds analysis Prowler can't.** Examples:
   - evaluating policies together, as a graph (IAM escalation paths),
   - reasoning across accounts,
   - evidence tied to impact levels,
   - AI workload controls.
3. **Prowler's result doesn't settle the control.** For example, the check is too coarse, or it
   maps to the wrong control or impact level for an SRG assessment. Write down why.

Adding to the list means a change to this plan that names the criterion. Breadth on its own
doesn't qualify.

**Cost gate (applies to every built-in check, in addition to the criteria above).** A built-in check
calls only read APIs that AWS doesn't charge for per request, and never enables a service, creates a
resource or turns on recording. A check that needs a paid API (for example Access Analyzer
`CheckNoNewAccess` / `CheckAccessNotGranted`, or Cost Explorer) ships off by default behind an
explicit flag, and its cost driver is added to [`docs/aws/costs.md`](../aws/costs.md) in the same change.

## Domain map

All 13 layers are covered. The **Coverage** column says how.

| # | Layer | Coverage | Built-in scope (fixed list; the rest comes from Prowler or Security Hub) | NIST |
|---|---|---|---|---|
| 1 | Org and account governance (Organizations, SCPs/RCPs, Config, Security Hub, Access Analyzer) | **Built in** (Phase 3) + read in | Config recorder in every region; Access Analyzer enabled; delegated admins; SCP guardrails against leaving the org or disabling CloudTrail | CM-2, CM-8, CA-7 |
| 2 | Identity (IAM, Identity Center) | **Built in** (Phase 3, IAM track) + read in | Root MFA and no root keys; password policy; unused and old credentials; MFA for console users; `*:*` customer policies; escalation paths ([IAM track](../iam-escalation/plan.md)) | AC-2, AC-6, IA-2, IA-5 |
| 3 | Network and edge (VPC, security groups, ELB, CloudFront, WAF, Route 53, API Gateway) | Read in | Only flow logs and the default security group (Phase 3, CIS foundations) | SC-7, SC-8 |
| 4 | Compute (EC2, EBS, AMIs, SSM, Lambda) | Read in | None | CM-6, CM-7, SI-2 |
| 5 | Containers (ECR, ECS, Fargate) | Read in, plus Inspector for image CVEs | None | CM-7, RA-5 |
| 6a | EKS control plane | **Built in** (Phase 5) + read in | Endpoint exposure; secrets encryption; control-plane logs; supported version; access entries and broad cluster-admin grants. Reaches only the AWS API, never cluster credentials. | AC-3, AC-6, AU-12, SC-7 |
| 6b | Kubernetes in-cluster (CIS Kubernetes and EKS benchmarks) | Read in (Prowler's Kubernetes provider, or kube-bench) | None | AC-3, AC-6, CM-7 |
| 7 | Data (S3, RDS/Aurora, DynamoDB, EFS, Redshift, SQS, SNS…) | **Built in** (Phase 4) + read in | S3 Block Public Access and TLS-only; encryption at rest for S3, EBS, RDS, DynamoDB and EFS; no public RDS or snapshots; backups or PITR | SC-28, SC-8, AC-3, CP-9 |
| 8 | Crypto and secrets (KMS, Secrets Manager, ACM) | **Built in** (Phase 4) + read in | KMS rotation and public key policies; Secrets Manager rotation; ACM expiry | SC-12, SC-13, IA-5 |
| 9 | Logging and detection (CloudTrail, CloudWatch, GuardDuty, Inspector, Macie) | **Built in** (Phase 3) + read in | Org trail (multi-region, log validation, KMS, non-public bucket); CIS metric filters and alarms; GuardDuty and Inspector enabled in every region; log retention | AU-2, AU-6, AU-9, AU-11, AU-12, SI-4, RA-5 |
| 10 | Delivery pipeline and IaC (CodeBuild, CloudFormation…) | Read in | None | CM-3, SA-10 |
| 11 | AI/ML (Bedrock, SageMaker) | **Built in** ([AI track](../ai-controls/plan.md)) | Defined in that plan | AU-12, SC-7, AC-6 |
| 12 | Resilience (Backup, Multi-AZ) | Read in | None | CP-9, CP-10 |
| 13 | Azure, GCP, M365, GitHub, IaC | Read in only | None | n/a |

## Architecture

### Reading in results (Phase 1)

- **Package:** `internal/ingest/prowler`, with no AWS SDK dependency. It parses Prowler's OCSF
  JSON into `CheckResult`s.
- **Controls:** from the crosswalk, keyed by Prowler check ID. Phase 0 found that only 221 of
  687 AWS checks map precisely to 800-53, through Prowler's Rev 5 mapping or through the Security
  Hub control Prowler maps them to. Kubernetes checks have no 800-53 mapping in Prowler at all.
  Phase 1 loads the 221 precise mappings (`Source` = published, citing Prowler or AWS Security
  Hub). Further checks are mapped by review, critical and high severity first, using the
  FedRAMP 20x KSI candidates in `parity.csv`, and recorded as `cloudcomply-interpretation`.
  Results with no mapping follow D10.
- **Statuses:** `PASS` becomes `PASSED` and `FAIL` becomes `FAILED`. `MANUAL` becomes
  `NOT_REVIEWED` if STIG/SRG D3 adds that status, otherwise `ERROR`; it is never counted as a
  pass. A muted finding (OCSF `status` = `Suppressed`) keeps its underlying status, with the
  muting recorded in `Detail`.
- **Sensitive data:** the OCSF `resources[].data` field holds resource configuration. It is
  never printed or stored.
- **Impact level:** comes from the crosswalk when the check has an entry. Otherwise it falls back
  to IL2, as live Security Hub results do today, and the result is flagged as defaulted.
- **Kubernetes results:** use the same adapter with Prowler's Kubernetes provider. Each
  cluster's results are attributed to the cluster's AWS account and region where an EKS ARN is
  known, and are otherwise grouped under the cluster.
- **Security Hub product findings:** results that Prowler or Inspector sent to Security Hub can be
  read through the existing client (an extra product filter), which avoids the file workflow in
  orgs that already forward them. This follows D3.
- **Interface:** `report nist --prowler <file>` (repeatable) and the TUI equivalent, with a demo
  fixture.

### Built-in checks: separate data fetching from evaluation (Phase 2)

Even a short list of built-in checks needs this. The AI and IAM tracks need it too.

```
internal/inventory/        pure types, one slice per service
internal/awsclient/inv_*.go fetchers: one per service and target, paginated, rate-limited per service
internal/checks/           pure functions: func(inventory.Target) []nist.CheckResult
  registry.go              Check{ID, Title, Service, Severity, Scope, Needs, Actions}
```

- `Scan` fetches only the data the selected checks `Need`.
- When a fetch fails, every check that depends on it reports `ERROR`, naming the denied action.
- `--demo` runs the real checks against fixture data.
- **Generated permissions.** A test asserts that `deploy/cloudformation/assessor-role.yaml` and
  `docs/aws/permissions.md` contain exactly the union of `Check.Actions`.
- The IAM snapshot that `internal/iampath` already consumes becomes the `inventory.IAM` slice.
- **Check IDs:** `AWS-<SERVICE>-<NN>`, for example `AWS-S3-03`. The AI track's `AI-<CTRL>-<NN>`
  IDs are unchanged.
- **Crosswalk:** gains `References map[string][]string` (`prowler`, `securityhub`, `cis-aws`,
  `cis-eks`). References drive merging and the parity sheet, and are never scored.

The fixed list of built-in checks is roughly 15 AWS SDK service modules. The binary size this adds
is measured in Phase 0 against the budget set in D5.

## Order of work

| Step | Deliverable | Notes |
|---|---|---|
| **0 · Recon** ✅ done 2026-12-08 | [`phase0-recon.md`](phase0-recon.md): pin a Prowler release; count checks per provider; extract its NIST 800-53 r5 mappings (AWS, Kubernetes); compare with Security Hub's NIST standard controls; capture sample OCSF output (AWS and Kubernetes) and choose the `MANUAL`/`MUTED` statuses; measure binary size for the ~15 SDK modules. Seed `parity.csv` with a script run against the pinned tag (never at build time), every row `ingest` or `securityhub` by default. Re-verify the Prowler figures quoted in this plan. | Documents only, no product code |
| **Roadmap #6 · lock the JSON format** | Versioned `report nist` JSON; per-result output (`--detail`, `source`) defined as additive | Must come before Phase 1, because reading in results is the first source not owned by AWS |
| **[STIG/SRG](../stig-srg/plan.md) Phases 1–2** | Framework lenses, then attestations and inheritance | Comes before Phase 1 here (STIG/SRG D1) |
| **1 · Read Prowler's output** | `internal/ingest/prowler`, merging (D3), `--prowler`, demo fixture, Kubernetes results, optional Security Hub product filter, docs (`cli.md`, `json-schema.md`, a new "Using Prowler results" page) | Covers almost all of the breadth on its own |
| **Roadmap #2 · finding detail pane** | Drill from a control row to its `CheckResult`s and resources, showing each result's source | After Phase 1, a row can combine dozens of checks, so this has to come before more checks are added |
| **2 · Data/checks split** | `internal/inventory`, `internal/checks`, generated permissions test, per-service limits, `--services`/`--checks`. Includes shared **Phase 0b** (`Scan` connected to `cmd/fetch.go` with its own time budget, `--regions`, `--assume-role-name`). Prove it with 2–3 checks and a timed sandbox scan. | AI Phase 2 and IAM Phase 2 build on this |
| **3 · Foundations** | Built-in checks for layers 1, 2, 9 and the two layer 3 checks above (CIS AWS Foundations scope) | Makes cloudcomply useful without Security Hub (D9) |
| **4 · Data protection** | Built-in checks for layers 7 and 8 as listed | |
| **5 · EKS control plane** | Built-in checks for layer 6a, AWS API only | |

Built-in coverage ends at Phase 5. Anything more goes through the criteria above.
Re-pinning Prowler is maintenance, not a new phase: regenerate the parity sheet once a quarter,
and triage only the new rows that might meet the criteria.

## Coordination

- **AI and IAM tracks.** Finish what they've started. Their Phase 2 work goes on top of Phase 2
  here rather than in parallel. Both meet the criteria for built-in checks (criterion 2).
- **Roadmap #5, ATO evidence export.** This is where results that were read in pay off: a full
  inventory of evidence, with each item's source. Put it right after Phase 1 and #2 if evidence
  packages are the next priority for users.
- **Roadmap #7, scheduled Lambda.** It now has to bring Prowler's output with it: run Prowler in
  the same schedule, or read Prowler results already sent to Security Hub. Decide in D7.
- **Roadmap #8, drift.** Results that were read in are ordinary `Finding`s and need no extra work.
- **CLAUDE.md "Data model".** The claim "replace `demoFindings()` only" goes stale at Phase 1.
  Update it then.

- **[STIG/SRG plan](../stig-srg/plan.md).** It builds framework lenses, STIG checklists and
  attestations on top of this plan's results. Per its D1, its Phases 1–2 come before Phase 1
  here; its D1 holds the combined order of both plans. Its Phase 6 built-in checks must meet this
  plan's criteria.

## Decisions

- **Strategy** *(2026-12-07)*:
  - Reading in results is the main source of breadth.
  - Built-in checks are a short, fixed list, admitted only through the criteria above.
  - The goal is to cover every Prowler check, not to match each one with our own code.
- **Kubernetes** *(2026-12-07)*: in-cluster checks come only from Prowler or kube-bench output.
  Built-in Kubernetes coverage is limited to EKS settings through the AWS API, and cloudcomply
  never holds cluster credentials. This replaces the earlier question of how to reach the
  Kubernetes API.
- **Other clouds** *(2026-12-07)*: read in only. No built-in Azure, GCP, M365 or GitHub checks.
- **Order** *(2026-12-07, amended the same day by STIG/SRG D1)*: lock the JSON format (#6),
  then STIG/SRG Phases 1–2, then read Prowler's output (Phase 1), then the finding detail pane
  (#2), then the data/checks split (Phase 2). The AI and IAM tracks are
  finished before any new built-in check lists are started.

## Open decisions

| # | Question | Recommendation | Blocks |
|---|---|---|---|
| D3 | Which source wins when sources overlap | Built-in, then Security Hub, then Prowler, matched through `References`. Phase 0 confirmed an exact key for 204 Prowler checks: the Security Hub control ID they map to, which matches Security Hub's `SecurityControlId`. On a status conflict, the worse status wins and the conflict is recorded in `Detail`. | Phase 1 |
| D5 | Binary size budget | 40 MB uncompressed, enforced by a CI check. Phase 0 measured 14.6 MB today and about 25 MB with the built-in checks' SDK clients and operations. | Phase 2 |
| D10 | Prowler results whose check has no 800-53 mapping (188 AWS checks have no route at all; 278 more have only KSI candidates) | Show them in the detail view and the JSON per-result output as "unmapped, not scored", counted on the dashboard. Never score a guessed mapping. Map them through review over time. | Phase 1 |
| D6 | Frameworks beyond NIST 800-53 and impact levels | Derive FedRAMP and SRG baseline membership from the 800-53 control ID. CIS, FSBP and Prowler IDs are stored as `References` only and not scored. | Phase 2 |
| D7 | How scheduled runs get Prowler results | Prefer reading Prowler results already sent to Security Hub. Otherwise a Fargate task runs Prowler and then cloudcomply. Decide after the Phase 2 timed scan. | Roadmap #7 |
| D8 | Reusing Prowler metadata (Apache-2.0) | Allowed with attribution in `NOTICE`. Use it for the parity sheet and the control mapping of results read in. Built-in checks keep their own provenance and cite Prowler or CIS where a mapping is taken from them. | Phase 0 |
| D9 | When Security Hub isn't enabled | Built-in checks, plus Prowler results if provided, become the live sources. The TUI shows which sources contributed. | Phase 3 |

## Risks

- **Prowler changes its output format or its mappings.** Pin the version and add a contract test
  on sample OCSF files for every supported Prowler version. Fail loudly on fields we don't
  recognise; never drop them silently.
- **Prowler's mapping disagrees with ours.** The crosswalk wins where it has an entry. The
  disagreement is recorded, and it may justify a built-in check (criterion 3).
- **Users have to run a second tool for full breadth.** Document it as a two-command workflow in
  CloudShell. cloudcomply still works without it (Security Hub plus built-in checks), and the TUI
  shows what coverage is missing rather than implying full coverage.
- **Results read in can't be checked by cloudcomply.** Every result carries its source, and
  evidence exports say which results were produced by cloudcomply and which were read in.
