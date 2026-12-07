# Full cloud coverage (Prowler parity): plan

> **Status:** Proposed. Nothing is built yet. Every decision in [Open decisions](#open-decisions) is open.
> Next step: Phase 0 recon. Internal planning doc, excluded from the docs site.
>
> Work phase by phase. Record decisions and phase completion here as they happen. Don't build
> several service packs in one pass.

## Goal

Make cloudcomply's coverage at least as broad as Prowler's for the whole AWS estate, including containers
and Kubernetes. Report every result through the model cloudcomply already uses: NIST SP 800-53 Rev 5
controls, DoD Cloud Computing SRG impact levels, RMF steps and one score. Prowler (Apache-2.0) is
the benchmark for breadth. It is not something to clone. What cloudcomply adds is the control
mapping and impact-level scoping, org-wide fan-out from a single static binary in CloudShell,
assessor-grade provenance, and (later) drift.

"Done" has a measurable meaning. Every check in a pinned Prowler release, for the providers in
scope (D1), has a recorded disposition in the parity sheet:
- covered natively,
- covered through Security Hub or Prowler ingest,
- or won't do, with a reason.

### Non-goals

- Remediation. cloudcomply assesses and reports, and does nothing else.
- Embedding Python or Prowler itself. The binary stays static with `CGO_ENABLED=0`, and nothing
  is installed in the account.
- Building our own image vulnerability or SBOM scanner. Use Amazon Inspector findings instead.
- Threat-detection findings (GuardDuty alerts, for example) as compliance results. Checking that a
  detection service is *enabled* is in scope. Its alerts are not.
- Porting Prowler's checks one for one. Native checks are prioritized by control and impact-level
  value and by gaps, not by Prowler's list order.

## Where we are

- The data model already handles many sources and many results. Each source produces
  `nist.CheckResult`s, `RollUp` aggregates them, and `ERROR` and `NOT_APPLICABLE` are scored
  correctly.
- Security Hub is the only live source. `GetNISTFindings` filters on the NIST 800-53 r5 standard
  (`internal/awsclient/findings.go`).
- The `Scan` fan-out (accounts × regions, assessor role, account and region scope) exists, but
  `cmd/fetch.go` doesn't call it yet. That is the shared Phase 0b of the AI and IAM tracks.
- The crosswalk is empty. `Mapping` carries NIST 800-53, IL, AI RMF and OWASP LLM fields plus
  provenance.
- A `Collector` both calls AWS and evaluates results. That suits three AI checks. It doesn't
  scale to hundreds of checks on about 80 services, and Phase 2 below changes it.

## Strategy: three sources, one result model

| Source | What it gives | Cost | Role |
|---|---|---|---|
| **Security Hub** (exists) | AWS's own evaluated NIST 800-53 r5 controls, org-wide via the delegated admin | Needs Security Hub and Config enabled everywhere | Keep as is. It is the fastest path in orgs that already run Security Hub. |
| **Prowler ingest** (new) | Prowler's whole catalogue on the day it ships, through its own NIST 800-53 r5 mapping | The user runs Prowler separately (pip or container, CloudShell works) and points cloudcomply at the OCSF JSON | Breadth now. It also gives Azure, GCP and K8s results without any native code. |
| **Native checks** (new, grows per phase) | Checks in the static binary that need neither Security Hub nor Prowler, with cloudcomply's provenance and IL mapping | Engineering time per check, plus SDK modules in the binary | Depth. Covers the controls that matter most for ATO and SRG, and the gaps neither source covers well. |

The same misconfiguration can arrive from all three sources. Results are deduplicated on
`(canonical check, account, region, resource)` before `RollUp`, with a fixed precedence (D3).
`accounts_affected` and the score must never double-count.

## Architecture changes

### 1. Separate inventory from evaluation (the main change)

Today a `Collector` makes its AWS calls and evaluates in the same place. At Prowler's scale that
causes three problems:
- the same `Describe*` call is repeated for every check that needs it,
- evaluation can't be tested without SDK fakes,
- demo data has to be written per check.

Proposed layout, following the `internal/iampath` pattern (a pure engine over a snapshot):

```
internal/inventory/        pure types: one struct per service, e.g. inventory.S3{Buckets []Bucket}
internal/awsclient/inv_*.go fetchers: one per service, fill inventory for one Target, paginated, throttle-aware
internal/checks/           pure check functions: func(inventory.Target) []nist.CheckResult
  registry.go              Check{ID, Title, Service, Severity, Scope, Needs []Service, Actions []string}
  aws/<domain>/...         grouped by the domain map below
  k8s/...                  Kubernetes checks over an inventory.Cluster
internal/crosswalk/        one Mapping per check ID (exists), extended with References
```

- `Scan` collects only the inventory slices that the selected checks `Need`, then runs the checks.
  `--services` and `--checks` filters therefore reduce API calls, not just output.
- Fetch errors are kept per service, so each check that depends on a failed slice reports
  `ERROR`, naming the denied action. Today's rule carries over: an access denial is never a pass.
- `--demo` becomes a fixture inventory run through the real checks. Demo output then exercises
  real logic, and `DemoFindings()` shrinks to the Security Hub-shaped part.
- **Generated permissions.** Each `Check.Actions` lists the IAM actions the check needs. A test
  asserts that `deploy/cloudformation/assessor-role.yaml` and `docs/aws/permissions.md` contain
  exactly the union of these actions. This enforces the existing CLAUDE.md rule mechanically
  instead of by review.

### 2. Crosswalk extensions

- Add `References map[string][]string` to `Mapping` for traceability that isn't scored. Keys:
  `prowler` (check IDs), `securityhub` (control IDs such as `S3.8`), `cis-aws`, `cis-eks`,
  `cis-k8s`. These references drive deduplication (D3) and the parity sheet.
- FedRAMP and DoD SRG baselines are built from 800-53. Derive baseline membership from the
  control ID instead of storing it per check (D6).

### 3. Check ID scheme

Use `<PLATFORM>-<SERVICE>-<NN>`, for example `AWS-S3-03`, `AWS-EKS-01`, `K8S-RBAC-02`. The AI track's
`AI-<CTRL>-<NN>` IDs stay as they are. Extend the crosswalk ID validation to accept both forms.

### 4. Scale and runtime

A full org scan covers about 80 services × about 17 regions × N accounts.

- Set limits for each service (concurrency, adaptive retry), not one global limit.
- Fetch global services (IAM, Organizations, CloudFront, Route 53) once per account through
  `ScopeAccount`.
- Measure the end-to-end time on a sandbox org in Phase 2. Lambda has a 15-minute limit, so
  roadmap #7 may need a fan-out of one invocation per account, or a Fargate task (D7).
- **Binary size.** Each `aws-sdk-go-v2/service/*` module adds to the static binary. Measure the
  size per service in Phase 0 and agree on a budget (D5). If the budget is exceeded, a fallback is
  calling low-volume services through a minimal signed JSON client instead of their SDK module.

## Domain map: the whole cloud architecture

The table lists the layers in scope, the main checks and their primary NIST families. Use it as
the backlog. The parity sheet (Phase 0) is the authoritative list of checks.

| # | Layer | AWS services | Representative checks | NIST |
|---|---|---|---|---|
| 1 | **Org and account governance** | Organizations, SCPs/RCPs, Control Tower, Account, Config, Security Hub, Access Analyzer | Config recorder on in every region; SCPs deny leaving the org and disabling CloudTrail; alternate security contact set; Access Analyzer enabled per region; delegated admins set | CM-2, CM-8, CA-7, PM-5 |
| 2 | **Identity** | IAM, Identity Center, STS | Root MFA and no root access keys; password policy; unused credentials and keys older than 90 days; MFA for console users; no `*:*` customer policies; no inline admin; escalation paths (IAM track) | AC-2, AC-6, IA-2, IA-5 |
| 3 | **Network and edge** | VPC, Security groups, NACLs, Transit Gateway, Network Firewall, Route 53, ELB, CloudFront, WAF, API Gateway | Flow logs on; default SG restricts all traffic; no 0.0.0.0/0 to admin ports; endpoints for S3 and KMS; ELB TLS policy and HTTPS only; CloudFront TLS and OAC; WAF on public ALBs and API Gateway; DNSSEC and query logging | SC-7, SC-8, SC-13, AU-12 |
| 4 | **Compute** | EC2, EBS, AMIs, Auto Scaling, SSM, Lambda, Elastic Beanstalk, Batch | IMDSv2 required; no public IPs on private-tier instances; EBS encryption by default; no public AMIs or snapshots; instances managed by SSM and patch compliant; Lambda runtimes not EOL, no secrets in environment variables, no public function URLs | CM-6, CM-7, SI-2, SC-28 |
| 5 | **Containers** | ECR, ECS, Fargate, App Runner, Inspector (ECR) | ECR scan on push or Inspector enhanced scanning; tag immutability; no public repos; KMS encryption; ECS tasks not privileged and not root, read-only root filesystem, no host network, secrets from Secrets Manager or SSM rather than environment variables, logging configured; Fargate on a current platform version; critical image CVEs (ingested from Inspector) | CM-7, RA-5, SI-2, SC-28 |
| 6a | **Kubernetes control plane (EKS, AWS API only)** | EKS | Private endpoint or restricted CIDRs; secrets envelope encryption; all control-plane log types on; supported version; access entries instead of `aws-auth`; no cluster-admin access policy on broad principals; IMDS hop limit and current AMIs on node groups; add-on versions | AC-3, AC-6, AU-12, SC-7, SI-2 |
| 6b | **Kubernetes in-cluster** (any conformant cluster, EKS first) | Kubernetes API | CIS Kubernetes and EKS benchmark workload policies: `cluster-admin` bindings; Pod Security Admission labels; privileged, hostPath, hostPID and hostNetwork pods; default service account token automount; NetworkPolicies per namespace; secrets in environment variables; wildcard RBAC verbs | AC-3, AC-6, CM-7, SC-7 |
| 7 | **Data** | S3, RDS/Aurora, DynamoDB, Redshift, OpenSearch, ElastiCache, EFS, FSx, Glue, Kinesis, SQS, SNS, DMS | S3 Block Public Access for account and bucket; TLS-only bucket policies; encryption at rest across all stores; no public RDS, Redshift or DMS; backups, PITR, deletion protection; IAM database auth; S3 versioning, Object Lock and access logging; no public SQS or SNS policies | SC-28, SC-8, AC-3, CP-9 |
| 8 | **Crypto and secrets** | KMS, Secrets Manager, ACM, SSM Parameter Store | KMS rotation; no public key policies; alert on keys pending deletion; Secrets Manager rotation and no unused secrets; ACM certificates expiring and key algorithm; no plaintext secrets in SSM parameters | SC-12, SC-13, IA-5 |
| 9 | **Logging, monitoring, detection** | CloudTrail, CloudWatch, Config, GuardDuty, Security Hub, Inspector, Macie, Detective | Multi-region org trail with log validation, KMS and a non-public bucket; CIS CloudWatch metric filters and alarms; GuardDuty in every region with protection plans (EKS, Runtime, S3, Malware); Inspector for EC2, ECR and Lambda; Macie on sensitive buckets; log retention | AU-2, AU-6, AU-9, AU-11, AU-12, SI-4, RA-5, IR-4 |
| 10 | **Delivery pipeline and IaC** | CodeBuild, CodePipeline, CodeArtifact, CloudFormation, Step Functions, EventBridge | CodeBuild not privileged, no credentials in environment variables or source; stack termination protection and drift detection; no secrets in stack outputs; Step Functions logging | CM-3, CM-5, SA-10, SR-3 |
| 11 | **AI/ML** | Bedrock, SageMaker | Covered by [the AI track](../ai-controls/plan.md). Not duplicated here. | AU-12, SC-7, AC-6 |
| 12 | **Resilience** | AWS Backup, RDS Multi-AZ, ELB cross-zone, DynamoDB global tables | Backup plans cover tagged resources; vault lock; Multi-AZ for production databases | CP-6, CP-9, CP-10 |
| 13 | **Beyond AWS** (D1) | Azure, GCP, M365, GitHub, IaC files | Prowler ingest only, until D1 decides on native support | n/a |

## Phases

Each phase ships one reviewable increment, and each includes:
- crosswalk entries with provenance,
- assessor-role actions (generated, see Architecture 1),
- `docs/aws/permissions.md` and `docs/usage/*` updates,
- fixture inventory for `--demo` and tests,
- a parity-sheet update.

| Phase | Deliverable | Depends on |
|---|---|---|
| 0 | **Recon** (`phase0-recon.md`). Pin a Prowler release. Count checks per provider and service. Extract Prowler's NIST 800-53 r5 compliance mapping. Map overlap with Security Hub's NIST standard controls. Capture a sample of Prowler's OCSF output. Measure binary size per SDK service module. Seed `parity.csv` (Prowler check → disposition) and generate it with a script run against the pinned tag, never at build time. | none |
| 1 | **Prowler ingest.** `report nist --prowler <file.ocsf.json>` (and the TUI equivalent) → `CheckResult` through Prowler's own NIST mapping; `PASS/FAIL/MANUAL/MUTED` mapped to our statuses; dedup layer (D3); demo fixture. Also ingest Security Hub findings whose product is Prowler or Inspector, if D3 accepts it. | Roadmap #6 (JSON schema lock), because ingest is the first source not owned by AWS |
| 2 | **Inventory and checks refactor.** `internal/inventory`, `internal/checks` registry, generated permissions test, per-service limits, `--services/--checks` filters. Includes shared Phase 0b (`Scan` wired into `cmd/fetch.go` with its own budget, `--regions`, `--assume-role-name`). Port nothing yet. Prove it with 2–3 checks and a timed sandbox scan. | AI Phase 2 and IAM Phase 2 should be built on this, not before it (see Coordination) |
| 3 | **Foundations pack:** layers 1, 2, 9 (CIS AWS Foundations scope). Highest-value checks for ATO, and they make cloudcomply useful in orgs *without* Security Hub. | 2 |
| 4 | **Data protection pack:** layers 7 and 8 | 2 |
| 5 | **Network pack:** layer 3 | 2 |
| 6 | **Compute and containers pack:** layers 4 and 5, with Inspector findings ingested for CVEs | 2 |
| 7 | **EKS control-plane pack:** layer 6a, AWS API only, no cluster credentials needed | 2 |
| 8 | **Kubernetes in-cluster.** Layer 6b: minimal K8s API client (D4), `--kubeconfig` or EKS-discovered clusters, `K8S-*` checks, cluster as a new scope (account → region → cluster) | 7, D4 |
| 9 | **Long tail:** layers 10 and 12, plus every remaining parity-sheet row marked `native` | 3–6 |
| 10 | **Beyond AWS** (only if D1 says native) | D1 |

Phases 3–7 are independent once Phase 2 lands and can be done in any order. The order above is
the recommended one.

## Coordination with the main roadmap and other tracks

- **Shared Phase 0b** (wiring `Scan`): do it once, inside Phase 2 here. The AI and IAM collectors
  then fit the inventory model: an IAM snapshot is a natural `inventory.IAM` slice that
  `iampath` already consumes.
- **Roadmap #2, finding detail pane: needed before Phase 3.** A per-control row will soon combine
  dozens of checks and hundreds of resources. Reviewers need to drill into the `CheckResult`s
  behind a row.
- **Roadmap #6, JSON schema lock: needed before Phase 1.** Per-control rows stay unchanged.
  Any per-result output (`--detail`, `source`) is additive and versioned.
- **Roadmap #7, scheduled Lambda:** full-coverage scans may not fit in 15 minutes (D7).
- **Roadmap #8, drift:** no extra work. Native results are ordinary `Finding`s and `CheckResult`s.
- **CLAUDE.md "Data model":** the claim that live data "means replacing `demoFindings()` only" is
  already stale for native checks. Update it when Phase 2 lands.

## Open decisions

| # | Question | Recommendation | Blocks |
|---|---|---|---|
| D1 | Multi-cloud (Azure, GCP, M365, GitHub) in scope? | AWS plus Kubernetes natively. Other clouds only through Prowler ingest, until AWS parity is done. | Phase 10, scope of the parity sheet |
| D2 | Balance between native checks and ingest | Hybrid as above. Native for layers 1–9 where cloudcomply adds IL and evidence value. Ingest for the long tail. | Phase 9 scope |
| D3 | Dedup precedence when sources overlap | Native > Security Hub > Prowler. Match through `References`. On a status conflict, the worse status wins and the conflict goes into `Detail`. | Phase 1 |
| D4 | How cloudcomply reaches the Kubernetes API | A minimal REST client (no `client-go`) authenticated with the STS-presigned EKS token (what `aws eks get-token` does), scoped by an EKS access entry with `AmazonEKSViewPolicy`. Generic kubeconfig for clusters outside EKS. Keeps the binary small. | Phase 8 |
| D5 | Binary size budget | Set it from the Phase 0 measurements. Proposed ceiling: 60 MB uncompressed. | Phase 2 |
| D6 | Frameworks beyond NIST 800-53 and IL | Derive FedRAMP and SRG baselines from 800-53 membership. Keep CIS, FSBP and Prowler IDs as `References` only, not separately scored. | Phase 2 crosswalk change |
| D7 | Runtime for scheduled full scans | Decide after Phase 2's timed scan: one Lambda per account, or Fargate. | Roadmap #7 |
| D8 | Reusing Prowler metadata (Apache-2.0) | Fine with attribution in `NOTICE`. Use it for the parity sheet and the ingest mapping. Native checks' mappings are written with our own provenance and cite Prowler or CIS where taken from them. | Phase 0 |
| D9 | When Security Hub isn't enabled | Native checks become the primary live source, and the TUI says which sources contributed. | Phase 3 |

## Risks

- **Maintenance drift.** Prowler adds checks every release. The parity sheet is regenerated
  against a newly pinned tag each quarter. New rows default to `ingest` until someone triages them.
- **API throttling across large orgs:** handled by the per-service limits in Phase 2.
  Throttling ends in `ERROR`, never in a silent gap.
- **Assessor role growth.** The read-only role gains many `Describe*`, `List*` and `Get*`
  actions. Keep it action-specific rather than `ReadOnlyAccess`, so security teams can review it.
  The generated permissions test keeps it exact.
- **Kubernetes access is a bigger ask than AWS read-only.** It needs a separate opt-in
  (`--k8s`). Results must not change the AWS score unless the user enables it.
