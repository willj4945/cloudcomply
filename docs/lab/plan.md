# Development lab org: plan

> **Status:** Proposed (2026-12-14). Nothing is built yet. Decisions L1–L3 are recorded below;
> L4–L8 are open. Next step: Stage 1. Internal planning doc, excluded from the docs site.
>
> Work stage by stage. Record decisions and stage completion here as they happen. Facts marked
> *(verify)* come from memory. Check them against the AWS documentation before relying on them.

## Goal

A long-lived AWS Organization that cloudcomply's roadmap is developed and tested against. It
gives every check a known pass case and a known fail case in real accounts.

[`docs/getting-started/prove-it-works.md`](../getting-started/prove-it-works.md) remains the
short-lived demo for evaluators. The lab reuses its steps where they fit, and adds what
development needs:
- the assessor role deployed across accounts,
- Prowler runs,
- an EKS account for short-lived clusters,
- accounts whose expected results are known in advance.

### What the lab must unblock

| Need | Plan and phase |
|---|---|
| Live check of `Scan` connected to `cmd/fetch.go`, across accounts and regions | Shared Phase 0b (inside cloud-coverage Phase 2) |
| Real Security Hub data for the JSON format lock and for the framework views | Roadmap #6, STIG/SRG Phase 1 |
| A real Prowler OCSF sample (AWS) | Cloud-coverage Phase 1 (left open in Phase 0) |
| Prowler's Kubernetes provider and MITRE's Kubernetes STIG profile on real EKS | Cloud-coverage Phase 5, STIG/SRG Phase 5 |
| A pass case and a fail case for every built-in check | Cloud-coverage Phases 3–5, AI and IAM tracks |
| An `aws-us-gov` partition, GovCloud regions and FIPS endpoints | STIG/SRG Phase 6 (Stage 5, later) |

### Non-goals

- **Production use.** The lab holds no real data and no workloads beyond the test resources.
- **Control Tower** (L2). The lab is plain AWS Organizations.
- **Automated runs from GitHub,** for now (L8). The lab is driven by hand from CloudShell.
- **Committing anything from the lab unsanitized.** See [Fixture hygiene](#fixture-hygiene).

## Decisions

- **L1 · Purpose** *(2026-12-14)*: a development lab that stays up, not a short-lived demo
  org.
- **L2 · Plain Organizations** *(2026-12-14)*: no Control Tower. It's cheaper, and nothing is
  enabled that the lab didn't ask for. A later, one-off test against a Control Tower landing zone
  is still worthwhile, because many customer orgs use one.
- **L3 · GovCloud later** *(2026-12-14)*: commercial regions only until STIG/SRG Phase 6.
  Stage 5 covers GovCloud.

## Design

### Accounts and OUs

| OU | Account | Purpose | Always on |
|---|---|---|---|
| (root) | **management** | Billing, Organizations, SCPs, IAM Identity Center. Nothing else runs here. | Yes |
| Security | **security-tooling** | Security Hub delegated admin. Delegated read access to Organizations (the resource policy from the demo guide). cloudcomply and Prowler run here. | Yes |
| Security | **log-archive** | Destination for the organization CloudTrail and for Config delivery. Gives the trail and log-bucket checks a real target. | Yes |
| Workloads | **workload-good** | Configured so every built-in check passes | Yes |
| Workloads | **workload-bad** | One planted failure per built-in check | Yes (L5) |
| Lab | **eks-lab** | Short-lived EKS clusters. Empty when no cluster is up. | Account only |

- **Account emails:** use plus-addressing (`you+lab-security@…`), as in the demo guide.
- **Account churn:** create accounts once and keep them. AWS limits how many member accounts
  can be closed in a period *(verify)*, and a closed account stays suspended for about 90 days.
  Empty an account rather than close it.

### Human access

- **IAM Identity Center:** an organization instance in the management account (L4). Three
  permission sets:
  - `LabAdmin`: administrator.
  - `LabReadOnly`: AWS-managed `ReadOnlyAccess`.
  - `CloudcomplyRunner`: exactly the caller policy in [`deploy/README.md`](../../deploy/README.md).
    It is used for every cloudcomply run, so the documented policy is tested for real and never
    quietly grows.
- **No IAM users and no long-lived access keys anywhere.** This keeps the lab clean when
  cloudcomply's own identity checks run against it. `workload-bad` holds the planted exceptions.
- **Root users:**
  - Management account: MFA.
  - Member accounts: remove root credentials with Organizations' centralized root access
    management *(verify that it's available for the lab's accounts)*. Otherwise set MFA on
    each root user.

### Guardrails (SCPs)

SCPs are attached at the OU level and don't apply to the management account. The policies live in
`deploy/lab/` (see [Infrastructure as code](#infrastructure-as-code)).

| SCP | Attached to | Effect |
|---|---|---|
| `deny-leave-org` | Root | Accounts can't leave the organization |
| `protect-audit` | Root | Deny stopping or deleting CloudTrail and Config, and deleting the log-archive bucket. Exception: the `LabAdmin` role. |
| `region-allowlist` | Root | Allow only `us-east-1` and `us-west-2` (L6), using `NotAction` to exempt global services: IAM, Organizations, STS, CloudFront, Route 53, Support, Budgets and the rest *(verify the current list in AWS's example policy)* |
| `cost-cap` | Workloads, Lab | Deny EC2 instance types above a small size, and deny services the lab never needs (for example, reserved purchases and Marketplace subscriptions) |

**The region allow-list doubles as a test.** Run cloudcomply with region discovery and no
`--regions` flag. Regions that are enabled but denied by the SCP must report `ERROR` results,
never `PASSED`. That's the tool's core rule, checked against real AWS.

### Logging and security services

| Service | Setup | Stage |
|---|---|---|
| CloudTrail | One organization trail from the management account, multi-region, with log file validation and KMS, to a bucket in log-archive. The first copy of management events is free *(verify)*. | 1 |
| Config | Recorder in every account in both regions, recording **only the resource types the current checks need** (as in the demo guide), delivering to log-archive. An aggregator in security-tooling. | 1 |
| Security Hub CSPM | Delegated admin in security-tooling, NIST 800-53 Rev 5 standard enabled organization-wide | 1 |
| GuardDuty, Inspector | **Off** until the foundation checks (cloud-coverage Phase 3) need a pass case. Then on in `workload-good` only, so `workload-bad` stays the fail case. | 3 |
| Access Analyzer | Organization analyzer in security-tooling, when the foundation checks need it | 3 |
| Macie | Not planned. It's expensive and outside the built-in list. Prowler's results cover it. | n/a |

## Infrastructure as code

CloudFormation, matching `deploy/cloudformation/assessor-role.yaml`. No new tools.

```
deploy/lab/
  README.md                  how to stand the lab up and tear it down, step by step
  org.yaml                   management-account stack: OUs and SCPs (AWS::Organizations::OrganizationalUnit / ::Policy)
  scps/*.json                the policy documents org.yaml references
  logging.yaml               org trail, log-archive bucket and KMS key, Config delivery
  baseline-good.yaml         workload-good: compliant resources
  planted-bad.yaml           workload-bad: one planted failure per check, each tagged with its check ID
  eks-lab.yaml               short-lived cluster (Stage 4): smallest node group, tagged lab:ephemeral
  expected.json              check ID → account → expected status (see Expected results)
```

- **Accounts are created with the CLI,** not CloudFormation. Deleting an `AWS::Organizations::Account`
  resource closes the account, which is too easy to do by accident.
- **Planted failures carry their check ID** as a tag (`cloudcomply:expect=FAILED`,
  `cloudcomply:check=AWS-S3-03`). The lab is then self-describing, and `expected.json` can be
  generated from the template.
- **The demo guide's three planted issues** (a public bucket, a bucket without a TLS-only policy,
  SSH open to the world) move into `planted-bad.yaml`. The demo guide can then point to the
  template instead of repeating the commands.

## Expected results

`expected.json` lists, for each built-in check, the status expected in each account. Examples:
`AWS-S3-03` is `PASSED` in `workload-good` and `FAILED` in `workload-bad`. A region the SCP
denies is `ERROR`.

- **Who adds it:** each built-in check's phase adds its pass case, its fail case and its
  `expected.json` entries **in the same change**, the same rule CLAUDE.md applies to
  assessor-role permissions.
- **How it's compared:** by a short script against `report nist` JSON output. It needs
  per-result output, which roadmap #6 defines.
- **How it's run:** by hand, after each phase (L8). It is the live counterpart of the demo
  fixtures and of iampath's golden file.

## Fixture hygiene

Anything saved from the lab is sensitive: account IDs, ARNs, bucket names, OCSF `resources[].data`,
Security Hub exports and checklists. This repository is public, and CLAUDE.md forbids real
account IDs in it.

- **Raw output:** goes to the gitignored `reports/` or `output/` directories only.
- **Before anything becomes a test fixture,** a sanitize step:
  - replaces each real account ID with a fixed fake one (`111111111111`, `222222222222`, …),
    consistently, so relationships between accounts survive;
  - rewrites ARNs and resource names to match;
  - removes `resources[].data` from OCSF;
  - drops tags and account names.
- **The sanitize script is part of Stage 2,** before the first Prowler sample is committed.
- **PR checklist:** its "no real account IDs" box is checked against fixtures with a 12-digit
  search.

## Stages

| Stage | Build | Done when | Unblocks |
|---|---|---|---|
| **1 · Foundation** | The org and its six accounts; Identity Center and the three permission sets; root hardening; budgets (L7); the four SCPs; `logging.yaml`; Security Hub and Config; delegated Organizations read for security-tooling; the assessor-role StackSet ([`deploy/README.md`](../../deploy/README.md)); `planted-bad.yaml` with the demo guide's three issues | `report nist` run as `CloudcomplyRunner` in security-tooling lists all six accounts and shows the three planted failures in `workload-bad` only. The `ERROR` check for the region allow-list passes. | Phase 0b, roadmap #6, STIG/SRG Phase 1 |
| **2 · Prowler** | The sanitize script. Prowler run from CloudShell in security-tooling across the org, assuming a role in each account *(verify Prowler's current multi-account options)*. | A sanitized OCSF sample is committed as a Phase 1 fixture | Cloud-coverage Phase 1 |
| **3 · Pass and fail cases per check** | Grows with each built-in check (cloud-coverage Phases 3–5, AI and IAM tracks). GuardDuty, Inspector and Access Analyzer turned on in `workload-good` when the foundation checks need them. | The `expected.json` comparison passes after each phase | Built-in checks |
| **4 · EKS, short-lived** | `eks-lab.yaml`: cluster up, run Prowler's Kubernetes provider and MITRE's Kubernetes STIG cluster profile, sanitize, **delete the same day** | Recorded which of Prowler's 92 Kubernetes checks report on EKS (Phase 0 predicted about 31), plus sanitized samples | Cloud-coverage Phase 5, STIG/SRG Phase 5 |
| **5 · GovCloud** (L3: later) | GovCloud sign-up linked to the commercial management account; a separate GovCloud organization, with accounts created through Organizations' GovCloud account creation *(verify the current process and US-person requirements)*; the same layout minus eks-lab | cloudcomply runs in the `aws-us-gov` partition. ARN and partition handling in `Scan` (`parseCallerARN`) is verified. | STIG/SRG Phase 6 |

## Cost control

- **Budgets:** one for the org and one per account, alerting on forecast and actual spend
  (L7). Cost Anomaly Detection too, which is free *(verify)*.
- **Biggest steady cost:** probably Config recording, plus Security Hub CSPM after its 30-day
  trial. Keep the recorded resource types to what the current checks need, and review them each
  stage.
- **EKS bills by the hour.** The control plane is charged for as long as the cluster exists.
  Delete the cluster the same day (Stage 4). Every resource from `eks-lab.yaml` is tagged
  `lab:ephemeral`, so leftovers are easy to find.
- **Check current pricing** for Config, Security Hub CSPM, GuardDuty, Inspector and EKS before
  each stage turns something on. This plan deliberately gives no dollar figures.

## Open decisions

| # | Question | Recommendation | Blocks |
|---|---|---|---|
| L4 | Where IAM Identity Center is administered | The management account, for simplicity. Delegating it to a separate account is better practice, but adds an account for no lab benefit. | Stage 1 |
| L5 | Does `workload-bad` stay up permanently? | Yes. Its planted resources are free or nearly free; the cost is the Config recording, which stays small. Turning it off and on would make `expected.json` runs harder. | Stage 1 |
| L6 | Lab regions | `us-east-1` (home) and `us-west-2`. Two regions are the minimum for testing the fan-out. | Stage 1 |
| L7 | Budget amounts | Set by you. Alert at 50% and 100% of the monthly figure, and on forecast. | Stage 1 |
| L8 | Automated runs from GitHub | Not now. If wanted later: GitHub OIDC to a read-only role in security-tooling, trusted for `main` only. The repository is public, so this needs a separate review. | n/a |

## Risks

- **A forgotten EKS cluster or instance.** Mitigated by budget alerts, the `lab:ephemeral` tag,
  and same-day deletion.
- **Real identifiers leaking into the public repository.** Mitigated by the sanitize step, the
  PR checklist and the 12-digit search.
- **Lab drift.** Manual changes make expected results wrong. Change the lab only through
  `deploy/lab/` templates. If an `expected.json` run fails, check for drift before suspecting the
  code.
- **The lab doesn't look like customer orgs.** Plain Organizations, two regions, a handful of
  accounts. Plan a one-off run against a Control Tower landing zone, and test larger account
  counts with the `Scan` fakes rather than real accounts.
