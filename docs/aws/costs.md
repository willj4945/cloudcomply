# AWS costs

cloudcomply itself adds almost nothing to your AWS bill. The services it reads from are a different
matter: most of the cost of a live assessment comes from having those services enabled, and you
pay for them whether or not cloudcomply ever runs.

This page lists each one, what drives its cost and how to estimate it. It deliberately doesn't
quote prices. AWS changes them, and they vary by region and partition (GovCloud prices differ from
commercial). Use the linked pricing pages and the [AWS Pricing Calculator](https://calculator.aws/)
for current figures.

## What cloudcomply calls

Every call cloudcomply makes is a read-only control-plane call, and AWS doesn't charge for these per
request:

| Call | Charged per request? |
|---|---|
| `securityhub:GetFindings` | No |
| `organizations:DescribeOrganization`, `ListAccounts` | No |
| `sts:GetCallerIdentity`, `sts:AssumeRole` | No |
| `account:ListRegions` | No |

Running from **AWS CloudShell** is free. cloudcomply creates no resources, so it leaves nothing
behind to bill you after a run.

[Demo mode](../usage/cli.md) (`--demo`) makes no AWS calls at all.

## Services a live assessment depends on

These are the services the [prerequisites](prerequisites.md) ask you to enable. They're the real
cost of a live assessment.

| Service | Needed for | What you're billed for | Pricing |
|---|---|---|---|
| **AWS Security Hub CSPM** | The NIST SP 800-53 Rev. 5 standard and its findings | Security checks run, per account and region, and finding ingestion events beyond the free tier | [Security Hub pricing](https://aws.amazon.com/security-hub/pricing/) |
| **AWS Config** | Security Hub CSPM runs most of its controls as AWS Config rules over a configuration recorder ([AWS docs](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-prereq-config.html)) | Configuration items recorded, and rule evaluations | [Config pricing](https://aws.amazon.com/config/pricing/) |
| **AWS Organizations** | Org ID and account list | Free | — |
| **Cross-region aggregation** | Seeing every region from one home region | Checks and findings are billed in the region that produced them; confirm on the pricing page whether aggregation adds ingestion events in your setup | [Security Hub pricing](https://aws.amazon.com/security-hub/pricing/) |

### What drives the bill

Usually AWS Config costs more than Security Hub itself. Both grow with:

- **Accounts × regions where they're enabled.** Every enabled region in every account is billed separately.
  Turning Security Hub CSPM and Config off in regions you don't use, or blocking those regions with
  an SCP, is the biggest cost lever.
- **How many controls are enabled.** The NIST 800-53 standard enables a large set of controls.
  If you also enable other standards (AWS Foundational Security Best Practices, CIS, PCI DSS),
  with consolidated control findings a control shared between standards runs once, but each extra standard can still add controls of its own.
- **Resource churn, for AWS Config.** Continuous recording bills a configuration item for every change. Accounts
  that create and delete resources all day, like autoscaling, ephemeral containers or CI
  sandboxes, record far more items than stable ones. Daily recording frequency costs less but
  findings lag behind.

!!! warning "A service-linked recorder can override daily recording"
    If a customer-managed recorder set to **daily** and a paid service-linked recorder that records
    **continuously** both cover the same resource types, AWS records those types continuously and
    bills you for that, even though your own recorder still shows "Daily". See
    [AWS Config recording frequency](https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html).

### Estimating before you enable

1. Count the accounts and regions you'll enable, after removing regions you'll block.
2. Enter them in the [AWS Pricing Calculator](https://calculator.aws/) under Security Hub and Config.
3. For AWS Config, estimate configuration items per month from how often resources change. If Config is
   already on anywhere, use its real numbers from **Cost Explorer**, filtered by service.
4. After enabling, check the **Usage** page in the Security Hub console and Cost Explorer daily
   for the first week. Then add an [AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html)
   alert on both services.

If Security Hub CSPM and Config are already running for another reason, such as an existing
compliance program or Control Tower, cloudcomply costs you nothing extra.

## Indirect costs of running cloudcomply

These are small, but in large organizations they're not zero:

- **CloudTrail.** Each cloudcomply call is logged as a management event. The first copy of
  management events in every account is free. You pay extra only if the organization runs
  **additional trails** that log management events, uses **CloudTrail Lake**, or forwards events
  to a **SIEM billed by volume**. The cross-account scan used by native checks makes about one
  `AssumeRole` per account plus a handful of reads per enabled region, so a run in a 200-account
  organization produces thousands of events, not millions.
- **Throttling, not cost, is the practical limit.** In big organizations `GetFindings` and
  Organizations calls are rate-limited long before they cost anything. cloudcomply uses the
  AWS SDK's built-in retry with backoff.

## Planned features that will add cost

These aren't released yet. Each will be documented here, with its cost drivers, before it ships.

| Feature | Services | Expected scale |
|---|---|---|
| Scheduled execution | Lambda, EventBridge Scheduler, CloudWatch Logs | Small at a daily or weekly cadence; grows with run duration in large organizations |
| S3 result storage and drift detection | S3 storage and requests; KMS requests if the bucket uses SSE-KMS | Small; one JSON object per run. Use a lifecycle rule to expire or archive old runs |
| Continuous monitoring dashboard | Undecided. QuickSight is billed per user, Athena per data scanned | Potentially the largest. Will be costed before a direction is chosen |

## cloudcomply's cost commitments

- **cloudcomply never enables a service, creates a resource or turns on recording.** It only reads.
  Anything that costs money is something you enabled.
- **Built-in checks only call free read APIs.** A check that would need a per-request paid API
  (for example IAM Access Analyzer's custom policy checks, or the Cost Explorer API) is either
  left out, or shipped off by default behind an explicit flag documented on this page.
- **Optional deployments are opt-in.** The scheduled Lambda and S3 storage are separate deployable pieces,
  not part of the binary's default path.
