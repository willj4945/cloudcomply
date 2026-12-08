# Full cloud coverage: Phase 0 recon

> Done 2026-12-08 against **Prowler 5.54.0** (PyPI, released 2026-12-04, Apache-2.0, wheel
> SHA-256 `b3c91cf9a9e4364cbfcb2a1ff8acc65d482727ac4061866d16d9317b6b94b1b2`). Back to
> [the plan](plan.md).
>
> Some items are still open (see [Not done](#not-done)). They need a real Prowler run against
> the sandbox org, and don't block the order of work.

## Summary

1. **Prowler is bigger than the plan assumed.** It has 1,690 checks across 20 providers: 687 AWS
   checks on 91 services, and 92 Kubernetes checks. The plan's "about 570" was wrong.
2. **Prowler's own NIST mapping is thin, and Phase 1 can't rely on it.** Only 105 of the 687 AWS
   checks are in Prowler's NIST 800-53 Rev 5 mapping. Adding the Security Hub controls Prowler maps
   its checks to raises precise coverage to **221 checks (32%)**, covering 166 distinct
   controls. Only **77 of the 280 critical or high AWS checks** have a precise mapping. The plan
   said results would be "mapped to controls through Prowler's own NIST 800-53 r5 mapping". That
   needs replacing with a mapping cloudcomply maintains (new decision D10).
3. **Prowler has no NIST mapping for Kubernetes at all,** only CIS Kubernetes (83 of 92 checks)
   and FedRAMP 20x KSIs (73 of 92).
4. **On EKS, Prowler's Kubernetes provider will probably report on only about a third of its
   checks.**
   - 45 checks read control-plane static pods from `kube-system` (API server, etcd, controller
     manager, scheduler). EKS doesn't expose those pods.
   - 16 kubelet checks read kubeadm-style config maps.
   - That leaves about 31 core and RBAC checks. This strengthens the STIG/SRG plan's idea of
     pre-filling the control-plane rules as inherited on EKS. Verify on a sandbox EKS cluster.
5. **Merging Prowler and Security Hub results works as planned.** Prowler maps 204 checks to
   Security Hub control IDs (through its AWS Foundational Security Best Practices mapping). Those
   IDs match Security Hub's `SecurityControlId`, which gives D3 an exact key for de-duplication.
   178 of the 300 controls in Security Hub's NIST standard have a Prowler equivalent.
6. **Binary size is not a concern.** Today's binary is 14.6 MB. With the 18 SDK clients the
   built-in checks need, it is 22.7 MB, and about 25 MB once roughly 80 read operations are
   counted. That is far under the proposed 60 MB ceiling.

## Prowler 5.54.0 inventory

| Provider | Checks |
|---|---|
| aws | 687 (91 services) |
| azure | 210 |
| m365 | 149 |
| gcp | 118 |
| kubernetes | 92 |
| alibabacloud | 65 |
| googleworkspace | 65 |
| oraclecloud | 52 |
| cloudflare | 43 |
| openstack | 34 |
| 10 more providers | 1–29 each (175 in total) |
| **Total** | **1,690** |

- **AWS services with the most checks:**

  | Service | Checks | Service | Checks |
  |---|---|---|---|
  | ec2 | 79 | bedrock | 23 |
  | iam | 52 | s3 | 22 |
  | rds | 35 | sagemaker | 19 |
  | cloudwatch | 24 | cognito | 17 |

- **AI overlap:** Bedrock has 23 checks and SageMaker 19, plus `bedrockagentcore`. The
  [AI plan](../ai-controls/plan.md) should check these before building its own checks. Its
  checks still qualify as built-in (criterion 2), but some of what it plans may already be
  available by reading Prowler's results.
- **Kubernetes services:**

  | Service | Checks |
  |---|---|
  | apiserver | 29 |
  | core | 22 |
  | kubelet | 16 |
  | rbac | 9 |
  | etcd | 7 |
  | controllermanager | 7 |
  | scheduler | 2 |

- **Severity, AWS and Kubernetes together:**

  | Severity | Checks |
  |---|---|
  | critical | 75 |
  | high | 274 |
  | medium | 355 |
  | low | 74 |
  | informational | 1 |

- **Compliance frameworks shipped:** 44 for AWS. These include NIST 800-53 Rev 4 and
  Rev 5, NIST 800-171 Rev 2, FedRAMP Low and Moderate (Rev 4 only), CIS AWS 1.4–7.0, and AWS
  FSBP. Five more apply across providers:
  - CMMC 2.0: 149 requirements (15 at Level 1, 110 at Level 2, 24 at Level 3)
  - FedRAMP 20x KSI 2026: 46 KSIs
  - FedRAMP 20x Class C rules
  - CIS Controls 8.1
  - CSA CCM 4.0

  Prowler ships **no STIG mapping for AWS or Kubernetes**. Its only STIG is Okta IDaaS V1R2.

## How many AWS checks reach NIST 800-53

There are 687 AWS checks.

| Route | Checks | Precise? |
|---|---|---|
| Prowler's NIST 800-53 Rev 5 mapping | 105 | Yes. It maps to requirement sub-parts; the control comes from the section heading. |
| Prowler → AWS FSBP ID → Security Hub control → its Rev 5 "related requirements" (from AWS docs) | 185 | Yes, but broad: Security Hub lists a median of 6 related controls per control (1 to 26; S3.8 lists 14) |
| **Union of the two precise routes** | **221** (`nist_route` = prowler, securityhub or both) | |
| Prowler's NIST 800-171 Rev 2 and CMMC mappings (would need an 800-171 → 800-53 mapping) | 94 and 90. All four frameworks (Rev 5, FSBP, 800-171, CMMC) together list 251 checks | Indirect, and only an 800-53 Rev 4 mapping is official (see the STIG/SRG recon) |
| Only through FedRAMP 20x KSIs | 278 more | No. A KSI lists a median of 10 controls (up to 38), so these are a **list of candidates for a person to review**, not a mapping |
| No route at all | 188 (23 critical, 64 high) | |

- **Families reached by the precise routes:** mostly SC, AC, SI, AU, CM and CP. IA, IR, MA,
  PE, PM and RA barely appear.
- **Services with no precise mapping:** 48 of the 91 AWS services have no check with a precise
  mapping by either route. 65 have none in Prowler's own Rev 5 mapping, including ECR, ECS, EKS,
  Backup, Config, Organizations, Inspector and Macie.

## Prowler's OCSF output (what the Phase 1 parser reads)

These details are from the source (`prowler/lib/outputs/ocsf/ocsf.py`). A real sample is still
needed; see [Not done](#not-done).

- **Format:** an OCSF Detection Finding, one JSON object per finding, in an array.
- **Check ID:** `metadata.event_code`. The Prowler version is in `metadata.product.version`.
- **Outcome:** `status_code` is `PASS`, `FAIL` or `MANUAL`. Muting is separate: `status` is
  `New`, or `Suppressed` for a muted finding. Phase 1 needs mappings for `MANUAL` (→
  `NOT_REVIEWED` if STIG/SRG D3 adds it, otherwise `ERROR`) and for muted findings (keep the
  underlying status and record that it was muted; never count it as a pass).
- **`unmapped.compliance`:** each finding carries its own framework → requirement map. The
  parser could use it instead of shipping Prowler's mapping files, but it only covers what
  Prowler maps, and point 2 above shows how limited that is.
- **AWS findings:**
  - `cloud.account.uid` and `cloud.region`, plus `cloud.org`: organization ID and OU.
  - `resources[0].uid`: the ARN.
- **Kubernetes findings:**
  - There is no `cloud` object.
  - `resources[0].namespace` holds the namespace.
  - `unmapped.provider_uid` holds the cluster (or the kubeconfig context).
- **Sensitive content.** `resources[].data` contains the resource's configuration. The parser
  must never print or keep it, under CLAUDE.md's rule on sensitive output.

## Binary size (D5)

Measured on a copy of `main` at `f067f57` with Go 1.24.7, built as
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -ldflags="-s -w"`.

| Build | Size | gzip -9 |
|---|---|---|
| Today | 14.6 MB | 4.9 MB |
| + 18 service clients, constructors only (ec2, iam, s3, kms, cloudtrail, cloudwatch, cloudwatchlogs, configservice, guardduty, inspector2, accessanalyzer, eks, rds, dynamodb, secretsmanager, acm, efs, backup) | 22.7 MB | n/a |
| + every operation of those 18 clients kept (upper bound, 2,362 operations) | 92.6 MB | 19.8 MB |

- **Cost per operation:** about 28 KB on average.
- **Expected size:** the built-in checks in Phases 3–5 need about 60–80 read operations, which
  puts the binary at roughly **25 MB**.
- **Single clients, constructor only:**

  | Client | Added |
  |---|---|
  | ec2 | 0.15 MB |
  | iam | 0.5 MB |
  | s3 | 0.8 MB |
  | rds | 1.2 MB |

- **Recommendation for D5:** a 40 MB uncompressed budget, enforced by a CI step that fails
  above it.

## What was produced

| File | Contents |
|---|---|
| `tools/fetch_securityhub_nist.py` | Reads the AWS docs and writes `data/securityhub-nist80053r5.json`: 519 Security Hub controls with their Rev 5 related requirements, 300 of them flagged as part of the NIST standard |
| `data/securityhub-nist80053r5.json` | Its output as of 2026-12-08 |
| `tools/gen_parity.py` | Writes `parity.csv` from an unpacked Prowler release plus the file above. Re-running keeps any disposition set by hand. |
| `parity.csv` | 779 rows (687 AWS, 92 Kubernetes). 185 AWS checks are `securityhub`, because a matching Security Hub control is in its NIST standard. The other 594 are `ingest`. Nothing is `native` or `wont` yet. |

To regenerate after re-pinning Prowler, use the Python standard library only, in a scratch
directory:

```bash
curl -sO <wheel URL from https://pypi.org/pypi/prowler/<version>/json>
python3 -I -m zipfile -e prowler-<version>-py3-none-any.whl prowler-src/
python3 -I docs/cloud-coverage/tools/fetch_securityhub_nist.py docs/cloud-coverage/data/securityhub-nist80053r5.json
python3 -I docs/cloud-coverage/tools/gen_parity.py prowler-src docs/cloud-coverage/data/securityhub-nist80053r5.json docs/cloud-coverage/parity.csv
```

The check IDs, service names, severities and compliance mappings in `parity.csv` come from
Prowler (Apache-2.0). Under D8 that needs attribution in `NOTICE`. Add it in Phase 1, when
cloudcomply first ships Prowler data.

## Not done

| Item | Why | When |
|---|---|---|
| A real OCSF sample (AWS and Kubernetes) | Needs credentials and a sandbox org | First task of Phase 1 |
| Confirm what Prowler's Kubernetes provider reports on EKS (point 4) | Needs a sandbox EKS cluster | Before cloud-coverage Phase 5 and STIG/SRG Phase 5 |
| Settle the `MANUAL` and muted status mappings | Depends on STIG/SRG D3 (`NOT_REVIEWED`) | With D3 |
| Triage `parity.csv` dispositions (`native`, `wont`) | Phases 3–5 fill in `native` for each check they build | Each built-in phase |

## Changes to the plan

- **Phase 1 needs a mapping cloudcomply maintains for Prowler checks.**
  - Add the 221 precise mappings to the crosswalk with `Source` = published, citing Prowler or
    AWS Security Hub.
  - Review KSI-only candidates by priority, critical and high first, and record them as
    `cloudcomply-interpretation`.
  - What to do with results that have no mapping is new decision **D10**.
- **"Prowler output is the main source of breadth" holds for coverage, not for scoring.** Until
  the mappings are reviewed, a large share of Prowler results can be displayed but not scored.
- **D3:** confirmed. Match on the Security Hub control ID where Prowler gives one (204 checks),
  and otherwise on `(check, account, region, resource)`.
- **D5:** the measurements are in. The recommendation becomes 40 MB with a CI check.
- **Kubernetes on EKS:** reading Prowler's Kubernetes results adds less than expected (about 31
  checks). Built-in EKS checks (Phase 5) and inherited control-plane rules (STIG/SRG Phase 5)
  matter more. Kubelet and node rules need a node-level source, such as MITRE SAF's Kubernetes
  node STIG profile; see the STIG/SRG recon.
