# Prowler comparison — AI workload controls

Comparison of this plan's AI checks against open-source Prowler, done to decide where cloudcomply
should build native checks and where it should consume Prowler's results instead (decision
[D7](plan.md#open-decisions)).

**Source:** `prowler-cloud/prowler` `master` at commit `1804d3d` (2026-11-30), read from the repo.
Prowler's "AI Security" launch announcement also lists NIST AI RMF, OWASP LLM / MCP / Agentic Top
10, ISO 42001, EU AI Act, and OpenAI/Anthropic workspace controls. **None of those frameworks or
providers are in the open-source repo at that commit**, so they are presumably part of Prowler's
commercial product or not yet released. This comparison covers only what's in the open-source
repo.

## Summary

- **Detection is mostly a solved problem.** Prowler fully or partly covers 13 of this plan's 15
  check rows (AI-AC-6-01 is a collection step, not a check). It also has ~45 Bedrock, AgentCore and
  SageMaker checks, roughly 3× this plan's count, with depth we don't plan to build: individual
  guardrail filter checks, CMK checks on custom models, knowledge bases and prompts, AgentCore
  runtime and identity, Bedrock API keys, training-job isolation, and secrets in notebooks.
- **Prowler doesn't map AI findings to NIST 800-53.** Only 2 of Prowler's AI checks
  (`sagemaker_notebook_instance_encryption_enabled`, `..._without_direct_internet_access_configured`)
  appear in its `nist_800_53_revision_5_aws.json`. None of the Bedrock or AgentCore checks do.
  Its AI mapping is to its own `AWS-AI-Security-Framework` (70 requirements, 22 of them with no
  automated check).
- **Prowler has no DoD Cloud Computing SRG and no Impact Level concept.** Its pass criteria are
  fixed, not IL-dependent.
- **Takeaway:** cloudcomply's value is the layer *above* detection: the 800-53 + SRG IL + RMF
  crosswalk, IL-dependent evaluation, and ATO-grade output. That holds whether the findings come
  from cloudcomply's own checks, Security Hub, or Prowler.

## Check-by-check

Coverage: **Full** = same pass criteria. **Partial** = related check with a different scope or a
weaker criterion. **None** = no equivalent found.

| Plan check | Prowler equivalent | Coverage | Difference that matters |
|---|---|---|---|
| AI-AU-12-01 Invocation logging enabled | `bedrock_model_invocation_logging_enabled` | Full | — |
| AI-AU-12-02 Text data delivery | `bedrock_model_invocation_logging_text_data_enabled` | Full | — |
| AI-AU-12-03 Log destination encrypted (CMK for IL4+) | `bedrock_model_invocation_logs_encryption_enabled` | Partial | For S3 destinations, Prowler passes any bucket encryption. Since every bucket gets SSE-S3 by default (since 2023), the S3 half effectively always passes. Our IL4+ CMK requirement is stricter. **Keep native.** |
| AI-AU-12-04 Retention meets IL baseline | `cloudwatch_log_group_retention_policy_specific_days_enabled` | Partial | Prowler's check is generic across all log groups with a single configurable day count. It isn't tied to the Bedrock log destination, has no S3 lifecycle check, and no IL baseline. **Keep native** (still blocked on D5). |
| AI-SC-7-01 SageMaker endpoints in VPC | `sagemaker_models_vpc_settings_configured` | Full | Prowler checks every model, not just models behind endpoints, so it's a superset. |
| AI-SC-7-02 Endpoint network isolation | `sagemaker_models_network_isolation_enabled` | Full | Same superset caveat. |
| AI-SC-7-03 Bedrock VPC endpoint | `bedrock_vpc_endpoints_configured` | Full | Prowler is broader: it checks every Bedrock API endpoint, not only `bedrock-runtime`. |
| AI-SC-7-04 Endpoint policy restricts principals | `vpc_endpoint_connections_trust_boundaries` | Partial | Prowler's check is generic across all endpoints and checks principals against a trusted-account list. It doesn't flag `Principal: *` with unrestricted actions on the Bedrock endpoint specifically. |
| AI-SC-7-05 Notebooks not internet-facing | `sagemaker_notebook_instance_without_direct_internet_access_configured` | Full | — |
| AI-SC-7-06 Guardrails configured | `bedrock_guardrails_configured` (+6 filter-level checks) | Full+ | Prowler goes much deeper: prompt attack, PII, contextual grounding, IAM condition enforcement. |
| AI-AC-6-01 Enumerate AI execution roles | (built into the checks below) | n/a | Collection step. |
| AI-AC-6-02 No managed full-access policies | `sagemaker_full_access_policy_attached`, `bedrock_full_access_policy_attached`, `bedrockagentcore_full_access_policy_attached`, `bedrock_agent_role_least_privilege` | Full+ | Prowler also covers Bedrock agents and AgentCore. |
| AI-AC-6-03 No wildcard actions inline | `iam_inline_policy_no_administrative_privileges`, `iam_inline_policy_allows_privilege_escalation` | Partial | Prowler catches `*:*` and privilege escalation paths. From the check names, I didn't find an equivalent of our `<service>:*` on sensitive services scoped to AI roles. |
| AI-AC-6-04 No `Resource: *` on `s3:GetObject` | — | **None** | Gap. **Keep native.** |
| AI-AC-6-05 Trust policy scoped | `iam_role_cross_service_confused_deputy_prevention`, `iam_role_service_trust_restricts_source_to_account` | Partial | Prowler checks account-wide service roles rather than AI roles specifically. The criteria are close. |
| AI-AC-6-06 Unused permissions (90 days) | — | **None** | Prowler's "unused" checks cover IAM user keys and console passwords, not role service-last-accessed. Gap. **Keep native.** It also leads into the AC-6 identity-graph idea. |

## Integration path: findings from Prowler into cloudcomply

### Through Security Hub (Prowler's `-S` / ASFF output): won't work as-is

cloudcomply's live path (`internal/awsclient/findings.go`) would drop every Prowler finding, for
three reasons:

1. **Standard filter.** We query `ComplianceAssociatedStandardsId = standards/nist-800-53/v/5.0.0`.
   Prowler sets `AssociatedStandards` to its own framework keys (e.g. `NIST-800-53-Revision-5`),
   so its findings never match the filter.
2. **Control ID format.** We parse `RelatedRequirements` entries with the prefix
   `"NIST.800-53.r5 "` and IDs like `AC-4`. Prowler writes one entry per framework, in the form
   `"NIST-800-53-Revision-5 ac_3 ac_17_1 ac_17_10 ..."`: lowercase, with underscore IDs, all of
   a framework's controls space-joined into one string.
3. **Truncation.** Prowler cuts each entry to 63 characters, so controls are lost in ASFF.

Even with the parser fixed, most AI findings carry no 800-53 mapping at all (see Summary).

### Through Prowler's native output files: recommended

Prowler's OCSF JSON output (`-M json-ocsf`) carries the full compliance dict untruncated
(`unmapped.compliance`), plus the check ID, account, region and resource. A
`cloudcomply import prowler <file>` path would:

1. Parse Prowler's OCSF findings into `nist.CheckResult`s.
2. Map controls using a **crosswalk keyed on Prowler check ID**, in the same
   `internal/crosswalk` package that maps our native checks today, so Prowler's own 800-53
   mapping is used where it exists and ours fills in where it doesn't. The crosswalk is also
   where SRG IL and RMF step get attached.
3. Feed the existing `nist.RollUp`, so the TUI, `report nist`, scoring and (later) drift
   detection work unchanged.

Advantages over the Security Hub route: no Security Hub dependency, no 63-character
truncation, and it works on output from a Prowler run anywhere (a CI job, Prowler's app export,
another team's scan). It also keeps the "no persistent install" constraint: Prowler runs
wherever the user already runs it, and cloudcomply only reads its output file.

**Constraint to keep:** the import path must not need Python or Prowler installed alongside
cloudcomply. It reads a file. Nothing else.

## Recommendation for D7

**(c) Hybrid.**

- **Don't build** plan checks that Prowler fully covers (AU-12-01/02, SC-7-01/02/03/05/06,
  AC-6-02) unless a user can't run Prowler. Map those Prowler check IDs in the crosswalk instead.
- **Build native** where cloudcomply is stricter or Prowler has a gap: AU-12-03 (IL4+ CMK),
  AU-12-04 (IL retention), AC-6-04, AC-6-06, and probably SC-7-04.
- **Add `import prowler`** (OCSF) as a findings source alongside Security Hub and native checks.

Questions to settle before committing to (c):

- **Standalone mode.** Does a GovCloud user who can't install Prowler still need the "full"
  checks natively? If yes, the native versions are cheap, since the collection code for most of
  them already exists in Phase 1b. Option (c) then becomes "build them, but don't consider them
  the differentiator".
- **Crosswalk upkeep.** Prowler adds and renames checks often. The crosswalk keyed on Prowler
  check ID needs an `unknown check → NOT_APPLICABLE + warning` rule, and a note recording which
  Prowler version it was written against.
