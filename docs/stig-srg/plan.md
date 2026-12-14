# STIGs, SRGs and DoW frameworks: plan

> **Status:** Proposed (2026-12-07). Nothing is built yet. D1 (order) is decided, see
> [Decisions](#decisions); D2–D10 are open. Phase 0 recon done (2026-12-08, see
> [phase0-recon.md](phase0-recon.md)) except for the DISA and NIST downloads this session
> couldn't reach, which are listed there. Next: roadmap #6, then Phase 1. Internal planning doc,
> excluded from the docs site.
>
> Work phase by phase. Record decisions and phase completion here as they happen. Facts marked
> *(verify)* come from memory or from search snippets. Phase 0 confirms them before anything
> depends on them.

## Goal

The same cloudcomply results should answer the questions three audiences ask.

| Audience | Question | What they need from cloudcomply |
|---|---|---|
| **DoW Mission Owner** on AWS | Is my environment configured to the SRG and STIGs for my impact level? | Results scoped to the impact level, STIG checklists for eMASS, a draft POA&M |
| **SaaS company seeking a DISA Provisional Authorization (PA)** | Am I ready for FedRAMP plus the SRG's extra controls at IL4 or IL5? | A FedRAMP baseline view, plus the SRG's FedRAMP+ additions, plus which controls are inherited from AWS. These companies are a cloud provider to DoW and an AWS Mission Owner at the same time. |
| **Defense contractor (DIB) or startup preparing for CMMC Level 2** | How do I score against NIST SP 800-171 Rev 2, and what's still open? | A CMMC Level 2 view, an SPRS score, attestations for procedural requirements, a draft POA&M |

This plan adds no new check engine. It adds:
- **framework lenses** over the results cloudcomply already produces,
- **STIG rule-level** results and checklist export,
- **attestations and inheritance**, for the large part of every framework that isn't
  configuration.

### The bridge: CCIs

Every STIG and SRG rule lists one or more Control Correlation Identifiers (CCIs). DISA's CCI list
maps each CCI to NIST 800-53 controls. Phase 0 confirmed that Rev 5 references exist; the list
includes the Rev 5-only SR and PT families.

The other frameworks reach 800-53 too:
- NIST SP 800-171 Rev 2 maps to 800-53 through Appendix D of the Rev 2 publication. That
  mapping is to 800-53 **Rev 4**, so it needs converting to Rev 5 (D10).
- FedRAMP baselines are lists of 800-53 controls, published in OSCAL by GSA. NIST's own Rev 5
  Low, Moderate and High baselines are published in OSCAL too.
- The Cloud Computing SRG's FedRAMP+ additions (the C and CE controls) are also lists of 800-53
  controls.

Everything cloudcomply produces already rolls up to 800-53, so each framework becomes data in the
crosswalk rather than new logic.

### Non-goals

- **Granting or predicting an authorization.** cloudcomply gathers and organises evidence. A 3PAO,
  a C3PAO or the authorizing official decides.
- **Writing our own operating-system STIG scanner.** OS STIG results come from SCAP tools (SCC,
  OpenSCAP) or Evaluate-STIG, and cloudcomply reads them in (Phase 7).
- **Scoring automatically produced text as compliance.** Draft SSP statements and attestations
  never turn a control into a pass by themselves.
- **Replacing eMASS or STIG Manager.** cloudcomply exports to them.

## What exists and what's missing

- **Results:** `CheckResult` → `RollUp` → one `Finding` per 800-53 control. The `MinImpactLevel`
  field and the IL filter tabs already cover part of the SRG's scoping.
- **Crosswalk:** has no entries yet. The cloud-coverage plan adds `References`, keyed by framework
  name (for example `prowler`, `securityhub`), which never affect scoring.
- **Missing:**
  - a way to score the same results against a different framework,
  - results at the level of an individual STIG rule,
  - a status for "not reviewed yet",
  - attestations,
  - control inheritance,
  - exports other than table and JSON.

## Concepts

### Lens

A lens is a named set of 800-53 controls (or STIG rules), plus a scoring rule.

- **Examples:** `nist-800-53` (today's default), `fedramp-moderate`, `fedramp-high`,
  `srg-il4`, `srg-il5`, `cmmc-l2`.
- **Scoring:** a lens filters the same `Finding`s and scores only the controls it contains.
  `cmmc-l2` also reports the SPRS score (Phase 3).
- **Packages:** lens data lives in a new pure package `internal/frameworks`, with no AWS SDK
  dependency. Its loaders read the published source files, and tests check every entry.

### Rule-level view

A STIG checklist has one row per STIG rule, not per control. It is a new view (TUI) and a new
export. `Finding` stays unchanged. Each rule's status is derived from the `CheckResult`s mapped to
it:

| cloudcomply | Checklist status |
|---|---|
| `FAILED` | Open |
| `PASSED` | Not a Finding |
| `NOT_APPLICABLE`, or inherited with a justification | Not Applicable |
| `ERROR`, nothing mapped, or attestation missing | Not Reviewed |

An `ERROR` result is never shown as Not a Finding. This is the same rule as today: if cloudcomply
couldn't see something, it never reports it as compliant.

### Attestation

An attestation is a person's signed-off statement about a procedural requirement, for example
"the incident response plan was tested on 2026-10-01". It records:
- who made it,
- when,
- when it expires,
- a pointer to the evidence (a path or URL; the evidence itself isn't stored),
- the controls, rules or 800-171 requirements it covers.

Attestations are stored in a local file the user owns (D4). Without one, a procedural requirement
is `NOT_REVIEWED`, which is a new status (D3), and is never a pass.

### Inheritance

Inheritance records which part of each control is the cloud provider's responsibility, which is
shared and which is the customer's.

- **Source:** the user imports AWS's customer responsibility matrix, downloaded from AWS Artifact.
  It isn't redistributable, so cloudcomply never ships it.
- **Effect:** inherited controls are marked as such, with the source cited, in lenses and
  checklists.
- **EKS:** STIG rules that only AWS can check on a managed control plane (API server, etcd) are
  pre-filled as inherited, with a written justification.

## What can be automated

| Content | Automated (cloudcomply) | Automated (read in) | Documentation or attestation |
|---|---|---|---|
| **Cloud Computing SRG, Mission Owner side** (split since June 2024 into a CSP SRG and an MO SRG; Mission Owner OS and network SRGs are published as XCCDF; current release unverified) | Checks that depend on impact level: data only in US or GovCloud regions at IL4 and above, FIPS endpoints, encryption at rest and in transit, logging, internet exposure in IL5-tagged VPCs (a partial check for the Cloud Access Point requirement) | Prowler and Security Hub results, through the 800-53 mapping | Connection through the Cloud Access Point, incident reporting to DoW, personnel |
| **SRG FedRAMP+ additions (C and CE)** | Whatever existing results cover them | The same | The rest, through attestations |
| **Kubernetes STIG** (V2R6, 92 rules, April 2026) | On EKS: rules about the managed control plane are pre-filled as inherited. Workload, RBAC and pod-security rules come from built-in EKS checks where they exist. | Prowler's Kubernetes results, mapped to STIG rules; kubelet and node rules from node scans | Process rules |
| **Container Platform SRG** | Overlaps with the EKS and ECS checks | Prowler container results | Process rules |
| **Operating-system STIGs on EC2** (RHEL, Ubuntu, Windows; Amazon Linux 2023 has one, V1R4 newest found) | None | SCAP results files from SCC or OpenSCAP, or checklists from Evaluate-STIG (Phase 7) | n/a |
| **Database STIGs** (for example PostgreSQL on RDS) | Settings AWS exposes: parameter groups, TLS, audit logging | n/a | The parts AWS is responsible for are inherited, the rest attested |
| **Application Security & Development STIG** (SaaS) | A few: TLS, session handling, logging | n/a | Most of it |
| **NIST SP 800-171 Rev 2 (CMMC Level 2)** | Every requirement that maps to an automated 800-53 result | The same, including M365 results from Prowler (D9) | The many policy requirements, through attestations |

## Outputs

| Output | Format | Audience |
|---|---|---|
| Lens score and table | TUI tab, `report <lens> --format table\|json` (shape decided in D2) | Everyone |
| STIG checklist | `.cklb` (STIG Viewer 3 JSON) and `.ckl` (legacy XML; STIG Manager documents eMASS import through `.ckl`, see D6) | Mission Owners, assessors |
| Draft POA&M | CSV with eMASS's POA&M columns *(verify the current template)* | Mission Owners, CMMC |
| SPRS score | Number plus the deductions for each requirement, in the `cmmc-l2` lens output | Defense contractors |
| Draft SSP statements | Markdown, clearly labelled as drafts (D7) | All, as a starting point |

All of these are sensitive. They default to the gitignored `reports/` and `output/` directories.
In non-interactive mode, nothing sensitive is written to stdout unless the user asks for it.

## Phases

| Phase | Deliverable | Depends on |
|---|---|---|
| **0 · Recon** ✅ done 2026-12-08, downloads pending | [`phase0-recon.md`](phase0-recon.md). Settle every *(verify)* fact in this plan. See [Phase 0 checklist](#phase-0-checklist). | None |
| **1 · Framework lenses** | `internal/frameworks`: CCI list loader, 800-171 Rev 2 → 800-53 mapping, FedRAMP Rev 5 baselines (from GSA's OSCAL files), SRG impact-level and FedRAMP+ sets. Lens filter and score; TUI lens tab; `report` lens output; docs. Additive JSON only. | Roadmap #6 (JSON format lock) |
| **2 · Attestations and inheritance** | `NOT_REVIEWED` status (D3); attestation file and loader (D4), with expiry; customer responsibility matrix import; inherited and attested controls shown in lenses, never counted as an automated pass | 1 |
| **3 · CMMC Level 2** | `cmmc-l2` lens with assessment objectives (800-171A); SPRS score and deductions (DoD Assessment Methodology v1.2.1); draft POA&M including the rules on which requirements may be on a POA&M, encoded from 32 CFR 170. Framed around **self-assessment and SPRS**: Phase 2 of CMMC (C3PAO assessments) has been suspended since 2026-07-13, and self-assessments, SPRS scores and affirmations still apply. | 1, 2, D10 |
| **4 · STIG engine and checklist export** | `internal/stig`: XCCDF benchmark parser, checklist model, `.ckl` and `.cklb` writers. Rule-mapping data: which built-in, Security Hub or Prowler check answers which STIG rule. Rule-level TUI view. Goes with roadmap #5 (report export). | 1, 2; roadmap #2 (detail pane) for the TUI view |
| **5 · Kubernetes STIG on EKS** | Pre-filled inherited rules with justifications; Prowler Kubernetes results and built-in EKS checks mapped to STIG rules | 4; cloud-coverage Phases 1 and 5 |
| **6 · Cloud Computing SRG checks** | Built-in checks that depend on impact level (regions, FIPS endpoints, exposure). Must meet criterion 1 or 3 of the cloud-coverage plan's [criteria for built-in checks](../cloud-coverage/plan.md#criteria-for-built-in-checks). | Cloud-coverage Phase 2 |
| **7 · Reading in OS STIG results** | XCCDF results files and `.ckl`/`.cklb` from SCC, OpenSCAP or Evaluate-STIG → rule-level results, attributed to the EC2 instance | 4 |
| **8 · Draft SSP statements** (only if D7 says yes) | Markdown implementation statements built from evidence and attestations | 2, 4 |

## Phase 0 checklist

- **DISA library.**
  - Current Cloud Computing SRG release, and whether its Mission Owner and cloud-provider parts
    are published as XCCDF.
  - Container Platform SRG version.
  - Kubernetes STIG version (V2R6 at the time of writing).
  - Database STIGs that apply to RDS.
  - Whether an Amazon Linux 2023 STIG exists.
  - Each document's distribution statement, which D5 needs.
- **CCI list.** Current version, Rev 5 mapping coverage, file format.
- **Mappings.**
  - NIST's 800-171 Rev 2 → 800-53 mapping: source and format.
  - GSA's FedRAMP Rev 5 OSCAL baselines: repository and licence.
  - The SRG's FedRAMP+ C and CE list for each impact level: source.
- **CMMC.**
  - Current status of Phase 2. It was scheduled for 2026-11-10, and the rollout was reported
    paused on 2026-07-13.
  - Current SPRS method version and point values.
  - Conditional-status threshold, and which requirements may be on a POA&M.
- **Formats.**
  - A sample `.cklb` from STIG Viewer 3 and its schema.
  - Whether eMASS accepts `.cklb`, or only `.ckl`.
  - The eMASS POA&M template columns.
- **Customer responsibility matrix.** The format AWS ships in Artifact for GovCloud and commercial
  regions, and whether it can be parsed reliably.

## Coordination

- **Cloud-coverage plan.** This plan uses its sources and its built-in checks. Per D1, this
  plan's Phases 1–2 come before the Prowler import there.
- **Roadmap #6.** It must land before Phase 1: lenses add JSON fields and a new status value. The
  JSON schema already says status values may grow.
- **Roadmap #2.** The rule-level view and inheritance details need the finding detail pane.
- **Roadmap #5.** Checklist, POA&M and SSP exports are part of the report export item, not a
  separate one.
- **Roadmap #8 (drift).** Drift should also cover expiring attestations, as events in their own
  right.
- **AI track.** AI RMF and OWASP LLM become lenses too, using the same mechanism, once their
  checks exist.

## Decisions

- **D1 · Order compared with the cloud-coverage plan** *(2026-12-07)*: after roadmap #6 (JSON
  format lock), Phases 1–2 here (lenses, then attestations and inheritance) come before the
  cloud-coverage plan's Phase 1 (Prowler import). They are what sets cloudcomply apart, and the
  Prowler import adds breadth. Combined order:
  1. Phase 0 recon of both plans (documents only, can run in parallel)
  2. Roadmap #6, lock the JSON format
  3. STIG/SRG Phase 1, framework lenses
  4. STIG/SRG Phase 2, attestations and inheritance
  5. Cloud-coverage Phase 1, Prowler import
  6. Roadmap #2, finding detail pane
  7. Cloud-coverage Phase 2, data/checks split (absorbs the shared Phase 0b)
  8. Then STIG/SRG Phases 3–4 (CMMC, STIG checklists with roadmap #5) and cloud-coverage Phases
     3–5, in an order to be agreed when Phase 2 lands. The AI and IAM tracks resume on top of
     Phase 2.

## Open decisions

| # | Question | Recommendation | Blocks |
|---|---|---|---|
| D2 | Command-line shape for lenses | `--framework <lens>` on `report` and in the TUI, rather than a new subcommand per framework. Separate `report stig` and `report poam` commands for the file exports. | Phase 1 |
| D3 | Status for "not reviewed yet" | A new `NOT_REVIEWED` value. It is excluded from the score's numerator but counted in the denominator, so missing work shows as a gap. Prowler's `MANUAL` results need it too (cloud-coverage recon), so decide it once for both plans. | Phase 2 |
| D4 | Attestation file: format and location | JSON (no new dependencies), path chosen by the user, never in the repo. Each entry has an expiry, with a default of 365 days. | Phase 2 |
| D5 | Ship DISA content in the binary, or have users download it | Ship the CCI list and the framework mappings that are cleared for public release, with versions recorded. STIG XCCDF files are supplied by the user (`--benchmark <file>`), so new STIG releases don't need a new cloudcomply release. | Phases 1, 4 |
| D6 | Checklist formats | Export both `.cklb` and `.ckl`. Read both in Phase 7. | Phase 4 |
| D7 | Draft SSP statements | Yes, but only as Markdown drafts with an explicit "draft, generated from evidence" header, and after Phase 4 | Phase 8 |
| D8 | Where the CMMC rules come from | 32 CFR 170 and the DoD Assessment Methodology v1.2.1 (Phase 0 found that secondary sources conflict). Store each rule with its source and version, as the crosswalk already does for mappings. | Phase 3 |
| D9 | CMMC coverage outside AWS | M365 GCC High results through the Prowler import only, clearly marked as read in. No built-in M365 checks. | Phase 3 |
| D10 | How 800-171 Rev 2 maps to 800-53 Rev 5 (the only official mapping, Appendix D, is to Rev 4) | Convert Appendix D's Rev 4 mappings to Rev 5 using NIST's Rev 4 → Rev 5 comparison, and flag every row where a Rev 4 control was withdrawn or merged | Phase 3 |

## Risks

- **Overclaiming.** A score that looks like compliance but leaves out procedural requirements
  misleads people. Lens scores always show how much was automated, attested, inherited or left
  not reviewed.
- **Content churn.** DISA releases updates several times a year, and the CCI list and CMMC rules
  change too. Every dataset records its version, and the output names the versions used.
- **Rev 4 versus Rev 5.** Older CCI mappings and some STIGs still reference 800-53 Rev 4.
  cloudcomply works in Rev 5. Phase 0 decides how Rev 4-only references are converted or flagged.
- **CMMC policy is still moving.** Keep the CMMC rules as versioned data, not code, so a policy
  change means updating data.
- **Sensitive output.** Checklists and POA&Ms name accounts, resources and weaknesses. They go to
  the gitignored output directories only, and nothing is written to stdout in non-interactive mode.
