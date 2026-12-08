# STIGs, SRGs and DoW frameworks: Phase 0 recon

> Done 2026-12-08. Back to [the plan](plan.md).
>
> This session couldn't reach `dl.dod.cyber.mil`, `public.cyber.mil` or `csrc.nist.gov`; the
> network proxy refused them. Facts about DISA and NIST content therefore come from web search
> results, third-party mirrors and NIST's OSCAL repository on GitHub, and some are marked
> **unverified**. Downloading the official files (see [Not done](#not-done)) settles those.

## Summary

1. **The Cloud Computing SRG has been split.** Since June 2024, DISA has published separate
   **Cloud Service Provider (CSP) SRG** and **Mission Owner (MO) SRG** documents.
   - A copy of the CSP SRG V1R2, dated 30 January 2025, exists.
   - One source cites a V1R6 from December 2025. That is unverified.
   - Mission Owner OS and network SRGs are published as XCCDF; for example, the "Cloud Computing
     Mission Owner Operating System SRG" is on STIG Viewer mirrors.

   The plan's audiences line up with the split: SaaS companies seeking a PA use the CSP SRG,
   Mission Owners use the MO SRG.
2. **NIST 800-171 Rev 2 maps officially only to 800-53 Rev 4.** The mapping is the Appendix D
   tables in the Rev 2 PDF. NIST publishes no machine-readable Rev 2 → Rev 5 crosswalk. NIST's
   OSCAL catalog for 800-171 Rev 3 has **no links** to 800-53 either. CMMC still uses Rev 2, so
   the CMMC lens needs a Rev 4 → Rev 5 step or an independently maintained mapping (new decision
   D10).
3. **CMMC Phase 2 is suspended, but self-assessment still applies.**
   - DoD suspended Phase 2 (C3PAO assessments as a condition of award) on 2026-07-13.
   - Class deviation 2026-O0025 Rev 3 (2026-09-03) removes third-party assessment requirements
     from new and active solicitations.
   - As of early December 2026 no restart date has been announced.
   - Still in force: Level 1 and Level 2 **self-assessments, SPRS scores, annual affirmations
     and DFARS 252.204-7012**.

   So the CMMC lens's value is now **self-assessment and SPRS readiness**, not C3PAO
   preparation. Phase 3 still matters, but its framing changes.
4. **The DISA CCI list does have Rev 5 references.** MITRE SAF's CCI → 800-53 mapping
   (Apache-2.0, derived from DISA's list) covers 5,098 CCIs, up to CCI-005147. It includes the
   Rev 5-only families SR (91 CCIs) and PT (78). The official DISA `U_CCI_List` itself wasn't
   downloaded.
5. **Prior art exists to reuse rather than rebuild: MITRE SAF** (Apache-2.0).
   - InSpec profiles for the Kubernetes STIG V2R6, split into cluster and node profiles.
   - HDF converters.
   - The CCI mapping above.
   - `.ckl` export through the SAF CLI.

   Reading SAF results (HDF, or `.ckl` from the SAF CLI) is a good source for Kubernetes node
   and kubelet rules, which neither Prowler nor the AWS API can check on EKS. See the
   cloud-coverage recon, point 4.

## Phase 0 checklist results

### DISA library

| Item | Finding | Confidence |
|---|---|---|
| Cloud Computing SRG | Split into CSP SRG and MO SRG (June 2024). CSP SRG V1R2 dated 2025-01-30 exists; a V1R6 (Dec 2025) is cited by one source. | Split: verified by several sources. Version: **unverified** |
| MO SRG published as XCCDF | The "Cloud Computing Mission Owner Operating System SRG" (V1R1) is on STIG Viewer mirrors; a matching network SRG is likely | Partly verified |
| SRG FedRAMP+ C/CE list | Table 5-1 (v1r4 numbering), with 9 extra C/CEs from IL4 to IL5. A source reports that the Rev 5 transition grew the IL5 NSS baseline by about 170 controls. Not machine-readable, so it needs extracting from the CSP SRG by hand. | **Unverified** for the current release |
| Container Platform SRG | V2R4, 2025-09-10, 188 rules (STIG Viewer). Another mirror reports "Release 3, 02 Jul 2025". | Conflicting; check against DISA |
| Kubernetes STIG | V2R6, released 2026-04-01, 92 rules, no substantive change from V2R5. Has both cluster and node rules. | Verified (NIST NCP, Tenable, MITRE SAF) |
| Amazon Linux 2023 STIG | **Exists**, developed with AWS. V1R4 is the newest found; SCAP benchmark V1R1. | Verified (AWS blog, NIST NCP) |
| Database STIGs for RDS | Not researched | Open |
| Distribution statements | Not checked: cyber.mil unreachable from here | Open, and blocks D5 |

### CCI list

- **Rev 5 references:** present. The evidence is MITRE's derived mapping, which includes the
  SR and PT families and CCIs up to 005147.
- **Format of the reference:** MITRE's mapping gives the 800-53 paragraph (`'AC-2 (3) (d)'`)
  rather than the control ID, so it must be normalized to cloudcomply's form (`AC-2(3)`).
  That's a straightforward conversion.
- **Still open:** the official list's version, its file format, and whether each CCI carries
  both Rev 4 and Rev 5 references.

### Framework mappings

| Mapping | Source | Status |
|---|---|---|
| 800-53 Rev 5 catalog | `usnistgov/oscal-content`, `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json` | Reachable. FedRAMP cites catalog 5.2.0 (May 2026). |
| 800-53 Rev 5 Low, Moderate and High baselines | Same repository, `NIST_SP-800-53_rev5_<LEVEL>-baseline_profile.json` | Reachable |
| FedRAMP Rev 5 baselines | Documented at `GSA/fedramp-automation`, `dist/content/rev5/baselines/json/`, but that path **returns 404** on raw GitHub today. Possibly moved. | Find the current location in Phase 1 |
| FedRAMP 20x KSIs | Prowler ships `fedramp_20x_ksi_2026.json` (46 KSIs, version 2026.07.14.01), and each KSI lists its 800-53 controls | Available. Possible future lens: the FedRAMP 20x path for SaaS. |
| 800-171 Rev 2 → 800-53 | Appendix D of the Rev 2 PDF only, mapping to **Rev 4** | Needs D10 |
| 800-171 Rev 3 | OSCAL catalog available (version 1.1.0) but with no 800-53 links. CMMC doesn't use Rev 3. | Not needed now |

### CMMC

- **Program status:** see Summary point 3.
- **SPRS scoring:** DoD Assessment Methodology v1.2.1 (2020-06-24). Scores run from 110 down to
  −203, with 5, 3 or 1 point deducted per requirement not met.
- **Conditional status:** a score of at least 88 (80%), with all POA&M items closed within 180
  days. Final status needs 110.
- **Which requirements may be on a POA&M:** mostly 1-point requirements, with named exceptions.
  Sources disagree on the details (for example AC.L2-3.1.20 and SC.L2-3.13.11). **Encode them
  from 32 CFR 170.21, not from secondary sources** (D8).

### Formats

| Item | Finding |
|---|---|
| `.cklb` | JSON checklist from STIG Viewer 3. Its user guide is at V1R7 (2026-02-13); Viewer 3.7.0 adds a CSV round trip. A sample file and its schema still need to come from a real Viewer 3 export. |
| eMASS import | Documented only for `.ckl` (STIG Manager's eMASS archive export). No source confirms that eMASS accepts `.cklb`, which supports D6 (export both). |
| eMASS POA&M template | Not found publicly. Get it from an eMASS user. |

### Customer responsibility matrix (inheritance)

- **Where:** AWS publishes its CRMs in AWS Artifact.
- **FedRAMP package:** the GovCloud FedRAMP package (SSP and related documents) is restricted
  to US federal agencies. A partner package is available to others.
- **CMMC:** AWS also publishes a **CMMC customer responsibility matrix**. Its columns include
  "AWS Implementation Details" and "Customer Implementation Expectations". That makes
  inheritance for the CMMC lens feasible without federal-only documents.
- **Still open:** the file format and exact columns. Phase 2's importer has to be written
  against a real file the user downloads; cloudcomply can't ship one.

## Decisions affected

| Decision | Effect |
|---|---|
| D3 (`NOT_REVIEWED`) | Also needed for Prowler's `MANUAL` results (cloud-coverage recon). Decide it once for both plans. |
| D5 (shipping DISA content) | Still open until the distribution statements are checked. Shipping MITRE's Apache-2.0 CCI mapping, with attribution, is an option. |
| D6 (checklist formats) | Confirmed: export both. eMASS evidence exists only for `.ckl`. |
| D8 (source of CMMC rules) | Use 32 CFR 170 and the DoD Assessment Methodology v1.2.1. Secondary sources conflict. |
| **D10 (new): 800-171 Rev 2 → 800-53 Rev 5** | Options: (a) convert Appendix D's Rev 4 mappings to Rev 5 using NIST's Rev 4 → Rev 5 comparison; (b) map independently, as `cloudcomply-interpretation`; (c) use Prowler's check-level CMMC mapping, which only reaches checks, not controls. **Recommendation: (a)**, flagging every row where a Rev 4 control was withdrawn or merged in Rev 5. |

## Not done

| Item | Blocked by | Fix |
|---|---|---|
| Download the CSP SRG and MO SRG (current version, Table 5-1, distribution statements), the Kubernetes STIG XCCDF, the Container Platform SRG, and the official CCI list | The network proxy refuses `dl.dod.cyber.mil` and `public.cyber.mil` | Allow those hosts for this environment, or download them manually |
| The 800-171 Rev 2 PDF's Appendix D tables, and NIST's Rev 4 → Rev 5 comparison | The proxy refuses `csrc.nist.gov` | Allow `csrc.nist.gov` and `nvlpubs.nist.gov`, or download manually |
| Locate the FedRAMP Rev 5 OSCAL baselines | The documented GitHub path returns 404, and the GitHub API is blocked here | Check `automate.fedramp.gov` or the GSA repository in a browser |
| Database STIGs that apply to RDS | Not researched | Phase 0 follow-up, before STIG/SRG Phase 4 |
| A sample `.cklb`, the eMASS POA&M template, the AWS CRM file format | Need the user's own tools or AWS Artifact | Before Phases 2 and 4 |

## Sources

- [DoD CSP SRG (Jan 2025 copy)](https://rmf.org/wp-content/uploads/2025/05/DoD-Cloud-Service-Provider-SRG-Jan-2025.pdf)
- [SmartSuite: DoD CC SRG](https://www.smartsuite.com/frameworks/dod-cloud-computing-security-requirements-guide-srg)
- [Schellman: CSP SRG and MO SRG](https://www.schellman.com/blog/federal-compliance/the-dod-csp-srg-and-dod-mo-srg)
- [STIG Viewer: Cloud Computing MO OS SRG](https://www.stigviewer.com/stigs/cloud_computing_mission_owner_operating_system_security_requirements_guide)
- [DISA SRG briefing](https://disa.mil/-/media/Files/DISA/News/Events/Symposium/Cloud-Computing-Security-Requirements-Guide.ashx)
- [Coalfire: IL4/IL5](https://coalfire.com/the-coalfire-blog/dod-cloud-computing-impact-levels-4-5)
- [Second Front](https://www.secondfront.com/?p=5993)
- [STIG Viewer: Container Platform SRG](https://www.stigviewer.com/stigs/container_platform_security_requirements_guide)
- [cyber.trackr.live: Container Platform SRG 2/1](https://cyber.trackr.live/stig/Container_Platform_Security_Requirements_Guide/2/1)
- [NIST NCP: Kubernetes STIG V2R6](https://ncp.nist.gov/checklist/revision/6655)
- [cyber.trackr.live: Kubernetes 2/6](https://cyber.trackr.live/stig/Kubernetes/2/6)
- [MITRE k8s-cluster-stig-baseline](https://github.com/mitre/k8s-cluster-stig-baseline)
- [AWS: DISA STIG for Amazon Linux 2023](https://aws.amazon.com/blogs/compute/disa-stig-for-amazon-linux-2023-is-now-available)
- [NIST NCP: AL2023 V1R4](https://ncp.nist.gov/checklist/revision/7430)
- [MITRE heimdall2 CCI mapping](https://github.com/mitre/heimdall2/blob/master/libs/hdf-converters/src/mappings/CciNistMappingData.ts)
- [NIST OSCAL content](https://github.com/usnistgov/oscal-content)
- [FedRAMP OSCAL baselines](https://automate.fedramp.gov/documentation/general-concepts/oscal-based-baselines)
- [FedRAMP Rev 5 control guidance](https://www.fedramp.gov/2026/reference/rev5-control-guidance/)
- [NIST SP 800-171 Rev 2](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-171r2.pdf)
- [Latham & Watkins: CMMC Phase 2 suspension](https://www.lw.com/en/insights/what-defense-contractors-should-know-about-dod-suspension-of-cmmc-phase-2)
- [Security Boulevard: CMMC still paused (Dec 2026)](https://securityboulevard.com/2026/12/cmmc-is-still-paused-here-is-what-defense-contractors-still-owe/)
- [Pyramid Systems](https://pyramidsystems.com/insights/blog/cmmc-phase-2-what-contractors-need-to-know)
- [PreVeil: SPRS score](https://preveil.com/blog/supplier-performance-risk-system-sprs-score/)
- [TrustedSec: conditional status](https://trustedsec.com/blog/cmmc-conditional-status)
- [DefectDojo: CMMC L2](https://docs.defectdojo.com/federal_compliance/cmmc_assessments/)
- [STIG Viewer 3.x User Guide V1R7](https://dl.dod.cyber.mil/wp-content/uploads/stigs/pdf/U_STIG_Viewer_3-x_User_Guide_V1R7.pdf)
- [STIG Viewer 3.7.0 release notes](https://dl.dod.cyber.mil/wp-content/uploads/stigs/pdf/STIG_Viewer_3-7-0_Release_Notes.pdf)
- [STIG Manager features](https://stig-manager.readthedocs.io/en/latest/features/index.html)
- [AWS GovRAMP (CRM in Artifact)](https://aws.amazon.com/compliance/govramp)
- [AWS CMMC CRM blog](https://aws.amazon.com/blogs/publicsector/accelerate-cmmc-compliance-with-the-aws-cmmc-customer-responsibility-matrix)
- [AWS Prescriptive Guidance: CMMC L2 on AWS](https://docs.aws.amazon.com/prescriptive-guidance/latest/cmmc-level-2-compliance-on-aws/aws-cloud-considerations.html)
