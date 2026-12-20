# Identity access paths — plan

> **Status:** planned, not started. Internal planning doc; excluded from the docs site.
>
> Work phase by phase. Check [Open decisions](#open-decisions) before starting a blocked phase, and
> record decisions and phase completion here as they happen.

## Goal

Answer one question for an AWS Organization whose people come from Entra ID:

> **Which humans can reach which privileges in which accounts, and through what path?**

Example finding:

```
Entra group "Contractors"
  → Identity Center group "Contractors" (SCIM)
    → permission set "Developer" in 14 accounts
      → role AWSReservedSSO_Developer_…
        → iam:PassRole + lambda:CreateFunction → admin   (via iampath)
```

The answer is delivered as **data, not a picture**:

1. **Path-based findings** (`CheckResult`s mapped to AC-2, AC-5 and AC-6). They reach
   `report nist`, the TUI, the score and drift detection with no new machinery.
2. **An access inventory.** One row per (person, group, permission set, account, capability).
   This is the AC-6(7) / AC-2 access-review artifact an assessor signs off. It comes as CSV and
   versioned JSON.
3. **A graph export** of a *filtered* subgraph, in formats other tools render: Mermaid and DOT.
   Possibly BloodHound or Cartography formats later. cloudcomply produces the compliance-mapped
   data and doesn't draw it.

### Why not a visual tool

- **Graphs of a whole org are unreadable.** Users × groups × permission sets × accounts ×
  policies gives thousands of edges.
- **The real questions are queries,** and the answers are lists.
- **Auditors need tables.** Access reviews are evidence in table form.
- **Automation needs JSON.** Drift, CI and the scheduled Lambda all consume it.
- **Rendering doesn't fit the constraints.** It conflicts with "single binary, CloudShell and
  Termux".

A picture is still useful for explaining **one** finding. That's a 5-node subgraph, which the
graph export covers.

### Non-goals

- Rendering, layout, or any UI beyond the existing TUI.
- Entra security posture: Conditional Access, MFA, risky sign-ins. Prowler's M365 provider and
  Microsoft's own tools cover it. We read Entra only to resolve *who is in a group*.
- Azure RBAC and other clouds.
- Remediation, and changing anything in Entra or AWS.
- Per-user activity. Role `RoleLastUsed` is per role, not per person, and per-person attribution
  needs CloudTrail. That's out of scope for v1.

## How this relates to the IAM escalation track

The [IAM escalation track](../iam-escalation/plan.md) answers **what can a role become** inside
one account (`internal/iampath`: `FindPaths(Snapshot) → Result{Admins, Paths}`). This plan
answers **who can get into that role in the first place**, and joins the two:

| Question | Track |
|---|---|
| Entra group → Identity Center group → permission set → account → role | **this plan** |
| Role → admin-equivalent directly (`Result.Admins`) | iam-escalation (reused) |
| Role → escalation path → admin (`Result.Paths` with `Source == role`) | iam-escalation (reused) |
| Role → other account via `sts:AssumeRole` | iam-escalation Phase 5 (v2). This plan picks it up for free when it lands. |

The join is by role ARN, so it needs no change to `iampath`'s API. **Hard dependency:** for the
"admin via escalation" finding, iam-escalation Phase 2 (IAM collector) must land first, because
this plan reuses its `GetAccountAuthorizationDetails` snapshot rather than collecting IAM twice.

## The chain and where each hop comes from

| Hop | AWS source (read from) | Entra source (optional) |
|---|---|---|
| Person → Entra group (incl. nested, dynamic, PIM-eligible) | — | Microsoft Graph, or an exported file |
| Entra group → Identity Center group | `identitystore:ListGroups`, `DescribeGroup` (`ExternalIds` — verify it carries the Entra object ID) | SCIM provisioning config |
| Identity Center user → group | `identitystore:ListUsers`, `ListGroupMemberships` | — |
| Principal → permission set × account | `sso:ListPermissionSets`, `ListAccountsForProvisionedPermissionSet`, `ListAccountAssignments` | — |
| Permission set → policies | `sso:DescribePermissionSet`, `GetInlinePolicyForPermissionSet`, `ListManagedPoliciesInPermissionSet`, `ListCustomerManagedPolicyReferencesInPermissionSet`, `GetPermissionsBoundaryForPermissionSet` | — |
| Permission set × account → IAM role | Role `AWSReservedSSO_<PermissionSet>_<suffix>` under path `/aws-reserved/sso.amazonaws.com/` in the member account's IAM snapshot | — |
| SAML federation that bypasses Identity Center | Roles whose trust policy names `Federated: arn:…:saml-provider/…` (already in the IAM snapshot) | Entra enterprise app role claims (Graph) |
| Role → capability | `iampath.FindPaths` on the account snapshot | — |

**The key point:** when Entra provisions Identity Center over SCIM, the groups and users already
exist on the AWS side. **Phases 1–4 need no Microsoft credentials.** Entra is only needed for
what SCIM doesn't carry:

- **Nested groups.** As far as we know, Entra's provisioning to Identity Center doesn't flatten
  them. Verify in Phase 0.
- **Dynamic-group rules.**
- **PIM-eligible (not active) memberships.**
- **SAML apps that federate straight to IAM roles.**

## Design

### 1. `internal/access`: pure engine, no AWS SDK

The same rules apply as for `internal/iampath` and `internal/crosswalk`.

- **Input model.** `Directory` holds:
  - `Users` and `Groups`, each with `ID`, `DisplayName`, `ExternalID`, and `Source` (`idc`,
    `entra` or `saml`);
  - `Memberships`;
  - `PermissionSets` (ARN, name, policy references);
  - `Assignments` (principal, permission set, account);
  - `SAMLProviders`.
- **Join.** `Resolve(dir Directory, accounts map[string]iampath.Result, snapshots map[string]iampath.Snapshot) []AccessPath`.
  - Map each assignment to its role ARN by finding the `AWSReservedSSO_<name>_…` role in that
    account's snapshot.
  - Look up the capability:
    - `admin` if the role ARN is in `Result.Admins`;
    - `escalates` if it is the `Source` of a `Result.Paths` entry (carry the `iampath.Path`);
    - `none` otherwise.
  - Expand groups to people where membership is known.
- **Output.** `AccessPath{Person, Hops []Hop, Account, Role, Capability, Escalation *iampath.Path}`.
  Each `Hop` has `Kind` and `ID`, plus a display name.
- **Fail loudly.**
  - An assignment whose role is missing from the snapshot (not yet provisioned, or the role was
    deleted by hand) produces a warning plus an `ERROR` result, never a silent skip.
  - Unknown membership produces `membership: unresolved`, never an assumption.
- **Demo.** `DemoDirectory()` sits on top of `iampath.DemoSnapshot()`. It needs:
  - a group that looks least-privileged but escalates;
  - a direct user assignment;
  - an admin assignment into the management account;
  - a SAML-federated role that bypasses Identity Center;
  - an assignment whose role has never been used.

  Results go in a golden file, as in iampath.

### 2. Collectors: `internal/awsclient`

- **Identity Center collector.** It runs **once per org**, against the account and Region that
  hold the Identity Center instance (`sso:ListInstances`), not per account × Region. It needs
  a third `Scope` (`ScopeOrg`, or a single explicit `Target`). Decide in Phase 0 against the
  current `Scope`/`Scoped` code.
- **Member accounts.** Reuse the iam-escalation IAM snapshot. One
  `GetAccountAuthorizationDetails` per account is shared by both tracks (a per-scan snapshot
  cache, keyed by account).
- **SAML.** Read it from role trust policies in the snapshot. Add `iam:ListSAMLProviders` only if
  Phase 0 shows we need provider metadata.
- **Errors.** They go through `ClassifyError` / `ResultsForError`. If the Identity Center calls
  are denied, every IDP check reports `ERROR`, naming the denied action.

### 3. Checks and crosswalk

All checks have `Source: cloudcomply-interpretation` and `MinImpactLevel` IL2. `Resource` is the
human principal (group or user) and `Detail` is a one-line path.

| ID | Check | FAILED when | 800-53 | Severity |
|---|---|---|---|---|
| IDP-01 | Human reach to admin | A person or group reaches an admin-equivalent role and isn't on the approved-privileged list ([D2](#open-decisions)) | AC-6, AC-6(5) | HIGH |
| IDP-02 | Human reach to admin **via escalation** | A permission set that isn't admin reaches admin through an iampath escalation. It looks least-privileged in Identity Center but isn't | AC-6, AC-6(1), AC-6(5) | CRITICAL |
| IDP-03 | Access to the management account | Any assignment into the management account, beyond the approved list | AC-6(5), AC-5 | HIGH |
| IDP-04 | Direct user assignments | A user is assigned to an account directly instead of through a group | AC-2, AC-2(1) | MEDIUM |
| IDP-05 | Unused assignments | The role's `RoleLastUsed` is empty or more than 90 days old (configurable). Per role, not per person | AC-2(3), AC-6(7) | MEDIUM |
| IDP-06 | Broad admin grant | An admin-capable assignment spans more than N accounts, or reaches more than N people (thresholds configurable) | AC-6, AC-5 | MEDIUM |
| IDP-07 | Access that bypasses Identity Center | A role federated straight to a SAML provider, or an Identity Center user not provisioned by the external IdP | AC-2, IA-2 | MEDIUM |
| IDP-08 | *(Entra phase)* Hidden membership | An admin-capable group has nested, dynamic or PIM-eligible members that SCIM doesn't show on the AWS side | AC-2, AC-6(7) | LOW (informational) |

Each check gets a pass case, a fail case, a not-applicable case (no Identity Center instance)
and an access-denied case, per the cross-cutting rules in the AI plan.

**Overlap with Prowler and the iam-escalation track.** Prowler checks individual policies
(`iam_policy_allows_privilege_escalation` and similar), and iam-escalation reports
`IAM-PE-01` per role. Neither ties the finding to **the people who hold it**, which is the
value added here. IDP-02 deliberately refers to the `IAM-PE-01` path rather than repeating its
technique detail.

### 4. Outputs

- **`report nist` / TUI / score.** Through `RollUp`, unchanged.
- **New command:** `cloudcomply iam access`, a sibling of `iam paths` ([D5](#open-decisions)).
  - `--format table|json|csv`.
  - Filters: `--principal`, `--account`, `--capability admin|escalates|any`.
  - JSON is `{"schema_version": "1", "generated_at", "paths": [...], "warnings": [...]}`,
    versioned from day one.
  - CSV is the flat access-review inventory: one row per person × account × permission set, with
    a `capability` column and an empty `reviewer` / `decision` column pair for the assessor to
    fill in.
- **Graph export.** `iam access --format mermaid|dot` **requires** `--principal` or `--account`
  and refuses unfiltered output, which is the point of the design. Nodes are typed (person,
  group, permission set, account, role, admin), and escalation edges are labelled with the
  technique ID.
- **Sensitive data.** Names and emails are PII; account IDs and ARNs are sensitive.
  - They are written only to the output the user asked for, never logged.
  - `--redact` hashes person identifiers but keeps group and permission set names
    ([D7](#open-decisions)).
  - The `reports/` and `output/` gitignore rules apply.

### 5. Entra: two ways in

- **5a. Import from a file (recommended first).** `--entra-file <path>` reads a JSON export of
  transitive group membership. Two candidate shapes:
  - `az ad group member list` output;
  - a documented minimal schema that a short Graph PowerShell script (shipped in `deploy/`)
    produces.

  cloudcomply handles no Microsoft credentials and adds no SDK. This matches the
  "integrated enabler" pattern of the Prowler import.
- **5b. Live Microsoft Graph (optional, later).** Plain `net/http` + JSON against
  about 4 endpoints: transitive members, PIM eligibility schedules, service principals and app
  role assignments. No Graph SDK, given the binary size budget (cloud-coverage D5).

  Needs delegated read permissions:
  - `GroupMember.Read.All`
  - `User.ReadBasic.All`
  - `RoleEligibilitySchedule.Read.Directory` / `PrivilegedEligibilitySchedule.Read.AzureADGroup`
  - `Application.Read.All`

  Exact names to be verified in Phase 0. Auth method is [D4](#open-decisions). No secrets in
  config files, ever.

### 6. Deploy and docs (same change as each AWS call, per CLAUDE.md)

- **Identity Center access.**
  - Service-managed StackSets **don't deploy to the management account**, and the lab (L4) and
    most orgs keep Identity Center there.
  - A separate single-account stack, `deploy/cloudformation/identity-center-reader.yaml`, grants
    the `sso:`/`identitystore:` read actions above to the cloudcomply caller, or Identity Center
    is delegated to another account ([D1](#open-decisions)).
- **Member accounts.** `iam:GetAccountAuthorizationDetails` comes from iam-escalation Phase 2;
  nothing new here.
- **Docs.** Update the CLAUDE.md IAM list, `deploy/README.md` and `docs/aws/permissions.md`. Add a
  new `docs/usage/iam-access.md` (checks, limits, CSV columns, the Entra export script), and
  update `docs/usage/cli.md` and `docs/usage/json-schema.md`.
- **`mkdocs.yml`.** Add `identity-paths/` to `exclude_docs`, which is done in the change that adds
  this plan.

## Phases (each is one PR)

| Phase | Deliverable | Needs |
|---|---|---|
| 0 | **Recon**, a short report answering the questions below | — |
| 1 | `internal/access` engine, `DemoDirectory`, golden tests. No AWS | 0 |
| 2 | Identity Center collector, `ScopeOrg`, IDP-01…07, crosswalk, `identity-center-reader.yaml`, permissions docs. IDP rows show up in `report nist` (live and `--demo`) | 1, iam-escalation Phase 2 |
| 3 | `iam access` command: table, JSON and CSV inventory, CLI and schema docs | 2, iam-escalation Phase 3 (shares the `iam` command group) |
| 4 | Graph export: Mermaid and DOT, filtered only | 3 |
| 5 | Entra file import, IDP-08, the export script in `deploy/` | 3 |
| 6 | *(optional)* Live Microsoft Graph | 5, D4 |
| 7 | TUI: an access view, or a path in the detail pane | roadmap #2 (finding detail pane) |

### Phase 0 questions

1. **Scope model.** Does the current `Scope`/`Scoped` code in `internal/awsclient/scan.go` extend
   to an org-scoped collector cleanly? Or should the Identity Center collection sit outside `Scan`
   as a pre-step that feeds the account collectors?
2. **Snapshot sharing.** How should the iam-escalation IAM snapshot be shared, so that
   `GetAccountAuthorizationDetails` runs once per account per scan?
3. **SCIM identifiers.** Do Identity Center groups and users provisioned from Entra carry the
   Entra object ID in `ExternalIds`? Confirm in the lab, or document what is there instead.
4. **SCIM gaps.** Confirm Entra → Identity Center provisioning behaviour for nested groups,
   dynamic groups and PIM-for-Groups, so IDP-08's premise is right.
5. **Role naming.** Is the `AWSReservedSSO_<name>_<suffix>` mapping reliable for long
   permission set names, which get truncated? Or should we match on the permission set's
   provisioned role through tags or the path instead?
6. **Scale.** Count the Identity Center API calls for 50 permission sets × 200 accounts.
   `ListAccountAssignments` is per (permission set, account), and
   `ListAccountAssignmentsForPrincipal` may be cheaper. Check throttling limits, and fit the
   result within the `Scan` budget from Phase 0b.
7. **Export formats.** Is BloodHound OpenGraph's format stable enough to target, or is
   Mermaid/DOT plus our JSON enough?

## Open decisions

| # | Decision | Options | Recommendation | Blocks |
|---|---|---|---|---|
| D1 | **Reaching Identity Center** in the management account | (a) a separate single-account stack in the Identity Center account, trusting the cloudcomply caller; (b) require Identity Center delegated admin and run there; (c) read `--idc-file` exported by an admin | (a) by default, with (b) documented as the better practice. (c) is not needed if (a) exists | 2 |
| D2 | **What counts as "approved privileged"** for IDP-01/03 | (a) a config file listing approved privileged groups and permission sets; (b) no baseline, report everything as an inventory with severity from breadth; (c) a tag on the permission set, e.g. `cloudcomply:privileged=approved` | (c) with (a) as override. Tags live with the thing they describe and survive tool changes. Without either, IDP-01 reports with LOW severity rather than guessing | 2 |
| D3 | **Entra source** | (a) file import only; (b) live Graph only; (c) file first, Graph later | (c) | 5, 6 |
| D4 | **Graph auth**, if live | (a) device-code flow, interactive, works in CloudShell and Termux; (b) workload identity federation from the AWS role; (c) a client secret from env | (a) for interactive and (b) for the scheduled Lambda. Never (c) in docs as a default | 6 |
| D5 | **Command name** | (a) `iam access`; (b) `report access`; (c) a flag on `iam paths` | (a). It sits next to `iam paths`, and `report` stays for compliance reports | 3 |
| D6 | **Graph export formats** | Mermaid, DOT, BloodHound OpenGraph, Cartography | Mermaid and DOT in Phase 4; the others after Phase 0's answer on stability | 4 |
| D7 | **PII default** | (a) names in clear, `--redact` opt-in; (b) redacted by default, `--show-names` opt-in | (a) for CSV and table, since a reviewer needs names to review. Revisit if the scheduled Lambda writes this to S3 (roadmap #8) | 3 |

## Lab coverage (with [docs/lab/plan.md](../lab/plan.md))

The lab already has Identity Center in the management account with three permission sets. Add
these to `workload-bad`, each with its `expected.json` entry:

- **A `LabDeveloper` permission set** with `iam:PassRole` + `lambda:CreateFunction`. It produces
  IDP-02 through an iampath technique.
- **A direct user assignment.** IDP-04.
- **A role trusting a SAML provider.** IDP-07. The provider can be a dummy metadata document; it
  only has to exist.
- **`LabAdmin` assigned into the management account.** IDP-03 against the approved-list
  behaviour.

Entra phases need a test tenant provisioning the lab's Identity Center over SCIM. Add it to the
lab plan as a later stage when Phase 5 starts. Anything saved from it is sanitized before commit.

## Verification

- `go test -race ./...`:
  - engine fixtures per check (pass, fail, not-applicable, denied);
  - the golden demo output;
  - a test proving that the IAM snapshot is collected once per account across both tracks.
- `go run . iam access --demo` in each format: `table`, `json`, `csv`, and `mermaid --principal …`.
  `go run . report nist --demo` shows IDP rows and the score moves.
- Live in the lab: every planted case is found, and `LabReadOnly` produces no IDP-02.
- Cross-check one account's results against Cartography or PMapper output, as iam-escalation's
  verification suggests.
- `CGO_ENABLED=0` build; binary size within the cloud-coverage D5 budget. `mkdocs build --strict`
  passes.
