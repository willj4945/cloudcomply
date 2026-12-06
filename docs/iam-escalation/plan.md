# IAM privilege-escalation path finder — plan

> **Status:** Phases 0a and 1 done: account-scoped collectors in `Scan`, and the pure
> `internal/iampath` engine. Phase 0b (wiring `Scan` into `cmd/fetch.go`) is shared with AI-controls
> Phase 2, and whichever ships first lands it. Next up: Phase 2 (IAM collector), which needs 0b.
> Internal planning doc; excluded from the docs site.
>
> Work phase by phase and record phase completion and decisions here as they happen.

## Phase status

| Phase | Deliverable | Status |
|---|---|---|
| 0a | Account-scoped collectors (`Scope`/`Scoped` in `internal/awsclient/scan.go`) | ✅ done |
| 0b | `Scan` wired into fetch with its own budget, `--regions` / `--assume-role-name` | not started (shared with AI Phase 2) |
| 1 | `internal/iampath` engine + demo snapshot | ✅ done (17 techniques, 97% coverage, see "Phase 1 notes") |
| 2 | IAM collector, crosswalk, assessor role, permissions docs | not started (needs 0b, 1) |
| 3 | `cloudcomply iam paths` + versioned JSON | not started (needs 2) |
| 4 | TUI view | blocked on finding detail pane (roadmap #2 / AI Phase 3) |
| 5 | v2: cross-account trust, SCP/RCP pruning, resource policies | not started |

## Decisions

- **Delivery** *(2026-12-04)*: pure engine with two front ends — dedicated `iam paths` command and
  AC-6 `CheckResult`s feeding `report nist` / TUI / score.
- **v1 scope** *(2026-12-04)*: per-account, policy-aware (explicit Deny + permission boundaries).
  Cross-account trust, SCPs/RCPs, resource policies deferred to v2.
- **Demo data** *(2026-12-04)*: yes — a fixture IAM snapshot used by `--demo` and tests.
- **Engine semantics** *(2026-12-04, Phase 1)*. Where IAM can't be decided from configuration
  alone, the engine errs toward reporting a path, never toward hiding one:
  - **Conditions are not evaluated.**
    - An Allow that depends on a condition (or on a policy variable other than `${aws:username}`)
      yields `conditional`.
    - A conditional Deny caps a decision at `conditional`.
    - A path's confidence is the lowest of its steps' confidences.
    - When a path that doesn't depend on conditions exists, it is reported, even if a conditional
      one is shorter.
  - **Admin-equivalent** means `Action: "*"` on `"*"`. The engine checks a synthetic action plus
    `iam:AttachRolePolicy`, `iam:CreateUser` and `sts:AssumeRole`.
    - `iam:*` alone is not admin-equivalent. It shows up as a one-step grant path instead.
    - PowerUserAccess-style `NotAction` policies are not admin-equivalent either.
  - **Grants need the target's boundary to allow admin.** Attaching AdministratorAccess to a
    principal whose permissions boundary blocks admin is not reported, unless the actor can also
    delete that boundary.
  - **Resources the attacker names itself** (a new function, stack or instance) are evaluated as
    `AnyResource`. Any satisfiable Allow matches, and only a Deny on `*` blocks.
  - **Same-account trust policies that name the actor's ARN** need no identity-side
    `sts:AssumeRole`. Rewriting a trust policy (`iam:UpdateAssumeRolePolicy`) is therefore enough on
    its own, unless the actor's policies explicitly deny `sts:AssumeRole`.
  - **Unresolvable references produce a warning.**
    - A missing attached policy is treated as granting nothing.
    - A missing boundary is ignored rather than treated as deny-all.

## Phase 1 notes

Phase 1 delivered `internal/iampath`, a standard-library-only package. Its files:

| File | Contents |
|---|---|
| `policy.go` | parser for every Statement, Action and Principal shape |
| `match.go` | allocation-free glob matching, `${aws:username}` |
| `eval.go` | the decision logic and admin probe |
| `snapshot.go` | the input model and the resolved index |
| `techniques.go` | the catalog, and the grant and become evaluators |
| `graph.go` | uniform-cost search; a modify-then-assume edge costs 2 |
| `demo.go` | demo snapshot |

Demo results are pinned in `testdata/demo_paths.golden.json`:
- 5 paths that don't depend on a condition, and 1 conditional path (`audit-reader`).
- `data-scientist` is blocked by her boundary.
- `support-role` is reported as a source in its own right.

Performance (`bench_test.go`, synthetic account): about 75 ms for 1,000 roles and about 1.8 s for 5,000. The cost is quadratic in the number of principals. Target-independent checks are cached per actor.

Known simplifications to document in Phase 2's `docs/usage/iam-paths.md`:
- No SCPs/RCPs.
- No session policies.
- No resource policies other than role trust.
- No `lambda:UpdateFunctionCode` on existing functions, and no other "take over an existing resource" techniques. The IAM snapshot has no compute inventory.
- The two-access-key limit is ignored.
- `PASSROLE-EC2` assumes an instance profile exists for the role.
- Group membership is only considered when the group is admin-equivalent. Joining a group that enables a further step is not modelled.

## Context
Goal: cloudcomply finds IAM principals that can escalate their own privileges, shows the path they would take, and lets reviewers audit those paths. Examples: a user who can call `iam:CreatePolicyVersion` on a policy attached to themselves, or a role that holds `iam:PassRole` plus `lambda:CreateFunction` and can reach an admin role.

Choices (see Decisions above):
- **Delivery:** a pure path-finding engine with two front ends.
  - `cloudcomply iam paths` shows each path in full.
  - An adapter emits AC-6 `CheckResult`s, so the findings show up in `report nist`, the TUI and the compliance score.
- **v1 scope:** each account on its own, with policy evaluation. Permission boundaries and explicit Deny are honoured. Cross-account trust, SCPs/RCPs and resource policies wait for v2.
- **Demo data:** a fixture IAM snapshot with realistic paths, used by `--demo` and by the tests.

## Roadmap review: what has to happen first

What exists today: the scan engine from AI-controls Phase 1b (`internal/awsclient/scan.go`, merged in `dcb4742`), `CheckResult`/`RollUp`, and the crosswalk. Nothing calls `Scan` yet. The crosswalk is empty. The code makes no IAM SDK calls.

| Item | Needed? | Why |
|---|---|---|
| **Wire `Scan` into `cmd/fetch.go`**, with its own timeout and the `--regions` / `--assume-role-name` flags (AI plan, carried into Phase 2) | **Hard prerequisite** | Native checks never run without it. The current 30s `fetchTimeout` is too short for a fan-out. Whichever lands first (this or AI Phase 2) does it once. |
| **Account-scoped collectors in `Scan`** | **Hard prerequisite** — ✅ done (Phase 0a) | IAM is a global service. Today `Scan` runs every collector once per account × region, so IAM would be fetched about 17 times per account. Add an optional `Scope()` (account or region). Account-scoped collectors run once per account in the home region. Small change, tested with the existing `scanDeps` fakes. |
| Roadmap #6: lock the JSON schema | **Soft.** Do it alongside | `report nist` only gains rows (additive, allowed by the Stability rules in `docs/usage/json-schema.md`). The new `iam paths --format json` should be versioned (`schema_version`) from day one, not after the fact. |
| Roadmap #2: finding detail pane (AI Phase 3) | **Prerequisite for the TUI phase only** | A path is multi-line, and the table is already about 81 columns wide. CLI and NIST integration don't need it. |
| CLAUDE.md "What's Done" is stale | Housekeeping | It leaves out Cobra and live Security Hub, and it says `demoFindings` is in `main.go`. It is actually in `internal/nist/demo.go`. Fix this when CLAUDE.md gets its roadmap entry. |
| #4 threat wizard, #5 MD/HTML export, #7 Lambda, #8 S3/drift, #9 dashboard | **No** | Independent. Drift (#8) will track path changes over time later, at no extra cost, because results are ordinary `Finding`s. |
| AI-controls Phase 5 (AC-6 on SageMaker/Bedrock roles) | Coordinate | Both need the IAM SDK client and the AC-6 crosswalk entries. Build the IAM snapshot loader once, here, and let Phase 5 reuse it. |

## Design

### 1. `internal/iampath`: pure engine with no AWS SDK (like `internal/nist`, `internal/crosswalk`)
- `snapshot.go`:
  - `Snapshot{Account, Principals, Policies}`.
  - `Principal{ARN, Kind (user/role/group), Groups, Attached/Inline policy docs, Boundary, TrustPolicy}`.
  - The policy document types are parsed from JSON. Handle `Action`/`NotAction`, `Resource`/`NotResource`, single values or arrays, and `Condition`.
- `eval.go`: `Allowed(p Principal, action, resource string) Decision`, a simplified IAM evaluation.
  - Explicit Deny wins.
  - The identity Allow must also fall inside the permission boundary.
  - `*` and `?` wildcards are supported.
  - A matching statement that carries a Condition returns `Conditional`, not Allow. The path is still reported, with a lower confidence.
- `techniques.go`: a data-driven catalog. Each `Technique{ID, Name, RequiredActions, ResourceSelector, Gain}` is one escalation primitive:
  - Self-modification: `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AttachUserPolicy`/`AttachRolePolicy`/`AttachGroupPolicy`, `PutUserPolicy`/`PutRolePolicy`/`PutGroupPolicy`, `AddUserToGroup`.
  - Credential theft: `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`.
  - Trust manipulation: `UpdateAssumeRolePolicy` + `sts:AssumeRole`.
  - PassRole to compute: `iam:PassRole` + Lambda create/invoke (or update code), EC2 RunInstances, Glue dev endpoint, CloudFormation CreateStack, ECS/CodeBuild, SageMaker notebook.
  - Same-account `sts:AssumeRole` where the trust policy allows the principal.
- `graph.go`:
  - Nodes are principals plus an `admin` sink. A principal counts as admin-equivalent when it is allowed `*:*`, or `iam:*` on `*`.
  - Edges are technique instances.
  - BFS from each non-admin principal finds the shortest path, up to `MaxDepth` (default 5).
  - Output: `Path{Source, Steps []Step{Technique, From, To, Actions, Confidence}, Target}`.
- `demo.go`: `DemoSnapshot()`, a fixture of about 15 principals.
  - About 4 vulnerable paths: PassRole→Lambda, CreatePolicyVersion, an AssumeRole chain, and a group-attach path.
  - At least one path blocked by a boundary, and one Conditional.
- Tests: table-driven, one fixture per technique (positive, negative, Deny-blocked, boundary-blocked), plus a golden test on the demo snapshot.

### 2. AWS adapter: `internal/awsclient/iam.go`
- Paginate `iam:GetAccountAuthorizationDetails` (users, groups, roles, managed policies including the default versions) into an `iampath.Snapshot`.
- Policy documents come back URL-encoded and must be decoded.
- One call family gives the whole account and keeps the IAM footprint minimal.
- An `IAMEscalationCollector` with `Scope() = account`. It runs `iampath.FindPaths` and maps each path to a `nist.CheckResult`:
  - `CheckID IAM-PE-01`: a non-admin principal can reach admin. `Resource` is the source principal ARN; `Detail` is a one-line path summary.
  - Severity: CRITICAL for 1 step, HIGH for 2–3, MEDIUM for 4 or more. Conditional paths drop one level.
  - A PASSED result per account when no path is found. Errors go through the existing `ClassifyError` / `ResultsForError`.
- Narrow interface fake (`iam.GetAccountAuthorizationDetailsAPIClient`), plus JSON fixtures under `internal/awsclient/testdata/iam/`, following `fakeListAccounts` and `loadFixture`.
- Add `github.com/aws/aws-sdk-go-v2/service/iam` to `go.mod`. It is pure Go, so `CGO_ENABLED=0` stays intact.

### 3. Crosswalk + NIST integration
- In `internal/crosswalk/crosswalk.go`, add `IAM-PE-01` → `AC-6`, `AC-6(1)`, `AC-6(5)`, `AC-2(7)`:
  - `Source: cloudcomply-interpretation`.
  - `MinImpactLevel` IL2.
- `TestAllMappingsValid` covers the new entry.
- `report nist` and the TUI then pick the result up through `RollUp` with no other changes.
- The demo path: `nist.DemoFindings` (or the demo fetcher in `cmd/fetch.go`) also rolls up results from `DemoSnapshot()`.

### 4. CLI: `cmd/iam.go`
- `cloudcomply iam paths`.
- Flags:
  - `--format table|json` (reuse `report.ValidateFormat`)
  - `--max-depth`
  - `--principal <arn|name>` (filter)
  - `--include-conditional`
  - `--assume-role-name`
  - the persistent `--demo`
- It reuses `newFetcher` and `Scan` with only the IAM collector, and keeps the full `[]Path`, not just CheckResults.
- `internal/report/iampaths.go`:
  - The table output has one row per path (source, steps, target, severity, confidence). `-v` prints the steps.
  - The JSON output is `{"schema_version": "1", "generated_at", "accounts": [...], "paths": [...]}`.
- Account IDs and ARNs are sensitive. Print them only in the requested output, never in logs.

### 5. TUI (after the detail pane lands)
- A new `viewIAMPaths` with its own `updateIAMPaths`/`iamPathsView`, following the view pattern in CLAUDE.md.
- It is reached from the dashboard menu.
- Enter on a row opens the step-by-step path in the detail pane.
- The table is built by a pure `buildPathTable(paths, filter)`.

### 6. Deploy + docs (in the same change as the AWS call, per CLAUDE.md)
- `deploy/cloudformation/assessor-role.yaml`: new Sid `IAMEscalationAnalysis`, granting `iam:GetAccountAuthorizationDetails`.
- The caller policy in `deploy/README.md`, the IAM list in CLAUDE.md, and `docs/aws/permissions.md`.
- `docs/usage/cli.md` (the `iam paths` command and flags) and `docs/usage/json-schema.md` (the new schema).
- A new `docs/usage/iam-paths.md` with the technique catalog, the evaluation simplifications, and the v1 limits (no SCPs, no cross-account, no resource policies).
- CLAUDE.md:
  - a roadmap entry under a new "IAM escalation (separate track)" heading;
  - fix the stale "What's Done" list.

## Phases (each is one PR)
0. **Engine prerequisites**: account-scoped collectors, plus wiring `Scan` into fetch with its own budget and the `--regions` / `--assume-role-name` flags. Skip the wiring if AI Phase 2 has already landed it.
1. **`internal/iampath`**: evaluator, techniques, graph, demo snapshot, tests. No AWS.
2. **Collector + crosswalk + assessor role + permissions docs**: AC-6 rows appear in `report nist` (live and `--demo`).
3. **`iam paths` command + versioned JSON + CLI/schema docs.**
4. **TUI view**: blocked on the detail pane (roadmap #2 / AI Phase 3).
5. **v2**:
   - an org-wide graph with cross-account `sts:AssumeRole` edges;
   - SCP/RCP pruning (`organizations:ListPolicies`/`DescribePolicy`);
   - resource-based policies (S3, KMS, Lambda);
   - service-linked and admin-role allowlisting (for example `--ignore-principal`).

## Critical files
- New: `internal/iampath/*`, `internal/awsclient/iam.go`, `cmd/iam.go`, `internal/report/iampaths.go`, `docs/usage/iam-paths.md`.
- Modify:
  - `internal/awsclient/scan.go` (scope)
  - `cmd/fetch.go`
  - `internal/crosswalk/crosswalk.go`
  - `deploy/cloudformation/assessor-role.yaml`
  - `deploy/README.md`
  - `docs/aws/permissions.md`
  - `docs/usage/cli.md`
  - `docs/usage/json-schema.md`
  - `mkdocs.yml` (nav)
  - `CLAUDE.md`
  - `go.mod`
- Reuse:
  - `Collector`/`Target`/`Scan`/`scanDeps` (`internal/awsclient/scan.go`)
  - `ClassifyError`/`ResultsForError`/`ResultsForStatus` (`internal/awsclient/errors.go`)
  - `nist.CheckResult`/`RollUp` (`internal/nist`)
  - `loadFixture`/`apiError` (`internal/awsclient/fixtures_test.go`)
  - `report.ValidateFormat`

## Verification
- `go test -race ./...`: engine fixtures per technique, the Deny and boundary negatives, a golden demo output, and scan tests proving account-scoped collectors run once per account.
- `CGO_ENABLED=0 GOOS=linux go build` succeeds; binary size is checked against the current build.
- `go run . iam paths --demo` and `--format json` show the 4 demo paths. `go run . report nist --demo` shows AC-6 rows FAILED, and the score changes.
- Live: deploy the updated assessor StackSet to the sandbox org (the `deploy/README.md` walkthrough) with a few deliberately vulnerable roles. Confirm each one is found and that a boundary-protected twin is not. Optionally cross-check the results against an open-source IAM graph tool on the same account.
- `mkdocs build --strict` passes.
