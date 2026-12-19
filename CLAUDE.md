# cloudcomply — CLAUDE.md

Project context for Claude Code. Read this before making any changes.

## What This Is

A lightweight Go CLI/TUI tool for assessing AWS Organizations against NIST SP 800-53 / RMF controls. The primary audience is Cloud Security Engineers and GRC practitioners working toward ATO packages or continuous compliance monitoring.

Key design constraints:

- **Zero installation in AWS CloudShell** — ships as a single static Linux binary
- **Low profile** — no agents, no sidecars, no persistent install
- **Termux-compatible** — must work well in a mobile terminal with external keyboard
- **Demo-first** — a polished demo mode (fake but realistic data) is a first-class feature, not an afterthought

## Tech Stack

| Tool | Purpose |
|------|---------|
| Go 1.24+ | Primary language |
| Bubble Tea | Full-screen TUI (Elm architecture) |
| Bubbles | TUI components — table, spinner, etc. |
| Lip Gloss | Terminal styling |
| Cobra | CLI command structure |
| AWS SDK v2 | Live Security Hub + Organizations calls |

## Architecture

### Hybrid TUI / CLI model

The tool has two modes:

- **Interactive (default):** `cloudcomply` with no args launches the Bubble Tea dashboard
- **Headless (planned):** `cloudcomply report nist --format json` for scripting/CI

Do not collapse these into one. Keep TUI and non-interactive paths separate.

### View system

Views are defined as `type view int` constants. The main `model` struct holds a `currentView` field. Each view has its own `update*` and `*View` methods. This pattern should be followed when adding new views — do not embed all logic in a single Update/View function.

Current views:

- `viewDashboard` — org summary + compliance score + main menu
- `viewFindings` — NIST 800-53 findings table with control family and DoD SRG Impact Level filter tabs

### Data model

`Finding` is the per-control row every view and `report nist` renders. Sources produce `nist.CheckResult`s (one per check × resource/account/region, possibly mapped to several controls) and `nist.RollUp` aggregates them into `Finding`s; scoring excludes `NOT_APPLICABLE` and counts `ERROR` against the score. Framework mappings for native checks live in `internal/crosswalk`. `Finding`'s fields mirror real AWS Security Hub NIST findings intentionally — switching from fake to live data means replacing `demoFindings()` only, nothing else.

```go
type Finding struct {
    ControlID        string
    Title            string
    Family           string        // "AC", "AU", "CM", "IA", "SC", "SI"
    Status           FindingStatus // PASSED | FAILED | NOT_APPLICABLE | ERROR
    Severity         Severity      // CRITICAL | HIGH | MEDIUM | LOW
    AccountsAffected int
    RMFStep          string        // "Assess" | "Monitor" | "Implement" | etc.
    MinImpactLevel   ImpactLevel   // lowest DoD Cloud Computing SRG Impact Level (IL2/IL4/IL5/IL6) requiring this control for a Mission Owner
}
```

### Demo mode

`nist.DemoFindings()` in `internal/nist/demo.go` generates ~27 realistic findings across 6 control families. The compliance score is calculated from this data (currently ~41%, intentionally low for demo realism). When adding live AWS integration, introduce a `--demo` flag rather than removing the fake data path.

### Documentation

User-facing docs are an MkDocs Material site in `docs/` (config: `mkdocs.yml`), published to https://willj4945.github.io/cloudcomply/ by `.github/workflows/docs.yml`. Any change to commands, flags, output fields, or AWS API calls must update the matching page (`docs/usage/cli.md`, `docs/usage/json-schema.md`, `docs/aws/permissions.md`). `docs/ai-controls/`, `docs/iam-escalation/`, `docs/cloud-coverage/`, `docs/stig-srg/` and `docs/lab/` are internal planning and are excluded from the site.

## Common Commands

```bash
# Run the TUI
go run main.go

# Build
go build -ldflags="-s -w" -o cloudcomply .

# Cross-compile static binary for CloudShell
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o cloudcomply-linux-amd64 .

# Tidy dependencies
go mod tidy
```

## Coding Conventions

- Keep Bubble Tea `Model`, `Update`, and `View` concerns separated — business logic does not belong in `View()`
- `buildTable()` is a pure function: takes findings + filter, returns a new `table.Model`. Keep it that way.
- Styles are package-level `var` blocks using `lipgloss.NewStyle()`. Add new styles there, not inline.
- No hardcoded AWS credentials anywhere — ever.
- Error handling: explicit, not panic. If an AWS call fails, surface it in the TUI as a status message.
- No comments explaining *what* code does. Only add a comment when the *why* is non-obvious.
- Never put Claude session URLs or session IDs (`claude.ai/code/session_…`, `Claude-Session:` trailers) in commit messages, PR titles/bodies, comments, or any file. This is a public repo. A `Co-Authored-By: Claude …` trailer and a link to `https://claude.com/claude-code` are fine.

## What's Done

- [x] Bubble Tea dashboard with org summary + NIST compliance score (color-coded by threshold)
- [x] Findings browser with sortable table and left/right control family filter tabs
- [x] View switching (dashboard ↔ findings)
- [x] Realistic fake data generator (`demoFindings`)
- [x] `.gitignore` covering binaries, credentials, reports, and local Claude settings
- [x] README with CloudShell quick start, IAM policy, keybindings, and status table
- [x] Cobra CLI (`cmd/`): `cloudcomply` launches the TUI, `report nist --format table|json` for headless, persistent `--demo`
- [x] Live Security Hub + Organizations fetch (`internal/awsclient`)
- [x] Native-check foundation: `CheckResult`/`RollUp`, crosswalk, cross-account `Scan` engine with region- and account-scoped collectors (not yet wired into `cmd/fetch.go`)

## What's Next (Planned Order)

1. ~~**Cobra CLI structure**~~ (done) — `cmd/` package, `cloudcomply` launches TUI, subcommands for headless mode
2. **Finding detail pane** — press Enter on a table row to open a viewport showing full control description + RMF mapping + remediation guidance
3. ~~**Live Security Hub integration**~~ (done) — `internal/awsclient/` package, `GetFindings` with NIST standard filter + org scope, async tea.Cmd pattern
4. **Threat modeling wizard** — `huh` forms, STRIDE categories, Markdown output
5. **Report export** — `--format markdown|json|html`, output suitable for ATO evidence packages
6. **Stabilize headless JSON output** — lock the `report nist --format json` schema before anything automated depends on it; this becomes an on-disk contract once item 8 lands, not just a CLI convenience
7. **Scheduled Lambda execution** — thin handler (new `internal/lambda` or `cmd/lambda`) that calls the same `newFetcher`/`GetNISTFindings` path as `report nist` directly as a library, not by shelling out to the binary. Triggered by EventBridge Scheduler on a per-org cadence (daily/weekly/configurable). This is a separate deployable surface from the core binary — keep it additive, don't let it pull scheduling/AWS-deployment concerns into `cmd/` or `internal/tui`
8. **S3 result storage + drift detection** — one JSON object per run (`runs/{org-id}/{yyyy-mm-dd}/{unix-ts}.json`, plus a `latest.json` pointer per org); new `internal/drift` package with a pure `Compare(prev, curr []nist.Finding) []DriftEvent` function, no AWS SDK dependency, unit-testable like `buildTable()`
9. **Continuous control monitoring dashboard** — direction not yet decided (AWS-native QuickSight/Athena or CloudWatch metrics vs. a bespoke web app vs. a history/drift view added to the existing TUI). The bespoke-web-app option is the one path here that conflicts with the "no persistent install" constraint above — revisit once item 8 produces real drift data to look at

### AI workload controls (separate track)

Plan for native AU-12 / SC-7 / AC-6 checks on Bedrock and SageMaker, mapped to NIST 800-53, DoD SRG, NIST AI RMF and OWASP LLM Top 10: [docs/ai-controls/plan.md](docs/ai-controls/plan.md). Read it — and its Phase 0 recon report — before starting that work. Work it phase by phase; check its **Open decisions** table before starting a blocked phase, and record decisions and phase completion in the plan as they happen.

### IAM privilege-escalation path finder (separate track)

Per-account IAM escalation-path analysis (pure `internal/iampath` engine, `cloudcomply iam paths`, AC-6 results in `report nist`): [docs/iam-escalation/plan.md](docs/iam-escalation/plan.md). Same rules as the AI track — work it phase by phase and record decisions and phase completion in the plan. Its Phase 0b (wiring `Scan` into `cmd/fetch.go`) is shared with AI Phase 2; do it once.

### Identity access paths (separate track)

Who can reach which privileges in which account, from Entra ID through IAM Identity Center to the IAM role and what `iampath` says that role can become. It's delivered as AC-2/AC-5/AC-6 findings, a CSV/JSON access-review inventory (`cloudcomply iam access`) and a filtered Mermaid/DOT export, not a visual tool: [docs/identity-paths/plan.md](docs/identity-paths/plan.md). It builds on the IAM escalation track (reuses its IAM snapshot and `iampath.Result`, joined by role ARN), so its Phase 2 needs iam-escalation Phase 2. Same rules as the other tracks.

### Full cloud coverage (separate track)

Cover everything Prowler checks across AWS, containers and Kubernetes by reading in Prowler's OCSF output (plus Security Hub), and spend native effort on compliance depth, not check count: [docs/cloud-coverage/plan.md](docs/cloud-coverage/plan.md). Built-in checks are a short fixed list (foundations, data protection, EKS via the AWS API) admitted only through the plan's criteria; in-cluster Kubernetes and other clouds are read-in only. Order: roadmap #6, STIG/SRG Phases 1–2, Prowler ingest, roadmap #2, then the data/checks split (which absorbs the shared Phase 0b). Same rules as the other tracks.

### STIGs, SRGs and DoW frameworks (separate track)

Framework lenses (FedRAMP, SRG IL4/IL5 incl. FedRAMP+, CMMC L2 / NIST 800-171 r2) over the existing 800-53 results via CCIs and published mappings; STIG rule-level results with `.ckl`/`.cklb` export; attestations, inheritance (user-supplied AWS CRM), SPRS score and draft POA&M: [docs/stig-srg/plan.md](docs/stig-srg/plan.md). No new check engine; OS STIGs are read in from SCAP/Evaluate-STIG results. Per its D1, its Phases 1–2 (lenses, attestations, inheritance) come right after roadmap #6 and before the Prowler import; D1 holds the combined order. Same rules as the other tracks.

### Development lab org (supporting track)

A long-lived plain-Organizations AWS lab (management, security-tooling, log-archive, workload-good, workload-bad, eks-lab) that the other tracks test against: [docs/lab/plan.md](docs/lab/plan.md). Built from CloudFormation in `deploy/lab/`; every built-in check adds its pass case, fail case and `expected.json` entry in the same change. Anything saved from the lab is sanitized before it is committed — this repo is public. GovCloud comes later (STIG/SRG Phase 6).

## IAM Requirements (for live mode)

Run from a role in the Security Hub delegated admin account:

```
securityhub:GetFindings
securityhub:GetFindingStatistics
organizations:ListAccounts
organizations:ListOrganizationalUnitsForParent
organizations:DescribeOrganization
sts:GetCallerIdentity
sts:AssumeRole       (cross-account native checks: on role/cloudcomply-assessor)
account:ListRegions  (native checks: enabled-region discovery in the caller's own account)
```

Native checks assume the read-only `cloudcomply-assessor` role in every other account; its template, StackSet deployment and the caller policy are in [deploy/README.md](deploy/README.md). Any check that calls a new AWS action must add that action to `deploy/cloudformation/assessor-role.yaml` in the same change.

## Important Constraints

- **Static binary** — `CGO_ENABLED=0` is required for CloudShell. Do not introduce CGO dependencies.
- **No heavy frameworks** — keep dependencies minimal. One binary, fast startup.
- **Termux-friendly** — avoid mouse-dependent interactions; all navigation must work with keyboard only.
- **Report output is sensitive** — generated reports may contain real account IDs and finding details. The `reports/` and `output/` directories are gitignored. Do not log sensitive data to stdout in non-interactive mode.
- **No breaking the headless path** — any change to data structures must keep `--format json` output stable (once implemented).
