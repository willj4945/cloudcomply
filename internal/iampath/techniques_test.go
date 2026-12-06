package iampath

import (
	"sort"
	"strings"
	"testing"
)

const (
	tAcct = "111122223333"
	tIAM  = "arn:aws:iam::" + tAcct + ":"
	tRoot = tIAM + "root"
)

var adminPolicy = managed("arn:aws:iam::aws:policy/AdministratorAccess", "AdministratorAccess", true, allowStmt([]string{"*"}, "*"))

func userARN(n string) string  { return tIAM + "user/" + n }
func roleARN(n string) string  { return tIAM + "role/" + n }
func groupARN(n string) string { return tIAM + "group/" + n }

func user(name string, stmts ...Statement) Principal {
	p := Principal{ARN: userARN(name), Name: name}
	if len(stmts) > 0 {
		p.Inline = []Document{doc(stmts...)}
	}
	return p
}

func role(name string, trust *Document, stmts ...Statement) Principal {
	p := user(name, stmts...)
	p.ARN, p.Trust = roleARN(name), trust
	return p
}

func adminRole(name string, trust *Document) Principal {
	r := role(name, trust)
	r.Attached = []string{adminPolicy.ARN}
	return r
}

func adminUser(name string) Principal {
	u := user(name)
	u.Attached = []string{adminPolicy.ARN}
	return u
}

func snapshot(users, roles []Principal, groups []Group, pols ...ManagedPolicy) Snapshot {
	return Snapshot{Account: tAcct, Partition: "aws", Users: users, Roles: roles, Groups: groups,
		Policies: append([]ManagedPolicy{adminPolicy}, pols...)}
}

func pathFrom(r Result, src string) (Path, bool) {
	for _, p := range r.Paths {
		if p.Source == src {
			return p, true
		}
	}
	return Path{}, false
}

func techniques(p Path) string {
	var ids []string
	for _, s := range p.Steps {
		ids = append(ids, s.Technique)
	}
	return strings.Join(ids, ">")
}

type techCase struct {
	name   string
	snap   Snapshot
	source string
	want   string // techniques joined by ">", "" for no path
	conf   Decision
}

func techniqueCases() []techCase {
	limitedV1 := doc(allowStmt([]string{"s3:GetObject"}, "*"))
	versioned := ManagedPolicy{
		ARN: tIAM + "policy/AppPolicy", Name: "AppPolicy", DefaultVersion: "v2",
		Versions: map[string]Document{"v1": doc(allowStmt([]string{"*"}, "*")), "v2": limitedV1},
	}
	s3Boundary := managed(tIAM+"policy/S3Only", "S3Only", false, allowStmt([]string{"s3:*"}, "*"))
	s3BoundaryDeletable := managed(tIAM+"policy/S3OnlyDeletable", "S3OnlyDeletable", false,
		allowStmt([]string{"s3:*"}, "*"), allowStmt([]string{"iam:DeleteUserPermissionsBoundary"}, userARN("u")))
	selfEditPolicy := managed(tIAM+"policy/SelfEdit", "SelfEdit", false,
		allowStmt([]string{"iam:CreatePolicyVersion"}, tIAM+"policy/SelfEdit"))

	cases := []techCase{
		{name: "attach user policy to self",
			snap:   snapshot([]Principal{user("u", allowStmt([]string{"iam:AttachUserPolicy"}, userARN("u")))}, nil, nil),
			source: userARN("u"), want: TechAttachPolicy, conf: Allow},
		{name: "attach group policy to own group",
			snap: snapshot([]Principal{func() Principal {
				u := user("u", allowStmt([]string{"iam:AttachGroupPolicy"}, groupARN("devs")))
				u.Groups = []string{"devs"}
				return u
			}()}, nil, []Group{{ARN: groupARN("devs"), Name: "devs"}}),
			source: userARN("u"), want: TechAttachPolicy, conf: Allow},
		{name: "attach blocked by explicit deny",
			snap: snapshot([]Principal{user("u",
				allowStmt([]string{"iam:AttachUserPolicy"}, userARN("u")), deny([]string{"iam:Attach*"}, "*"))}, nil, nil),
			source: userARN("u")},
		{name: "attach blocked by boundary",
			snap: snapshot([]Principal{func() Principal {
				u := user("u", allowStmt([]string{"iam:AttachUserPolicy"}, userARN("u")))
				u.Boundary = s3Boundary.ARN
				return u
			}()}, nil, nil, s3Boundary),
			source: userARN("u")},
		{name: "attach scoped to another user",
			snap:   snapshot([]Principal{user("u", allowStmt([]string{"iam:AttachUserPolicy"}, userARN("other"))), user("other")}, nil, nil),
			source: userARN("u")},
		{name: "put inline policy on own role",
			snap:   snapshot(nil, []Principal{role("r", nil, allowStmt([]string{"iam:PutRolePolicy"}, roleARN("r")))}, nil),
			source: roleARN("r"), want: TechPutInlinePolicy, conf: Allow},
		{name: "create policy version on own customer-managed policy",
			snap: snapshot([]Principal{func() Principal {
				u := user("u")
				u.Attached = []string{selfEditPolicy.ARN}
				return u
			}()}, nil, nil, selfEditPolicy),
			source: userARN("u"), want: TechCreatePolicyVersion, conf: Allow},
		{name: "create policy version on AWS-managed policy is impossible",
			snap: snapshot([]Principal{func() Principal {
				u := user("u", allowStmt([]string{"iam:CreatePolicyVersion"}, "*"))
				u.Attached = []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"}
				return u
			}()}, nil, nil, managed("arn:aws:iam::aws:policy/ReadOnlyAccess", "ReadOnlyAccess", true, allowStmt([]string{"iam:Get*"}, "*"))),
			source: userARN("u")},
		{name: "set default version to a stored admin version",
			snap: snapshot([]Principal{func() Principal {
				u := user("u", allowStmt([]string{"iam:SetDefaultPolicyVersion"}, versioned.ARN))
				u.Attached = []string{versioned.ARN}
				return u
			}()}, nil, nil, versioned),
			source: userARN("u"), want: TechSetDefaultVersion, conf: Allow},
		{name: "set default version with no admin version",
			snap: snapshot([]Principal{func() Principal {
				u := user("u", allowStmt([]string{"iam:SetDefaultPolicyVersion"}, "*"))
				u.Attached = []string{tIAM + "policy/Plain"}
				return u
			}()}, nil, nil, ManagedPolicy{ARN: tIAM + "policy/Plain", Name: "Plain", DefaultVersion: "v2",
				Versions: map[string]Document{"v1": limitedV1, "v2": limitedV1}}),
			source: userARN("u")},
		{name: "add self to admin group",
			snap: snapshot([]Principal{user("u", allowStmt([]string{"iam:AddUserToGroup"}, groupARN("admins")))}, nil,
				[]Group{{ARN: groupARN("admins"), Name: "admins", Attached: []string{adminPolicy.ARN}}}),
			source: userARN("u"), want: TechAddUserToGroup, conf: Allow},
		{name: "add self to non-admin group",
			snap: snapshot([]Principal{user("u", allowStmt([]string{"iam:AddUserToGroup"}, "*"))}, nil,
				[]Group{{ARN: groupARN("readers"), Name: "readers", Inline: []Document{doc(allowStmt([]string{"s3:Get*"}, "*"))}}}),
			source: userARN("u")},
		{name: "delete own permissions boundary",
			snap: snapshot([]Principal{func() Principal {
				u := adminUser("u")
				u.Boundary = s3BoundaryDeletable.ARN
				return u
			}()}, nil, nil, s3BoundaryDeletable),
			source: userARN("u"), want: TechDeleteBoundary, conf: Allow},
		{name: "boundary that forbids its own deletion",
			snap: snapshot([]Principal{func() Principal {
				u := adminUser("u")
				u.Boundary = s3Boundary.ARN
				return u
			}()}, nil, nil, s3Boundary),
			source: userARN("u")},
		{name: "assume role whose trust names the actor",
			snap:   snapshot([]Principal{user("u")}, []Principal{adminRole("admin", trustAWSPrincipals(userARN("u")))}, nil),
			source: userARN("u"), want: TechAssumeRole, conf: Allow},
		{name: "assume role with account trust and identity allow",
			snap: snapshot([]Principal{user("u", allowStmt([]string{"sts:AssumeRole"}, roleARN("admin")))},
				[]Principal{adminRole("admin", trustAWSPrincipals(tRoot))}, nil),
			source: userARN("u"), want: TechAssumeRole, conf: Allow},
		{name: "assume role with bare account-ID trust and identity allow",
			snap: snapshot([]Principal{user("u", allowStmt([]string{"sts:*"}, "*"))},
				[]Principal{adminRole("admin", trustAWSPrincipals(tAcct))}, nil),
			source: userARN("u"), want: TechAssumeRole, conf: Allow},
		{name: "assume role with account trust but no identity allow",
			snap:   snapshot([]Principal{user("u")}, []Principal{adminRole("admin", trustAWSPrincipals(tRoot))}, nil),
			source: userARN("u")},
		{name: "assume role naming the actor but identity denies",
			snap: snapshot([]Principal{user("u", deny([]string{"sts:AssumeRole"}, "*"))},
				[]Principal{adminRole("admin", trustAWSPrincipals(userARN("u")))}, nil),
			source: userARN("u")},
		{name: "assume role whose trust denies the actor",
			snap: snapshot([]Principal{user("u")}, []Principal{adminRole("admin", &Document{Statements: []Statement{
				{Effect: EffectAllow, Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{AWS: []string{userARN("u")}}},
				{Effect: EffectDeny, Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{Any: true}},
			}})}, nil),
			source: userARN("u")},
		{name: "assume role with MFA-conditioned trust",
			snap: snapshot([]Principal{user("u")}, []Principal{adminRole("admin", &Document{Statements: []Statement{
				{Effect: EffectAllow, Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{AWS: []string{userARN("u")}}, HasCondition: true},
			}})}, nil),
			source: userARN("u"), want: TechAssumeRole, conf: Conditional},
		{name: "rewrite an admin role's trust",
			snap: snapshot([]Principal{user("u", allowStmt([]string{"iam:UpdateAssumeRolePolicy"}, roleARN("admin")))},
				[]Principal{adminRole("admin", trustServices("ec2.amazonaws.com"))}, nil),
			source: userARN("u"), want: TechUpdateTrust, conf: Allow},
		{name: "create an admin user's access key",
			snap:   snapshot([]Principal{user("u", allowStmt([]string{"iam:CreateAccessKey"}, userARN("*"))), adminUser("root-ish")}, nil, nil),
			source: userARN("u"), want: TechCreateAccessKey, conf: Allow},
		{name: "access keys scoped to self",
			snap:   snapshot([]Principal{user("u", allowStmt([]string{"iam:CreateAccessKey"}, tIAM+"user/${aws:username}")), adminUser("root-ish")}, nil, nil),
			source: userARN("u")},
		{name: "reset an admin user's console password",
			snap:   snapshot([]Principal{user("u", allowStmt([]string{"iam:UpdateLoginProfile"}, "*")), adminUser("root-ish")}, nil, nil),
			source: userARN("u"), want: TechLoginProfile, conf: Allow},
		{name: "modify a role, then assume it",
			snap: snapshot([]Principal{user("u", allowStmt([]string{"iam:AttachRolePolicy"}, roleARN("app")))},
				[]Principal{role("app", trustAWSPrincipals(userARN("u")))}, nil),
			source: userARN("u"), want: TechAttachPolicy + ">" + TechAssumeRole, conf: Allow},
	}

	for _, pr := range passRoleTechniques {
		actions := append([]string{"iam:PassRole"}, pr.actionSets[0]...)
		cases = append(cases,
			techCase{name: pr.id + " positive",
				snap:   snapshot([]Principal{user("u", allowStmt(actions, "*"))}, []Principal{adminRole("exec", trustServices(pr.service))}, nil),
				source: userARN("u"), want: pr.id, conf: Allow},
			techCase{name: pr.id + " role trusts another service",
				snap:   snapshot([]Principal{user("u", allowStmt(actions, "*"))}, []Principal{adminRole("exec", trustServices("example.amazonaws.com"))}, nil),
				source: userARN("u")},
			techCase{name: pr.id + " missing the last compute action",
				snap:   snapshot([]Principal{user("u", allowStmt(actions[:len(actions)-1], "*"))}, []Principal{adminRole("exec", trustServices(pr.service))}, nil),
				source: userARN("u")},
			techCase{name: pr.id + " PassRole with iam:PassedToService condition",
				snap: snapshot([]Principal{user("u",
					allowStmt(actions[1:], "*"), conditional(allowStmt([]string{"iam:PassRole"}, "*")))},
					[]Principal{adminRole("exec", trustServices(pr.service))}, nil),
				source: userARN("u"), want: pr.id, conf: Conditional},
		)
	}
	return cases
}

func TestTechniques(t *testing.T) {
	for _, tc := range techniqueCases() {
		t.Run(tc.name, func(t *testing.T) {
			res := FindPaths(tc.snap, Options{})
			p, ok := pathFrom(res, tc.source)
			if tc.want == "" {
				if ok {
					t.Fatalf("unexpected path %s: %+v", techniques(p), p)
				}
				return
			}
			if !ok {
				t.Fatalf("no path from %s, want %s (warnings %v)", tc.source, tc.want, res.Warnings)
			}
			if got := techniques(p); got != tc.want || p.Confidence != tc.conf {
				t.Errorf("path = %s (%v), want %s (%v)", got, p.Confidence, tc.want, tc.conf)
			}
		})
	}
}

// Every technique in the catalog must have at least one positive case.
func TestTechniques_CatalogCovered(t *testing.T) {
	covered := map[string]bool{}
	for _, tc := range techniqueCases() {
		for _, id := range strings.Split(tc.want, ">") {
			covered[id] = true
		}
	}
	var missing []string
	for _, tech := range Catalog() {
		if !covered[tech.ID] {
			missing = append(missing, tech.ID)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("techniques without a positive test case: %v", missing)
	}
}

func TestCatalog_WellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, tech := range Catalog() {
		if seen[tech.ID] {
			t.Errorf("duplicate technique %s", tech.ID)
		}
		seen[tech.ID] = true
		if tech.Name == "" || tech.Description == "" || tech.Remediation == "" {
			t.Errorf("%s: missing name, description or remediation", tech.ID)
		}
		if tech.Kind != KindGrant && tech.Kind != KindBecome {
			t.Errorf("%s: invalid kind %q", tech.ID, tech.Kind)
		}
	}
	for _, pr := range passRoleTechniques {
		if !seen[pr.id] {
			t.Errorf("PassRole technique %s missing from catalog", pr.id)
		}
	}
}
