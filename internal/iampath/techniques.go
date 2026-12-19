package iampath

import (
	"sort"
	"strings"
)

// TechniqueKind says what a technique gives the actor.
type TechniqueKind string

const (
	// KindGrant makes a target principal admin-equivalent.
	KindGrant TechniqueKind = "grant"
	// KindBecome lets the actor act with a target principal's permissions.
	KindBecome TechniqueKind = "become"
)

// Technique is reviewer-facing metadata for one escalation primitive.
type Technique struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Kind        TechniqueKind `json:"kind"`
	Description string        `json:"description"`
	Remediation string        `json:"remediation"`
}

const (
	TechAttachPolicy        = "IAM-ATTACH-POLICY"
	TechPutInlinePolicy     = "IAM-PUT-INLINE-POLICY"
	TechCreatePolicyVersion = "IAM-CREATE-POLICY-VERSION"
	TechSetDefaultVersion   = "IAM-SET-DEFAULT-POLICY-VERSION"
	TechAddUserToGroup      = "IAM-ADD-USER-TO-GROUP"
	TechDeleteBoundary      = "IAM-DELETE-BOUNDARY"
	TechAssumeRole          = "STS-ASSUME-ROLE"
	TechUpdateTrust         = "IAM-UPDATE-ASSUME-ROLE-POLICY"
	TechCreateAccessKey     = "IAM-CREATE-ACCESS-KEY"
	TechLoginProfile        = "IAM-LOGIN-PROFILE"
)

const computeRoleRemediation = "Scope iam:PassRole to the specific roles this principal must pass, add an iam:PassedToService condition, and don't let it create compute in a service whose execution roles are more privileged than itself."

var grantRemediation = "Remove the IAM write action from this principal, or scope its Resource so it cannot target itself or principals it can act as; enforce a permissions boundary that denies IAM policy changes."

var catalog = []Technique{
	{TechAttachPolicy, "Attach a managed policy", KindGrant,
		"Attaches AdministratorAccess to the target user or role, or to a group it belongs to.", grantRemediation},
	{TechPutInlinePolicy, "Write an inline policy", KindGrant,
		"Writes an inline Allow *:* policy on the target user or role, or on a group it belongs to.", grantRemediation},
	{TechCreatePolicyVersion, "Create a new policy version", KindGrant,
		"Publishes a new default version of a customer-managed policy attached to the target, granting *:*.", grantRemediation},
	{TechSetDefaultVersion, "Activate an old policy version", KindGrant,
		"Makes a stored non-default version of an attached policy the default; that version already grants admin.", "Delete unused policy versions that grant more than the default, and restrict iam:SetDefaultPolicyVersion."},
	{TechAddUserToGroup, "Join an admin group", KindGrant,
		"Adds the target user to a group whose policies are admin-equivalent.", "Restrict iam:AddUserToGroup to non-privileged groups."},
	{TechDeleteBoundary, "Remove a permissions boundary", KindGrant,
		"Deletes the target's permissions boundary; its identity policies alone are admin-equivalent.", "Deny iam:Delete*PermissionsBoundary in the boundary itself and in the principal's policies."},
	{TechAssumeRole, "Assume a role", KindBecome,
		"Calls sts:AssumeRole on a role whose trust policy admits the actor.", "Tighten the role's trust policy to the principals that need it, with conditions such as MFA or source identity."},
	{TechUpdateTrust, "Rewrite a role's trust policy", KindBecome,
		"Rewrites the target role's trust policy to name the actor, then assumes the role.", "Restrict iam:UpdateAssumeRolePolicy to administrators."},
	{TechCreateAccessKey, "Create another user's access key", KindBecome,
		"Creates an access key for the target user and uses it.", "Restrict iam:CreateAccessKey to the caller's own user (Resource arn:...:user/${aws:username})."},
	{TechLoginProfile, "Set another user's console password", KindBecome,
		"Creates or resets the target user's console password and signs in as them.", "Restrict iam:CreateLoginProfile and iam:UpdateLoginProfile to administrators."},
	{"PASSROLE-LAMBDA", "Pass a role to a new Lambda function", KindBecome,
		"Creates a Lambda function with the target role and runs it.", computeRoleRemediation},
	{"PASSROLE-EC2", "Pass a role to a new EC2 instance", KindBecome,
		"Launches an instance with the target role's instance profile and reads its credentials.", computeRoleRemediation},
	{"PASSROLE-CLOUDFORMATION", "Pass a role to a new CloudFormation stack", KindBecome,
		"Creates a stack that runs as the target role and provisions anything it allows.", computeRoleRemediation},
	{"PASSROLE-GLUE", "Pass a role to a Glue job or dev endpoint", KindBecome,
		"Runs Glue code as the target role.", computeRoleRemediation},
	{"PASSROLE-CODEBUILD", "Pass a role to a new CodeBuild project", KindBecome,
		"Runs a build as the target role.", computeRoleRemediation},
	{"PASSROLE-SAGEMAKER", "Pass a role to a SageMaker notebook", KindBecome,
		"Creates a notebook instance with the target role and opens it.", computeRoleRemediation},
	{"PASSROLE-ECS", "Pass a role to an ECS task", KindBecome,
		"Runs an ECS task with the target role as its task role.", computeRoleRemediation},
}

// Catalog returns every technique the engine evaluates.
func Catalog() []Technique {
	return append([]Technique(nil), catalog...)
}

type passRoleTechnique struct {
	id         string
	service    string     // service principal the target role must trust
	actionSets [][]string // any one complete set is enough
}

var passRoleTechniques = []passRoleTechnique{
	{"PASSROLE-LAMBDA", "lambda.amazonaws.com", [][]string{
		{"lambda:CreateFunction", "lambda:InvokeFunction"},
		{"lambda:CreateFunction", "lambda:CreateEventSourceMapping"},
	}},
	{"PASSROLE-EC2", "ec2.amazonaws.com", [][]string{{"ec2:RunInstances"}}},
	{"PASSROLE-CLOUDFORMATION", "cloudformation.amazonaws.com", [][]string{{"cloudformation:CreateStack"}}},
	{"PASSROLE-GLUE", "glue.amazonaws.com", [][]string{
		{"glue:CreateDevEndpoint"},
		{"glue:CreateJob", "glue:StartJobRun"},
	}},
	{"PASSROLE-CODEBUILD", "codebuild.amazonaws.com", [][]string{{"codebuild:CreateProject", "codebuild:StartBuild"}}},
	{"PASSROLE-SAGEMAKER", "sagemaker.amazonaws.com", [][]string{{"sagemaker:CreateNotebookInstance", "sagemaker:CreatePresignedNotebookInstanceUrl"}}},
	{"PASSROLE-ECS", "ecs-tasks.amazonaws.com", [][]string{{"ecs:RegisterTaskDefinition", "ecs:RunTask"}}},
}

// Step is one technique applied by Actor to Target. Resource is what the
// actions were evaluated against when it differs from Target (a group or a
// managed policy).
type Step struct {
	Technique  string   `json:"technique"`
	Actor      string   `json:"actor"`
	Target     string   `json:"target"`
	Resource   string   `json:"resource,omitempty"`
	Actions    []string `json:"actions"`
	Confidence Decision `json:"confidence"`
}

// candidate is the best way one technique achieves its effect, kept only
// when its decision isn't Deny.
type candidate struct {
	resource string
	actions  []string
	d        Decision
}

func (c *candidate) offer(resource string, actions []string, d Decision) {
	if d > c.d {
		*c = candidate{resource, actions, d}
	}
}

func (c candidate) step(tech string, actor, target *subject) (Step, bool) {
	if c.d == Deny {
		return Step{}, false
	}
	res := c.resource
	if res == target.ARN {
		res = ""
	}
	return Step{Technique: tech, Actor: actor.ARN, Target: target.ARN, Resource: res, Actions: c.actions, Confidence: c.d}, true
}

// grantActions is every action a grant technique needs; an actor allowed
// none of them on any resource can't grant anything.
var grantActions = []string{
	"iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
	"iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy",
	"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AddUserToGroup",
	"iam:DeleteUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
}

// onAny is decide(sub, action, AnyResource), cached. Deny here means Deny
// on every concrete resource too, so it is a sound pre-filter.
func (ix *index) onAny(sub *subject, action string) Decision {
	m := ix.anyRes[sub]
	if m == nil {
		m = map[string]Decision{}
		ix.anyRes[sub] = m
	}
	d, ok := m[action]
	if !ok {
		d = decide(sub, action, AnyResource)
		m[action] = d
	}
	return d
}

func (ix *index) mayGrant(actor *subject) bool {
	for _, a := range grantActions {
		if ix.onAny(actor, a) != Deny {
			return true
		}
	}
	return false
}

// policyGrantFloor is how surely x becomes admin once Allow *:* is added
// to its identity policies (it can't if a boundary or Deny prevents it).
func (ix *index) policyGrantFloor(x *subject) Decision {
	d, ok := ix.grantFloor[x]
	if !ok {
		d = adminIfGranted(x, allowAll, false)
		ix.grantFloor[x] = d
	}
	return d
}

// grantSteps lists every way actor can make x admin-equivalent.
func (ix *index) grantSteps(actor, x *subject) []Step {
	if !ix.mayGrant(actor) {
		return nil
	}
	var out []Step
	add := func(tech string, c candidate) {
		if s, ok := c.step(tech, actor, x); ok {
			out = append(out, s)
		}
	}

	viaPolicy := ix.policyGrantFloor(x)
	if viaPolicy != Deny {
		principalAct := map[Kind][2]string{
			KindUser: {"iam:AttachUserPolicy", "iam:PutUserPolicy"},
			KindRole: {"iam:AttachRolePolicy", "iam:PutRolePolicy"},
		}[x.Kind]
		groupAct := [2]string{"iam:AttachGroupPolicy", "iam:PutGroupPolicy"}
		for i, tech := range []string{TechAttachPolicy, TechPutInlinePolicy} {
			var c candidate
			c.offer(x.ARN, []string{principalAct[i]}, minDecision(decide(actor, principalAct[i], x.ARN), viaPolicy))
			for _, g := range x.groups {
				c.offer(g.ARN, []string{groupAct[i]}, minDecision(decide(actor, groupAct[i], g.ARN), viaPolicy))
			}
			add(tech, c)
		}

		var c candidate
		for _, mp := range x.attached {
			if !mp.AWSManaged {
				c.offer(mp.ARN, []string{"iam:CreatePolicyVersion"}, minDecision(decide(actor, "iam:CreatePolicyVersion", mp.ARN), viaPolicy))
			}
		}
		add(TechCreatePolicyVersion, c)
	}

	var setDefault candidate
	for _, mp := range x.attached {
		if mp.AWSManaged {
			continue
		}
		for _, v := range sortedVersions(mp) {
			if v == mp.DefaultVersion {
				continue
			}
			if g := adminIfGranted(x, mp.Versions[v].Statements, false); g != Deny {
				setDefault.offer(mp.ARN, []string{"iam:SetDefaultPolicyVersion"}, minDecision(decide(actor, "iam:SetDefaultPolicyVersion", mp.ARN), g))
			}
		}
	}
	add(TechSetDefaultVersion, setDefault)

	if x.Kind == KindUser {
		var c candidate
		for _, g := range ix.allGroups {
			if ix.groupMember(x, g) {
				continue
			}
			if gd := adminIfGranted(x, ix.groupStmts[g], false); gd != Deny {
				c.offer(g.ARN, []string{"iam:AddUserToGroup"}, minDecision(decide(actor, "iam:AddUserToGroup", g.ARN), gd))
			}
		}
		add(TechAddUserToGroup, c)
	}

	if x.hasBoundary {
		act := "iam:DeleteRolePermissionsBoundary"
		if x.Kind == KindUser {
			act = "iam:DeleteUserPermissionsBoundary"
		}
		var c candidate
		if gd := adminIfGranted(x, nil, true); gd != Deny {
			c.offer(x.ARN, []string{act}, minDecision(decide(actor, act, x.ARN), gd))
		}
		add(TechDeleteBoundary, c)
	}
	return out
}

// becomeCaps is what an actor can do regardless of target, computed once
// per actor so the per-pair work in becomeSteps stays small.
type becomeCaps struct {
	createKey, createLogin, updateLogin, assume, updateTrust bool
	passRole                                                 bool
	compute                                                  []candidate // per passRoleTechniques entry
}

func (ix *index) capsFor(actor *subject) *becomeCaps {
	if c, ok := ix.caps[actor]; ok {
		return c
	}
	may := func(a string) bool { return ix.onAny(actor, a) != Deny }
	c := &becomeCaps{
		createKey:   may("iam:CreateAccessKey"),
		createLogin: may("iam:CreateLoginProfile"),
		updateLogin: may("iam:UpdateLoginProfile"),
		assume:      may("sts:AssumeRole"),
		updateTrust: may("iam:UpdateAssumeRolePolicy"),
		passRole:    may("iam:PassRole"),
	}
	if c.passRole {
		c.compute = make([]candidate, len(passRoleTechniques))
		for i, pr := range passRoleTechniques {
			for _, set := range pr.actionSets {
				d := Allow
				for _, a := range set {
					d = minDecision(d, ix.onAny(actor, a))
				}
				c.compute[i].offer("", append([]string{"iam:PassRole"}, set...), d)
			}
		}
	}
	ix.caps[actor] = c
	return c
}

// becomeSteps lists every way actor can act as t.
func (ix *index) becomeSteps(actor, t *subject) []Step {
	if actor == t {
		return nil
	}
	caps := ix.capsFor(actor)
	var out []Step
	add := func(tech string, c candidate) {
		if s, ok := c.step(tech, actor, t); ok {
			out = append(out, s)
		}
	}
	try := func(c *candidate, ok bool, action string) {
		if ok {
			c.offer(t.ARN, []string{action}, decide(actor, action, t.ARN))
		}
	}

	if t.Kind == KindUser {
		if caps.createKey {
			var c candidate
			try(&c, true, "iam:CreateAccessKey")
			add(TechCreateAccessKey, c)
		}
		if caps.createLogin || caps.updateLogin {
			var c candidate
			try(&c, caps.createLogin, "iam:CreateLoginProfile")
			try(&c, caps.updateLogin, "iam:UpdateLoginProfile")
			add(TechLoginProfile, c)
		}
		return out
	}

	explicit, account := ix.trustAWS(t, actor.ARN)
	if explicit != Deny || (account != Deny && caps.assume) || caps.updateTrust {
		denied := ix.assumeExplicitlyDenied(actor, t)
		var assume candidate
		if explicit != Deny && !denied {
			assume.offer(t.ARN, []string{"sts:AssumeRole"}, explicit)
		}
		if account != Deny && caps.assume {
			assume.offer(t.ARN, []string{"sts:AssumeRole"}, minDecision(account, decide(actor, "sts:AssumeRole", t.ARN)))
		}
		add(TechAssumeRole, assume)

		// A trust policy naming the actor's own ARN needs no identity-side
		// sts:AssumeRole in the same account, so rewriting it is enough.
		var update candidate
		try(&update, caps.updateTrust && !denied, "iam:UpdateAssumeRolePolicy")
		add(TechUpdateTrust, update)
	}

	for i, pr := range passRoleTechniques {
		if !caps.passRole || caps.compute[i].d == Deny {
			continue
		}
		c := caps.compute[i]
		c.resource = t.ARN
		c.d = minDecision(c.d, trustService(t, pr.service))
		if c.d == Deny {
			continue
		}
		c.d = minDecision(c.d, decide(actor, "iam:PassRole", t.ARN))
		add(pr.id, c)
	}
	return out
}

func (ix *index) assumeExplicitlyDenied(actor, t *subject) bool {
	u := actor.username()
	return explicitlyDenied(actor.identity, "sts:AssumeRole", t.ARN, u) ||
		(actor.hasBoundary && explicitlyDenied(actor.boundary, "sts:AssumeRole", t.ARN, u))
}

// trustAWS evaluates t's trust policy for an AWS principal in the same
// account. explicit is how surely a statement naming actorARN admits it
// (enough on its own); account is how surely a statement naming the
// account, its root or "*" admits it (still needs an identity Allow).
func (ix *index) trustAWS(t *subject, actorARN string) (explicit, account Decision) {
	if t.Trust == nil {
		return Deny, Deny
	}
	root := ":iam::" + ix.account + ":root"
	capped := false
	for _, st := range t.Trust.Statements {
		if st.Principal == nil || !actionMatches(&st, "sts:AssumeRole") {
			continue
		}
		named, acct := st.Principal.Any, st.Principal.Any
		for _, a := range st.Principal.AWS {
			switch {
			case a == actorARN:
				named = true
			case a == ix.account || (strings.HasPrefix(a, "arn:") && strings.HasSuffix(a, root)):
				acct = true
			}
		}
		if !named && !acct {
			continue
		}
		d := Allow
		if st.HasCondition {
			d = Conditional
		}
		switch {
		case st.Effect == EffectDeny && d == Allow:
			return Deny, Deny
		case st.Effect == EffectDeny:
			capped = true
		case named:
			explicit = maxDecision(explicit, d)
		default:
			account = maxDecision(account, d)
		}
	}
	if capped {
		explicit, account = minDecision(explicit, Conditional), minDecision(account, Conditional)
	}
	return explicit, account
}

// trustService reports how surely t's trust policy lets service assume it.
func trustService(t *subject, service string) Decision {
	if t.Trust == nil {
		return Deny
	}
	d, capped := Deny, false
	for _, st := range t.Trust.Statements {
		if st.Principal == nil || !actionMatches(&st, "sts:AssumeRole") {
			continue
		}
		if !st.Principal.Any && !hasLiteral(st.Principal.Service, service) {
			continue
		}
		switch {
		case st.Effect == EffectDeny && !st.HasCondition:
			return Deny
		case st.Effect == EffectDeny:
			capped = true
		case st.HasCondition:
			d = maxDecision(d, Conditional)
		default:
			d = Allow
		}
	}
	if capped {
		return minDecision(d, Conditional)
	}
	return d
}

func sortedVersions(mp *ManagedPolicy) []string {
	vs := make([]string, 0, len(mp.Versions))
	for v := range mp.Versions {
		vs = append(vs, v)
	}
	sort.Strings(vs)
	return vs
}
