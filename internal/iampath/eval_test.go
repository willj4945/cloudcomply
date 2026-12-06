package iampath

import "testing"

func deny(actions []string, resources ...string) Statement {
	return Statement{Effect: EffectDeny, Actions: actions, Resources: resources}
}

func conditional(s Statement) Statement {
	s.HasCondition = true
	return s
}

func TestEvaluate(t *testing.T) {
	const roleARN = "arn:aws:iam::1:role/app"
	tests := []struct {
		name     string
		stmts    []Statement
		action   string
		resource string
		user     string
		want     Decision
	}{
		{"implicit deny", nil, "iam:PassRole", roleARN, "", Deny},
		{"allow", []Statement{allowStmt([]string{"iam:PassRole"}, roleARN)}, "iam:PassRole", roleARN, "", Allow},
		{"action is case-insensitive", []Statement{allowStmt([]string{"IAM:passrole"}, roleARN)}, "iam:PassRole", roleARN, "", Allow},
		{"resource mismatch", []Statement{allowStmt([]string{"iam:PassRole"}, "arn:aws:iam::1:role/other")}, "iam:PassRole", roleARN, "", Deny},
		{"explicit deny beats allow", []Statement{
			allowStmt([]string{"*"}, "*"), deny([]string{"iam:*"}, "*"),
		}, "iam:PassRole", roleARN, "", Deny},
		{"conditional allow", []Statement{conditional(allowStmt([]string{"iam:PassRole"}, "*"))}, "iam:PassRole", roleARN, "", Conditional},
		{"unconditional allow beats conditional allow", []Statement{
			conditional(allowStmt([]string{"iam:PassRole"}, "*")), allowStmt([]string{"iam:PassRole"}, "*"),
		}, "iam:PassRole", roleARN, "", Allow},
		{"conditional deny caps allow", []Statement{
			allowStmt([]string{"*"}, "*"), conditional(deny([]string{"iam:PassRole"}, "*")),
		}, "iam:PassRole", roleARN, "", Conditional},
		{"conditional deny without allow stays deny", []Statement{
			conditional(deny([]string{"iam:PassRole"}, "*")),
		}, "iam:PassRole", roleARN, "", Deny},
		{"NotAction allow excludes listed", []Statement{
			{Effect: EffectAllow, NotActions: []string{"iam:*"}, Resources: []string{"*"}},
		}, "iam:PassRole", roleARN, "", Deny},
		{"NotAction allow includes others", []Statement{
			{Effect: EffectAllow, NotActions: []string{"iam:*"}, Resources: []string{"*"}},
		}, "s3:GetObject", "arn:aws:s3:::b/k", "", Allow},
		{"NotResource allow", []Statement{
			{Effect: EffectAllow, Actions: []string{"iam:PassRole"}, NotResources: []string{"arn:aws:iam::1:role/admin*"}},
		}, "iam:PassRole", roleARN, "", Allow},
		{"NotResource excludes", []Statement{
			{Effect: EffectAllow, Actions: []string{"iam:PassRole"}, NotResources: []string{"arn:aws:iam::1:role/*"}},
		}, "iam:PassRole", roleARN, "", Deny},
		{"statement with neither Action nor NotAction matches nothing", []Statement{
			{Effect: EffectAllow, Resources: []string{"*"}},
		}, "iam:PassRole", roleARN, "", Deny},
		{"aws:username substitution", []Statement{
			allowStmt([]string{"iam:CreateAccessKey"}, "arn:aws:iam::1:user/${aws:username}"),
		}, "iam:CreateAccessKey", "arn:aws:iam::1:user/alice", "alice", Allow},
		{"aws:username for someone else", []Statement{
			allowStmt([]string{"iam:CreateAccessKey"}, "arn:aws:iam::1:user/${aws:username}"),
		}, "iam:CreateAccessKey", "arn:aws:iam::1:user/bob", "alice", Deny},
		{"unknown variable is conditional", []Statement{
			allowStmt([]string{"s3:GetObject"}, "arn:aws:s3:::b/${aws:PrincipalTag/team}/*"),
		}, "s3:GetObject", "arn:aws:s3:::b/x/k", "", Conditional},
		{"AnyResource: scoped allow is satisfiable", []Statement{
			allowStmt([]string{"lambda:CreateFunction"}, "arn:aws:lambda:*:1:function:app-*"),
		}, "lambda:CreateFunction", AnyResource, "", Allow},
		{"AnyResource: scoped deny is avoidable", []Statement{
			allowStmt([]string{"lambda:*"}, "*"), deny([]string{"lambda:CreateFunction"}, "arn:aws:lambda:*:1:function:prod-*"),
		}, "lambda:CreateFunction", AnyResource, "", Allow},
		{"AnyResource: deny on * blocks", []Statement{
			allowStmt([]string{"lambda:*"}, "*"), deny([]string{"lambda:CreateFunction"}, "*"),
		}, "lambda:CreateFunction", AnyResource, "", Deny},
		{"AnyResource: NotResource * excludes everything", []Statement{
			{Effect: EffectAllow, Actions: []string{"lambda:*"}, NotResources: []string{"*"}},
		}, "lambda:CreateFunction", AnyResource, "", Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evaluate(tt.stmts, tt.action, tt.resource, tt.user); got != tt.want {
				t.Errorf("evaluate = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecideWith_Boundary(t *testing.T) {
	admin := []Statement{allowStmt([]string{"*"}, "*")}
	tests := []struct {
		name     string
		identity []Statement
		boundary []Statement
		has      bool
		action   string
		want     Decision
	}{
		{"no boundary", admin, nil, false, "iam:PassRole", Allow},
		{"boundary allows", admin, []Statement{allowStmt([]string{"iam:*"}, "*")}, true, "iam:PassRole", Allow},
		{"boundary lacks action", admin, []Statement{allowStmt([]string{"s3:*"}, "*")}, true, "iam:PassRole", Deny},
		{"boundary denies", admin, []Statement{allowStmt([]string{"*"}, "*"), deny([]string{"iam:*"}, "*")}, true, "iam:PassRole", Deny},
		{"boundary does not grant", nil, []Statement{allowStmt([]string{"*"}, "*")}, true, "iam:PassRole", Deny},
		{"conditional boundary", admin, []Statement{conditional(allowStmt([]string{"iam:*"}, "*"))}, true, "iam:PassRole", Conditional},
		{"empty boundary denies everything", admin, nil, true, "iam:PassRole", Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decideWith(tt.identity, tt.boundary, tt.has, "", tt.action, "*"); got != tt.want {
				t.Errorf("decideWith = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAdminDecision(t *testing.T) {
	tests := []struct {
		name  string
		stmts []Statement
		want  Decision
	}{
		{"AdministratorAccess", []Statement{allowStmt([]string{"*"}, "*")}, Allow},
		{"iam:* only is not admin", []Statement{allowStmt([]string{"iam:*", "sts:*"}, "*")}, Deny},
		{"PowerUserAccess-style NotAction is not admin", []Statement{
			{Effect: EffectAllow, NotActions: []string{"iam:*", "organizations:*", "account:*"}, Resources: []string{"*"}},
		}, Deny},
		{"admin with IAM denied is not admin", []Statement{allowStmt([]string{"*"}, "*"), deny([]string{"iam:*"}, "*")}, Deny},
		{"admin behind MFA is conditional", []Statement{conditional(allowStmt([]string{"*"}, "*"))}, Conditional},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := adminDecision(tt.stmts, nil, false, ""); got != tt.want {
				t.Errorf("adminDecision = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecisionText(t *testing.T) {
	for _, d := range []Decision{Deny, Conditional, Allow} {
		b, err := d.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Decision
		if err := back.UnmarshalText(b); err != nil || back != d {
			t.Errorf("round trip %v -> %s -> %v, %v", d, b, back, err)
		}
	}
	var d Decision
	if err := d.UnmarshalText([]byte("maybe")); err == nil {
		t.Error("UnmarshalText(maybe) succeeded, want error")
	}
}
