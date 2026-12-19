package iampath

import "testing"

func TestMatchPattern(t *testing.T) {
	tests := []struct {
		pattern, value string
		fold, want     bool
	}{
		{"*", "", false, true},
		{"*", "anything", false, true},
		{"", "", false, true},
		{"", "x", false, false},
		{"iam:*", "iam:PassRole", true, true},
		{"iam:Get*", "iam:GetRole", true, true},
		{"iam:Get*", "iam:ListRoles", true, false},
		{"IAM:passrole", "iam:PassRole", true, true},
		{"IAM:passrole", "iam:PassRole", false, false},
		{"s3:?etObject", "s3:GetObject", true, true},
		{"s3:?etObject", "s3:etObject", true, false},
		{"arn:aws:iam::1:role/lambda-*", "arn:aws:iam::1:role/lambda-admin", false, true},
		{"arn:aws:iam::1:role/lambda-*", "arn:aws:iam::1:role/Lambda-admin", false, false},
		{"a*b*c", "aXXbYYc", false, true},
		{"a*b*c", "aXXbYY", false, false},
		{"*a", "bbba", false, true},
		{"**", "x", false, true},
	}
	for _, tt := range tests {
		if got := matchPattern(tt.pattern, tt.value, tt.fold); got != tt.want {
			t.Errorf("matchPattern(%q, %q, %v) = %v, want %v", tt.pattern, tt.value, tt.fold, got, tt.want)
		}
	}
}

func TestExpandVariables(t *testing.T) {
	tests := []struct {
		pattern, user, want string
		cond                bool
	}{
		{"arn:aws:iam::1:user/alice", "alice", "arn:aws:iam::1:user/alice", false},
		{"arn:aws:iam::1:user/${aws:username}", "alice", "arn:aws:iam::1:user/alice", false},
		{"arn:aws:iam::1:user/${AWS:UserName}", "alice", "arn:aws:iam::1:user/alice", false},
		{"arn:aws:iam::1:user/${aws:username}", "", "arn:aws:iam::1:user/*", true},
		{"arn:aws:s3:::bucket/${aws:PrincipalTag/team}/*", "alice", "arn:aws:s3:::bucket/*/*", true},
		{"arn:aws:s3:::bucket/${unterminated", "alice", "arn:aws:s3:::bucket/${unterminated", false},
	}
	for _, tt := range tests {
		got, cond := expandVariables(tt.pattern, tt.user)
		if got != tt.want || cond != tt.cond {
			t.Errorf("expandVariables(%q, %q) = %q, %v; want %q, %v", tt.pattern, tt.user, got, cond, tt.want, tt.cond)
		}
	}
}
