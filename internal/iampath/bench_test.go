package iampath

import (
	"fmt"
	"testing"
)

// largeSnapshot approximates a big landing-zone account: n roles with a
// few typical policies each, account-wide trust on a tenth of them.
func largeSnapshot(n int) Snapshot {
	ro := managed("arn:aws:iam::aws:policy/ReadOnlyAccess", "ReadOnlyAccess", true,
		allowStmt([]string{"iam:Get*", "iam:List*", "s3:Get*", "s3:List*", "ec2:Describe*"}, "*"))
	var roles []Principal
	for i := 0; i < n; i++ {
		trust := trustServices("lambda.amazonaws.com")
		if i%10 == 0 {
			trust = trustAWSPrincipals(tRoot)
		}
		r := role(fmt.Sprintf("app-%04d", i), trust,
			allowStmt([]string{"s3:GetObject", "s3:PutObject"}, fmt.Sprintf("arn:aws:s3:::bucket-%d/*", i)),
			allowStmt([]string{"dynamodb:*"}, fmt.Sprintf("arn:aws:dynamodb:*:%s:table/t-%d", tAcct, i)),
			allowStmt([]string{"iam:PassRole"}, roleARN(fmt.Sprintf("app-%04d", (i+1)%n))))
		r.Attached = []string{ro.ARN}
		roles = append(roles, r)
	}
	return snapshot(nil, roles, nil, ro)
}

func BenchmarkFindPaths1000Roles(b *testing.B) {
	snap := largeSnapshot(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		FindPaths(snap, Options{})
	}
}

func BenchmarkFindPaths5000Roles(b *testing.B) {
	snap := largeSnapshot(5000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		FindPaths(snap, Options{})
	}
}
