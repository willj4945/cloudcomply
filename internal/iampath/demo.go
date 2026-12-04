package iampath

const (
	demoAccount   = "111122223333"
	demoPartition = "aws-us-gov"
	demoIAM       = "arn:" + demoPartition + ":iam::" + demoAccount + ":"
	awsPolicy     = "arn:" + demoPartition + ":iam::aws:policy/"
)

// DemoSnapshot is a fictional GovCloud account whose IAM holds the
// misconfigurations reviewers most often find, plus guarded look-alikes
// that must not be reported:
//
//   - ci-deployer can pass an admin role to a Lambda function it creates
//   - dev-alice can publish a new version of a policy her group carries
//   - support-bob assumes support-role, which can rewrite OrgAdmin's trust
//   - contractor-carol can add herself to the Administrators group
//   - audit-reader can attach policies to herself, but only with MFA
//   - data-scientist holds iam:PassRole *, but her boundary denies it
func DemoSnapshot() Snapshot {
	return Snapshot{
		Account:   demoAccount,
		Partition: demoPartition,
		Policies: []ManagedPolicy{
			managed(awsPolicy+"AdministratorAccess", "AdministratorAccess", true,
				allowStmt([]string{"*"}, "*")),
			managed(awsPolicy+"ReadOnlyAccess", "ReadOnlyAccess", true,
				allowStmt([]string{"iam:Get*", "iam:List*", "s3:Get*", "s3:List*", "ec2:Describe*", "cloudtrail:LookupEvents"}, "*")),
			managed(awsPolicy+"SecurityAudit", "SecurityAudit", true,
				allowStmt([]string{"iam:Get*", "iam:List*", "iam:GenerateCredentialReport", "config:Describe*", "securityhub:Get*"}, "*")),
			managed(demoIAM+"policy/DevToolsPolicy", "DevToolsPolicy", false,
				allowStmt([]string{"codecommit:*", "codebuild:BatchGet*", "logs:*"}, "*"),
				allowStmt([]string{"iam:CreatePolicyVersion", "iam:GetPolicy*", "iam:ListPolicyVersions"}, demoIAM+"policy/DevToolsPolicy")),
			managed(demoIAM+"policy/CIDeployPolicy", "CIDeployPolicy", false,
				allowStmt([]string{"lambda:CreateFunction", "lambda:InvokeFunction", "lambda:UpdateFunctionCode", "s3:GetObject"}, "*"),
				allowStmt([]string{"iam:PassRole"}, demoIAM+"role/lambda-*")),
			managed(demoIAM+"policy/SupportOpsPolicy", "SupportOpsPolicy", false,
				allowStmt([]string{"support:*", "iam:Get*", "iam:List*"}, "*"),
				allowStmt([]string{"iam:UpdateAssumeRolePolicy"}, demoIAM+"role/OrgAdmin*")),
			managed(demoIAM+"policy/DataScienceBoundary", "DataScienceBoundary", false,
				allowStmt([]string{"sagemaker:*", "s3:*", "logs:*"}, "*"),
				Statement{Effect: EffectDeny, Actions: []string{"iam:*"}, Resources: []string{"*"}}),
		},
		Groups: []Group{
			{ARN: demoIAM + "group/Administrators", Name: "Administrators", Attached: []string{awsPolicy + "AdministratorAccess"}},
			{ARN: demoIAM + "group/Developers", Name: "Developers", Attached: []string{demoIAM + "policy/DevToolsPolicy"}},
			{ARN: demoIAM + "group/Auditors", Name: "Auditors", Attached: []string{awsPolicy + "SecurityAudit"}},
		},
		Users: []Principal{
			{ARN: demoIAM + "user/breakglass-admin", Name: "breakglass-admin", Groups: []string{"Administrators"}},
			{ARN: demoIAM + "user/dev-alice", Name: "dev-alice", Groups: []string{"Developers"}},
			{ARN: demoIAM + "user/support-bob", Name: "support-bob",
				Inline: []Document{doc(allowStmt([]string{"sts:AssumeRole"}, demoIAM+"role/support-role"))}},
			{ARN: demoIAM + "user/contractor-carol", Name: "contractor-carol",
				Inline: []Document{doc(allowStmt([]string{"iam:AddUserToGroup", "iam:ListGroups"}, demoIAM+"group/*"))}},
			{ARN: demoIAM + "user/audit-reader", Name: "audit-reader", Groups: []string{"Auditors"},
				Inline: []Document{doc(Statement{
					Effect: EffectAllow, Actions: []string{"iam:AttachUserPolicy"},
					Resources: []string{demoIAM + "user/${aws:username}"}, HasCondition: true,
				})}},
			{ARN: demoIAM + "user/readonly-dan", Name: "readonly-dan", Attached: []string{awsPolicy + "ReadOnlyAccess"}},
		},
		Roles: []Principal{
			{ARN: demoIAM + "role/OrgAdmin", Name: "OrgAdmin", Attached: []string{awsPolicy + "AdministratorAccess"},
				Trust: &Document{Statements: []Statement{{
					Effect: EffectAllow, Actions: []string{"sts:AssumeRole"},
					Principal: &PrincipalBlock{AWS: []string{demoIAM + "user/breakglass-admin"}}, HasCondition: true,
				}}}},
			{ARN: demoIAM + "role/support-role", Name: "support-role", Attached: []string{demoIAM + "policy/SupportOpsPolicy"},
				Trust: trustAWSPrincipals(demoIAM + "root")},
			{ARN: demoIAM + "role/ci-deployer", Name: "ci-deployer", Attached: []string{demoIAM + "policy/CIDeployPolicy"},
				Trust: trustServices("codebuild.amazonaws.com")},
			{ARN: demoIAM + "role/lambda-admin-exec", Name: "lambda-admin-exec", Attached: []string{awsPolicy + "AdministratorAccess"},
				Trust: trustServices("lambda.amazonaws.com")},
			{ARN: demoIAM + "role/lambda-reporting-exec", Name: "lambda-reporting-exec", Attached: []string{awsPolicy + "ReadOnlyAccess"},
				Trust: trustServices("lambda.amazonaws.com")},
			{ARN: demoIAM + "role/data-scientist", Name: "data-scientist",
				Inline:   []Document{doc(allowStmt([]string{"sagemaker:*", "iam:PassRole"}, "*"))},
				Boundary: demoIAM + "policy/DataScienceBoundary",
				Trust:    trustServices("sagemaker.amazonaws.com")},
			{ARN: demoIAM + "role/ml-training-exec", Name: "ml-training-exec", Attached: []string{awsPolicy + "AdministratorAccess"},
				Trust: trustServices("sagemaker.amazonaws.com")},
			{ARN: demoIAM + "role/readonly-auditor", Name: "readonly-auditor", Attached: []string{awsPolicy + "SecurityAudit"},
				Trust: trustAWSPrincipals(demoIAM + "root")},
			{ARN: demoIAM + "role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport", Name: "AWSServiceRoleForSupport",
				Attached: []string{awsPolicy + "ReadOnlyAccess"},
				Trust:    trustServices("support.amazonaws.com")},
		},
	}
}

func allowStmt(actions []string, resources ...string) Statement {
	return Statement{Effect: EffectAllow, Actions: actions, Resources: resources}
}

func doc(stmts ...Statement) Document {
	return Document{Version: "2012-10-17", Statements: stmts}
}

func managed(arn, name string, awsManaged bool, stmts ...Statement) ManagedPolicy {
	return ManagedPolicy{
		ARN: arn, Name: name, AWSManaged: awsManaged, DefaultVersion: "v1",
		Versions: map[string]Document{"v1": doc(stmts...)},
	}
}

func trustServices(services ...string) *Document {
	d := doc(Statement{Effect: EffectAllow, Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{Service: services}})
	return &d
}

func trustAWSPrincipals(principals ...string) *Document {
	d := doc(Statement{Effect: EffectAllow, Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{AWS: principals}})
	return &d
}
