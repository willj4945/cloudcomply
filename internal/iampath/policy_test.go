package iampath

import (
	"reflect"
	"testing"
)

func TestParseDocument(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []Statement
	}{
		{
			name: "single statement object, string action and resource",
			raw:  `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`,
			want: []Statement{{Effect: "Allow", Actions: []string{"s3:GetObject"}, Resources: []string{"*"}}},
		},
		{
			name: "array of statements with lists, NotAction, NotResource, Sid",
			raw: `{"Statement":[
				{"Sid":"A","Effect":"Allow","Action":["iam:Get*","iam:List*"],"Resource":["arn:a","arn:b"]},
				{"Effect":"Deny","NotAction":"iam:*","NotResource":["arn:c"]}]}`,
			want: []Statement{
				{Sid: "A", Effect: "Allow", Actions: []string{"iam:Get*", "iam:List*"}, Resources: []string{"arn:a", "arn:b"}},
				{Effect: "Deny", NotActions: []string{"iam:*"}, NotResources: []string{"arn:c"}},
			},
		},
		{
			name: "condition sets HasCondition",
			raw:  `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}`,
			want: []Statement{{Effect: "Allow", Actions: []string{"*"}, Resources: []string{"*"}, HasCondition: true}},
		},
		{
			name: "empty condition block is no condition",
			raw:  `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{}}]}`,
			want: []Statement{{Effect: "Allow", Actions: []string{"*"}, Resources: []string{"*"}}},
		},
		{
			name: "trust principals: AWS string, Service list, Federated",
			raw: `{"Statement":[
				{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::1:root"}},
				{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":["lambda.amazonaws.com","ec2.amazonaws.com"]}},
				{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"cognito-identity.amazonaws.com"}}]}`,
			want: []Statement{
				{Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{AWS: []string{"arn:aws:iam::1:root"}}},
				{Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{Service: []string{"lambda.amazonaws.com", "ec2.amazonaws.com"}}},
				{Effect: "Allow", Actions: []string{"sts:AssumeRoleWithWebIdentity"}, Principal: &PrincipalBlock{Federated: []string{"cognito-identity.amazonaws.com"}}},
			},
		},
		{
			name: "wildcard principals",
			raw: `{"Statement":[
				{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"},
				{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":["*"]}},
				{"Effect":"Deny","Action":"sts:AssumeRole","NotPrincipal":{"AWS":"arn:aws:iam::1:user/x"}}]}`,
			want: []Statement{
				{Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{Any: true}},
				{Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Principal: &PrincipalBlock{Any: true, AWS: []string{"*"}}},
				{Effect: "Deny", Actions: []string{"sts:AssumeRole"}, NotPrincipal: &PrincipalBlock{AWS: []string{"arn:aws:iam::1:user/x"}}},
			},
		},
		{
			name: "no statements",
			raw:  `{"Version":"2012-10-17"}`,
			want: []Statement{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := ParseDocument(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(d.Statements, tt.want) {
				t.Errorf("statements =\n%+v\nwant\n%+v", d.Statements, tt.want)
			}
		})
	}
}

func TestParseDocument_Invalid(t *testing.T) {
	for _, raw := range []string{
		`not json`,
		`{"Statement":[{"Effect":"Maybe","Action":"*","Resource":"*"}]}`,
		`{"Statement":[{"Effect":"Allow","Action":42,"Resource":"*"}]}`,
		`{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"someone"}]}`,
		`{"Statement":"nope"}`,
	} {
		if _, err := ParseDocument(raw); err == nil {
			t.Errorf("ParseDocument(%s) succeeded, want error", raw)
		}
	}
}
