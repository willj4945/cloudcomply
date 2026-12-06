// Package iampath finds IAM privilege-escalation paths inside one AWS
// account: principals that are not admin-equivalent but can make themselves
// (or a principal they can act as) admin through a chain of IAM, STS and
// PassRole techniques. It evaluates a point-in-time Snapshot of the
// account's IAM configuration and has no AWS SDK dependency, so the AWS
// adapter, the demo data and the tests all feed it the same way.
package iampath

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Document is a parsed IAM policy document: identity, boundary or trust.
type Document struct {
	Version    string
	Statements []Statement
}

// Statement is one policy statement. Conditions are not evaluated: their
// presence only lowers the confidence of anything the statement allows.
type Statement struct {
	Sid          string
	Effect       string // "Allow" | "Deny"
	Actions      []string
	NotActions   []string
	Resources    []string
	NotResources []string
	Principal    *PrincipalBlock
	NotPrincipal *PrincipalBlock
	HasCondition bool
}

// PrincipalBlock is a trust-policy Principal element.
type PrincipalBlock struct {
	Any       bool // "*" or {"AWS": "*"}
	AWS       []string
	Service   []string
	Federated []string
}

const (
	EffectAllow = "Allow"
	EffectDeny  = "Deny"
)

// ParseDocument parses a policy document from its JSON text. AWS returns
// documents URL-encoded; decoding them is the caller's job.
func ParseDocument(raw string) (Document, error) {
	var d Document
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return Document{}, fmt.Errorf("parse policy document: %w", err)
	}
	return d, nil
}

func (d *Document) UnmarshalJSON(b []byte) error {
	var raw struct {
		Version   string
		Statement json.RawMessage
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	var stmts []rawStatement
	switch t := bytes.TrimSpace(raw.Statement); {
	case len(t) == 0 || bytes.Equal(t, []byte("null")):
	case t[0] == '[':
		if err := json.Unmarshal(t, &stmts); err != nil {
			return err
		}
	default:
		var one rawStatement
		if err := json.Unmarshal(t, &one); err != nil {
			return err
		}
		stmts = []rawStatement{one}
	}
	d.Version = raw.Version
	d.Statements = make([]Statement, 0, len(stmts))
	for i, s := range stmts {
		if s.Effect != EffectAllow && s.Effect != EffectDeny {
			return fmt.Errorf("statement %d: invalid Effect %q", i, s.Effect)
		}
		d.Statements = append(d.Statements, Statement{
			Sid:          s.Sid,
			Effect:       s.Effect,
			Actions:      s.Action,
			NotActions:   s.NotAction,
			Resources:    s.Resource,
			NotResources: s.NotResource,
			Principal:    s.Principal,
			NotPrincipal: s.NotPrincipal,
			HasCondition: len(s.Condition) > 0,
		})
	}
	return nil
}

type rawStatement struct {
	Sid          string
	Effect       string
	Action       stringList
	NotAction    stringList
	Resource     stringList
	NotResource  stringList
	Principal    *PrincipalBlock
	NotPrincipal *PrincipalBlock
	Condition    map[string]json.RawMessage
}

// stringList accepts IAM's "a single string or an array of strings".
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("want a string or an array of strings: %w", err)
	}
	*l = many
	return nil
}

func (p *PrincipalBlock) UnmarshalJSON(b []byte) error {
	var star string
	if err := json.Unmarshal(b, &star); err == nil {
		if star != "*" {
			return fmt.Errorf("invalid Principal %q", star)
		}
		*p = PrincipalBlock{Any: true}
		return nil
	}
	var m struct {
		AWS       stringList
		Service   stringList
		Federated stringList
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*p = PrincipalBlock{AWS: m.AWS, Service: m.Service, Federated: m.Federated}
	for _, a := range m.AWS {
		if a == "*" {
			p.Any = true
		}
	}
	return nil
}
