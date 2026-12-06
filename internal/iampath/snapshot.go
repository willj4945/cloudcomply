package iampath

import (
	"fmt"
	"sort"
)

type Kind string

const (
	KindUser Kind = "user"
	KindRole Kind = "role"
)

// Snapshot is one account's IAM configuration at a point in time — what
// iam:GetAccountAuthorizationDetails returns, minus everything that doesn't
// affect who can do what.
type Snapshot struct {
	Account   string
	Partition string
	Users     []Principal
	Roles     []Principal
	Groups    []Group
	Policies  []ManagedPolicy
}

// Principal is an IAM user or role.
type Principal struct {
	ARN      string
	Name     string
	Kind     Kind
	Inline   []Document
	Attached []string  // managed policy ARNs
	Groups   []string  // group names (users only)
	Boundary string    // managed policy ARN, empty when none
	Trust    *Document // assume-role policy (roles only)
}

type Group struct {
	ARN      string
	Name     string
	Inline   []Document
	Attached []string
}

// ManagedPolicy is a customer- or AWS-managed policy with every stored
// version: a non-default version is a latent grant that
// iam:SetDefaultPolicyVersion can activate.
type ManagedPolicy struct {
	ARN            string
	Name           string
	AWSManaged     bool
	DefaultVersion string
	Versions       map[string]Document
}

func (m *ManagedPolicy) defaultStatements() []Statement {
	return m.Versions[m.DefaultVersion].Statements
}

// subject is a principal with its effective policy sets resolved.
type subject struct {
	*Principal
	groups      []*Group
	identity    []Statement
	boundary    []Statement
	hasBoundary bool
	attached    []*ManagedPolicy // directly or via a group, deduplicated
}

func (s *subject) username() string {
	if s.Kind == KindUser {
		return s.Name
	}
	return ""
}

type index struct {
	account    string
	policies   map[string]*ManagedPolicy
	groups     map[string]*Group
	groupStmts map[*Group][]Statement
	groupPols  map[*Group][]*ManagedPolicy
	byARN      map[string]*subject
	subjects   []*subject // users and roles, sorted by ARN
	allGroups  []*Group   // sorted by ARN
	warnings   []string

	// Memoized per-principal results; the search asks the same questions
	// for every actor/target pair.
	anyRes     map[*subject]map[string]Decision
	grantFloor map[*subject]Decision
	caps       map[*subject]*becomeCaps
}

func newIndex(s Snapshot) *index {
	ix := &index{
		account:    s.Account,
		policies:   map[string]*ManagedPolicy{},
		groups:     map[string]*Group{},
		groupStmts: map[*Group][]Statement{},
		groupPols:  map[*Group][]*ManagedPolicy{},
		byARN:      map[string]*subject{},
		anyRes:     map[*subject]map[string]Decision{},
		grantFloor: map[*subject]Decision{},
		caps:       map[*subject]*becomeCaps{},
	}
	for i := range s.Policies {
		ix.policies[s.Policies[i].ARN] = &s.Policies[i]
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		ix.groups[g.Name] = g
		ix.allGroups = append(ix.allGroups, g)
		var stmts []Statement
		for _, d := range g.Inline {
			stmts = append(stmts, d.Statements...)
		}
		for _, arn := range g.Attached {
			mp, ok := ix.policies[arn]
			if !ok {
				ix.warn("%s: attached policy %s not in snapshot; treated as granting nothing", g.ARN, arn)
				continue
			}
			stmts = append(stmts, mp.defaultStatements()...)
			ix.groupPols[g] = append(ix.groupPols[g], mp)
		}
		ix.groupStmts[g] = stmts
	}
	sort.Slice(ix.allGroups, func(i, j int) bool { return ix.allGroups[i].ARN < ix.allGroups[j].ARN })

	// Copies, so setting Kind never writes through to the caller's snapshot.
	var principals []*Principal
	for _, u := range s.Users {
		u.Kind = KindUser
		principals = append(principals, &u)
	}
	for _, r := range s.Roles {
		r.Kind = KindRole
		principals = append(principals, &r)
	}
	for _, p := range principals {
		sub := ix.resolve(p)
		ix.byARN[p.ARN] = sub
		ix.subjects = append(ix.subjects, sub)
	}
	sort.Slice(ix.subjects, func(i, j int) bool { return ix.subjects[i].ARN < ix.subjects[j].ARN })
	sort.Strings(ix.warnings)
	return ix
}

func (ix *index) resolve(p *Principal) *subject {
	sub := &subject{Principal: p}
	seen := map[string]bool{}
	note := func(mp *ManagedPolicy) {
		if !seen[mp.ARN] {
			seen[mp.ARN] = true
			sub.attached = append(sub.attached, mp)
		}
	}
	for _, d := range p.Inline {
		sub.identity = append(sub.identity, d.Statements...)
	}
	for _, arn := range p.Attached {
		mp, ok := ix.policies[arn]
		if !ok {
			ix.warn("%s: attached policy %s not in snapshot; treated as granting nothing", p.ARN, arn)
			continue
		}
		sub.identity = append(sub.identity, mp.defaultStatements()...)
		note(mp)
	}
	for _, name := range p.Groups {
		g, ok := ix.groups[name]
		if !ok {
			ix.warn("%s: group %s not in snapshot; treated as granting nothing", p.ARN, name)
			continue
		}
		sub.groups = append(sub.groups, g)
		sub.identity = append(sub.identity, ix.groupStmts[g]...)
		for _, mp := range ix.groupPols[g] {
			note(mp)
		}
	}
	if p.Boundary != "" {
		// A boundary we can't read is ignored rather than treated as
		// deny-all: over-reporting a path beats hiding one.
		if mp, ok := ix.policies[p.Boundary]; ok {
			sub.boundary = mp.defaultStatements()
			sub.hasBoundary = true
		} else {
			ix.warn("%s: permissions boundary %s not in snapshot; boundary ignored", p.ARN, p.Boundary)
		}
	}
	return sub
}

func (ix *index) warn(format string, args ...any) {
	ix.warnings = append(ix.warnings, fmt.Sprintf(format, args...))
}

func (ix *index) groupMember(sub *subject, g *Group) bool {
	for _, mine := range sub.groups {
		if mine == g {
			return true
		}
	}
	return false
}
