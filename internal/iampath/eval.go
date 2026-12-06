package iampath

import "fmt"

// Decision is the outcome of evaluating a request. Values are ordered so
// that min() combines independent requirements and max() alternatives.
type Decision int

const (
	Deny        Decision = iota // explicit or implicit
	Conditional                 // allowed only if a condition we can't evaluate holds
	Allow
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case Conditional:
		return "conditional"
	case Deny:
		return "deny"
	}
	return "deny"
}

func (d Decision) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

func (d *Decision) UnmarshalText(b []byte) error {
	switch string(b) {
	case "allow":
		*d = Allow
	case "conditional":
		*d = Conditional
	case "deny":
		*d = Deny
	default:
		return fmt.Errorf("invalid decision %q", b)
	}
	return nil
}

// AnyResource marks a request whose resource the actor names itself, such
// as a new Lambda function or stack: any Allow whose Resource pattern is
// satisfiable matches, and only a Deny on "*" blocks it.
const AnyResource = "\x00any"

// adminProbes must all be allowed on "*" for a principal to count as
// admin-equivalent. The synthetic action matches only Action "*"; the IAM
// actions rule out NotAction-based near-admin policies (PowerUserAccess).
var adminProbes = []string{"cloudcomplyprobe:Probe", "iam:AttachRolePolicy", "iam:CreateUser", "sts:AssumeRole"}

func minDecision(a, b Decision) Decision {
	if a < b {
		return a
	}
	return b
}

func maxDecision(a, b Decision) Decision {
	if a > b {
		return a
	}
	return b
}

// evaluate applies one policy set to a request: an unconditional matching
// Deny wins; a conditional Deny caps the result at Conditional (it might
// not apply, and missing a path is worse than flagging one); otherwise the
// strongest matching Allow; otherwise implicit Deny.
func evaluate(stmts []Statement, action, resource, username string) Decision {
	allow, capped := Deny, false
	for i := range stmts {
		st := &stmts[i]
		if !actionMatches(st, action) {
			continue
		}
		deny := st.Effect == EffectDeny
		ok, varCond := resourceMatches(st, resource, username, deny)
		if !ok {
			continue
		}
		cond := st.HasCondition || varCond
		switch {
		case deny && !cond:
			return Deny
		case deny:
			capped = true
		case cond:
			allow = maxDecision(allow, Conditional)
		default:
			allow = Allow
		}
	}
	if capped {
		return minDecision(allow, Conditional)
	}
	return allow
}

// explicitlyDenied reports whether an unconditional Deny matches.
func explicitlyDenied(stmts []Statement, action, resource, username string) bool {
	for i := range stmts {
		st := &stmts[i]
		if st.Effect != EffectDeny || st.HasCondition || !actionMatches(st, action) {
			continue
		}
		if ok, cond := resourceMatches(st, resource, username, true); ok && !cond {
			return true
		}
	}
	return false
}

func actionMatches(st *Statement, action string) bool {
	if len(st.Actions) > 0 {
		return anyMatch(st.Actions, action, true)
	}
	if len(st.NotActions) > 0 {
		return !anyMatch(st.NotActions, action, true)
	}
	return false
}

func resourceMatches(st *Statement, resource, username string, deny bool) (bool, bool) {
	if resource == AnyResource {
		if deny {
			return hasLiteral(st.Resources, "*"), false
		}
		if len(st.NotResources) > 0 {
			return !hasLiteral(st.NotResources, "*"), false
		}
		return true, false
	}
	switch {
	case len(st.Resources) > 0:
		return matchResources(st.Resources, resource, username)
	case len(st.NotResources) > 0:
		ok, cond := matchResources(st.NotResources, resource, username)
		return !ok, cond
	default:
		// Trust policies carry no Resource: the role itself is implied.
		return true, false
	}
}

func matchResources(patterns []string, resource, username string) (bool, bool) {
	condMatch := false
	for _, p := range patterns {
		exp, cond := expandVariables(p, username)
		if matchPattern(exp, resource, false) {
			if !cond {
				return true, false
			}
			condMatch = true
		}
	}
	return condMatch, condMatch
}

func anyMatch(patterns []string, value string, fold bool) bool {
	for _, p := range patterns {
		if matchPattern(p, value, fold) {
			return true
		}
	}
	return false
}

func hasLiteral(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// decide evaluates a request as the principal: identity policies
// intersected with the permissions boundary, if any.
func decide(sub *subject, action, resource string) Decision {
	return decideWith(sub.identity, sub.boundary, sub.hasBoundary, sub.username(), action, resource)
}

func decideWith(identity, boundary []Statement, hasBoundary bool, username, action, resource string) Decision {
	d := evaluate(identity, action, resource, username)
	if hasBoundary && d != Deny {
		d = minDecision(d, evaluate(boundary, action, resource, username))
	}
	return d
}

// adminDecision reports how surely a policy set is admin-equivalent.
func adminDecision(identity, boundary []Statement, hasBoundary bool, username string) Decision {
	d := Allow
	for _, a := range adminProbes {
		d = minDecision(d, decideWith(identity, boundary, hasBoundary, username, a, "*"))
		if d == Deny {
			return Deny
		}
	}
	return d
}

func isAdmin(sub *subject) bool {
	return adminDecision(sub.identity, sub.boundary, sub.hasBoundary, sub.username()) == Allow
}

// allowAll is the statement an attacker writes when granting itself admin.
var allowAll = []Statement{{Effect: EffectAllow, Actions: []string{"*"}, Resources: []string{"*"}}}

// adminIfGranted reports whether sub would be admin after gaining extra
// identity statements, with its boundary dropped when dropBoundary is set.
// Existing explicit Denies still apply.
func adminIfGranted(sub *subject, extra []Statement, dropBoundary bool) Decision {
	identity := append(append([]Statement{}, sub.identity...), extra...)
	return adminDecision(identity, sub.boundary, sub.hasBoundary && !dropBoundary, sub.username())
}
