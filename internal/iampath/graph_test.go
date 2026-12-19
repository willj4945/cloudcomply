package iampath

import (
	"reflect"
	"strings"
	"testing"
)

func TestFindPaths_MultiHopChainAndDepthLimit(t *testing.T) {
	snap := snapshot(
		[]Principal{user("u")},
		[]Principal{
			role("r1", trustAWSPrincipals(userARN("u"))),
			role("r2", trustAWSPrincipals(roleARN("r1"))),
			role("r3", trustAWSPrincipals(roleARN("r2")), allowStmt([]string{"iam:PutRolePolicy"}, roleARN("r3"))),
		}, nil)

	p, ok := pathFrom(FindPaths(snap, Options{}), userARN("u"))
	if !ok {
		t.Fatal("no path from u")
	}
	want := "STS-ASSUME-ROLE>STS-ASSUME-ROLE>STS-ASSUME-ROLE>IAM-PUT-INLINE-POLICY"
	if got := techniques(p); got != want {
		t.Errorf("path = %s, want %s", got, want)
	}
	if p.Target != roleARN("r3") {
		t.Errorf("target = %s, want r3", p.Target)
	}
	for i, s := range p.Steps[1:] {
		if s.Actor != p.Steps[i].Target {
			t.Errorf("step %d actor %s does not follow previous target %s", i+1, s.Actor, p.Steps[i].Target)
		}
	}

	if _, ok := pathFrom(FindPaths(snap, Options{MaxDepth: 3}), userARN("u")); ok {
		t.Error("found a 4-step path with MaxDepth 3")
	}
}

func TestFindPaths_ShortestWins(t *testing.T) {
	snap := snapshot(
		[]Principal{user("u", allowStmt([]string{"iam:AttachUserPolicy"}, userARN("u")))},
		[]Principal{
			role("hop", trustAWSPrincipals(userARN("u"))),
			adminRole("admin", trustAWSPrincipals(roleARN("hop"))),
		}, nil)
	p, _ := pathFrom(FindPaths(snap, Options{}), userARN("u"))
	if got := techniques(p); got != TechAttachPolicy {
		t.Errorf("path = %s, want the one-step %s", got, TechAttachPolicy)
	}
}

func TestFindPaths_CertainPathPreferredOverShorterConditional(t *testing.T) {
	snap := snapshot(
		[]Principal{user("u", conditional(allowStmt([]string{"iam:AttachUserPolicy"}, userARN("u"))))},
		[]Principal{
			role("hop", trustAWSPrincipals(userARN("u"))),
			adminRole("admin", trustAWSPrincipals(roleARN("hop"))),
		}, nil)
	p, _ := pathFrom(FindPaths(snap, Options{}), userARN("u"))
	if got := techniques(p); got != TechAssumeRole+">"+TechAssumeRole || p.Confidence != Allow {
		t.Errorf("path = %s (%v), want the certain two-hop assume chain", got, p.Confidence)
	}
}

func TestFindPaths_CycleWithoutEscalationTerminates(t *testing.T) {
	snap := snapshot(nil, []Principal{
		role("a", trustAWSPrincipals(roleARN("b"))),
		role("b", trustAWSPrincipals(roleARN("a"))),
	}, nil)
	if res := FindPaths(snap, Options{}); len(res.Paths) != 0 {
		t.Errorf("paths = %+v, want none", res.Paths)
	}
}

func TestFindPaths_AdminsAreNotSources(t *testing.T) {
	snap := snapshot([]Principal{adminUser("boss")}, []Principal{adminRole("admin", trustAWSPrincipals(tRoot))}, nil)
	res := FindPaths(snap, Options{})
	if len(res.Paths) != 0 {
		t.Errorf("paths = %+v, want none", res.Paths)
	}
	want := []string{roleARN("admin"), userARN("boss")}
	if !reflect.DeepEqual(res.Admins, want) {
		t.Errorf("admins = %v, want %v", res.Admins, want)
	}
}

func TestFindPaths_MissingReferencesWarn(t *testing.T) {
	u := user("u")
	u.Attached = []string{tIAM + "policy/Gone"}
	u.Groups = []string{"ghosts"}
	u.Boundary = tIAM + "policy/GoneBoundary"
	res := FindPaths(snapshot([]Principal{u}, nil, []Group{{ARN: groupARN("g"), Name: "g", Attached: []string{tIAM + "policy/AlsoGone"}}}), Options{})

	joined := strings.Join(res.Warnings, "\n")
	for _, want := range []string{"policy/Gone ", "group ghosts", "policy/GoneBoundary", "policy/AlsoGone"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings missing %q:\n%s", want, joined)
		}
	}
}

func TestFindPaths_UnreadableBoundaryIsIgnored(t *testing.T) {
	u := adminUser("u")
	u.Boundary = tIAM + "policy/GoneBoundary"
	res := FindPaths(snapshot([]Principal{u}, nil, nil), Options{})
	if len(res.Admins) != 1 || res.Admins[0] != userARN("u") {
		t.Errorf("admins = %v, want u (boundary we can't read must not hide its permissions)", res.Admins)
	}
}

func TestFindPaths_DeterministicAndDoesNotMutateInput(t *testing.T) {
	snap := DemoSnapshot()
	a := FindPaths(snap, Options{})
	b := FindPaths(snap, Options{})
	if !reflect.DeepEqual(a, b) {
		t.Error("two runs over the same snapshot differ")
	}
	for _, p := range append(snap.Users, snap.Roles...) {
		if p.Kind != "" {
			t.Fatalf("FindPaths wrote Kind %q into the caller's snapshot", p.Kind)
		}
	}
}
