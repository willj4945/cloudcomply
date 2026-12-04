package iampath

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestDemoSnapshot_Golden(t *testing.T) {
	got, err := json.MarshalIndent(FindPaths(DemoSnapshot(), Options{}), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	golden := filepath.Join("testdata", "demo_paths.golden.json")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/iampath -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("demo paths differ from %s; if intended, rerun with -update.\ngot:\n%s", golden, got)
	}
}

// The demo exists to show specific findings; pin them so a technique
// change can't silently drop one.
func TestDemoSnapshot_ShowcasesEachScenario(t *testing.T) {
	res := FindPaths(DemoSnapshot(), Options{})
	want := map[string]struct {
		techniques string
		conf       Decision
	}{
		demoIAM + "role/ci-deployer":      {"PASSROLE-LAMBDA", Allow},
		demoIAM + "role/support-role":     {TechUpdateTrust, Allow},
		demoIAM + "user/support-bob":      {TechAssumeRole + ">" + TechUpdateTrust, Allow},
		demoIAM + "user/dev-alice":        {TechCreatePolicyVersion, Allow},
		demoIAM + "user/contractor-carol": {TechAddUserToGroup, Allow},
		demoIAM + "user/audit-reader":     {TechAttachPolicy, Conditional},
	}
	if len(res.Paths) != len(want) {
		t.Errorf("got %d paths, want %d", len(res.Paths), len(want))
	}
	for src, w := range want {
		p, ok := pathFrom(res, src)
		if !ok {
			t.Errorf("no path from %s", src)
			continue
		}
		if got := techniques(p); got != w.techniques || p.Confidence != w.conf {
			t.Errorf("%s: path %s (%v), want %s (%v)", src, got, p.Confidence, w.techniques, w.conf)
		}
	}
	if _, ok := pathFrom(res, demoIAM+"role/data-scientist"); ok {
		t.Error("data-scientist has a path; her boundary should block iam:PassRole")
	}
	if len(res.Warnings) != 0 {
		t.Errorf("demo snapshot has dangling references: %v", res.Warnings)
	}
}
