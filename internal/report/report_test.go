package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/willj4945/cloudcomply/internal/nist"
)

func TestRenderNIST_JSONFieldContract(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderNIST(&buf, nist.DemoFindings()[:1], "json"); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	want := []string{"control_id", "title", "family", "status", "severity", "accounts_affected", "rmf_step", "min_impact_level"}
	if len(rows) != 1 || len(rows[0]) != len(want) {
		t.Fatalf("got %v, want one row with exactly %d fields", rows, len(want))
	}
	for _, k := range want {
		if _, ok := rows[0][k]; !ok {
			t.Errorf("missing JSON field %q", k)
		}
	}
}

func TestRenderNIST_TableHeader(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderNIST(&buf, nil, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), "CONTROL") {
		t.Errorf("table output should start with header, got %q", buf.String())
	}
}

func TestValidateFormat(t *testing.T) {
	for _, f := range []string{"", "table", "json"} {
		if err := ValidateFormat(f); err != nil {
			t.Errorf("ValidateFormat(%q) = %v, want nil", f, err)
		}
	}
	if err := ValidateFormat("xml"); err == nil {
		t.Error("ValidateFormat(\"xml\") = nil, want error")
	}
}

func TestRenderNIST_UnmappedImpactLevel(t *testing.T) {
	unmapped := []nist.Finding{{ControlID: "AC-2", Status: nist.StatusFailed}}

	var js bytes.Buffer
	if err := RenderNIST(&js, unmapped, "json"); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(js.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if v, ok := rows[0]["min_impact_level"]; !ok || v != nil {
		t.Errorf("min_impact_level = %v (present=%v), want null", v, ok)
	}

	var tbl bytes.Buffer
	if err := RenderNIST(&tbl, unmapped, "table"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tbl.String(), "IL2") || !strings.HasSuffix(strings.TrimSpace(tbl.String()), "-") {
		t.Errorf("unmapped row should end in \"-\", got %q", tbl.String())
	}
}
