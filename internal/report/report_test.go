package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strconv"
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
	for _, f := range []string{"", "table", "json", "csv"} {
		if err := ValidateFormat(f); err != nil {
			t.Errorf("ValidateFormat(%q) = %v, want nil", f, err)
		}
	}
	if err := ValidateFormat("xml"); err == nil {
		t.Error("ValidateFormat(\"xml\") = nil, want error")
	}
}

func TestRenderNIST_CSVMatchesJSONFields(t *testing.T) {
	findings := nist.DemoFindings()
	var csvBuf, jsonBuf bytes.Buffer
	if err := RenderNIST(&csvBuf, findings, "csv"); err != nil {
		t.Fatal(err)
	}
	if err := RenderNIST(&jsonBuf, findings, "json"); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(findings)+1 {
		t.Fatalf("got %d CSV records, want header + %d rows", len(records), len(findings))
	}
	var rows []map[string]any
	if err = json.Unmarshal(jsonBuf.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	header := records[0]
	if len(header) != len(rows[0]) {
		t.Fatalf("CSV header %v has %d columns, JSON objects have %d fields", header, len(header), len(rows[0]))
	}
	for i, rec := range records[1:] {
		for j, col := range header {
			want, ok := rows[i][col]
			if !ok {
				t.Fatalf("CSV column %q is not a JSON field", col)
			}
			got := rec[j]
			if n, isNum := want.(float64); isNum {
				if got != strconv.FormatFloat(n, 'f', -1, 64) {
					t.Errorf("row %d %s = %q, want %v", i, col, got, n)
				}
			} else if got != want {
				t.Errorf("row %d %s = %q, want %q", i, col, got, want)
			}
		}
	}
}

func TestRenderNIST_CSVEmptyHasHeader(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderNIST(&buf, nil, "csv"); err != nil {
		t.Fatal(err)
	}
	want := "control_id,title,family,status,severity,accounts_affected,rmf_step,min_impact_level\n"
	if buf.String() != want {
		t.Errorf("empty CSV = %q, want header only %q", buf.String(), want)
	}
}

func TestRenderNIST_CSVQuotingAndFormulaInjection(t *testing.T) {
	findings := []nist.Finding{
		{ControlID: "AC-2", Title: `Accounts, "privileged" and service`},
		{ControlID: "SI-4", Title: `=HYPERLINK("http://example.invalid","x")`},
		{ControlID: "SI-5", Title: "+1"},
		{ControlID: "SI-6", Title: "-1"},
		{ControlID: "SI-7", Title: "@SUM(A1)"},
	}
	var buf bytes.Buffer
	if err := RenderNIST(&buf, findings, "csv"); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, r := range records[1:] {
		titles = append(titles, r[1])
	}
	want := []string{
		`Accounts, "privileged" and service`,
		`'=HYPERLINK("http://example.invalid","x")`,
		"'+1", "'-1", "'@SUM(A1)",
	}
	if !reflect.DeepEqual(titles, want) {
		t.Errorf("titles = %q, want %q", titles, want)
	}
}
