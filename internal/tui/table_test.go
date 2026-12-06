package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/willj4945/cloudcomply/internal/nist"
)

func TestFilterFindings(t *testing.T) {
	in := []nist.Finding{
		{ControlID: "AC-2", Family: "AC", MinImpactLevel: nist.IL2},
		{ControlID: "AC-6", Family: "AC", MinImpactLevel: nist.IL5},
		{ControlID: "AU-12", Family: "AU", MinImpactLevel: nist.IL2},
	}
	tests := []struct {
		name, family, il string
		want             []string
	}{
		{"no filter", "ALL", "ALL", []string{"AC-2", "AC-6", "AU-12"}},
		{"family", "AC", "ALL", []string{"AC-2", "AC-6"}},
		{"impact level", "ALL", "IL4", []string{"AC-2", "AU-12"}},
		{"both", "AC", "IL4", []string{"AC-2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filterFindings(in, tt.family, tt.il)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d findings, want %d", len(got), len(tt.want))
			}
			for i, id := range tt.want {
				if got[i].ControlID != id {
					t.Errorf("got[%d] = %q, want %q", i, got[i].ControlID, id)
				}
			}
		})
	}
}

func TestBuildTable_RowsMatchFilterAndShortenNA(t *testing.T) {
	in := []nist.Finding{
		{ControlID: "AU-12", Family: "AU", Status: nist.StatusNotApplicable, MinImpactLevel: nist.IL2},
		{ControlID: "SC-7", Family: "SC", Status: nist.StatusError, MinImpactLevel: nist.IL2},
	}
	rows := buildTable(in, "ALL", "ALL").Rows()
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	if rows[0][2] != "N/A" || rows[1][2] != "ERROR" {
		t.Errorf("status cells = %q, %q; want N/A, ERROR", rows[0][2], rows[1][2])
	}
	if got := len(buildTable(in, "SC", "ALL").Rows()); got != 1 {
		t.Errorf("SC filter rows = %d, want 1", got)
	}
}

func TestUnmappedImpactLevelHidesILControls(t *testing.T) {
	m := initialModel(nil)
	m.impactIdx, m.impactFilter = 3, string(nist.IL5)
	m = step(t, m, findingsMsg{findings: []nist.Finding{{ControlID: "AC-2", Family: "AC", Status: nist.StatusFailed}}})
	if m.ilMapped || m.impactFilter != "ALL" {
		t.Fatalf("ilMapped=%v impactFilter=%q, want false/ALL for unmapped data", m.ilMapped, m.impactFilter)
	}
	m.currentView = viewFindings
	if got := step(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("]")}).impactFilter; got != "ALL" {
		t.Errorf("] changed impact filter to %q with no mapped levels", got)
	}
	if strings.Contains(m.dashboardView(), "% ready") {
		t.Error("dashboard shows an IL5 readiness score for unmapped data")
	}
}

func TestDemoDataKeepsILControls(t *testing.T) {
	m := step(t, initialModel(nil), findingsMsg{findings: nist.DemoFindings()})
	m.currentView = viewFindings
	if got := step(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("]")}).impactFilter; got != string(nist.IL2) {
		t.Errorf("] with demo data: impactFilter = %q, want IL2", got)
	}
}

func step(t *testing.T, m model, msg tea.Msg) model {
	t.Helper()
	next, _ := m.Update(msg)
	got, ok := next.(model)
	if !ok {
		t.Fatalf("Update returned %T, want model", next)
	}
	return got
}
