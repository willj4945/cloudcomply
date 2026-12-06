// Package report renders NIST findings for the headless CLI path. It never
// sources findings itself — callers pass the data in, keeping the renderer
// agnostic to whether it came from demo data or a live Security Hub call.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/willj4945/cloudcomply/internal/nist"
)

// ValidateFormat reports whether format is one RenderNIST accepts, so callers
// can reject a bad flag before making any AWS calls.
func ValidateFormat(format string) error {
	switch format {
	case "json", "table", "csv", "":
		return nil
	default:
		return fmt.Errorf("unsupported format %q (want: table, json, csv)", format)
	}
}

// RenderNIST writes findings to w in the requested format ("table", "json"
// or "csv"; "" defaults to "table").
func RenderNIST(w io.Writer, findings []nist.Finding, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(findings)
	case "csv":
		return renderCSV(w, findings)
	case "table", "":
		return renderTable(w, findings)
	default:
		return ValidateFormat(format)
	}
}

func renderTable(w io.Writer, findings []nist.Finding) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CONTROL\tTITLE\tSTATUS\tSEVERITY\tACCOUNTS\tRMF_STEP\tMIN_IL")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			f.ControlID, f.Title, f.Status, f.Severity, f.AccountsAffected, f.RMFStep, f.MinImpactLevel)
	}
	return tw.Flush()
}

// csvHeader matches the JSON field names and order, so a CSV export and a
// JSON export of the same run line up column for column.
var csvHeader = []string{"control_id", "title", "family", "status", "severity", "accounts_affected", "rmf_step", "min_impact_level"}

func renderCSV(w io.Writer, findings []nist.Finding) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, f := range findings {
		row := []string{
			f.ControlID, f.Title, f.Family, string(f.Status), string(f.Severity),
			strconv.Itoa(f.AccountsAffected), f.RMFStep, string(f.MinImpactLevel),
		}
		for i := range row {
			row[i] = neutralizeFormula(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// neutralizeFormula stops spreadsheet apps from executing a cell as a
// formula (CSV injection). Titles come from Security Hub, so they aren't
// ours to trust; a leading apostrophe makes Excel and Sheets show the text
// literally.
func neutralizeFormula(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
