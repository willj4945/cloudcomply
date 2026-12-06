package nist

import (
	"encoding/json"
	"testing"
)

func TestImpactLevelJSON(t *testing.T) {
	got, err := json.Marshal(struct {
		Mapped   ImpactLevel `json:"mapped"`
		Unmapped ImpactLevel `json:"unmapped"`
		Omitted  ImpactLevel `json:"omitted,omitempty"`
	}{Mapped: IL5})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"mapped":"IL5","unmapped":null}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
