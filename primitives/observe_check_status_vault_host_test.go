package primitives

import (
	"encoding/json"
	"strings"
	"testing"
)

// check_status carries the website's recorded vault host checks as vault_host:
// the counts and names, and nothing else the setting might hold.
func TestParseVaultHostReport(t *testing.T) {
	report, ok := parseVaultHostReport(`{"checked":5,"unmet":1,"unmet_checks":["swap_off_or_encrypted"],"unknown":0,"unknown_checks":[],"recorded":"2026-12-20 12:00:00","reason":"/swap.img"}`)
	if !ok {
		t.Fatal("a well-formed record was refused")
	}
	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"checked":5,"unmet":1,"unmet_checks":["swap_off_or_encrypted"],"unknown":0,"unknown_checks":[],"recorded":"2026-12-20 12:00:00"}`
	if string(wire) != want {
		t.Fatalf("got %s", wire)
	}

	for name, raw := range map[string]string{
		"empty":      "",
		"not json":   "{nope",
		"no unmet":   `{"checked":5}`,
		"array root": `[1,2]`,
		"wrong type": `{"unmet":"one"}`,
		"oversized":  `{"unmet":0,"pad":"` + strings.Repeat("a", vaultHostReportMax) + `"}`,
	} {
		if _, ok := parseVaultHostReport(raw); ok {
			t.Errorf("%s: accepted, want refused", name)
		}
	}
}
