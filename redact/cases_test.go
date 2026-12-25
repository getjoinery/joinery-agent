package redact

import (
	"encoding/json"
	"os"
	"testing"
)

// The cases the platform's LogRedactor is held to as well:
// testdata/redaction_cases.json is a copy of the platform's
// tests/unit/fixtures/redaction_cases.json, and its
// tests/unit/agent_redactor_parity_test.php fails when the two differ. What is
// private must be the same on the node and on the site.
func TestSharedCases(t *testing.T) {
	raw, err := os.ReadFile("testdata/redaction_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ In, Out string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 80 {
		t.Fatalf("only %d shared cases", len(cases))
	}
	for _, c := range cases {
		if got := Text(c.In); got != c.Out {
			t.Errorf("Text(%q) = %q, want %q", c.In, got, c.Out)
		}
	}
}

// A rewrite rule's query value is the machine's own, not a visitor's.
func TestConfigKeepsAQueryValue(t *testing.T) {
	in := "RewriteRule ^blog/(.*)$ /index.php?page=$1&tab=all [L]"
	if got := Config(in); got != in {
		t.Errorf("Config(%q) = %q", in, got)
	}
}
