package main

import (
	"testing"

	"joinery-agent/primitives"
)

// A report at primitives.ReportOutputBytes rides inside the result as a JSON
// string. Doubled, the most escaping can make of a report that prints JSON, it
// must still fit agentMaxResultBody with room for the envelope: past that the
// log is shed first, and the data, which is the report, always arrives.
func TestReportOutputFitsTheResultBody(t *testing.T) {
	const envelopeRoom = 16 * 1024
	if 2*primitives.ReportOutputBytes+envelopeRoom > agentMaxResultBody {
		t.Fatalf("a %d-byte report, escaped, does not fit the %d-byte result body", primitives.ReportOutputBytes, agentMaxResultBody)
	}
}
