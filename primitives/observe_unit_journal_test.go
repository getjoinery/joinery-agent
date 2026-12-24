package primitives

import (
	"context"
	"strings"
	"testing"
	"time"
)

// unit_journal is the gated script word with a closed unit list. The tests are
// about the shape its hostile-caller review relies on: that a unit outside the
// list cannot be named, that the line count is bounded, that the switch is
// declared, that what it prints is redacted, and that it starts the one
// shipped script.

func TestUnitJournalTakesOnlyAUnitFromTheList(t *testing.T) {
	p, ok := Lookup("unit_journal")
	if !ok {
		t.Fatal("unit_journal should be registered")
	}

	for _, unit := range unitJournalUnits {
		if _, err := Validate(p.Params, map[string]interface{}{"unit": unit}); err != nil {
			t.Errorf("%q is in the compiled list and must validate: %v", unit, err)
		}
	}

	// Everything an operator might reach for that is NOT on the list, and the
	// shapes an attacker would try. A unit name is not a string here; it is a
	// member of a set.
	for _, bad := range []string{
		"sshd",              // deliberately absent: who connected, from where
		"ssh",               //
		"mysql",             // plausible, not offered
		"man-db.service",    // the list holds names, not unit files
		"man-db ; rm -rf /", // there is no shell, and this is not a member either
		"../../etc/shadow",  //
		"*",                 //
		"",                  //
	} {
		if _, err := Validate(p.Params, map[string]interface{}{"unit": bad}); err == nil {
			t.Errorf("unit %q must be refused: the list is the whole vocabulary", bad)
		}
	}

	// A job with no unit at all is not a job that reads every unit.
	if _, err := Validate(p.Params, map[string]interface{}{}); err == nil {
		t.Error("unit is required; a missing one must refuse rather than default to something")
	}
}

func TestUnitJournalBoundsTheLineCount(t *testing.T) {
	p, _ := Lookup("unit_journal")
	ok := map[string]interface{}{"unit": "man-db", "lines": 200}
	if _, err := Validate(p.Params, ok); err != nil {
		t.Errorf("200 lines is the cap and must validate: %v", err)
	}
	for _, bad := range []interface{}{0, -1, 201, 100000} {
		if _, err := Validate(p.Params, map[string]interface{}{"unit": "man-db", "lines": bad}); err == nil {
			t.Errorf("lines=%v must be refused; the cap is %d", bad, unitJournalMaxLines)
		}
	}
	// Nothing else steers it: no string moves the window, no format, no path, no search.
	for _, key := range []string{"since", "until", "format", "file", "path", "grep", "pattern", "match", "after", "before"} {
		if _, err := Validate(p.Params, map[string]interface{}{"unit": "man-db", key: "anything"}); err == nil {
			t.Errorf("a job carrying %q must be refused; there is no pass-through", key)
		}
	}
}

func TestUnitJournalIsGatedAndRedacted(t *testing.T) {
	p, _ := Lookup("unit_journal")

	if !p.RequiresLogAccess {
		t.Error("unit_journal reads a log: without the switch it would read one the owner had switched off")
	}
	if p.Script == nil || p.Script.Keep != nil {
		t.Error("the journal is text this node did not compose: the word keeps nothing from the masker")
	}
	if p.Class != ClassObserve {
		t.Errorf("unit_journal is observe, not %q — it reads, and clearing a unit is a different word", p.Class)
	}
	if p.Run != nil {
		t.Error("unit_journal must not carry an embedded Run beside its script")
	}
	if p.Script.ScriptPath != unitJournalScript {
		t.Errorf("should invoke the shipped reader %q, got %q", unitJournalScript, p.Script.ScriptPath)
	}
	if p.Script.Interpreter != "/bin/bash" {
		t.Errorf("the reader is a bash script; interpreter is %q", p.Script.Interpreter)
	}
	if p.Script.StdinFrom != nil || p.Script.Args != nil || p.Script.ArgsFrom == nil {
		t.Error("argv is the five positions unitJournalArgs composes; nothing reaches the script on stdin")
	}
	if p.Timeout > time.Minute {
		t.Errorf("two local reads; a timeout of %v says otherwise", p.Timeout)
	}
}

// The list is a mirror in three places. This asserts the one property the
// mirroring is for: sshd is not readable through this word, whatever anybody
// adds later without reading the review.
func TestUnitJournalNeverOffersSshd(t *testing.T) {
	for _, unit := range unitJournalUnits {
		if unit == "sshd" || unit == "ssh" {
			t.Fatalf("%q is in the unit list: its journal is who connected and from where, "+
				"which host_report counts and refuses to quote", unit)
		}
	}
}

// The host converger's journal is the only record of which installer failed a
// run on a host with a data root, and the platform's own timed services say
// nowhere else why one failed, so they stay on the list; and what can be read
// can be cleared.
func TestUnitJournalReadsThePlatformsOwnServices(t *testing.T) {
	for _, word := range []string{"unit_journal", "reset_failed_unit"} {
		p, _ := Lookup(word)
		for _, unit := range []string{"joinery-host-converger", "joinery-security-check", "joinery-package-fix-auto", "joinery-site-refresh", "joinery-limits"} {
			if _, err := Validate(p.Params, map[string]interface{}{"unit": unit}); err != nil {
				t.Errorf("%s: %s must validate: %v", word, unit, err)
			}
		}
	}
}

// The window is two integers in closed ranges and one enum word; the script
// always gets five positions, each an enum word, an integer or "-".
func TestUnitJournalWindowIsTwoIntegersAndAMarker(t *testing.T) {
	p, _ := Lookup("unit_journal")
	args := func(raw map[string]interface{}) ([]string, error) {
		params, err := Validate(p.Params, raw)
		if err != nil {
			return nil, err
		}
		return p.Script.ArgsFrom(context.Background(), &ExecEnv{}, params)
	}
	for _, c := range []struct {
		raw  map[string]interface{}
		want string
	}{
		{map[string]interface{}{"unit": "cron"}, "cron - - - -"},
		{map[string]interface{}{"unit": "cron", "lines": 50}, "cron 50 - - -"},
		{map[string]interface{}{"unit": "cron", "ago_minutes": 0, "window_minutes": 1}, "cron - 0 1 -"},
		{map[string]interface{}{"unit": "cron", "ago_minutes": 10080, "window_minutes": 60, "lines": 200}, "cron 200 10080 60 -"},
		{map[string]interface{}{"unit": "joinery-host-converger", "window_minutes": 10080, "count": "not_run"}, "joinery-host-converger - - 10080 not_run"},
		{map[string]interface{}{"unit": "cron", "count": "exit_70"}, "cron - - - exit_70"},
	} {
		got, err := args(c.raw)
		if err != nil {
			t.Errorf("%v should be taken: %v", c.raw, err)
			continue
		}
		if len(got) != 5 || strings.Join(got, " ") != c.want {
			t.Errorf("%v: argv %q, want %q", c.raw, strings.Join(got, " "), c.want)
		}
	}
	for name, raw := range map[string]map[string]interface{}{
		"a window of more than an hour that returns lines": {"unit": "cron", "window_minutes": 61},
		"a week of lines":                       {"unit": "cron", "ago_minutes": 0, "window_minutes": 10080},
		"a window ending more than a week back": {"unit": "cron", "ago_minutes": 10081, "window_minutes": 1},
		"a negative offset":                     {"unit": "cron", "ago_minutes": -1},
		"an empty window":                       {"unit": "cron", "window_minutes": 0},
		"a counted window over a week":          {"unit": "cron", "window_minutes": 10081, "count": "not_run"},
		"a marker that is not compiled":         {"unit": "cron", "count": "password"},
		"a marker that is a pattern":            {"unit": "cron", "count": ".*"},
		"a window given as text":                {"unit": "cron", "ago_minutes": "1 hour ago"},
		"a window given as a time":              {"unit": "cron", "window_minutes": "@1700000000"},
	} {
		if _, err := args(raw); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if len(unitJournalCountMarkers) != 3 {
		t.Errorf("a marker is a compiled pattern in the script and a privacy read; there are %d", len(unitJournalCountMarkers))
	}
}
