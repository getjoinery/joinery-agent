package primitives

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The wizard's progress rides every poll, rebuilt from closed sets: what the
// site recorded when the database answers, nothing at all otherwise, so the
// plane's last answer stands (specs/wizard_help_from_getjoinery.md, section 3).
func TestSetupProgressReportCarriesOnlyTheClosedSets(t *testing.T) {
	ctx := context.Background()
	raw := `{"checked":"2026-11-28 18:00:00","steps":[{"key":"welcome","state":"done"},` +
		`{"key":"mail_send","state":"open"},{"key":"x<script>","state":"done"},{"key":"backups","state":"broken"}],` +
		`"install":[{"key":"plugins","outcome":"failed","text":"secret words"},{"key":"mail","outcome":"maybe"}],"extra":"dropped"}`
	got := SetupProgressReport(ctx, &ExecEnv{DB: fakeDB(settingAnswer(raw), nil)})
	if got == nil {
		t.Fatal("a recorded report is carried")
	}
	out, _ := json.Marshal(got)
	s := string(out)
	for _, want := range []string{`"key":"welcome","state":"done"`, `"key":"mail_send","state":"open"`, `"key":"xscript","state":"done"`, `"key":"plugins","outcome":"failed"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
	for _, never := range []string{"broken", "maybe", "secret words", "extra", "<"} {
		if strings.Contains(s, never) {
			t.Fatalf("%q must not be carried: %s", never, s)
		}
	}
	if got["checked"] != "2026-11-28 18:00:00" {
		t.Fatalf("the record's time is carried as written, got %v", got["checked"])
	}
	odd := SetupProgressReport(ctx, &ExecEnv{DB: fakeDB(settingAnswer(`{"checked":"yesterday","steps":[]}`), nil)})
	if odd == nil || odd["checked"] != "" {
		t.Fatalf("a time in any other shape is left empty, got %v", odd)
	}
}

func TestSetupProgressReportIsNothingWhenThereIsNoGoodRecord(t *testing.T) {
	ctx := context.Background()
	for name, env := range map[string]*ExecEnv{
		"no row":      {DB: fakeDB(map[string]fakeRows{"FROM stg_settings WHERE stg_name = $1": {columns: []string{"stg_value"}}}, nil)},
		"no database": {DB: fakeDB(nil, errors.New("connection refused"))},
		"no resolver": {},
		"empty":       {DB: fakeDB(settingAnswer(""), nil)},
		"not json":    {DB: fakeDB(settingAnswer("{nope"), nil)},
		"too big":     {DB: fakeDB(settingAnswer(`{"steps":[],"x":"`+strings.Repeat("a", setupProgressMax)+`"}`), nil)},
	} {
		if got := SetupProgressReport(ctx, env); got != nil {
			t.Fatalf("%s: want nothing, got %v", name, got)
		}
	}
}

// A record just under the bound grows when rebuilt (checked and install are
// always written): what is sent never passes the bound, or the plane would
// refuse the whole poll.
func TestSetupProgressReportNeverSendsPastTheBound(t *testing.T) {
	// 40 steps and as many install lines as fit, every key at its 48-character
	// limit, and no checked key: the record is read, and rebuilding it adds
	// checked, so it would cross the bound if nothing held it there.
	key := func(i int) string { return fmt.Sprintf("%02d", i) + strings.Repeat("k", 46) }
	var steps, install []string
	for i := 0; i < setupStepsMax; i++ {
		steps = append(steps, `{"key":"`+key(i)+`","state":"open"}`)
	}
	raw := ""
	for i := 0; i < setupInstallMax; i++ {
		next := append(install, `{"key":"`+key(i)+`","outcome":"done"}`)
		candidate := `{"steps":[` + strings.Join(steps, ",") + `],"install":[` + strings.Join(next, ",") + `]}`
		if len(candidate) > setupProgressMax {
			break
		}
		install, raw = next, candidate
	}
	// One more line, its key as long as still fits, takes the record to
	// within a few bytes of the bound, closer than rebuilding adds.
	for n := 48; n >= 1 && len(install) < setupInstallMax; n-- {
		next := append(install, `{"key":"`+strings.Repeat("z", n)+`","outcome":"done"}`)
		candidate := `{"steps":[` + strings.Join(steps, ",") + `],"install":[` + strings.Join(next, ",") + `]}`
		if len(candidate) <= setupProgressMax {
			raw = candidate
			break
		}
	}
	if len(raw) < setupProgressMax-8 {
		t.Fatalf("the record should sit within 8 bytes of the bound, got %d bytes", len(raw))
	}
	if got := parseSetupProgress(raw); got != nil {
		out, _ := json.Marshal(got)
		if len(out) > setupProgressMax {
			t.Fatalf("sent %d bytes, past the %d bound", len(out), setupProgressMax)
		}
	}
}
