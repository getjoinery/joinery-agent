package primitives

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
)

// SettingSetupProgress is the site's record of how far its setup wizard has
// got (specs/wizard_help_from_getjoinery.md, section 3): written by the site's
// SetupProgressReport after every wizard save and hourly. Compiled in, never
// on the wire.
const SettingSetupProgress = "setup_progress_report"

// setupProgressMax bounds the record this carries; the site writes at most 40
// steps and 20 install lines, well inside it. A record past it is not one the
// site wrote and is dropped whole.
const setupProgressMax = 4096

const (
	setupStepsMax   = 40
	setupInstallMax = 20
)

// setupChecked is the one shape the record's time takes: UTC, as the site writes it.
var setupChecked = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$`)

var setupStepStates = map[string]bool{"done": true, "partly": true, "skipped": true, "open": true}
var setupInstallOutcomes = map[string]bool{"done": true, "partial": true, "failed": true, "skipped": true}

// SetupProgressReport is what every poll says about the wizard's progress:
// the record rebuilt from its own closed sets (step keys and install keys as
// safe words, states and outcomes from their lists), or nil when the database
// does not answer, the row is missing, or the record does not parse. Nil is
// left off the poll, so the plane keeps the last answer. It carries no text
// from the site, so it rides the connection itself, not the log switch.
func SetupProgressReport(ctx context.Context, env *ExecEnv) map[string]interface{} {
	if env == nil || env.DB == nil {
		return nil
	}
	db, err := env.DB()
	if err != nil || db == nil {
		return nil
	}
	var value sql.NullString
	if err := db.QueryRowContext(ctx,
		"SELECT stg_value FROM stg_settings WHERE stg_name = $1", SettingSetupProgress).Scan(&value); err != nil {
		return nil
	}
	return parseSetupProgress(value.String)
}

// parseSetupProgress reads the site's record into the shape the plane takes.
// Anything not in the shape is dropped, never carried.
func parseSetupProgress(raw string) map[string]interface{} {
	if raw == "" || len(raw) > setupProgressMax {
		return nil
	}
	var in struct {
		Checked string `json:"checked"`
		Steps   []struct {
			Key   string `json:"key"`
			State string `json:"state"`
		} `json:"steps"`
		Install []struct {
			Key     string `json:"key"`
			Outcome string `json:"outcome"`
		} `json:"install"`
	}
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil
	}
	steps := []map[string]interface{}{}
	for _, s := range in.Steps {
		if len(steps) >= setupStepsMax {
			break
		}
		key := safeWord(s.Key, 48)
		if key == "" || !setupStepStates[s.State] {
			continue
		}
		steps = append(steps, map[string]interface{}{"key": key, "state": s.State})
	}
	install := []map[string]interface{}{}
	for _, l := range in.Install {
		if len(install) >= setupInstallMax {
			break
		}
		key := safeWord(l.Key, 48)
		if key == "" || !setupInstallOutcomes[l.Outcome] {
			continue
		}
		install = append(install, map[string]interface{}{"key": key, "outcome": l.Outcome})
	}
	checked := ""
	if setupChecked.MatchString(in.Checked) {
		checked = in.Checked
	}
	out := map[string]interface{}{
		"checked": checked,
		"steps":   steps,
		"install": install,
	}
	// What is sent is held to the same bound as what was read: the rebuilt
	// record always carries all three keys, so it can be a little longer than
	// the record, and the plane refuses a whole poll over a field past its cap.
	if b, err := json.Marshal(out); err != nil || len(b) > setupProgressMax {
		return nil
	}
	return out
}
