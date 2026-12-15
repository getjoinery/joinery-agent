package primitives

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

// check_status settings (specs/agent_words_settings_journal_mail_update.md, WP1).

func readSettingsFixture(t *testing.T, stored map[string]interface{}, themes ...string) map[string]interface{} {
	t.Helper()
	var row []driver.Value
	for _, s := range statusSettings {
		if v, ok := stored[s.name]; ok {
			row = append(row, v)
		} else {
			row = append(row, nil)
		}
	}
	provider := fakeDB(map[string]fakeRows{
		"FROM stg_settings WHERE stg_name = 'upgrade_source'": {columns: make([]string, len(row)), rows: [][]driver.Value{row}},
	}, nil)
	db, err := provider()
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]interface{}
	for _, name := range themes {
		list = append(list, map[string]interface{}{"name": name})
	}
	out, ok := collectStatusSettings(context.Background(), db, list)
	if !ok {
		t.Fatal("the settings section should read")
	}
	return out
}

// The query names the compiled settings and nothing else, binds nothing, and
// no name on the list reads like a credential.
func TestStatusSettingsQueryNamesOnlyTheList(t *testing.T) {
	query := statusSettingsQuery()
	named := regexp.MustCompile(`stg_name = '([^']*)'`).FindAllStringSubmatch(query, -1)
	if len(named) != len(statusSettings) {
		t.Fatalf("one column per setting: %d names for %d settings", len(named), len(statusSettings))
	}
	for i, m := range named {
		if m[1] != statusSettings[i].name {
			t.Errorf("column %d reads %q, the list says %q", i, m[1], statusSettings[i].name)
		}
	}
	if strings.Contains(query, "$") || strings.Contains(query, "LIKE") || strings.Contains(query, "stg_name IN") {
		t.Errorf("nothing is bound and nothing is matched loosely: %s", query)
	}
	seen := map[string]bool{}
	for _, s := range statusSettings {
		if seen[s.name] {
			t.Errorf("%s is listed twice", s.name)
		}
		seen[s.name] = true
		lower := strings.ToLower(s.name)
		for _, word := range []string{"key", "secret", "token", "password", "passwd", "credential", "email", "username", "recipient"} {
			if strings.Contains(lower, word) && s.name != "passkeys_enabled" {
				t.Errorf("%s reads like a credential or an address; it does not belong on this list", s.name)
			}
		}
		if s.shape == shapeChoice && len(s.choices) == 0 {
			t.Errorf("%s is a choice with no words compiled", s.name)
		}
		if s.shape == shapeDefaultOrCustom && s.def == "" {
			t.Errorf("%s has no declared default compiled", s.name)
		}
	}
	if len(statusSettings) != 14 {
		t.Errorf("the list is %d names; adding one is a privacy read of that name, then this figure", len(statusSettings))
	}
}

func TestStatusSettingsAsStored(t *testing.T) {
	out := readSettingsFixture(t, map[string]interface{}{
		"upgrade_source":                 "https://getjoinery.com",
		"problem_reports_send":           "1",
		"problem_reports_auto_send":      "0",
		"problem_reports_retention_days": "90",
		"composerAutoLoad":               "../vendor/",
		"debug":                          "1",
		"show_errors":                    "",
		"default_timezone":               "UTC",
		"joinery_ai_selection_policy":    "prefer_local",
		"theme_template":                 "default",
	}, "default", "joinery-system")
	want := map[string]interface{}{
		"upgrade_source":                 "getjoinery.com",
		"problem_reports_send":           true,
		"problem_reports_auto_send":      false,
		"problem_reports_retention_days": 90,
		"composerAutoLoad":               "default",
		"debug":                          true,
		"show_errors":                    false,
		"force_https":                    "unset",
		"passkeys_enabled":               "unset",
		"sandboxed_plugins_enabled":      "unset",
		"cloud_storage_enabled":          "unset",
		"default_timezone":               "UTC",
		"joinery_ai_selection_policy":    "prefer_local",
		"theme_template":                 "default",
	}
	if len(out) != len(want) {
		t.Errorf("every listed setting answers, and nothing else: %v", out)
	}
	for name, w := range want {
		if out[name] != w {
			t.Errorf("%s: got %#v, want %#v", name, out[name], w)
		}
	}
}

// Whatever is stored, only a shape leaves. Each hostile value is put in every
// setting at once, and nothing of it is in the answer.
func TestStatusSettingsNeverSendWhatIsStored(t *testing.T) {
	hostile := []string{
		"https://jane:hunter2@updates.example.org:8443/private/path?token=abc123#frag",
		"jane.doe@example.org",
		"<script>alert(1)</script>",
		"Jane Q. Doe, 12 High Street",
		"America/Jane_Doe",
		"Not/AZone",
		"../../etc/passwd",
		"1; DROP TABLE usr_users",
		"12345678901234567890",
		"ftp://files.example.org/x",
		"prefer_local ",
		"true",
		strings.Repeat("A", 5000),
	}
	for _, value := range hostile {
		stored := map[string]interface{}{}
		for _, s := range statusSettings {
			stored[s.name] = value
		}
		out := readSettingsFixture(t, stored, "default")
		raw, _ := json.Marshal(out)
		text := string(raw)
		for _, leak := range []string{"jane", "Jane", "hunter2", "8443", "private", "token", "abc123", "frag", "script", "High Street",
			"AZone", "passwd", "DROP", "1234567890", "ftp", "files.example", "AAAA"} {
			if strings.Contains(text, leak) {
				t.Errorf("stored %q: %q is in the answer: %s", value, leak, text)
			}
		}
		for name, got := range out {
			switch v := got.(type) {
			case bool, int:
			case string:
				ok := v == "other" || v == "unset" || v == "default" || v == "custom" || v == "ip" ||
					v == "updates.example.org" || v == "prefer_local"
				if !ok {
					t.Errorf("stored %q: %s answered %q, which is no shape", value, name, v)
				}
			default:
				t.Errorf("%s answered a %T", name, got)
			}
		}
	}
}

func TestStatusSettingHostShapes(t *testing.T) {
	s := statusSetting{name: "upgrade_source", shape: shapeHost}
	for stored, want := range map[string]interface{}{
		"https://getjoinery.com":                      "getjoinery.com",
		"https://GetJoinery.com/":                     "getjoinery.com",
		"http://dev.getjoinery.com:8080/releases?x=1": "dev.getjoinery.com",
		"https://user:pass@host.example.org/path?t=1": "host.example.org",
		"https://10.0.0.1":                            "ip",
		"https://10.0.0.1:8443/x":                     "ip",
		"http://[2001:db8::1]/":                       "ip",
		"http://[::1]:8080":                           "ip",
		"https://010.0.0.5":                           "ip",
		"getjoinery.com":                              "other",
		"//getjoinery.com":                            "other",
		"https://":                                    "other",
		"https://host_with_underscore.example.org":    "other",
		"javascript:alert(1)":                         "other",
		"https://ex ample.org":                        "other",
		"":                                            "other",
	} {
		if got := shapedSetting(s, sql.NullString{String: stored, Valid: true}, nil); got != want {
			t.Errorf("%q: got %#v, want %#v", stored, got, want)
		}
	}
	if got := shapedSetting(s, sql.NullString{}, nil); got != "unset" {
		t.Errorf("no row is unset, got %#v", got)
	}
}

// A zone is a name this node's zone database holds, not text shaped like one.
func TestStatusSettingZoneIsOneTheNodeKnows(t *testing.T) {
	s := statusSetting{name: "default_timezone", shape: shapeZone}
	shaped := func(v string) interface{} { return shapedSetting(s, sql.NullString{String: v, Valid: true}, nil) }
	if got := shaped("UTC"); got != "UTC" {
		t.Errorf("UTC is a zone everywhere, got %#v", got)
	}
	if _, err := time.LoadLocation("America/New_York"); err == nil {
		if got := shaped("America/New_York"); got != "America/New_York" {
			t.Errorf("a zone this node knows is sent, got %#v", got)
		}
	}
	for _, v := range []string{"America/Jane_Doe", "Jane/Doe", "Local", "", "../UTC", "/etc/localtime", "UTC x", "America/New_York/../../x",
		"Europe/" + strings.Repeat("a", 80)} {
		if got := shaped(v); got != "other" {
			t.Errorf("%q is no zone, got %#v", v, got)
		}
	}
}

// A theme's name is sent only when the site's own registry, read in the same
// check_status, holds it; with no registry read there is nothing to check
// it against.
func TestStatusSettingThemeIsOneTheSiteHas(t *testing.T) {
	out := readSettingsFixture(t, map[string]interface{}{"theme_template": "joinery-system"}, "default", "joinery-system")
	if out["theme_template"] != "joinery-system" {
		t.Errorf("a registered theme is named, got %#v", out["theme_template"])
	}
	out = readSettingsFixture(t, map[string]interface{}{"theme_template": "jane-doe-private"}, "default")
	if out["theme_template"] != "other" {
		t.Errorf("a name the registry does not hold is other, got %#v", out["theme_template"])
	}
	out = readSettingsFixture(t, map[string]interface{}{"theme_template": "default"})
	if out["theme_template"] != "other" {
		t.Errorf("with no registry read, no name is sent, got %#v", out["theme_template"])
	}
}

func TestStatusSettingsAreNotMeasuredWhenTheyCannotBeRead(t *testing.T) {
	provider := fakeDB(nil, errors.New("connection reset"))
	db, err := provider()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := collectStatusSettings(context.Background(), db, nil); ok {
		t.Error("an unreadable settings table is not measured")
	}
	// And the rest of check_status stands.
	provider = fakeDB(map[string]fakeRows{
		"SELECT current_database()": {columns: []string{"d"}, rows: [][]driver.Value{{"joinerytest"}}},
	}, nil)
	result := map[string]interface{}{}
	collectDatabase(context.Background(), &ExecEnv{SiteRoot: t.TempDir(), DB: provider}, result)
	if result["current_db"] != "joinerytest" {
		t.Fatalf("the rest of check_status stands: %v", result)
	}
	if _, ok := result["settings"]; ok {
		t.Error("a failed settings read leaves the key out")
	}
}

// check_status takes no parameter, so there is nothing to probe a setting with.
func TestCheckStatusStillTakesNoParameter(t *testing.T) {
	p, _ := Lookup("check_status")
	if len(p.Params) != 0 {
		t.Errorf("check_status takes no parameter; it has %d", len(p.Params))
	}
	if p.RequiresLogAccess {
		t.Error("the settings list is configuration, as the email section is: not behind the log switch")
	}
}
