package primitives

import (
	"context"
	"database/sql"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// collectStatusSettings reads a closed list of the site's own settings from
// stg_settings, in one query, and sends each only in its SHAPE
// (specs/agent_words_settings_journal_mail_update.md, WP1). Configuration,
// not member data, so it rides check_status like the email section does, with
// no owner switch.
//
// The question it answers is "is the site set the way the fault says it is":
// where does it take releases from, is debug on, does it force HTTPS. The
// management node could not see any of that without a sign-in to the site.
//
// THE RULES, each of which is why the list is short:
//
//   - No parameter. The whole list comes back; there is nothing to probe with.
//   - No free text, ever. A stored value leaves only as a boolean, a number,
//     one of the words compiled here, a hostname, or a name this node's own
//     zone database or theme registry already holds. A value of any other
//     shape leaves as the word "other". A declared, non-secret setting can
//     still hold an address, a name or a token inside a URL, so "not marked
//     secret" is not the bar: the shape is.
//   - Adding a name is an agent release and a privacy read of that one name.
//     There is no list on the wire and no "any declared setting" mode.
//
// HOSTILE-CALLER REVIEW (rule 5). The worst a compromised management node
// learns is which of debug, show_errors, force_https and passkeys are on,
// which is nothing beside its right to run an update as root.
//
// False when the settings cannot be read: the plane reads an absent settings
// key as "not measured", and the rest of check_status stands.

type settingShape int

const (
	// "1" is true, "0" and empty are false, no row is "unset".
	shapeFlag settingShape = iota
	// The stored value when it is one of the setting's compiled words.
	shapeChoice
	// The integer when the value is 1 to 9 digits.
	shapeNumber
	// For a URL: the word "ip" for an IP literal, else the hostname. Never
	// the path, the query, the port or the sign-in part.
	shapeHost
	// "default" when the value is empty or the declared default, else
	// "custom". For a value that is a path or free text.
	shapeDefaultOrCustom
	// The value when this node's own zone database knows it as a zone.
	shapeZone
	// The value when it names a theme in this site's own registry, which
	// check_status already sends.
	shapeTheme
)

type statusSetting struct {
	name    string
	shape   settingShape
	choices []string // shapeChoice
	def     string   // shapeDefaultOrCustom: the declared default
}

// statusSettings is the list. Every name is declared in settings.json or a
// plugin.json and none is marked secret there
// (plugins/server_manager/tests/agent_status_settings_test.php reads this
// file and fails on one that is).
var statusSettings = []statusSetting{
	{name: "upgrade_source", shape: shapeHost},
	{name: "problem_reports_send", shape: shapeFlag},
	{name: "problem_reports_auto_send", shape: shapeFlag},
	{name: "problem_reports_retention_days", shape: shapeNumber},
	{name: "composerAutoLoad", shape: shapeDefaultOrCustom, def: "../vendor/"},
	{name: "debug", shape: shapeFlag},
	{name: "show_errors", shape: shapeFlag},
	{name: "force_https", shape: shapeFlag},
	{name: "passkeys_enabled", shape: shapeFlag},
	{name: "sandboxed_plugins_enabled", shape: shapeFlag},
	{name: "cloud_storage_enabled", shape: shapeFlag},
	{name: "default_timezone", shape: shapeZone},
	{name: "joinery_ai_selection_policy", shape: shapeChoice, choices: []string{"prefer_local", "cheapest", "best"}},
	{name: "theme_template", shape: shapeTheme},
}

// The words a shaped value can be in place of the stored one.
const (
	settingUnset = "unset"
	settingOther = "other"
)

// statusSettingsQuery is the one query: one column per compiled name, in
// list order. No name reaches it from anywhere but statusSettings.
func statusSettingsQuery() string {
	cols := make([]string, 0, len(statusSettings))
	for _, s := range statusSettings {
		cols = append(cols, emailSettingValue(s.name))
	}
	return "SELECT " + strings.Join(cols, ", ")
}

// collectStatusSettings returns the shaped list. themes is what collectThemes
// answered in the same check_status (nil when it could not be read, and then
// a theme's name is "other": there is nothing to check it against).
func collectStatusSettings(ctx context.Context, db *sql.DB, themes []map[string]interface{}) (map[string]interface{}, bool) {
	values := make([]sql.NullString, len(statusSettings))
	ptrs := make([]interface{}, len(values))
	for i := range values {
		ptrs[i] = &values[i]
	}
	if err := db.QueryRowContext(ctx, statusSettingsQuery()).Scan(ptrs...); err != nil {
		return nil, false
	}
	themeNames := map[string]bool{}
	for _, t := range themes {
		if name, ok := t["name"].(string); ok && name != "" {
			themeNames[name] = true
		}
	}
	out := make(map[string]interface{}, len(statusSettings))
	for i, s := range statusSettings {
		out[s.name] = shapedSetting(s, values[i], themeNames)
	}
	return out, true
}

var (
	settingDigits = regexp.MustCompile(`^[0-9]{1,9}$`)
	// A zone as the zone database names one: Area/Place, with the few
	// characters those names use. A pattern alone would admit owner text
	// shaped like a zone, so it only gates what is asked of the database.
	settingZoneName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}$`)
)

// shapedSetting is the only way a stored value leaves: reduced to its shape.
func shapedSetting(s statusSetting, stored sql.NullString, themeNames map[string]bool) interface{} {
	if !stored.Valid {
		return settingUnset
	}
	v := strings.TrimSpace(stored.String)
	switch s.shape {
	case shapeFlag:
		switch v {
		case "1":
			return true
		case "0", "":
			return false
		}
	case shapeChoice:
		for _, c := range s.choices {
			if v == c {
				return c
			}
		}
	case shapeNumber:
		if settingDigits.MatchString(v) {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
	case shapeHost:
		if host, ok := settingURLHost(v); ok {
			return host
		}
	case shapeDefaultOrCustom:
		if v == "" || v == s.def {
			return "default"
		}
		return "custom"
	case shapeZone:
		if len(v) <= 64 && v != "Local" && settingZoneName.MatchString(v) {
			if _, err := time.LoadLocation(v); err == nil {
				return v
			}
		}
	case shapeTheme:
		if themeNames[v] {
			return v
		}
	}
	return settingOther
}

// settingURLHost is the host of an http or https URL: "ip" for an IP literal,
// tested FIRST (10.0.0.1 also fits the hostname pattern), else the hostname.
// The sign-in part, port, path and query are parsed away and never returned.
func settingURLHost(v string) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	host := u.Hostname()
	if host == "" {
		return "", false
	}
	return emailSmtpHost(host)
}
