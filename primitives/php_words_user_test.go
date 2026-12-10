package primitives

import (
	"sort"
	"strings"
	"testing"
)

// A PHP script that loads the site runs the site's code: core's, and through
// registries, signals and rows in the database, plugins' too. So a word that
// runs one runs it as the site's web user (ScriptSpec.AsSiteUser), unless it is
// named here with the one thing it needs root for. A new PHP word is the web
// user's by default: adding it to this list is a decision somebody makes, not
// an omission. The platform keeps the matching list of root's own tools in
// includes/RootEntry.php.
var phpWordsRunAsRoot = map[string]string{
	"apply_update":     "the upgrade replaces the root-owned tree; its plugin steps drop to the web user themselves",
	"publish_upgrade":  "reads the release signing keys, which only root can read",
	"mail_log_summary": "reads the system journal",
	"site_census":      "not moved yet: its counts must first be shown not to change as the web user",
}

func TestPHPWordsRunAsTheSiteUser(t *testing.T) {
	seen := map[string]bool{}
	names := Names()
	sort.Strings(names)
	for _, name := range names {
		p, _ := Lookup(name)
		if p.Script == nil || !strings.HasSuffix(p.Script.ScriptPath, ".php") {
			continue
		}
		_, root := phpWordsRunAsRoot[name]
		seen[name] = true
		if root && p.Script.AsSiteUser {
			t.Errorf("%s runs as the site user now: take it off phpWordsRunAsRoot", name)
		}
		if !root && !p.Script.AsSiteUser {
			t.Errorf("%s runs %s as root: set AsSiteUser, or name here what it needs root for", name, p.Script.ScriptPath)
		}
	}
	for name := range phpWordsRunAsRoot {
		if !seen[name] {
			t.Errorf("phpWordsRunAsRoot names %s, which is not a PHP script word", name)
		}
	}
}
