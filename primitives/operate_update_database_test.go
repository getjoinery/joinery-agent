package primitives

import (
	"strings"
	"testing"
	"time"
)

func TestUpdateDatabaseAsksForNothing(t *testing.T) {
	p, ok := Lookup("update_database")
	if !ok {
		t.Fatal("update_database should be registered")
	}
	if p.Class != ClassOperate {
		t.Errorf("update_database changes the site's database: it is an operate word, not %v", p.Class)
	}
	if len(p.Params) != 0 {
		t.Fatalf("update_database declares %d parameter(s); it must declare none: the node updates "+
			"the database of the site it holds, from the code it holds", len(p.Params))
	}
	for _, key := range []string{"table", "migration", "sql", "statement", "version", "cleanup", "verbose", "web_root", "args"} {
		if _, err := Validate(p.Params, map[string]interface{}{key: "anything"}); err == nil {
			t.Errorf("a job carrying %q must be refused; there is no pass-through", key)
		}
	}
	if _, err := Validate(p.Params, nil); err != nil {
		t.Errorf("a job with no parameters is the only well-formed one: %v", err)
	}
}

func TestUpdateDatabaseRunsTheSitesOwnUpdaterAsTheWebUser(t *testing.T) {
	p, _ := Lookup("update_database")
	s := p.Script
	if s == nil {
		t.Fatal("update_database is a script word")
	}
	if s.Interpreter != "/usr/bin/php" || s.ScriptPath != "public_html/utils/update_database.php" {
		t.Errorf("it runs the site's own updater with PHP, got %q %q", s.Interpreter, s.ScriptPath)
	}
	if strings.Join(s.Args, " ") != "--upgrade" || s.ArgsFrom != nil || s.StdinFrom != nil {
		t.Errorf("the one fixed flag and nothing composed: never --cleanup (it drops columns), never --verbose; got %v", s.Args)
	}
	if !s.AsSiteUser {
		t.Error("the pass loads every plugin's classes and migrations, which root never runs: it must run as the site's web user")
	}
	if s.Keep != nil {
		t.Error("nothing is kept: a failed migration can print a row's value, so the whole transcript is masked")
	}
	if p.Timeout != 30*time.Minute {
		t.Errorf("the timeout is half an hour, under the management node's claim budget; got %v", p.Timeout)
	}
}

// The result line the management node reads must leave the mask as printed.
func TestUpdateDatabaseResultLineSurvivesTheMask(t *testing.T) {
	p, _ := Lookup("update_database")
	line := `UPDATE_DATABASE_RESULT: {"migrations":[{"version":"0.8.77","outcome":"applied","rows":3}],"schema_changes":["Added column usr_users.usr_note"]}`
	out := maskOutput("Added column usr_users.usr_note<br>\n"+line+"\nDatabase update script successful<br>\n", p.Script.Keep, nil)
	if !strings.Contains(out, line) {
		t.Errorf("the result line was changed by the mask:\n%s", out)
	}
	leaked := maskOutput("ERROR: duplicate key value violates unique constraint: Key (usr_email)=(ada@example.org) already exists\n", p.Script.Keep, nil)
	if strings.Contains(leaked, "ada@example.org") {
		t.Errorf("a row's value in a failed migration's error must be masked:\n%s", leaked)
	}
}
