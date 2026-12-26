package primitives

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The publisher's word has the agent put back what a publish that stopped part
// way left in the checkout, before it chooses the script to run
// (ScriptSpec.PutsBackPublishLeftovers; the agent's publish_leftovers.go does
// the putting back). Each test names one thing the word does with the answer.

const leftoversScript = "public_html/utils/update_database.php"

// leftoversSite is a signed site whose script leaves a marker when it runs,
// a word that puts back, and the answer the agent gives it.
func leftoversSite(t *testing.T, putBack []string, leftAlone string, failure error) (s *relSite, p Primitive, asked *int, ran string) {
	t.Helper()
	s = newRelSite(t)
	ran = filepath.Join(t.TempDir(), "ran")
	s.write(leftoversScript, "echo publisher-ran\ntouch '"+ran+"'\n")
	s.sign()
	asked = new(int)
	s.env.PutBackPublishLeftovers = func(ctx context.Context) ([]string, string, error) {
		*asked++
		return putBack, leftAlone, failure
	}
	p = Primitive{Name: "test_puts_back", Class: ClassOperate,
		Script: &ScriptSpec{Interpreter: "/bin/sh", ScriptPath: leftoversScript, PutsBackPublishLeftovers: true}}
	return s, p, asked, ran
}

func TestAPublishSaysWhatWasPutBack(t *testing.T) {
	s, p, asked, _ := leftoversSite(t, []string{"public_html/VERSION", "maintenance_scripts/install_tools/joinery-install.sql.gz"}, "", nil)
	res, err := runIt(t, s, p)
	if err != nil {
		t.Fatalf("the publish should run once the files are back: %v", err)
	}
	out, _ := res["output"].(string)
	want := "Put back what a publish that stopped part way left changed in the checkout: " +
		"public_html/VERSION, maintenance_scripts/install_tools/joinery-install.sql.gz.\n\npublisher-ran\n"
	if out != want || *asked != 1 {
		t.Fatalf("asked %d times, output %q\nwant %q", *asked, out, want)
	}
}

func TestAPublishSaysWhyTheCheckoutWasLeft(t *testing.T) {
	s, p, _, ran := leftoversSite(t, nil, "public_html/includes/Example.php is changed, which no publish writes", nil)
	res, err := runIt(t, s, p)
	if err != nil {
		t.Fatalf("what the agent leaves alone is the publisher's to judge, so it runs: %v", err)
	}
	out, _ := res["output"].(string)
	if !strings.HasPrefix(out, "The checkout was left as it is: public_html/includes/Example.php is changed, which no publish writes.\n\n") {
		t.Fatalf("the output should begin with why; got %q", out)
	}
	if _, err := os.Stat(ran); err != nil {
		t.Fatal("the script should have run")
	}
}

func TestACleanCheckoutAddsNothing(t *testing.T) {
	s, p, asked, _ := leftoversSite(t, nil, "", nil)
	res, err := runIt(t, s, p)
	if out, _ := res["output"].(string); err != nil || out != "publisher-ran\n" || *asked != 1 {
		t.Fatalf("asked %d times, output %q, error %v", *asked, out, err)
	}
}

func TestACheckoutStillChangedRunsNoPublish(t *testing.T) {
	s, p, _, ran := leftoversSite(t, []string{"public_html/VERSION"}, "",
		errors.New("maintenance_scripts/install_tools/joinery-install.sql.gz could not be put back as the last commit holds it (index.lock)"))
	res, err := runIt(t, s, p)
	if err == nil || !Refused(err) || res != nil {
		t.Fatalf("a put-back that was begun and did not finish must refuse the publish; got %v, %v", res, err)
	}
	for _, part := range []string{"could not be put back", "put back before that: public_html/VERSION", "Nothing was run"} {
		if !strings.Contains(err.Error(), part) {
			t.Fatalf("the refusal should say %q; got %v", part, err)
		}
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Fatal("the script must not have run")
	}
}

// The files go back before the script is chosen and checked: a script that
// then fails its check has still had the checkout put back first.
func TestThePutBackComesBeforeTheScriptIsChecked(t *testing.T) {
	s, p, asked, ran := leftoversSite(t, []string{"public_html/VERSION"}, "", nil)
	s.write(leftoversScript, "echo edited-since-it-was-signed\n")
	_, err := runIt(t, s, p)
	if err == nil || !Refused(err) {
		t.Fatalf("an edited script on an installed site is refused; got %v", err)
	}
	if *asked != 1 {
		t.Fatalf("the put-back should have been asked for once, before the check; asked %d times", *asked)
	}
	// And it is told, though no script ran to carry it in its output.
	if !strings.HasSuffix(err.Error(), " (Put back what a publish that stopped part way left changed in the checkout: public_html/VERSION)") {
		t.Fatalf("the refusal should end with what was put back; got %v", err)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Fatal("the script must not have run")
	}
}

func TestAWordWithoutTheSettingNeverAsks(t *testing.T) {
	s, p, asked, _ := leftoversSite(t, []string{"public_html/VERSION"}, "", nil)
	p.Script.PutsBackPublishLeftovers = false
	res, err := runIt(t, s, p)
	if out, _ := res["output"].(string); err != nil || out != "publisher-ran\n" || *asked != 0 {
		t.Fatalf("asked %d times, output %q, error %v", *asked, out, err)
	}
}

// A machine with no site runs its scripts from the support bundle: there is no
// checkout, and nothing is asked.
func TestNoSiteNoPutBack(t *testing.T) {
	s, p, asked, _ := leftoversSite(t, []string{"public_html/VERSION"}, "", nil)
	put := s.env.PutBackPublishLeftovers
	s.siteless()
	s.env.PutBackPublishLeftovers = put
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("the script should run from the bundle: %v", err)
	}
	if *asked != 0 {
		t.Fatalf("asked %d times on a machine with no site", *asked)
	}
}

func TestOnlyThePublisherPutsBack(t *testing.T) {
	var got []string
	for name, p := range registry {
		if p.Script != nil && p.Script.PutsBackPublishLeftovers {
			got = append(got, name)
		}
	}
	if want := []string{"publish_upgrade"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("words that put back a stopped publish's files: got %v, want %v", got, want)
	}
}
