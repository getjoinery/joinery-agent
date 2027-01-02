package primitives

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A signed script loads more of the site's tree than itself. Where the web
// server's account can change that tree, root runs none of it (siteTreeRefusal).

// answerer writes a stand-in for root's copy of the host converger and has it
// asked. It leaves the arguments it was given in a file beside it.
func answerer(t *testing.T, body string) (argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	path := filepath.Join(dir, "converger")
	script := "case \"$1\" in --check-tree) ;; --check-package=*) ;; esac\necho \"$@\" >> '" + argsFile + "'\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetTreeAnswererForTests(path))
	return argsFile
}

func TestAScriptOfATreeRootMayNotRunIsRefused(t *testing.T) {
	s, p := signedCopySite(t, false)
	args := answerer(t, "echo 'the web account can change its code'; exit 1")
	_, err := runIt(t, s, p)
	if err == nil || !Refused(err) || !strings.Contains(err.Error(), "the web account can change its code") {
		t.Fatalf("a script of a refused tree must be refused with the reason; got %v", err)
	}
	asked, _ := os.ReadFile(args)
	if want := "--check-tree " + filepath.Base(s.root) + " " + s.root; strings.TrimSpace(string(asked)) != want {
		t.Fatalf("asked %q, want %q", asked, want)
	}
}

func TestAnAnswererThatFailsWithoutAWordRefuses(t *testing.T) {
	s, p := signedCopySite(t, false)
	answerer(t, "exit 3")
	if _, err := runIt(t, s, p); err == nil || !Refused(err) || !strings.Contains(err.Error(), "did not say") {
		t.Fatalf("no answer must refuse; got %v", err)
	}
}

func TestAScriptOfAGoodTreeRuns(t *testing.T) {
	s, p := signedCopySite(t, false)
	answerer(t, "exit 0")
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("a tree root may run must run: %v", err)
	}
}

func TestAScriptWhoseEveryFileIsVerifiedIsNotAsked(t *testing.T) {
	s, p := signedCopySite(t, false)
	p.Script.SignedCopyWith = []string{signedScript}
	args := answerer(t, "exit 1")
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("a script that reads verified files only must run on a refused tree: %v", err)
	}
	if _, err := os.Stat(args); err == nil {
		t.Fatal("the question should not have been asked")
	}
}

func TestAConvergerFromBeforeTheQuestionIsNotAsked(t *testing.T) {
	s, p := signedCopySite(t, false)
	path := filepath.Join(t.TempDir(), "old")
	ran := path + ".ran"
	if err := os.WriteFile(path, []byte("touch '"+ran+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetTreeAnswererForTests(path))
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("an old converger must not stop a script: %v", err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("an old converger would take the question for a site's name: it must not be run")
	}
}

// A plugin's own script run as root is asked about a second time: is the plugin
// the copy the site's release holds (pluginCopyRefusal)?

const pluginScript = "public_html/plugins/tools/includes/do.sh"

func pluginSite(t *testing.T, asSiteUser bool) (*relSite, Primitive) {
	t.Helper()
	s, p := signedCopySite(t, false)
	s.write(pluginScript, "echo plugin-bytes\n")
	signManifest(t, s.root, "public_html/plugins/tools", s.priv, pluginScript)
	p.Script = &ScriptSpec{Interpreter: "/bin/sh", ScriptPath: pluginScript, AsSiteUser: asSiteUser}
	return s, p
}

func TestAPluginsRootScriptAsksForTheReleasesCopy(t *testing.T) {
	s, p := pluginSite(t, false)
	args := answerer(t, "case \"$1\" in --check-package=*) echo 'tools: another copy'; exit 1 ;; esac")
	_, err := runIt(t, s, p)
	if err == nil || !Refused(err) || !strings.Contains(err.Error(), "tools: another copy") || strings.Contains(err.Error(), "could write") {
		t.Fatalf("a plugin that is another copy must be refused in its own words; got %v", err)
	}
	asked, _ := os.ReadFile(args)
	site := " " + filepath.Base(s.root) + " " + s.root
	if want := "--check-tree" + site + "\n--check-package=tools" + site; strings.TrimSpace(string(asked)) != want {
		t.Fatalf("asked %q, want %q", asked, want)
	}
	answerer(t, "exit 0")
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("the release's own copy must run: %v", err)
	}
}

func TestOnlyRootIsAskedAboutAPluginsCopy(t *testing.T) {
	s, p := pluginSite(t, true)
	args := answerer(t, "exit 1")
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("a script of the site's web user must run: %v", err)
	}
	if _, err := os.Stat(args); err == nil {
		t.Fatal("nothing should have been asked")
	}
}

func TestAConvergerThatKnowsOnlyTheTreeQuestionIsAskedOnlyThat(t *testing.T) {
	s, p := pluginSite(t, false)
	dir := t.TempDir()
	path, args := filepath.Join(dir, "converger"), filepath.Join(dir, "args")
	if err := os.WriteFile(path, []byte("case \"$1\" in --check-tree) echo \"$1\" >> '"+args+"' ;; *) exit 1 ;; esac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetTreeAnswererForTests(path))
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("an earlier converger must not stop a publish: %v", err)
	}
	if asked, _ := os.ReadFile(args); strings.TrimSpace(string(asked)) != "--check-tree" {
		t.Fatalf("asked %q", asked)
	}
}
