package primitives

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A script that signs its own next release (the publisher) and is edited on the
// publishing box runs from the kept signed copy, never from a shell
// (signed_copy.go). Each test names one way that could go wrong.

const signedScript = "public_html/utils/update_database.php"

func signedCopySite(t *testing.T, sourceCheckout bool) (*relSite, Primitive) {
	t.Helper()
	s := newRelSite(t)
	t.Cleanup(SetSignedCopyDirForTests(filepath.Join(t.TempDir(), "signed-copies")))
	s.write(signedScript, "echo signed-bytes\n")
	s.sign()
	if sourceCheckout {
		if err := os.MkdirAll(filepath.Join(s.root, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p := Primitive{Name: "test_signs_itself", Class: ClassOperate,
		Script: &ScriptSpec{Interpreter: "/bin/sh", ScriptPath: signedScript, KeepSignedCopy: true}}
	return s, p
}

func runIt(t *testing.T, s *relSite, p Primitive) (map[string]interface{}, error) {
	t.Helper()
	params, err := Validate(nil, map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	return runScriptPrimitive(context.Background(), s.env, p, params)
}

func TestAnEditedPublisherRunsTheSignedCopy(t *testing.T) {
	s, p := signedCopySite(t, true)
	if _, err := runIt(t, s, p); err != nil {
		t.Fatalf("the signed script should run and be kept: %v", err)
	}
	s.write(signedScript, "echo edited-bytes\n")
	res, err := runIt(t, s, p)
	if err != nil {
		t.Fatalf("the edited script should be stood in for by the signed copy: %v", err)
	}
	out, _ := res["output"].(string)
	if !strings.Contains(out, "signed-bytes") || strings.Contains(out, "edited-bytes") {
		t.Fatalf("the signed copy should have run, not the edit; output %q", out)
	}
	if res["ran_signed_copy"] != true || !strings.Contains(out, "Ran the signed copy") {
		t.Fatalf("the result should say the signed copy ran; got %v", res)
	}
	if s.read(signedScript) != "echo edited-bytes\n" {
		t.Fatal("the edit in the tree must be left alone: the release carries it")
	}
}

func TestNoKeptCopyStillRefuses(t *testing.T) {
	s, p := signedCopySite(t, true)
	s.write(signedScript, "echo edited-bytes\n")
	if _, err := runIt(t, s, p); err == nil || !Refused(err) || !strings.Contains(err.Error(), "no copy") {
		t.Fatalf("with no kept copy the edit must be refused, saying so; got %v", err)
	}
}

func TestATamperedCopyIsRefused(t *testing.T) {
	s, p := signedCopySite(t, true)
	if _, err := runIt(t, s, p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(signedCopyDir, filepath.FromSlash(signedScript)), []byte("echo planted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.write(signedScript, "echo edited-bytes\n")
	if _, err := runIt(t, s, p); err == nil || !Refused(err) || !strings.Contains(err.Error(), "not the file the signed manifest lists") {
		t.Fatalf("a copy that does not hash to the manifest must be refused; got %v", err)
	}
}

func TestOnlyASourceCheckoutUsesTheCopy(t *testing.T) {
	s, p := signedCopySite(t, false)
	if _, err := runIt(t, s, p); err != nil {
		t.Fatal(err)
	}
	s.write(signedScript, "echo edited-bytes\n")
	if _, err := runIt(t, s, p); err == nil || !Refused(err) {
		t.Fatalf("an installed site whose script was edited is refused as always; got %v", err)
	}
}

func TestAWordWithoutTheFlagIsUnchanged(t *testing.T) {
	s, p := signedCopySite(t, true)
	p.Script.KeepSignedCopy = false
	if _, err := runIt(t, s, p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(signedCopyDir, filepath.FromSlash(signedScript))); err == nil {
		t.Fatal("a word without KeepSignedCopy keeps nothing")
	}
	s.write(signedScript, "echo edited-bytes\n")
	if _, err := runIt(t, s, p); err == nil || !Refused(err) {
		t.Fatalf("a word without KeepSignedCopy refuses an edit as always; got %v", err)
	}
}

func TestTheCopyFindsTheLiveTree(t *testing.T) {
	s, p := signedCopySite(t, true)
	if _, err := runIt(t, s, p); err != nil {
		t.Fatal(err)
	}
	s.write(signedScript, "echo edited-bytes\n")
	if _, err := runIt(t, s, p); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(signedCopyDir, "public_html", "includes")
	if got, err := os.Readlink(link); err != nil || got != filepath.Join(s.root, "public_html", "includes") {
		t.Fatalf("the copy's includes/ should lead to the live tree; got %q %v", got, err)
	}
}

// A publish signs the file on disk while the kept copy runs. The bytes it
// signed are kept as it ends, so another edit straight after the release still
// has a signed publisher to run (0.8.781 did not: the publish after it was
// refused until the file was put back).
func TestTheBytesAPublishSignsAreKeptAsItEnds(t *testing.T) {
	s, p := signedCopySite(t, true)
	next := t.TempDir()
	manifests := []string{"RELEASE_MANIFEST", "RELEASE_MANIFEST.sig"}
	first, second := "echo first-bytes; cp "+next+"/* "+s.root+"/ 2>/dev/null; true\n", "echo second-bytes\n"
	s.write(signedScript, first)
	s.sign()
	if _, err := runIt(t, s, p); err != nil {
		t.Fatal(err)
	}
	// The second version is on disk; running the first puts the manifest that
	// lists the second in place, as a publish does.
	s.write(signedScript, second)
	s.sign()
	for _, name := range manifests {
		body, err := os.ReadFile(filepath.Join(s.root, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(next, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s.write(signedScript, first)
	s.sign()
	s.write(signedScript, second)
	if res, err := runIt(t, s, p); err != nil || res["ran_signed_copy"] != true {
		t.Fatalf("the kept first version should have run and signed the second; got %v %v", res, err)
	}
	s.write(signedScript, "echo third-bytes\n")
	res, err := runIt(t, s, p)
	if err != nil {
		t.Fatalf("an edit after the release should be stood in for by the version it signed: %v", err)
	}
	if out, _ := res["output"].(string); !strings.Contains(out, "second-bytes") {
		t.Fatalf("the second version should have run; output %q", out)
	}
}

func TestTheSettleTickKeepsTheSignedPublisher(t *testing.T) {
	const publisher = "public_html/plugins/server_manager/includes/publish_upgrade.php"
	p, ok := Lookup("publish_upgrade")
	if !ok || p.Script == nil || !p.Script.KeepSignedCopy || p.Script.ScriptPath != publisher {
		t.Fatal("publish_upgrade is the word whose script is kept")
	}
	for _, source := range []bool{true, false} {
		s := newRelSite(t)
		t.Cleanup(SetSignedCopyDirForTests(filepath.Join(t.TempDir(), "signed-copies")))
		s.write(publisher, "signed\n")
		signTree(t, filepath.Join(s.root, "public_html/plugins/server_manager"), s.priv,
			"# manifest\n"+relSHA([]byte("signed\n"))+"  "+publisher+"\n")
		if source {
			if err := os.MkdirAll(filepath.Join(s.root, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		KeepSignedCopies(s.env)
		kept, err := os.ReadFile(filepath.Join(signedCopyDir, filepath.FromSlash(publisher)))
		if source != (err == nil && string(kept) == "signed\n") {
			t.Fatalf("source checkout %v: kept %q %v", source, kept, err)
		}
		s.write(publisher, "edited\n")
		KeepSignedCopies(s.env)
		again, _ := os.ReadFile(filepath.Join(signedCopyDir, filepath.FromSlash(publisher)))
		if string(again) != string(kept) {
			t.Fatalf("an edit nobody signed must not replace the copy; got %q", again)
		}
	}
}

// THE HOST REPORT (signed_copy.go). The publishing box follows the main branch,
// so a commit to host_report.sh is on its disk before the publish that signs
// it, and the last signed report has to run until then.

// reportFiles is a host report and the four files it reads beside itself, each
// saying which text it is. It finds its site and those files the way the real
// one does.
func reportFiles(text string) map[string]string {
	return map[string]string{
		hostReportScript: `SITE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tools="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../install_tools"
for f in _site_engine.sh _kernel_settings.sh; do if [ -f "$tools/$f" ]; then . "$tools/$f"; fi; done
caps="$(sed -n 's/^RUN_SPEC_CAPS=(\(.*\))$/\1/p' "$tools/_site_run_spec.sh" 2>/dev/null)"
root="$(sed -n 's/^CONSUMERS="\(.*\)"$/\1/p' "$SITE_ROOT/maintenance_scripts/install_tools/joinery_data_root.sh" 2>/dev/null)"
printf '{"generated_at":"now","os":{},"disk":{},"script":"` + text + `","engine":"%s","kernel":"%s","caps":"%s","consumers":"%s","site":"%s","release":"%s"}\n' \
    "$engine" "$kernel" "$caps" "$root" "$(basename "$SITE_ROOT")" "$(cat "$SITE_ROOT/public_html/VERSION")"
`,
		"maintenance_scripts/install_tools/_site_engine.sh":      "engine=" + text + "\n",
		"maintenance_scripts/install_tools/_kernel_settings.sh":  "kernel=" + text + "\n",
		"maintenance_scripts/install_tools/_site_run_spec.sh":    "RUN_SPEC_CAPS=(" + text + ")\n",
		"maintenance_scripts/install_tools/joinery_data_root.sh": "CONSUMERS=\"" + text + "\"\n",
	}
}

func (s *relSite) lay(files map[string]string) {
	for rel, body := range files {
		s.write(rel, body)
	}
}

// signReport signs the tree with the report's files as they are now, leaving
// any named in without off the manifest.
func (s *relSite) signReport(without ...string) {
	manifest := "# manifest\n"
	for rel := range reportFiles("") {
		if slices.Contains(without, rel) {
			continue
		}
		manifest += relSHA([]byte(s.read(rel))) + "  " + rel + "\n"
	}
	manifest += relSHA([]byte(s.read(signedScript))) + "  " + signedScript + "\n"
	signTree(s.t, s.root, s.priv, manifest)
}

func hostReportSite(t *testing.T, sourceCheckout bool) (*relSite, Primitive) {
	t.Helper()
	s, _ := signedCopySite(t, sourceCheckout)
	s.lay(reportFiles("signed"))
	s.signReport()
	p, ok := Lookup("host_report")
	if !ok {
		t.Fatal("host_report should be registered")
	}
	return s, p
}

// reportOf reads a run's output as the plane and the recipes do: the whole of
// it is one JSON object.
func reportOf(t *testing.T, res map[string]interface{}, err error) map[string]interface{} {
	t.Helper()
	if err != nil {
		t.Fatalf("the report should have run: %v", err)
	}
	var report map[string]interface{}
	out, _ := res["output"].(string)
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("the output is not the one JSON object its readers take: %v\n%s", err, out)
	}
	return report
}

func TestAnEditedHostReportRunsTheSignedOne(t *testing.T) {
	s, p := hostReportSite(t, true)
	res, err := runIt(t, s, p)
	fromTheTree := reportOf(t, res, err)
	if res["ran_signed_copy"] != nil || fromTheTree["script"] != "signed" {
		t.Fatalf("a report that verifies runs from the tree; got %v", res)
	}

	s.lay(reportFiles("edited"))
	res, err = runIt(t, s, p)
	report := reportOf(t, res, err)
	if res["ran_signed_copy"] != true {
		t.Error("the result should say the signed copy ran")
	}
	// Every file of the report is the signed one, the two it runs as root
	// first of all, and it still knows its site and reads the live tree.
	if !reflect.DeepEqual(report, fromTheTree) {
		t.Errorf("the signed copy should answer as the signed file in the tree did\n got %v\nwant %v", report, fromTheTree)
	}
	if report["site"] != filepath.Base(s.root) || report["release"] != "0.8.475" {
		t.Errorf("the copy should know its site; got site %v release %v", report["site"], report["release"])
	}
	for rel, body := range reportFiles("edited") {
		if s.read(rel) != body {
			t.Errorf("the edit to %s must be left alone", rel)
		}
	}
}

// readsTheRefusal is how the plane finds the refused file in a refusal
// (NodeMonitorHealth::refused_path and is_tree_path). A file it cannot read
// makes the publishing site's own commit an alarm, not a warning.
func readsTheRefusal(reason string) string {
	m := regexp.MustCompile(`(?:has been modified since release|is not in the signed release manifest):\s*(\S+)`).FindStringSubmatch(reason)
	if m == nil || !regexp.MustCompile(`^[A-Za-z0-9._/-]+$`).MatchString(m[1]) {
		return ""
	}
	return m[1]
}

func TestAHostReportWithNoSignedCopyIsRefused(t *testing.T) {
	const engine = "maintenance_scripts/install_tools/_site_engine.sh"
	copyOf := func(s *relSite, rel string) string {
		return filepath.Join(signedCopyDir, "trees", filepath.Base(s.root), filepath.FromSlash(rel))
	}
	for name, c := range map[string]struct {
		before func(t *testing.T, s *relSite, p Primitive)
		says   string
	}{
		"none kept yet": {func(*testing.T, *relSite, Primitive) {}, "no copy of the signed " + hostReportScript},
		"kept from an older release": {func(t *testing.T, s *relSite, p Primitive) {
			KeepSignedCopies(s.env)
			s.lay(reportFiles("signed-next"))
			s.signReport()
		}, "the kept copy of " + hostReportScript + " is not the file the signed manifest lists"},
		"a file it sources is not the signed one": {func(t *testing.T, s *relSite, p Primitive) {
			KeepSignedCopies(s.env)
			if err := os.WriteFile(copyOf(s, engine), []byte("engine=planted\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the kept copy of " + engine + " is not the file the signed manifest lists"},
		"a file it sources was never kept": {func(t *testing.T, s *relSite, p Primitive) {
			KeepSignedCopies(s.env)
			if err := os.Remove(copyOf(s, engine)); err != nil {
				t.Fatal(err)
			}
		}, "no copy of the signed " + engine},
	} {
		t.Run(name, func(t *testing.T) {
			s, p := hostReportSite(t, true)
			c.before(t, s, p)
			s.lay(reportFiles("edited"))
			_, err := runIt(t, s, p)
			if err == nil || !Refused(err) || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("want a refusal saying %q, got %v", c.says, err)
			}
			if got := readsTheRefusal(err.Error()); got != hostReportScript {
				t.Fatalf("the plane should read %s out of the refusal, and reads %q: %v", hostReportScript, got, err)
			}
		})
	}
}

// Every machine runs this word, and only a source checkout has a use for the
// copies: an installed site keeps none, and refuses an edit in the words it
// always used.
func TestAnInstalledSiteKeepsNoHostReport(t *testing.T) {
	s, p := hostReportSite(t, false)
	res, err := runIt(t, s, p)
	if reportOf(t, res, err)["script"] != "signed" {
		t.Fatal("an installed site runs its own report")
	}
	KeepSignedCopies(s.env)
	if _, err := os.Lstat(signedCopyDir); !os.IsNotExist(err) {
		t.Fatalf("an installed site should keep nothing (%v)", err)
	}
	s.lay(reportFiles("edited"))
	_, err = runIt(t, s, p)
	want := refusedf("primitive %q refused: %v", "host_report", s.env.Manifest.Verify(filepath.Join(s.root, hostReportScript)))
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("an installed site's refusal changed\n got %v\nwant %v", err, want)
	}
}

// Whatever was committed during a publish reaches the box within a minute of
// its end, long before the settle tick, so the publish itself keeps the report
// it signed.
func TestAPublishKeepsTheHostReportItSigned(t *testing.T) {
	s, report := hostReportSite(t, true)
	KeepSignedCopies(s.env)
	next := t.TempDir()
	s.write(signedScript, "cp "+next+"/* "+s.root+"/\n")
	s.lay(reportFiles("signed-next"))
	s.signReport()
	for _, name := range []string{"RELEASE_MANIFEST", "RELEASE_MANIFEST.sig"} {
		if err := os.WriteFile(filepath.Join(next, name), []byte(s.read(name)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Before the publish the manifest still lists the first report.
	s.lay(reportFiles("signed"))
	s.signReport()
	s.lay(reportFiles("signed-next"))
	publish := Primitive{Name: "test_publishes", Class: ClassOperate,
		Script: &ScriptSpec{Interpreter: "/bin/sh", ScriptPath: signedScript, KeepSignedCopy: true}}
	if _, err := runIt(t, s, publish); err != nil {
		t.Fatal(err)
	}
	s.lay(reportFiles("edited"))
	res, err := runIt(t, s, report)
	if got := reportOf(t, res, err)["script"]; got != "signed-next" {
		t.Fatalf("the report the publish signed should run, not %v", got)
	}
}

func TestTheSettleTickKeepsTheSignedHostReport(t *testing.T) {
	s, _ := hostReportSite(t, true)
	const edited = "maintenance_scripts/install_tools/_kernel_settings.sh"
	KeepSignedCopies(s.env)
	s.write(edited, "kernel=edited\n")
	KeepSignedCopies(s.env)
	for rel, body := range reportFiles("signed") {
		kept, err := os.ReadFile(filepath.Join(signedCopyDir, "trees", filepath.Base(s.root), filepath.FromSlash(rel)))
		if err != nil || string(kept) != body {
			t.Errorf("the signed %s should be kept, and an edit nobody signed never; got %q %v", rel, kept, err)
		}
	}
	if st, err := os.Stat(signedCopyDir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the copies are root's alone; got %v %v", st, err)
	}
}

// Which words keep a copy, and with what, is a decision each time.
func TestWhichWordsKeepASignedCopy(t *testing.T) {
	want := map[string][]string{
		"publish_upgrade": nil,
		"host_report": {
			"maintenance_scripts/install_tools/_site_engine.sh",
			"maintenance_scripts/install_tools/_kernel_settings.sh",
			"maintenance_scripts/install_tools/_site_run_spec.sh",
			"maintenance_scripts/install_tools/joinery_data_root.sh",
		},
	}
	got := map[string][]string{}
	for name, p := range registry {
		if p.Script != nil && (p.Script.KeepSignedCopy || p.Script.SignedCopyWith != nil) {
			got[name] = p.Script.SignedCopyWith
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("words that keep a signed copy\n got %v\nwant %v", got, want)
	}
}

// siteless is the same tree as a machine with no site has it: its support
// bundle's, verified against the bundle's own manifest.
func (s *relSite) siteless() {
	s.env = &ExecEnv{ToolRoot: s.root, ToolManifest: s.env.Manifest}
}

// The agent starts host_report.sh, and host_report.sh sources two files of its
// tree and reads two more. An edit to one of them alone is an edit to the
// report: the script itself still matches, and what it would run as root does not.
func TestAnEditToAFileTheReportReadsIsAnEditToTheReport(t *testing.T) {
	for _, helper := range hostReportReads {
		t.Run(filepath.Base(helper), func(t *testing.T) {
			edit := func(s *relSite) (ran string) {
				ran = filepath.Join(t.TempDir(), "ran")
				s.write(helper, "touch "+ran+"\n"+reportFiles("edited")[helper])
				return ran
			}
			neverRan := func(ran string) {
				t.Helper()
				if _, err := os.Stat(ran); !os.IsNotExist(err) {
					t.Errorf("the edited %s ran (%v)", helper, err)
				}
			}

			s, p := hostReportSite(t, true)
			res, err := runIt(t, s, p)
			signed := reportOf(t, res, err)
			ran := edit(s)
			res, err = runIt(t, s, p)
			if got := reportOf(t, res, err); !reflect.DeepEqual(got, signed) || res["ran_signed_copy"] != true {
				t.Errorf("a source checkout should run the signed copy of all five\n got %v (ran_signed_copy %v)\nwant %v",
					got, res["ran_signed_copy"], signed)
			}
			neverRan(ran)

			for name, c := range map[string]struct {
				source, siteless bool
				after            string
			}{
				"an installed site":                  {},
				"a machine with no site":             {siteless: true},
				"a source checkout with no copy yet": {source: true, after: " (and the signed copy cannot stand in: no copy of the signed " + hostReportScript + " has been kept here yet)"},
			} {
				s, p := hostReportSite(t, c.source)
				if c.siteless {
					s.siteless()
				}
				ran := edit(s)
				_, err := runIt(t, s, p)
				want := refusedf("primitive %q refused: %v%s", "host_report",
					NewArtifactManifests(s.root, s.pub).Verify(filepath.Join(s.root, helper)), c.after)
				if err == nil || !Refused(err) || err.Error() != want.Error() {
					t.Errorf("%s: got %v\nwant %v", name, err, want)
				} else if got := readsTheRefusal(err.Error()); got != helper {
					t.Errorf("%s: the plane should read %s out of the refusal, and reads %q", name, helper, got)
				}
				neverRan(ran)
			}
		})
	}
}

// The agent can be newer than the tree it runs scripts from. A release from
// before one of the files existed neither lists nor holds it, and reports as it
// always did; a file that is there and not listed is one nobody signed.
func TestAReleaseFromBeforeAFileExistedStillReports(t *testing.T) {
	const helper = "maintenance_scripts/install_tools/_kernel_settings.sh"
	for name, siteless := range map[string]bool{"a site": false, "a machine with no site": true} {
		t.Run(name, func(t *testing.T) {
			s, p := hostReportSite(t, false)
			s.signReport(helper)
			if err := os.Remove(filepath.Join(s.root, helper)); err != nil {
				t.Fatal(err)
			}
			if siteless {
				s.siteless()
			}
			res, err := runIt(t, s, p)
			if got := reportOf(t, res, err); got["script"] != "signed" || got["engine"] != "signed" || got["kernel"] != "" {
				t.Fatalf("the older release's report should run without the file it never had; got %v", got)
			}

			ran := filepath.Join(t.TempDir(), "ran")
			s.write(helper, "touch "+ran+"\n")
			_, err = runIt(t, s, p)
			if err == nil || !Refused(err) || !strings.Contains(err.Error(), "is not in the signed release manifest") || readsTheRefusal(err.Error()) != helper {
				t.Fatalf("a file nobody signed should refuse the report by its name; got %v", err)
			}
			if _, err := os.Stat(ran); !os.IsNotExist(err) {
				t.Fatalf("the unsigned file ran (%v)", err)
			}
		})
	}
}
