package primitives

import (
	"context"
	"os"
	"path/filepath"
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
