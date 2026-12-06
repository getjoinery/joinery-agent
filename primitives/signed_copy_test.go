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
