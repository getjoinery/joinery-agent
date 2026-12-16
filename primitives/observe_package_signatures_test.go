package primitives

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// package_signatures (specs/agent_recipes_and_vocabulary.md, the 2026-12-10
// row): what the site's signature check says of its core and of each plugin
// and theme folder. What matters about its shape: it reads, the plane chooses
// nothing, it runs as the site's web user, and only the answer's declared
// keys leave unmasked.

func TestPackageSignaturesIsAReadOnlyWordThePlaneCannotSteer(t *testing.T) {
	p := mustLookup(t, "package_signatures")
	if p.Class != ClassObserve {
		t.Fatalf("package_signatures reads; it is observe, not %q", p.Class)
	}
	if len(p.Params) != 0 {
		t.Fatalf("package_signatures declares %d parameter(s); it must declare none", len(p.Params))
	}
	if p.Script == nil || p.Script.Interpreter != "/usr/bin/php" ||
		p.Script.ScriptPath != "maintenance_scripts/sysadmin_tools/package_signatures.php" {
		t.Fatal("package_signatures runs the site's own shipped script")
	}
	if len(p.Script.Args) != 0 || p.Script.ArgsFrom != nil || p.Script.StdinFrom != nil {
		t.Error("the script takes no arguments and no stdin")
	}
	if !p.Script.AsSiteUser {
		t.Error("the script loads the site: it runs as the site's web user, never root")
	}
	if p.Script.ReachesStorage {
		t.Error("it reads the site's own folders and nothing off the machine: no storage proxy")
	}
	if p.RequiresLogAccess {
		t.Error("the site's own code, not member data: not behind the log switch")
	}
	if owner := owningArtifact(p.Script.ScriptPath); owner != "" {
		t.Errorf("the script resolved to artifact %q; it must verify against the site-root manifest", owner)
	}
	if p.Machine {
		t.Error("a machine with no site has no packages to judge")
	}
	for _, key := range []string{"plugin", "folder", "path", "keys_file", "site_root"} {
		if _, err := Validate(p.Params, map[string]interface{}{key: "x"}); err == nil {
			t.Errorf("a job carrying %q must be refused", key)
		}
	}
}

func TestOnlyThePackageSignaturesAnswerLeavesUnmasked(t *testing.T) {
	keep := keepOf(t, "package_signatures")
	// A package name can look like something the redactor masks (a long run of
	// letters and digits); the site checked its shape, so it leaves as printed.
	answer := `SIGNATURES={"version":1,"core":"signed","packages":[{"kind":"plugin","name":"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6","verdict":"unknown_key","retired":true},{"kind":"theme","name":"look","verdict":"unsigned","style":true}],"more":0,"unnamed":{"plugin":{"unsigned":2}}}`
	if got := maskOutput(answer+"\n", keep, nil); got != answer+"\n" {
		t.Errorf("the answer must leave as printed\n got: %s\nwant: %s", got, answer)
	}
	// Anything beside the answer, or added to it, is masked.
	noisy := "PHP Warning: key for jane.doe@example.org at 203.0.113.9\n" +
		`SIGNATURES={"version":1,"core":"signed","packages":[],"more":0,"unnamed":{},"detail":"jane.doe@example.org at 203.0.113.9"}` + "\n"
	got := maskOutput(noisy, keep, nil)
	if strings.Contains(got, "203.0.113.9") || strings.Contains(got, "jane.doe") {
		t.Errorf("outside the declared keys, everything is masked: %s", got)
	}
	// A run that did not finish is not the answer: it is masked as any line is.
	failed := `SIGNATURES={"version":1,"error":"run"}` + "\n"
	if got := maskOutput(failed, keep, nil); !strings.Contains(got, `"error"`) {
		t.Errorf("the failed run's line still reaches the plane: %s", got)
	}
}

func TestTheSIGNATURESLineReachesThePlane(t *testing.T) {
	requirePHP(t)
	p := mustLookup(t, "package_signatures")
	rel := p.Script.ScriptPath
	body := "<?php echo 'argc=' . ($argc - 1) . \"\\n\" . 'SIGNATURES={\"version\":1,\"core\":\"signed\",\"packages\":[]}' . \"\\n\";\n"

	root := t.TempDir()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	manifest := []byte(hex.EncodeToString(sum[:]) + "  " + rel + "\n")
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewSignedTreeVerifier(root, manifest, ed25519.Sign(priv, manifest), pub)
	if err != nil {
		t.Fatal(err)
	}

	env := &ExecEnv{SiteRoot: root, WebRoot: filepath.Join(root, "public_html"), Manifest: verifier}
	result, err := Execute(context.Background(), env, ShippedPolicy(), Request{JobID: 1, Primitive: "package_signatures"})
	if err != nil {
		t.Fatalf("a verified script should execute: %v", err)
	}
	out := result["output"].(string)
	if !strings.Contains(out, "argc=0") || !strings.Contains(out, `SIGNATURES={"version":1,"core":"signed","packages":[]}`) {
		t.Errorf("the script gets no arguments and its line reaches the result: %q", out)
	}
}
