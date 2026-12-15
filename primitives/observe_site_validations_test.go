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

// site_validations (specs/site_validations_report.md WP3): the site's own
// settings checks, a status and a reason word each. What matters about its
// shape: it reads, the plane chooses nothing, it runs as the site's web user,
// and only the answer's checks leave unmasked.

func TestSiteValidationsIsAReadOnlyWordThePlaneCannotSteer(t *testing.T) {
	p := mustLookup(t, "site_validations")
	if p.Class != ClassObserve {
		t.Fatalf("site_validations reads; it is observe, not %q", p.Class)
	}
	if len(p.Params) != 0 {
		t.Fatalf("site_validations declares %d parameter(s); it must declare none", len(p.Params))
	}
	if p.Script == nil || p.Script.Interpreter != "/usr/bin/php" ||
		p.Script.ScriptPath != "maintenance_scripts/sysadmin_tools/site_validations.php" {
		t.Fatal("site_validations runs the site's own shipped script")
	}
	if len(p.Script.Args) != 0 || p.Script.ArgsFrom != nil || p.Script.StdinFrom != nil {
		t.Error("the script takes no arguments and no stdin")
	}
	if !p.Script.AsSiteUser {
		t.Error("the script loads the site: it runs as the site's web user, never root")
	}
	if p.Script.ReachesStorage {
		t.Error("a quiet site's providers are not checked: no storage proxy")
	}
	if p.RequiresLogAccess {
		t.Error("the site's own configuration, not member data: not behind the log switch")
	}
	if owner := owningArtifact(p.Script.ScriptPath); owner != "" {
		t.Errorf("the script resolved to artifact %q; it must verify against the site-root manifest", owner)
	}
	if p.Machine {
		t.Error("a machine with no site has no settings to check")
	}
	for _, key := range []string{"check", "provider", "key", "url"} {
		if _, err := Validate(p.Params, map[string]interface{}{key: "x"}); err == nil {
			t.Errorf("a job carrying %q must be refused", key)
		}
	}
}

func TestOnlyTheValidationsChecksLeaveUnmasked(t *testing.T) {
	keep := keepOf(t, "site_validations")
	answer := `VALIDATIONS={"version":1,"checks":[{"id":"stripe.live.webhook","status":"fail","reason":"missing_events","detail":["charge.dispute.created"]}]}`
	if got := maskOutput(answer+"\n", keep, nil); got != answer+"\n" {
		t.Errorf("the answer must leave as printed\n got: %s\nwant: %s", got, answer)
	}
	// Anything beside the answer, or added to it, is masked.
	noisy := "PHP Warning: Stripe account acct_1 for jane.doe@example.org at 203.0.113.9\n" +
		`VALIDATIONS={"version":1,"checks":[],"message":"jane.doe@example.org at 203.0.113.9"}` + "\n"
	got := maskOutput(noisy, keep, nil)
	if strings.Contains(got, "203.0.113.9") || strings.Contains(got, "jane.doe") {
		t.Errorf("outside the checks, everything is masked: %s", got)
	}
}

func TestTheVALIDATIONSLineReachesThePlane(t *testing.T) {
	requirePHP(t)
	p := mustLookup(t, "site_validations")
	rel := p.Script.ScriptPath
	body := "<?php echo 'argc=' . ($argc - 1) . \"\\n\" . 'VALIDATIONS={\"version\":1,\"checks\":[]}' . \"\\n\";\n"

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
	result, err := Execute(context.Background(), env, ShippedPolicy(), Request{JobID: 1, Primitive: "site_validations"})
	if err != nil {
		t.Fatalf("a verified script should execute: %v", err)
	}
	out := result["output"].(string)
	if !strings.Contains(out, "argc=0") || !strings.Contains(out, `VALIDATIONS={"version":1,"checks":[]}`) {
		t.Errorf("the script gets no arguments and its line reaches the result: %q", out)
	}
}
