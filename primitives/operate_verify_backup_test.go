package primitives

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// Verifying a backup: the same staging contract as stage_chain, plus a level,
// and nothing on the live site touched at any level — which is what makes it
// an operate primitive a schedule may dispatch with no approval.

func verifyPrimitive(t *testing.T) Primitive {
	t.Helper()
	p, ok := Lookup("verify_backup")
	if !ok {
		t.Fatal("verify_backup should be registered")
	}
	return p
}

func TestVerifyBackupIsOperateNotDestructive(t *testing.T) {
	// Reading a backup to the end, or replaying it into scratch and a
	// throwaway database, destroys nothing — so a verify needs no approval and
	// can run on a schedule. A destructive classification here would refuse
	// the scheduled proof everywhere.
	if class := verifyPrimitive(t).Class; class != ClassOperate {
		t.Errorf("verify_backup is class %q, want %q", class, ClassOperate)
	}
}

func TestVerifyBackupIsAScriptPrimitive(t *testing.T) {
	// The proof runs the script that ships in the same release as this agent,
	// verified against the signed release manifest before it runs as root.
	p := verifyPrimitive(t)
	if p.Script == nil || p.Script.ScriptPath != "public_html/utils/verify_backup.php" {
		t.Errorf("verify_backup should run public_html/utils/verify_backup.php, got %+v", p.Script)
	}
	if p.Script != nil && p.Script.StdinFrom == nil {
		t.Error("verify_backup's configuration crosses on stdin, and nothing renders it")
	}
}

func TestVerifyBackupTakesNoCredentialAndNoKey(t *testing.T) {
	// The same two promises stage_chain makes. No bucket credential; and no
	// decryption key, because the chain data key is recovered on the node
	// from the node's own backup_site_key.
	banned := []string{
		"credential", "credentials_b64", "access_key", "secret_key", "secret",
		"bucket", "path_prefix", "key_file", "keyfile", "private", "recovery",
		"site_key", "data_key", "passphrase",
	}
	for _, spec := range verifyPrimitive(t).Params {
		for _, word := range banned {
			if strings.Contains(spec.Name, word) {
				t.Errorf("verify_backup declares %q — neither a bucket credential nor a decryption "+
					"key may be sendable to a node", spec.Name)
			}
		}
	}
}

func TestVerifyBackupBoundsItsLevel(t *testing.T) {
	// Level 1 is the plane's shelf check and is not a job; level 4 does not
	// exist. Either is refused here, not interpreted on the node.
	p := verifyPrimitive(t)
	base := func(level interface{}) map[string]interface{} {
		return map[string]interface{}{
			"chain_id":      "chain-20260830_010203",
			"profile":       "manager",
			"level":         level,
			"manifest_url":  "https://x.invalid/m?X-Amz-Signature=a",
			"artifact_urls": map[string]interface{}{"files-0000.tar.gz.enc": "https://x.invalid/o?X-Amz-Signature=b"},
		}
	}
	for _, bad := range []interface{}{float64(1), float64(4), float64(0), "2"} {
		if _, err := Validate(p.Params, base(bad)); err == nil {
			t.Errorf("verify_backup accepted level %v", bad)
		}
	}
	for _, good := range []float64{2, 3} {
		if _, err := Validate(p.Params, base(good)); err != nil {
			t.Errorf("verify_backup refused level %v: %v", good, err)
		}
	}
	// And a job with no level at all: the schedule always says 2, the
	// operator always chooses, so an absent level is a malformed job.
	params := base(float64(2))
	delete(params, "level")
	if _, err := Validate(p.Params, params); err == nil {
		t.Error("verify_backup accepted a job with no level")
	}
}

func TestVerifyBackupConfigCarriesLevelAndLinks(t *testing.T) {
	// The whole link map travels (the node picks from what its manifest
	// names), the level travels, and seq travels only when asked for.
	p := verifyPrimitive(t)
	params, err := Validate(p.Params, map[string]interface{}{
		"chain_id":     "chain-20260830_010203",
		"profile":      "manager",
		"level":        float64(3),
		"manifest_url": "https://x.invalid/m?X-Amz-Signature=a",
		"artifact_urls": map[string]interface{}{
			"files-0000.tar.gz.enc": "https://x.invalid/f0?X-Amz-Signature=b",
			"files-0001.tar.gz.enc": "https://x.invalid/f1?X-Amz-Signature=c",
			"db-0001.sql.gz.enc":    "https://x.invalid/d1?X-Amz-Signature=d",
		},
		"seq": float64(1),
	})
	if err != nil {
		t.Fatalf("a well-formed verify job should validate: %v", err)
	}

	body, err := p.Script.StdinFrom(params)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		ChainID      string            `json:"chain_id"`
		Profile      string            `json:"profile"`
		Level        int64             `json:"level"`
		ManifestURL  string            `json:"manifest_url"`
		ArtifactURLs map[string]string `json:"artifact_urls"`
		Seq          *int64            `json:"seq"`
	}
	if err := json.Unmarshal([]byte(body), &config); err != nil {
		t.Fatal(err)
	}
	if config.Level != 3 {
		t.Errorf("the level did not travel: %+v", config)
	}
	if len(config.ArtifactURLs) != 3 {
		t.Errorf("the node was sent %d links, not the 3 the plane could sign", len(config.ArtifactURLs))
	}
	if config.ChainID != "chain-20260830_010203" || config.Profile != "manager" || config.ManifestURL == "" {
		t.Errorf("the config does not carry what was asked: %+v", config)
	}
	if config.Seq == nil || *config.Seq != 1 {
		t.Errorf("the run number did not travel: %+v", config.Seq)
	}

	bare, _ := Validate(p.Params, map[string]interface{}{
		"chain_id":      "chain-20260830_010203",
		"profile":       "manager",
		"level":         float64(2),
		"manifest_url":  "https://x.invalid/m?X-Amz-Signature=a",
		"artifact_urls": map[string]interface{}{"files-0000.tar.gz.enc": "https://x.invalid/f0?X-Amz-Signature=b"},
	})
	body, _ = p.Script.StdinFrom(bare)
	if strings.Contains(body, "\"seq\"") {
		t.Errorf("an unasked-for run number was sent as a default: %s", body)
	}
}

func TestVerifyBackupRefusesWhatStageChainRefuses(t *testing.T) {
	// The link map and the chain id are stage_chain's, bound the same way: a
	// link keyed by a path, a plaintext link, a chain id that is not one.
	p := verifyPrimitive(t)
	base := func() map[string]interface{} {
		return map[string]interface{}{
			"chain_id":     "chain-20260830_010203",
			"profile":      "manager",
			"level":        float64(2),
			"manifest_url": "https://x.invalid/m?X-Amz-Signature=a",
		}
	}
	for _, badKey := range []string{"../escape", "sub/dir/files-0000.tar.gz.enc", ".hidden", "/absolute"} {
		params := base()
		params["artifact_urls"] = map[string]interface{}{badKey: "https://x.invalid/o?X-Amz-Signature=b"}
		if _, err := Validate(p.Params, params); err == nil {
			t.Errorf("verify_backup accepted a link keyed by %q", badKey)
		}
	}
	params := base()
	params["artifact_urls"] = map[string]interface{}{"files-0000.tar.gz.enc": "http://x.invalid/o"}
	if _, err := Validate(p.Params, params); err == nil {
		t.Error("verify_backup accepted a plaintext link — a signature is a bearer token")
	}
	for _, bad := range []string{"../../etc", "chain-../x", "chain", "chain-2026/08", ""} {
		params := base()
		params["chain_id"] = bad
		params["artifact_urls"] = map[string]interface{}{"files-0000.tar.gz.enc": "https://x.invalid/o?X-Amz-Signature=b"}
		if _, err := Validate(p.Params, params); err == nil {
			t.Errorf("verify_backup accepted chain id %q", bad)
		}
	}
}

// The offloaded-files links (specs/implemented/backup_offloaded_files.md § Verification):
// two more bounded link maps, and still no way for a credential to arrive.

func verifyBase() map[string]interface{} {
	return map[string]interface{}{
		"chain_id":      "chain-20260830_010203",
		"profile":       "manager",
		"level":         float64(3),
		"manifest_url":  "https://x.invalid/m?X-Amz-Signature=a",
		"artifact_urls": map[string]interface{}{"files-0000.tar.gz.enc": "https://x.invalid/o?X-Amz-Signature=b"},
	}
}

func TestVerifyBackupCarriesObjectLinksWhenSent(t *testing.T) {
	p := verifyPrimitive(t)
	params := verifyBase()
	params["epoch_envelope_urls"] = map[string]interface{}{
		"epoch-20260901_000000": "https://x.invalid/objects/epoch-20260901_000000/envelope.json?X-Amz-Signature=c",
	}
	params["object_urls"] = map[string]interface{}{
		"beach.jpg": "https://x.invalid/objects/epoch-20260901_000000/beach.jpg.enc?X-Amz-Signature=d",
		"dune.png":  "https://x.invalid/objects/epoch-20260901_000000/dune.png.enc?X-Amz-Signature=e",
	}
	validated, err := Validate(p.Params, params)
	if err != nil {
		t.Fatalf("a verify carrying the object links should validate: %v", err)
	}
	body, err := p.Script.StdinFrom(validated)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(body), &config); err != nil {
		t.Fatal(err)
	}
	envelopes, ok := config["epoch_envelope_urls"].(map[string]interface{})
	if !ok || len(envelopes) != 1 {
		t.Fatalf("the envelope links should reach the script as a map keyed by epoch, got %v", config["epoch_envelope_urls"])
	}
	objects, ok := config["object_urls"].(map[string]interface{})
	if !ok || len(objects) != 2 {
		t.Fatalf("the sample links should reach the script as a map keyed by name, got %v", config["object_urls"])
	}
}

func TestVerifyBackupObjectLinksAreAbsentUnlessSent(t *testing.T) {
	// A plane that sent none must leave the script seeing none: absent is
	// how the script knows the offloaded files were not linked.
	p := verifyPrimitive(t)
	validated, err := Validate(p.Params, verifyBase())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := p.Script.StdinFrom(validated)
	for _, key := range []string{"epoch_envelope_urls", "object_urls"} {
		if strings.Contains(body, `"`+key+`"`) {
			t.Errorf("%q must not appear in a config for a job that did not send it", key)
		}
	}
}

func TestVerifyBackupObjectLinksAreBounded(t *testing.T) {
	p := verifyPrimitive(t)
	// A key that is a path, an epoch id that is not one, a link that is not https.
	for _, badKey := range []string{"../beach.jpg", ".hidden", "objects/epoch/beach.jpg", ""} {
		params := verifyBase()
		params["object_urls"] = map[string]interface{}{badKey: "https://x.invalid/o?X-Amz-Signature=a"}
		if _, err := Validate(p.Params, params); err == nil {
			t.Errorf("an object map keyed %q should be refused", badKey)
		}
	}
	params := verifyBase()
	params["epoch_envelope_urls"] = map[string]interface{}{"chain-20260901_000000": "https://x.invalid/e?X-Amz-Signature=a"}
	if _, err := Validate(p.Params, params); err == nil {
		t.Error("an envelope map keyed by something other than an epoch id should be refused")
	}
	params = verifyBase()
	params["object_urls"] = map[string]interface{}{"beach.jpg": "http://x.invalid/o"}
	if _, err := Validate(p.Params, params); err == nil {
		t.Error("a sample link that is not https should be refused")
	}
	// More than a sample is not a sample.
	many := map[string]interface{}{}
	for i := 0; i <= verifySampleMax; i++ {
		many["o"+strconv.Itoa(i)+".bin"] = "https://x.invalid/o?X-Amz-Signature=a"
	}
	params = verifyBase()
	params["object_urls"] = many
	if _, err := Validate(p.Params, params); err == nil {
		t.Errorf("an object map of %d links, over the sample of %d, should be refused", len(many), verifySampleMax)
	}
}

// A standalone backup (one archive that needs no other) is named by its
// archive's file name. A job names a chain or an archive, and never half of
// each: which params go together is verifyBackupConfig's to say.

const verifyArchive = "joinerytest-20261214_044520.tar.gz.enc"

func standaloneVerify() map[string]interface{} {
	return map[string]interface{}{
		"filename": verifyArchive,
		"profile":  "manager",
		"level":    float64(2),
		"artifact_urls": map[string]interface{}{
			verifyArchive:                                 "https://x.invalid/a?X-Amz-Signature=a",
			verifyArchive + ".keys.json":                  "https://x.invalid/k?X-Amz-Signature=b",
			"joinerytest-20261214_044520.objects.json.gz": "https://x.invalid/i?X-Amz-Signature=c",
		},
	}
}

// renderVerify is what the dispatcher does with a job's params: validate, then
// render the script's configuration. The first refusal comes back.
func renderVerify(t *testing.T, raw map[string]interface{}) (string, error) {
	t.Helper()
	p := verifyPrimitive(t)
	params, err := ValidateUpTo(p.Params, raw, p.paramsLimit())
	if err != nil {
		return "", err
	}
	return p.Script.StdinFrom(params)
}

func TestVerifyBackupTakesAStandaloneArchiveByName(t *testing.T) {
	for _, name := range []string{verifyArchive, "joinerytest-20261214_044520.sql.gz.enc"} {
		raw := standaloneVerify()
		raw["filename"] = name
		body, err := renderVerify(t, raw)
		if err != nil {
			t.Fatalf("a standalone verify of %s should validate and render: %v", name, err)
		}
		var config map[string]interface{}
		if err := json.Unmarshal([]byte(body), &config); err != nil {
			t.Fatal(err)
		}
		if config["filename"] != name || config["profile"] != "manager" || config["level"] != float64(2) {
			t.Errorf("the config does not carry what was asked: %s", body)
		}
		if links, ok := config["artifact_urls"].(map[string]interface{}); !ok || len(links) != 3 {
			t.Errorf("the three links should reach the script, got %v", config["artifact_urls"])
		}
		// The script refuses a key it does not expect, so what a chain needs
		// is absent, not empty.
		if len(config) != 4 {
			t.Errorf("a standalone config holds four keys and nothing of a chain's: %s", body)
		}
	}
}

func TestVerifyBackupStandaloneCarriesTheObjectLinks(t *testing.T) {
	raw := standaloneVerify()
	raw["level"] = float64(3)
	raw["epoch_envelope_urls"] = map[string]interface{}{"epoch-20260901_000000": "https://x.invalid/e?X-Amz-Signature=d"}
	raw["object_urls"] = map[string]interface{}{"beach.jpg": "https://x.invalid/b?X-Amz-Signature=e"}
	body, err := renderVerify(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"epoch_envelope_urls":{"epoch-20260901_000000"`, `"object_urls":{"beach.jpg"`} {
		if !strings.Contains(body, want) {
			t.Errorf("%s did not reach the script: %s", want, body)
		}
	}
}

func TestVerifyBackupNamesExactlyOneBackup(t *testing.T) {
	chain := func() map[string]interface{} {
		raw := verifyBase()
		raw["level"] = float64(2)
		return raw
	}
	with := func(raw map[string]interface{}, key string, value interface{}) map[string]interface{} {
		raw[key] = value
		return raw
	}
	without := func(raw map[string]interface{}, key string) map[string]interface{} {
		delete(raw, key)
		return raw
	}
	for _, c := range []struct {
		what string
		raw  map[string]interface{}
		says string
	}{
		{"both a chain and an archive", with(chain(), "filename", verifyArchive), "both chain_id and filename"},
		{"neither", without(standaloneVerify(), "filename"), "neither chain_id nor filename"},
		{"an archive with a run number", with(standaloneVerify(), "seq", float64(0)), `"seq" belongs to a chain`},
		{"an archive with a manifest", with(standaloneVerify(), "manifest_url", "https://x.invalid/m?X-Amz-Signature=a"), `"manifest_url" belongs to a chain`},
		{"a chain with no manifest", without(chain(), "manifest_url"), `"manifest_url" is required`},
		{"a path", with(standaloneVerify(), "filename", "../"+verifyArchive), `"filename" does not match`},
		{"a folder and a name", with(standaloneVerify(), "filename", "chain-20260830_010203/files-0000.tar.gz.enc"), `"filename" does not match`},
		{"an empty name", with(standaloneVerify(), "filename", ""), `"filename" does not match`},
		{"a key file", with(standaloneVerify(), "filename", verifyArchive+".keys.json"), "not the name of an encrypted backup archive"},
		{"an encrypted file that is no archive", with(standaloneVerify(), "filename", "notes.txt.enc"), "not the name of an encrypted backup archive"},
		{"an archive that is not encrypted", with(standaloneVerify(), "filename", "joinerytest-20261214_044520.tar.gz"), "not the name of an encrypted backup archive"},
	} {
		body, err := renderVerify(t, c.raw)
		if err == nil {
			t.Errorf("%s was accepted: %s", c.what, body)
			continue
		}
		if !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: the refusal does not say why\n got: %v\nwant: %s", c.what, err, c.says)
		}
	}
}

func TestVerifyBackupRendersAChainAsItAlwaysHas(t *testing.T) {
	// Byte for byte: a node's script may be older than its agent, and it reads
	// exactly these keys.
	raw := verifyBase()
	body, err := renderVerify(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"artifact_urls":{"files-0000.tar.gz.enc":"https://x.invalid/o?X-Amz-Signature=b"},"chain_id":"chain-20260830_010203","level":3,"manifest_url":"https://x.invalid/m?X-Amz-Signature=a","profile":"manager"}`
	if body != want {
		t.Errorf("a chain's config changed\n got: %s\nwant: %s", body, want)
	}
	raw["seq"] = float64(1)
	raw["epoch_envelope_urls"] = map[string]interface{}{"epoch-20260901_000000": "https://x.invalid/e?X-Amz-Signature=c"}
	raw["object_urls"] = map[string]interface{}{"beach.jpg": "https://x.invalid/b?X-Amz-Signature=d"}
	body, err = renderVerify(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	want = `{"artifact_urls":{"files-0000.tar.gz.enc":"https://x.invalid/o?X-Amz-Signature=b"},"chain_id":"chain-20260830_010203","epoch_envelope_urls":{"epoch-20260901_000000":"https://x.invalid/e?X-Amz-Signature=c"},"level":3,"manifest_url":"https://x.invalid/m?X-Amz-Signature=a","object_urls":{"beach.jpg":"https://x.invalid/b?X-Amz-Signature=d"},"profile":"manager","seq":1}`
	if body != want {
		t.Errorf("a chain's config with every option changed\n got: %s\nwant: %s", body, want)
	}
}
