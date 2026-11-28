package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"crypto/ed25519"
	"crypto/rand"
)

func TestVersionOlderOrdersDottedNumbers(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.135.0", "1.136.0", true},
		{"1.136.0", "1.135.0", false},
		{"1.136.0", "1.136.0", false},
		{"0.8.99", "0.8.674", true},
		{"1.136", "1.136.0", false},
		{"1.136.0", "1.136.1", true},
		{"", "1.0.0", false},
		{"1.0.0-rc1", "1.0.1", false},
		{"1.0.0", "garbage", false},
	}
	for _, c := range cases {
		if got := versionOlder(c.a, c.b); got != c.want {
			t.Errorf("versionOlder(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestAnOlderAgentOnOfferIsNeverInstalled(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.1")
	e.writeDist(t, "0.3.0", []byte("OLD-RELEASE-BINARY"), nil)
	if e.u.CheckAndApply() {
		t.Fatal("an older signed agent was installed")
	}
	if e.installedContent(t) != "OLD-BINARY" {
		t.Fatal("the binary changed")
	}
	if bundled, state := e.u.HeartbeatInfo(); bundled != "0.3.1" || state != updateStateCurrent {
		t.Fatalf("got (%q,%q), want the running version and current", bundled, state)
	}
}

func TestAnOlderReleasesBundleIsNeverPutBack(t *testing.T) {
	sk, l := newTestStatementKey(t), newTestLog(t, "log.bundle-order-test.example")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := fileBundleSync(t, pub)
	b.bakedLogKeys = keysOf(sk, l)

	install := func(files map[string]string) int {
		raw := signedBundle(t, priv, files, nil)
		doc := bundleStatement(t, sk, l, map[string]string{"support_bundle": bundleSum(raw)})
		stmt := filepath.Join(t.TempDir(), "RELEASE_STATEMENT")
		if err := os.WriteFile(stmt, doc, 0o644); err != nil {
			t.Fatal(err)
		}
		return installBundleFile(b, writeBundleFile(t, raw), stmt)
	}
	if code := install(map[string]string{"a.sh": "one"}); code != 0 {
		t.Fatal("the first logged bundle must install")
	}
	stamp := readBundleStamp()
	if stamp == nil || stamp.Release != "0.8.470" {
		t.Fatalf("the stamp must record the statement's release, got %+v", stamp)
	}

	// The bundle in place is a later release's; the one on offer (0.8.470) is older.
	stamp.Release = "0.8.500"
	raw, _ := json.Marshal(stamp)
	if err := os.WriteFile(bundleStampPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := install(map[string]string{"a.sh": "two"}); code == 0 {
		t.Fatal("an older release's bundle was put back")
	}
	if got := readBundleStamp(); got == nil || got.Release != "0.8.500" {
		t.Fatalf("the stamp changed: %+v", got)
	}

	stamp.Release = "0.8.400"
	raw, _ = json.Marshal(stamp)
	if err := os.WriteFile(bundleStampPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := install(map[string]string{"a.sh": "three"}); code != 0 {
		t.Fatal("a newer release's bundle must install")
	}
}
