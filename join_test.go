package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// THE FINGERPRINT CONTRACT, pinned. The management node computes the same
// value in AgentJoinRequest::fingerprint() and its own suite pins this exact
// vector (agent_channel_test.php) — the two panels showing the same
// fingerprint for the same key is the entire security of the join, so a drift
// on either side must fail a suite before it strands an enrollment at
// mismatched fingerprints.
//
// Vector: the 32 bytes 0x00..0x1f → first 16 hex chars of their SHA-256.
func TestFingerprintContractIsPinned(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	const want = "630dcd2966c43366"
	if got := Fingerprint(raw); got != want {
		t.Fatalf("Fingerprint(0x00..0x1f) = %q, want %q — this breaks the cross-side contract; "+
			"fix the drift, never the pin", got, want)
	}
}

// A restart mid-join must keep the same keypair — the fingerprint on the node
// panel is what a human is comparing on the management node, and a fresh key
// on every restart would make that comparison a moving target.
func TestStagedIdentitySurvivesReload(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_IDENTITY_PATH", filepath.Join(dir, "node_identity.json"))

	pub, priv, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	staged := &stagedIdentity{
		PlaneURL: "https://mn.example", PublicKey: pub, PrivateKey: priv,
		RequestedTime: "2026-08-26 00:00:00",
	}
	if err := staged.save(); err != nil {
		t.Fatal(err)
	}

	loaded := loadStagedIdentity()
	if loaded == nil {
		t.Fatal("staged identity did not load back")
	}
	if loaded.PublicKey != pub || loaded.PrivateKey != priv {
		t.Fatal("staged identity reloaded with a different keypair")
	}
	if loaded.PlaneURL != staged.PlaneURL || loaded.RequestedTime != staged.RequestedTime {
		t.Fatal("staged identity lost the ask it belongs to")
	}

	// The staged file holds a private key: it must be unreadable beyond root.
	info, err := os.Stat(stagedIdentityPath())
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("staged identity file mode %04o is readable beyond its owner", perm)
	}

	discardStagedIdentity()
	if loadStagedIdentity() != nil {
		t.Fatal("discard left the staged identity behind")
	}
}

// A site-driven join claims the site's name; only a siteless machine falls
// back to the OS hostname.
func TestClaimedNameIsTheSiteNameWhenThereIsASite(t *testing.T) {
	if got := claimedNameFor("/var/www/html/keyless9"); got != "keyless9" {
		t.Fatalf("site root /var/www/html/keyless9 should claim keyless9, got %q", got)
	}
	if got := claimedNameFor("/var/www/html/keyless9/"); got != "keyless9" {
		t.Fatalf("a trailing slash must not change the name, got %q", got)
	}
	host, _ := os.Hostname()
	want := host
	if !meaningfulHostname(host) {
		if addrs := machineAddresses(); len(addrs) > 0 {
			want = "machine at " + addrs[0]
		}
	}
	if got := claimedNameFor(""); got != want {
		t.Fatalf("a siteless machine claims %q, got %q", want, got)
	}
	if got := claimedNameFor("/"); got != want {
		t.Fatalf("a site root of / names nothing and falls back as a siteless machine does, got %q", got)
	}
}

// An image's own hostname names nothing to the operator approving a join
// (B54): a siteless machine whose hostname is one claims its address instead.
func TestImageHostnamesNameNothing(t *testing.T) {
	for _, h := range []string{"localhost", "localhost.localdomain", "ubuntu", ""} {
		if meaningfulHostname(h) {
			t.Errorf("%q should not name a machine", h)
		}
	}
	if !meaningfulHostname("mt-enc") {
		t.Errorf("a hostname someone chose names the machine")
	}
}

// A join names the site's web root, so the plane makes a node that hosts a
// site; a siteless machine names none. Without it the plane made a node with
// no backup and no recovery-key report.
func TestTheJoinNamesTheWebRoot(t *testing.T) {
	var got map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = nil
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		planeReply(w, map[string]interface{}{"status": "pending", "fingerprint": "x"})
	}))
	defer srv.Close()

	pub, priv, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	staged := &stagedIdentity{PlaneURL: srv.URL, PublicKey: pub, PrivateKey: priv}
	ask := func(cfg *Config, sendJoin bool) map[string]interface{} {
		w := &JoinWatcher{cfg: cfg, agentVersion: "test"}
		if _, err := w.callJoin(context.Background(), srv.URL, staged, "site1", sendJoin); err != nil {
			t.Fatal(err)
		}
		return got
	}

	site := &Config{SiteRoot: "/var/www/html/site1", WebRoot: "/var/www/html/site1/public_html"}
	if body := ask(site, true); body["web_root"] != "/var/www/html/site1/public_html" {
		t.Fatalf("a site's join carries web_root = %v", body["web_root"])
	}
	if body := ask(site, false); body["web_root"] != nil {
		t.Fatalf("the status poll carries only the key, got web_root = %v", body["web_root"])
	}
	if body := ask(&Config{Siteless: true}, true); body["web_root"] != nil {
		t.Fatalf("a siteless machine's join carries web_root = %v", body["web_root"])
	}
}

// A join names the site's own domain, so the person approving sees who is
// asking. A management node older than the field refuses a join carrying it;
// the join is then sent again without it.
func TestTheJoinNamesTheSiteDomain(t *testing.T) {
	t.Setenv("JOINERY_CONFIG", filepath.Join(t.TempDir(), "absent.php"))
	var bodies []map[string]interface{}
	oldPlane := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&got)
		bodies = append(bodies, got)
		w.Header().Set("Content-Type", "application/json")
		if oldPlane && got["site_domain"] != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": "The request carries an undeclared field: site_domain"})
			return
		}
		planeReply(w, map[string]interface{}{"status": "pending", "fingerprint": "x"})
	}))
	defer srv.Close()

	pub, priv, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	staged := &stagedIdentity{PlaneURL: srv.URL, PublicKey: pub, PrivateKey: priv}
	ask := func(cfg *Config, sendJoin bool) []map[string]interface{} {
		bodies = nil
		w := &JoinWatcher{cfg: cfg, agentVersion: "test"}
		if _, err := w.callJoin(context.Background(), srv.URL, staged, "site1", sendJoin); err != nil {
			t.Fatal(err)
		}
		return bodies
	}

	site := &Config{SiteRoot: "/var/www/html/site1", WebRoot: "/var/www/html/site1/public_html", SiteDomain: "example.com"}
	if got := ask(site, true); len(got) != 1 || got[0]["site_domain"] != "example.com" {
		t.Fatalf("a site's join carries its domain, got %v", got)
	}
	if got := ask(site, false); got[0]["site_domain"] != nil {
		t.Fatalf("the status poll carries only the key, got %v", got)
	}
	if got := ask(&Config{Siteless: true}, true); got[0]["site_domain"] != nil {
		t.Fatalf("a siteless machine's join carries no domain, got %v", got)
	}
	oldPlane = true
	if got := ask(site, true); len(got) != 2 || got[1]["site_domain"] != nil || got[1]["web_root"] != "/var/www/html/site1/public_html" {
		t.Fatalf("an older management node gets the join again without the domain, got %v", got)
	}
}

// A connected report is what an unpaired machine clears; every other state
// (waiting, error, empty, junk) is left for the page and the join to own.
func TestJoinStateClaimsConnection(t *testing.T) {
	cases := map[string]bool{
		`{"status":"connected","url":"https://dev.getjoinery.com","node_id":24776}`: true,
		`{"status":"waiting","url":"https://plane.example"}`:                        false,
		`{"status":"error","error":"x"}`:                                            false,
		``:                                                                          false,
		`not json`:                                                                  false,
	}
	for raw, want := range cases {
		if got := joinStateClaimsConnection(raw); got != want {
			t.Errorf("joinStateClaimsConnection(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestAPlainHTTPManagementNodeIsAskedOnlyAtAPrivateAddress(t *testing.T) {
	for _, ok := range []string{
		"https://getjoinery.com", "https://plane.example.com:8443", "https://203.0.113.9",
		"http://10.0.0.5", "http://192.168.1.20:8080", "http://172.16.3.4", "http://127.0.0.1:9", "http://localhost:8080",
		"http://100.101.102.103", "http://[::1]:9", "http://[fd00::5]", "http://169.254.1.1",
	} {
		if why := joinAddressRefusal(ok); why != "" {
			t.Errorf("%s was refused: %s", ok, why)
		}
	}
	for _, bad := range []string{
		"http://getjoinery.com", "http://plane.example.com:8080", "http://10.0.0.5.example.com", "http://203.0.113.9",
		"http://localhost@evil.example", "http://[2001:db8::1]", "http://[::ffff:8.8.8.8]", "http://172.32.0.1",
		"ftp://10.0.0.5", "getjoinery.com", "",
	} {
		if joinAddressRefusal(bad) == "" {
			t.Errorf("%s was accepted", bad)
		}
	}

	// An ask the site recorded is held to it too: nothing is sent.
	w := &JoinWatcher{cfg: &Config{}, agentVersion: "test"}
	_, err := w.callJoin(context.Background(), "http://plane.example.com", &stagedIdentity{PublicKey: "x"}, "node", true)
	if err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("a recorded ask over http went out: %v", err)
	}
}
