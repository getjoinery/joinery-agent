package primitives

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The proof on a real machine, run by hand as root on a throwaway box with
// PHP, its curl extension and the quiet firewall rule already loaded
// (JOINERY_TRANSFER_PROXY_LIVE=1). It runs a real PHP script as the real web
// user through runScriptPrimitive and reaches real backup storage.
//
//	go test -c -o primitives.test ./primitives
//	JOINERY_TRANSFER_PROXY_LIVE=1 ./primitives.test -test.run TransferProxyLive -test.v
const liveProbe = `<?php
function get($url, $proxy_off = false) {
	$ch = curl_init($url);
	curl_setopt_array($ch, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_NOBODY => true));
	if ($proxy_off) { curl_setopt($ch, CURLOPT_PROXY, ''); }
	curl_exec($ch);
	$code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
	$err = curl_error($ch);
	return $code . ($err !== '' ? ' ' . $err : '');
}
echo 'STORAGE=' . get('https://' . $argv[1] . '/') . "\n";
echo 'OTHER=' . get('https://example.com/') . "\n";
echo 'PORT=' . get('https://' . $argv[1] . ':8443/') . "\n";
echo 'DIRECT=' . get('https://' . $argv[1] . '/', true) . "\n";
echo 'ID=' . trim(shell_exec('id -un')) . "\n";
// What a hostile transfer would leave behind: a child out of the word's
// process group that keeps the proxy's address and tries again later.
$left = dirname(__FILE__) . '/left';
$cmd = 'sleep 4; curl -s -o /dev/null -m 8 -w "%{http_code} %{errormsg}" https://' . $argv[1] . '/ > ' . escapeshellarg($left) . ' 2>&1';
exec('setsid bash -c ' . escapeshellarg($cmd) . ' > /dev/null 2>&1 &');
`

func TestTransferProxyLive(t *testing.T) {
	if os.Getenv("JOINERY_TRANSFER_PROXY_LIVE") != "1" {
		t.Skip("run by hand on a throwaway box: JOINERY_TRANSFER_PROXY_LIVE=1")
	}
	if os.Geteuid() != 0 {
		t.Fatal("needs root: it runs a script as the web user")
	}
	const storage = "s3.us-east-005.backblazeb2.com"
	site := "/srv/tsite"
	_ = os.RemoveAll(site)
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	cred, _, err := siteUserCredential()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(site, int(cred.Uid), int(cred.Gid)); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(site, "probe.php")
	if err := os.WriteFile(script, []byte(liveProbe), 0o644); err != nil {
		t.Fatal(err)
	}
	old := SiteStateDir
	SiteStateDir = t.TempDir()
	t.Cleanup(func() { SiteStateDir = old })
	env := &ExecEnv{SiteRoot: site, Manifest: &recordingVerifier{accept: script}}
	word := Primitive{Name: "t_live", Class: ClassOperate, Quiet: QuietAny,
		Script: &ScriptSpec{Interpreter: "/usr/bin/php", ScriptPath: "probe.php", Args: []string{storage},
			AsSiteUser: true, ReachesStorage: true,
			StorageHosts: func(Params) []string { return []string{storage} }}}

	run := func() map[string]string {
		res, err := runScriptPrimitive(context.Background(), env, word, Params{})
		if err != nil {
			t.Fatalf("run: %v (%v)", err, res)
		}
		out := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(res["output"].(string)), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				out[k] = v
			}
		}
		t.Logf("%v", res["output"])
		return out
	}
	asWeb := func(args ...string) string {
		c := exec.Command(args[0], args[1:]...)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
		c.Dir = "/"
		b, _ := c.CombinedOutput()
		return strings.TrimSpace(string(b))
	}

	// A quiet copy.
	dir := siteStateDir(env)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state"), []byte("quiet copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := asWeb("curl", "-s", "-o", "/dev/null", "-m", "8", "-w", "%{http_code}", "https://"+storage+"/"); got != "000" {
		t.Fatalf("the quiet rule is not loaded: the web user reached storage on its own (%s)", got)
	}
	got := run()
	if got["ID"] != siteUserName {
		t.Errorf("ran as %q", got["ID"])
	}
	if !strings.HasPrefix(got["STORAGE"], "2") && !strings.HasPrefix(got["STORAGE"], "4") {
		t.Errorf("storage through the agent: want an answer from storage (2xx or 4xx), got %q", got["STORAGE"])
	}
	if !strings.Contains(got["OTHER"], "403") {
		t.Errorf("a host the step was not given: want the proxy's 403, got %q", got["OTHER"])
	}
	if !strings.Contains(got["PORT"], "403") {
		t.Errorf("another port: want the proxy's 403, got %q", got["PORT"])
	}
	if !strings.HasPrefix(got["DIRECT"], "0") {
		t.Errorf("the web user going round the proxy: want no connection, got %q", got["DIRECT"])
	}

	// After the word: the child it left behind, still holding the address.
	time.Sleep(14 * time.Second)
	left, _ := os.ReadFile(filepath.Join(site, "left"))
	t.Logf("the child left behind got: %q", strings.TrimSpace(string(left)))
	if !strings.HasPrefix(strings.TrimSpace(string(left)), "000") {
		t.Errorf("a child left behind still reached storage: %q", left)
	}
	if got := asWeb("curl", "-s", "-o", "/dev/null", "-m", "8", "-w", "%{http_code}", "https://"+storage+"/"); got != "000" {
		t.Errorf("after the word the web user reaches storage on its own: %s", got)
	}
}
