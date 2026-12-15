package primitives

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// The words the agent carries connections for on a quiet site
// (ScriptSpec.ReachesStorage), and whether each names its hosts. A word that
// names none reaches any public host on port 443 while it runs: adding one is
// a decision somebody makes, not an omission.
var wordsTheAgentCarries = map[string]struct {
	namesHosts bool
	why        string
}{
	"copy_stage":  {true, "downloads the chain a dormant copy will apply, from the hosts of its signed links"},
	"backup_run":  {false, "uploads a frozen source's final backup; its storage address is inside the sealed credential"},
	"site_census": {false, "asks the site's own file bucket about a sample of offloaded files"},
}

// Site-user words that change things on a quiet site and need nothing off the
// machine.
var quietWordsThatStayOnTheMachine = map[string]string{}

func TestWordsTheAgentCarriesAreNamed(t *testing.T) {
	seen := map[string]bool{}
	names := Names()
	sort.Strings(names)
	for _, name := range names {
		p, _ := Lookup(name)
		if p.Script == nil {
			continue
		}
		if p.Script.ReachesStorage {
			seen[name] = true
			if !p.Script.AsSiteUser {
				t.Errorf("%s sets ReachesStorage without AsSiteUser: root is not stopped by a quiet site's firewall and needs no proxy", name)
			}
			w, ok := wordsTheAgentCarries[name]
			if !ok {
				t.Errorf("%s reaches the network on a quiet site (ReachesStorage): name it in wordsTheAgentCarries", name)
			} else if w.namesHosts != (p.Script.StorageHosts != nil) {
				t.Errorf("%s: wordsTheAgentCarries says namesHosts=%v, and its StorageHosts says otherwise", name, w.namesHosts)
			}
			continue
		}
		if p.Script.StorageHosts != nil {
			t.Errorf("%s sets StorageHosts without ReachesStorage", name)
		}
		if p.Script.AsSiteUser && p.Quiet != 0 {
			if _, ok := quietWordsThatStayOnTheMachine[name]; !ok {
				t.Errorf("%s runs as the site user on a quiet site, where it reaches nothing off the machine: name it in "+
					"quietWordsThatStayOnTheMachine with why that is enough, or, if it must reach storage, set "+
					"ReachesStorage and name it in wordsTheAgentCarries", name)
			}
		}
	}
	for name := range wordsTheAgentCarries {
		if !seen[name] {
			t.Errorf("wordsTheAgentCarries names %s, which does not set ReachesStorage", name)
		}
	}
}

// proxyConnect asks the proxy for a tunnel and returns the status line and the
// open connection.
func proxyConnect(t *testing.T, p *transferProxy, method, target, token string) (string, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", p.ln.Addr().String(), 3*time.Second)
	if err != nil {
		return "dial: " + err.Error(), nil, nil
	}
	auth := ""
	if token != "" {
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("transfer:"+token)) + "\r\n"
	}
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", method, target, target, auth)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = c.Close()
		return "read: " + err.Error(), nil, nil
	}
	return strings.TrimSpace(line), c, br
}

// echoUpstream stands for storage: the proxy's dial is pointed at it.
func echoUpstream(t *testing.T, p *transferProxy) (dialled *[]string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	var got []string
	p.dial = func(ctx context.Context, hostport string) (net.Conn, error) {
		got = append(got, hostport)
		return net.Dial("tcp", ln.Addr().String())
	}
	return &got
}

func TestTransferProxyCarriesOnlyWhatItShould(t *testing.T) {
	p, err := startTransferProxy([]string{"S3.Example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	dialled := echoUpstream(t, p)

	for _, tc := range []struct{ what, method, target, token, want string }{
		{"no credential", "CONNECT", "s3.example.com:443", "", "407"},
		{"another run's credential", "CONNECT", "s3.example.com:443", strings.Repeat("0", 48), "407"},
		{"not CONNECT", "GET", "s3.example.com:443", p.token, "405"},
		{"another port", "CONNECT", "s3.example.com:8080", p.token, "403"},
		{"mail", "CONNECT", "s3.example.com:25", p.token, "403"},
		{"a host the step was not given", "CONNECT", "evil.example.net:443", p.token, "403"},
		{"no host", "CONNECT", ":443", p.token, "403"},
	} {
		line, c, _ := proxyConnect(t, p, tc.method, tc.target, tc.token)
		if c != nil {
			_ = c.Close()
		}
		if !strings.Contains(line, " "+tc.want+" ") {
			t.Errorf("%s: want %s, got %q", tc.what, tc.want, line)
		}
	}
	if len(*dialled) != 0 {
		t.Fatalf("a refused request was dialled: %v", *dialled)
	}

	line, c, br := proxyConnect(t, p, "CONNECT", "S3.example.com:443", p.token)
	if !strings.Contains(line, " 200 ") {
		t.Fatalf("the named host on 443 with the credential: %q", line)
	}
	if len(*dialled) != 1 || (*dialled)[0] != "s3.example.com:443" {
		t.Errorf("dialled %v, want [s3.example.com:443]", *dialled)
	}
	if _, err := br.ReadString('\n'); err != nil { // the blank line
		t.Fatal(err)
	}
	fmt.Fprintf(c, "hello\n")
	if got, err := br.ReadString('\n'); err != nil || got != "hello\n" {
		t.Fatalf("the tunnel carried %q, %v", got, err)
	}

	// The word returns: the tunnel it had open ends, and nothing answers.
	p.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadString('\n'); err == nil {
		t.Errorf("a tunnel was still open after Close")
	}
	if line, c2, _ := proxyConnect(t, p, "CONNECT", "s3.example.com:443", p.token); c2 != nil {
		_ = c2.Close()
		t.Errorf("the proxy still answered after Close: %q", line)
	}
}

func TestTransferProxyWithNoNamedHostsStillKeepsToPort443(t *testing.T) {
	p, err := startTransferProxy(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	echoUpstream(t, p)
	if line, c, _ := proxyConnect(t, p, "CONNECT", "anything.example.org:443", p.token); c == nil || !strings.Contains(line, " 200 ") {
		t.Errorf("any host on 443: %q", line)
	} else {
		_ = c.Close()
	}
	if line, c, _ := proxyConnect(t, p, "CONNECT", "anything.example.org:25", p.token); !strings.Contains(line, " 403 ") {
		t.Errorf("port 25: %q", line)
	} else if c != nil {
		_ = c.Close()
	}
}

func TestTransferProxyNeverDialsInward(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254",
		"fe80::1", "fd00::1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b::7f00:1", "2002:a00:1::1", "2002:c0a8:101::1",
		"192.0.0.8", "198.18.0.1", "198.19.255.255", "2001:db8::1"} {
		if publicAddress(net.ParseIP(a)) {
			t.Errorf("%s counts as public", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "149.137.128.1", "2606:4700::1111", "100.128.0.1", "64:ff9b::808:808", "2002:808:808::1"} {
		if !publicAddress(net.ParseIP(a)) {
			t.Errorf("%s does not count as public", a)
		}
	}
	// The real dialler, asked for this machine by address and by name.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	// This machine by an address of its own that is public.
	oldOwn := ownAddresses
	ownAddresses = func() []net.IP { return []net.IP{net.ParseIP("8.8.8.8")} }
	defer func() { ownAddresses = oldOwn }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if c, err := dialPublic(ctx, "8.8.8.8:443"); err == nil {
		_ = c.Close()
		t.Errorf("dialPublic reached one of this machine's own addresses")
	} else if !strings.Contains(err.Error(), errNotPublic.Error()) {
		t.Errorf("this machine's own address: want the named refusal, got %v", err)
	}
	cancel()
	for _, host := range []string{"127.0.0.1", "localhost"} {
		c, err := dialPublic(context.Background(), net.JoinHostPort(host, port))
		if err == nil {
			_ = c.Close()
			t.Errorf("dialPublic reached %s", host)
		}
	}
}

func TestCopyStageNamesTheHostsOfItsLinks(t *testing.T) {
	p, _ := Lookup("copy_stage")
	params := Params{values: map[string]interface{}{
		"manifest_url":  "https://S3.us-east-005.backblazeb2.com/b/m.json?X=1",
		"artifact_urls": map[string]string{"a": "https://s3.us-east-005.backblazeb2.com/b/a", "b": "https://other.example.com:443/b"},
	}}
	got := p.Script.StorageHosts(params)
	if len(got) != 2 || got[0] != "other.example.com" || got[1] != "s3.us-east-005.backblazeb2.com" {
		t.Errorf("hosts %v", got)
	}
}

// On a quiet site a ReachesStorage word is handed the proxy and can use it;
// on a live site it is handed nothing; after it returns the proxy is gone.
func TestQuietSiteWordIsHandedTheProxy(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "tsite")
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "show.sh"
	if err := os.WriteFile(filepath.Join(site, script), []byte("#!/bin/bash\necho \"PROXY=${https_proxy:-none} UPPER=${HTTPS_PROXY:-none} NO=${no_proxy:-unset}\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDir := SiteStateDir
	SiteStateDir = t.TempDir()
	t.Cleanup(func() { SiteStateDir = oldDir })
	env := &ExecEnv{SiteRoot: site, Manifest: &recordingVerifier{accept: filepath.Join(site, script)}}
	word := Primitive{Name: "t_carry", Class: ClassOperate, Quiet: QuietAny,
		Script: &ScriptSpec{Interpreter: "/bin/bash", ScriptPath: script, AsSiteUser: true, ReachesStorage: true,
			// This test's own word prints the proxy it was handed, so the test can dial it.
			Keep: &KeepSpec{Lines: []*regexp.Regexp{regexp.MustCompile(`^PROXY=\S+ UPPER=\S+ NO=\S+$`)}}}}
	t.Setenv("no_proxy", "example.com")

	run := func() string {
		res, err := runScriptPrimitive(context.Background(), env, word, Params{})
		if err != nil {
			t.Fatalf("run: %v (%v)", err, res)
		}
		return strings.TrimSpace(res["output"].(string))
	}
	if out := run(); !strings.Contains(out, "PROXY=none UPPER=none NO=example.com") {
		t.Errorf("a live site was handed a proxy: %q", out)
	}

	dir := siteStateDir(env)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state"), []byte("quiet copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := run()
	if !strings.Contains(out, "PROXY=http://transfer:") || !strings.Contains(out, "@127.0.0.1:") || !strings.Contains(out, "NO=unset") {
		t.Fatalf("a quiet site's word was not handed the proxy alone: %q", out)
	}
	u, err := url.Parse(strings.TrimPrefix(strings.Fields(out)[0], "PROXY="))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", u.Host, time.Second); err == nil {
		_ = c.Close()
		t.Errorf("the proxy at %s still listens after the word returned", u.Host)
	}
}

// Close does not wait out a connection still being made.
func TestTransferProxyCloseDoesNotWaitForADial(t *testing.T) {
	p, err := startTransferProxy(nil)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	p.dial = func(ctx context.Context, hostport string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	go func() {
		_, c, _ := proxyConnect(t, p, "CONNECT", "slow.example.org:443", p.token)
		if c != nil {
			_ = c.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the dial never started")
	}
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close waited for a dial in flight")
	}
}
