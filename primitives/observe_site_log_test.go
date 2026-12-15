package primitives

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// site_log: the closed file list, the caps, and the switch. The tests are about
// what the hostile-caller review relies on: no path arrives from the wire, the
// read never leaves the site's log directory, and nothing is read when the
// owner has said no.

func siteLogEnv(t *testing.T, setting string) *ExecEnv {
	t.Helper()
	t.Setenv("AGENT_STATE_DIR", t.TempDir())
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "logs"), 0755); err != nil {
		t.Fatal(err)
	}
	return &ExecEnv{SiteRoot: root, WebRoot: filepath.Join(root, "public_html"), DB: fakeDB(settingAnswer(setting), nil)}
}

func writeLog(t *testing.T, env *ExecEnv, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(env.SiteRoot, "logs", name), []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestSiteLogTakesOnlyTheClosedList(t *testing.T) {
	p, ok := Lookup("site_log")
	if !ok {
		t.Fatal("site_log should be registered")
	}
	if p.Class != ClassObserve {
		t.Fatalf("site_log is %s; it reads and must be observe", p.Class)
	}
	for _, bad := range []interface{}{"access_log", "../config/Globalvars_site", "/etc/passwd", "error.log", "error/../../x", ""} {
		if _, err := Validate(p.Params, map[string]interface{}{"file": bad}); err == nil {
			t.Errorf("file=%v must be refused by the enum", bad)
		}
	}
	for _, key := range []string{"path", "glob", "since", "grep"} {
		if _, err := Validate(p.Params, map[string]interface{}{"file": "error", key: "x"}); err == nil {
			t.Errorf("a job carrying %q must be refused; there is no pass-through", key)
		}
	}
	if _, err := Validate(p.Params, map[string]interface{}{"file": "error", "lines": 201}); err == nil {
		t.Error("lines above the cap must be refused")
	}
	if _, err := Validate(p.Params, map[string]interface{}{"file": "error", "lines": 0}); err == nil {
		t.Error("lines of zero must be refused")
	}
	if _, err := Validate(p.Params, nil); err == nil {
		t.Error("file is required")
	}
}

// Every entry resolves into one of exactly two directories: the site's own log
// directory, or — for the database log alone — the compiled PostgreSQL one.
// Anywhere else is a path this word must not be able to reach.
func TestSiteLogResolvesUnderTheLogDirectoryOnly(t *testing.T) {
	for _, name := range siteLogFiles {
		for _, previous := range []bool{false, true} {
			got := siteLogPath("/srv/site", name, previous)
			wantDir := "/srv/site/logs/"
			if name == "postgresql" {
				wantDir = postgresLogDir + "/"
			}
			if name == "host_converger" {
				wantDir = convergerLogDir + "/"
				if RunsInContainer() {
					wantDir = convergerStateDir + "/site/"
				}
			}
			if name == "root_scripts" {
				wantDir = convergerStateDir + "/site/"
			}
			if name == "agent" {
				wantDir = "/var/log/joinery-agent.log"
			}
			if !strings.HasPrefix(got, wantDir) {
				t.Errorf("%s previous=%v resolved to %s, outside %s", name, previous, got, wantDir)
			}
			if strings.HasSuffix(got, ".gz") {
				t.Errorf("%s resolved to a compressed rotation %s", name, got)
			}
			if previous && !strings.HasSuffix(got, ".1") {
				t.Errorf("previous must be the .1 rotation, got %s", got)
			}
			if !previous && !strings.HasSuffix(got, ".log") && name != "postgresql" {
				t.Errorf("current must be the .log file, got %s", got)
			}
		}
	}
}

// The converger's log is where install_host_converger.sh points its unit:
// root's log directory on a host, the state volume in a container.
func TestSiteLogHostConvergerIsWhereTheUnitWrites(t *testing.T) {
	if got := convergerLogPath("/var/www/html/joinerytest", false, false); got != "/var/log/joinery/host_converger.joinerytest.log" {
		t.Errorf("host: %s", got)
	}
	if got := convergerLogPath("/var/www/html/joinerytest/", true, true); got != "/var/lib/joinery/sites/joinerytest/host_converger.log.1" {
		t.Errorf("container previous: %s", got)
	}
	if got := convergerLogPath("/", false, false); strings.Contains(got, "..") || !strings.HasPrefix(got, "/var/log/joinery/host_converger.") {
		t.Errorf("an odd site root stays in the compiled directory: %s", got)
	}
}

// A host with a data root logs the converger to the journal: the word says so
// and reads no file, even a stale one.
func TestSiteLogHostConvergerOnADataRootPointsAtTheJournal(t *testing.T) {
	if RunsInContainer() {
		t.Skip("the journal answer is a host's")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "data_root")
	if err := os.WriteFile(marker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldMarker, oldDir := dataRootMarker, convergerLogDir
	dataRootMarker, convergerLogDir = marker, dir
	defer func() { dataRootMarker, convergerLogDir = oldMarker, oldDir }()
	env := siteLogEnv(t, "1")
	if err := os.WriteFile(filepath.Join(dir, "host_converger."+filepath.Base(env.SiteRoot)+".log"), []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := mustValidate(t, "site_log", map[string]interface{}{"file": "host_converger"})
	res, err := runSiteLog(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	if res["journal"] != true || res["present"] != false || res["text"] != "" {
		t.Errorf("want journal true, nothing read: %v", res)
	}
	os.Remove(marker)
	res, err = runSiteLog(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	if res["present"] != true || !strings.Contains(res["text"].(string), "stale") {
		t.Errorf("without a data root the file is read: %v", res)
	}
}

// The dev box's pull log is one compiled name under logs/, like the others.
func TestSiteLogFollowMainIsThePullLog(t *testing.T) {
	if got := siteLogPath("/srv/site", "follow_main", false); got != "/srv/site/logs/follow_main.log" {
		t.Errorf("follow_main resolved to %s", got)
	}
	if got := siteLogPath("/srv/site", "follow_main", true); got != "/srv/site/logs/follow_main.log.1" {
		t.Errorf("follow_main previous resolved to %s", got)
	}
}

func TestSiteLogRefusesWhenTheOwnerSaysNo(t *testing.T) {
	env := siteLogEnv(t, "0")
	writeLog(t, env, "error.log", "a secret line\n")
	// Through Execute, not the body: the switch is the dispatcher's check now
	// (Primitive.RequiresLogAccess), so a test that called the body would pass
	// on a build that had lost the flag.
	_, err := Execute(context.Background(), env, ShippedPolicy(),
		Request{Primitive: "site_log", Params: map[string]interface{}{"file": "error"}})
	if err == nil || !Refused(err) || err.Error() != LogAccessRefusal {
		t.Fatalf("expected the owner's refusal, got %v", err)
	}
}

func TestSiteLogRefusesInEveryOffState(t *testing.T) {
	req := Request{Primitive: "site_log", Params: map[string]interface{}{"file": "error"}}
	// Database down, marker off.
	env := siteLogEnv(t, "")
	env.DB = fakeDB(nil, errDown)
	if err := ProjectLogAccess(false); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), env, ShippedPolicy(), req); err == nil || !Refused(err) {
		t.Fatalf("db down + marker off: expected refusal, got %v", err)
	}
	// Database down, marker missing.
	env = siteLogEnv(t, "")
	env.DB = fakeDB(nil, errDown)
	if _, err := Execute(context.Background(), env, ShippedPolicy(), req); err == nil || !Refused(err) {
		t.Fatalf("db down + no marker: expected refusal, got %v", err)
	}
	// Database down, marker on: the file word works.
	if err := ProjectLogAccess(true); err != nil {
		t.Fatal(err)
	}
	writeLog(t, env, "error.log", "line one\nline two\n")
	res, err := Execute(context.Background(), env, ShippedPolicy(), req)
	if err != nil {
		t.Fatalf("db down + marker on: %v", err)
	}
	if res["text"] != "line one\nline two\n" {
		t.Fatalf("text: %q", res["text"])
	}
}

func TestSiteLogMissingFileIsPresentFalse(t *testing.T) {
	env := siteLogEnv(t, "1")
	res, err := runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "joinery_ai_worker"}))
	if err != nil {
		t.Fatalf("a missing log is not an error: %v", err)
	}
	if res["present"] != false || res["text"] != "" || res["lines_returned"] != 0 {
		t.Fatalf("missing file result: %v", res)
	}
}

func TestSiteLogTailsAndCaps(t *testing.T) {
	env := siteLogEnv(t, "1")
	var b strings.Builder
	for i := 1; i <= 300; i++ {
		b.WriteString("line ")
		b.WriteString(strings.Repeat("x", 3))
		b.WriteString(" ")
		b.WriteString(itoa(i))
		b.WriteString("\n")
	}
	writeLog(t, env, "error.log", b.String())

	res, err := runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "error"}))
	if err != nil {
		t.Fatal(err)
	}
	if res["lines_returned"] != siteLogDefaultLines {
		t.Fatalf("absent lines must mean %d, got %v", siteLogDefaultLines, res["lines_returned"])
	}
	text := res["text"].(string)
	if !strings.HasPrefix(text, "line xxx 201\n") || !strings.HasSuffix(text, "line xxx 300\n") {
		t.Fatalf("expected the last 100 lines, got %q...%q", text[:20], text[len(text)-20:])
	}
	if res["truncated"] != true {
		t.Error("dropping lines must say truncated")
	}
	if res["present"] != true || res["size_bytes"].(int64) == 0 || res["modified_time"] == "" {
		t.Errorf("file facts: %v", res)
	}

	res, _ = runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "error", "lines": 5}))
	if res["lines_returned"] != 5 {
		t.Fatalf("lines=5 returned %v", res["lines_returned"])
	}

	// The byte cap: 200 lines of 1 KiB is 200 KiB; only the last 32 KiB are
	// read, cut to a line boundary.
	b.Reset()
	for i := 0; i < 200; i++ {
		b.WriteString(strings.Repeat("y", 1023))
		b.WriteString("\n")
	}
	writeLog(t, env, "error.log", b.String())
	res, _ = runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "error", "lines": 200}))
	if n := res["lines_returned"].(int); n > 32 || n < 30 {
		t.Fatalf("byte cap should leave about 31 whole lines, got %d", n)
	}
	if len(res["text"].(string)) > siteLogMaxBytes {
		t.Fatal("text exceeds the byte cap")
	}
	if res["truncated"] != true {
		t.Error("a byte-capped read must say truncated")
	}
}

func TestSiteLogReadsThePreviousRotationOnly(t *testing.T) {
	env := siteLogEnv(t, "1")
	writeLog(t, env, "error.log", "today\n")
	writeLog(t, env, "error.log.1", "yesterday\n")
	writeLog(t, env, "error.log.2.gz", "compressed\n")
	res, err := runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "error", "previous": true}))
	if err != nil {
		t.Fatal(err)
	}
	if res["text"] != "yesterday\n" || res["previous"] != true {
		t.Fatalf("previous: %v", res)
	}
}

func TestSiteLogRedactsBeforeReturning(t *testing.T) {
	env := siteLogEnv(t, "1")
	writeLog(t, env, "error.log", "mail to jane@example.com failed; PGPASSWORD=hunter2; from 203.0.113.9\n")
	res, err := runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "error"}))
	if err != nil {
		t.Fatal(err)
	}
	text := res["text"].(string)
	for _, leaked := range []string{"jane@", "hunter2", "203.0.113.9"} {
		if strings.Contains(text, leaked) {
			t.Errorf("%q left the node: %q", leaked, text)
		}
	}
	if !strings.Contains(text, "<email>@example.com") {
		t.Errorf("the domain should survive: %q", text)
	}
}

// helpers shared by the log word tests

var errDown = errDownType{}

type errDownType struct{}

func (errDownType) Error() string { return "connection refused" }

func mustValidate(t *testing.T, word string, raw map[string]interface{}) Params {
	t.Helper()
	p, ok := Lookup(word)
	if !ok {
		t.Fatalf("%s should be registered", word)
	}
	params, err := Validate(p.Params, raw)
	if err != nil {
		t.Fatalf("validate %v: %v", raw, err)
	}
	return params
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits []byte
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

// The database log is the one entry that is not under the site root, and the
// one that reaches outside it at all. These pin where it may reach.

func TestPostgresLogResolvesInsideItsOwnDirectory(t *testing.T) {
	got := siteLogPath(t.TempDir(), "postgresql", false)
	if !strings.HasPrefix(got, postgresLogDir+"/") {
		t.Fatalf("the database log must resolve inside %s, got %s", postgresLogDir, got)
	}
	if strings.Contains(got, "..") {
		t.Fatalf("no traversal may appear in a resolved path: %s", got)
	}
	// With no cluster on this machine the pattern itself comes back: a path
	// that cannot open, which the word reports as present: false rather than
	// as an error.
	if _, err := os.Stat(got); err == nil {
		t.Logf("a real cluster log is present here: %s", got)
	}

	prev := siteLogPath(t.TempDir(), "postgresql", true)
	if prev != got && !strings.HasSuffix(prev, ".1") {
		t.Fatalf("previous must select the .1 rotation, got %s", prev)
	}
}

func TestPostgresLogIgnoresTheSiteRoot(t *testing.T) {
	// Two different site roots must not change where the database log is read
	// from: the directory is a property of the machine, not of the site.
	a := siteLogPath("/var/www/html/one", "postgresql", false)
	b := siteLogPath("/var/www/html/two", "postgresql", false)
	if a != b {
		t.Fatalf("the site root must not steer this path: %s vs %s", a, b)
	}
}

func TestPostgresLogIsOnTheListAndGated(t *testing.T) {
	p, _ := Lookup("site_log")
	if _, err := Validate(p.Params, map[string]interface{}{"file": "postgresql"}); err != nil {
		t.Fatalf("postgresql is on the closed list and must validate: %v", err)
	}
	if !p.RequiresLogAccess {
		t.Error("the database log is a log: it reads only with the owner's leave")
	}
	// Still closed. The new entry does not open the enum to anything else.
	for _, bad := range []string{"postgres", "postgresql-16-main", "/var/log/postgresql/postgresql-16-main.log", "access.log"} {
		if _, err := Validate(p.Params, map[string]interface{}{"file": bad}); err == nil {
			t.Errorf("file %q must be refused", bad)
		}
	}
}

// The access log leaves the node only as a compiled shape: no visitor address,
// no Referer, no user agent, no query string, no path segment that could be a
// token, and nothing at all after /s/ (specs/slow_request_diagnosis_words.md
// WP1a).
func TestSiteLogAccessIsACompiledShape(t *testing.T) {
	env := siteLogEnv(t, "1")
	writeLog(t, env, "access.log", strings.Join([]string{
		`203.0.113.9 - - [23/Oct/2026:17:20:03 +0000] "GET /api/v1/action/drive_upload_init?token=SECRETQUERY HTTP/1.1" 200 4537 8129 "https://other.example/page?x=REFERER" "Mozilla/5.0 UA-SECRET"`,
		`2600:3c03::1 - - [23/Oct/2026:17:20:04 +0000] "GET /s/SHARECAPABILITY/file.pdf HTTP/1.1" 200 10 900 "-" "curl/8"`,
		`198.51.100.4 - - [23/Oct/2026:17:20:05 +0000] "POST /password-reset/0123456789abcdef0123456789abcdef0123 HTTP/1.1" 302 0 1500 "-" "x"`,
		`198.51.100.5 - - [23/Oct/2026:17:20:06 +0000] "GET /login HTTP/1.1" 200 11125 "-" "combined, no duration"`,
		`not an access log line at all`,
	}, "\n")+"\n")
	res, err := runSiteLog(context.Background(), env, mustValidate(t, "site_log", map[string]interface{}{"file": "access"}))
	if err != nil {
		t.Fatal(err)
	}
	text := res["text"].(string)
	for _, leaked := range []string{"203.0.113.9", "2600:3c03", "198.51.100", "SECRETQUERY", "token=", "REFERER", "other.example", "UA-SECRET", "Mozilla", "SHARECAPABILITY", "file.pdf", "0123456789abcdef0123456789abcdef0123"} {
		if strings.Contains(text, leaked) {
			t.Errorf("%q left the node: %q", leaked, text)
		}
	}
	for _, want := range []string{
		"[23/Oct/2026:17:20:03 +0000] GET /api/v1/action/drive_upload_init 200 4537 8129",
		"GET /s/<cut> 200 10 900",
		"POST /password-reset/<cut> 302 0 1500",
		"GET /login 200 11125 -",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("want %q in %q", want, text)
		}
	}
	if res["unparsed_lines"] != 1 || res["lines_returned"] != 4 {
		t.Errorf("one line did not parse and four were carried; got unparsed=%v lines=%v", res["unparsed_lines"], res["lines_returned"])
	}
}

func TestAccessPathCutsWhatCouldBeAToken(t *testing.T) {
	for in, want := range map[string]string{
		"/":                                        "/",
		"/login?next=/x":                           "/login",
		"/profile/mailbox/mailbox":                 "/profile/mailbox/mailbox",
		"/s/abc":                                   "/s/<cut>",
		"/s/abc/def/ghi":                           "/s/<cut>",
		"/files/a%20b":                             "/files/<cut>",
		"http://evil/x":                            "<cut>",
		"/x#frag":                                  "/x",
		"/x/0123456789abcdef0123456789abcdef":      "/x/<cut>",
		"/r/AbCdEfGh1IjKlMnOpQrStUv2":              "/r/<cut>",
		"/api/v1/action/drive_upload_init":         "/api/v1/action/drive_upload_init",
		"/admin/admin_management_node_settings":    "/admin/admin_management_node_settings",
		"/v2026":                                   "/v2026",
		"/login_2fa_passkey_options":               "/login_2fa_passkey_options",
		"/login_2fa_passkey_verify":                "/login_2fa_passkey_verify",
		"/ajax/password_reset_2fa_passkey_options": "/ajax/password_reset_2fa_passkey_options",
		"/password_reset_2fa_passkey_verify":       "/password_reset_2fa_passkey_verify",
	} {
		if got := accessPath(in); got != want {
			t.Errorf("accessPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// The agent's own log is one compiled file, whatever the site root says. On a
// host the answer points at the journal and reads nothing; in a site
// container the file is read and masked like every other site log.
func TestSiteLogAgentLogIsOneCompiledFile(t *testing.T) {
	for _, root := range []string{"/var/www/html/site", "/", "/var/log/../../etc"} {
		if got := siteLogPath(root, "agent", false); got != "/var/log/joinery-agent.log" {
			t.Errorf("agent resolved to %s for root %s", got, root)
		}
	}
	if got := siteLogPath("/srv/site", "agent", true); got != "/var/log/joinery-agent.log.1" {
		t.Errorf("previous resolved to %s", got)
	}
	env := siteLogEnv(t, "1")
	old := agentLogFile
	agentLogFile = filepath.Join(t.TempDir(), "joinery-agent.log")
	oldMarkers := containerMarkers
	defer func() { agentLogFile = old; containerMarkers = oldMarkers }()
	text := "2026/12/15 10:00:00 starting joinery-agent v1.150.9\n" +
		"2026/12/15 10:00:01 plane poll failed (retrying, backoff now 2s): Post \"https://plane.example/api\": dial tcp 203.0.113.9:443: i/o timeout\n" +
		"2026-12-15 10:05:00 joinery-agent keepalive: pid 41 has not said it is alive for 200s; restarting it\n" +
		"mail for jo.member@example.org token=abcdef0123456789abcdef0123456789\n" +
		"2026/12/15 10:06:00 job #77 (log_table_tail) FAILED: no rows for \"pat.reader@example.net\" from 198.51.100.7\n"
	if err := os.WriteFile(agentLogFile, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	p := mustValidate(t, "site_log", map[string]interface{}{"file": "agent"})

	// A host: the agent logs to the journal, and a file left behind is not read.
	containerMarkers = []string{filepath.Join(t.TempDir(), "absent")}
	res, err := runSiteLog(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	if res["journal"] != true || res["present"] != false || res["text"] != "" {
		t.Errorf("a host must answer journal: true and read nothing, got %v", res)
	}

	// A site container: the file is read.
	marker := filepath.Join(t.TempDir(), "containerenv")
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	containerMarkers = []string{marker}
	res, err = runSiteLog(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := res["text"].(string)
	if res["present"] != true || res["lines_returned"] != 5 || res["journal"] != nil {
		t.Errorf("a container must read its agent log, got %v", res)
	}
	for _, want := range []string{"starting joinery-agent v1.150.9", "keepalive: pid 41", "plane poll failed", "job #77 (log_table_tail) FAILED"} {
		if !strings.Contains(got, want) {
			t.Errorf("the agent's own words must survive, missing %q in %q", want, got)
		}
	}
	for _, never := range []string{"203.0.113.9", "jo.member", "abcdef0123456789abcdef0123456789", "pat.reader", "198.51.100.7"} {
		if strings.Contains(got, never) {
			t.Errorf("%q must be masked, got %q", never, got)
		}
	}
}

// The list of unlisted root scripts is read from root's directory for the
// site, the one place RootEntry.php writes it, and the site name is the
// agent's own, never wire text.
func TestSiteLogRootScriptsPath(t *testing.T) {
	if got := siteLogPath("/var/www/html/joinerytest", "root_scripts", false); got != "/var/lib/joinery/sites/joinerytest/unlisted_root_scripts.log" {
		t.Errorf("root_scripts resolved to %s", got)
	}
	if got := rootScriptsPath("/", false); strings.Contains(got, "..") || !strings.HasPrefix(got, "/var/lib/joinery/sites/") {
		t.Errorf("a site root of / must not climb: %s", got)
	}
}
