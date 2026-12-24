package primitives

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"joinery-agent/redact"
)

func keepOf(t *testing.T, word string) *KeepSpec {
	t.Helper()
	p, ok := Lookup(word)
	if !ok || p.Script == nil {
		t.Fatalf("%s is not a script word", word)
	}
	return p.Script.Keep
}

// A word that declares nothing keeps nothing: every line is masked.
func TestMaskOutputMasksEverythingByDefault(t *testing.T) {
	in := "restoring...\npsql:dump.sql:5: ERROR:  duplicate key\nDETAIL:  Key (usr_email)=(jane.doe@example.org) already exists.\n" +
		"CONTEXT:  COPY usr_users, line 5: \"5\tJane Q. Doe\t555-0100\"\nfrom 203.0.113.9 password=hunter2\nRESTORE_OK\n"
	got := maskOutput(in, nil, nil)
	for _, leak := range []string{"jane.doe", "Jane Q. Doe", "555-0100", "203.0.113.9", "hunter2"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q left the machine: %s", leak, got)
		}
	}
	for _, keep := range []string{"restoring...", "ERROR:  duplicate key", "COPY usr_users, line 5", "RESTORE_OK"} {
		if !strings.Contains(got, keep) {
			t.Errorf("the diagnosis lost %q: %s", keep, got)
		}
	}
}

// The markers the plane reads from transcripts that keep nothing. Each must
// leave as printed, or the plane stops understanding the job.
// tests on the plane side: plugins/server_manager/tests/job_result_processor_test.php.
func TestMaskedTranscriptsKeepThePlanesMarkers(t *testing.T) {
	for word, lines := range map[string][]string{
		"backup_run": {"BACKUP_RESULT=ok", "BACKUP_TIME=2026-12-14 10:00:00", "BACKUP_LEVEL=1", "BACKUP_BYTES=123456789012",
			"BACKUP_KEEP_DAYS=30", "BACKUP_WARNING=the envelope was written late", "BACKUP_CLEANUP_PROBLEM=files on this server, since 2026-12-11 03:20 UTC (could not delete /x/run.tar.gz.enc)", "BACKUP_BUSY=1", "[2026-12-14 10:00:00] manager completed: backed up"},
		"verify_backup":           {"VERIFY_RESULT=ok", "VERIFY_LEVEL=3", "VERIFY_RUN=20261214_100000", "VERIFY_RUN=joinerytest-20261214_100000.tar.gz.enc", "VERIFY_ROWS=usr_users:12,evt_events:3", "VERIFY_BYTES=1234567", "VERIFY_REASON=the dump did not load"},
		"stage_chain":             {"STAGE_CHAIN=chain-20261214_100000", "STAGE_SEQ=3"},
		"restore_objects":         {"RESTORE_OBJECTS_RESULT=ok", "RESTORE_OBJECTS_EPOCHS=epoch-20261214_100000:3", "RESTORE_OBJECTS_FAILED=3", "RESTORE_OBJECTS_UNTRIED=25"},
		"run_plugin_installers":   {"core installers: host_housekeeping.sh: ok", "plugin installers: mailbox: ok", "core installers: WARNING - install_agent.sh exited 3", "plugin installers: office_editor - refused", "no active plugins - nothing to run"},
		"run_installer":           {"installer refused: this machine has no site", "host installers: another run holds the lock since 10:00"},
		"host_converge":           {"core installers: host_housekeeping.sh: ok", "host installers: the data root is not ready - nothing run"},
		"reclaim_managed_file":    {"reclaim: /etc/fail2ban/jail.local kept as /etc/fail2ban/jail.local.20261214100000"},
		"site_install":            {"CONTAINER_PORT=8081", "DORMANT_COPY_OF=12"},
		"site_create":             {"Asked https://getjoinery.com to adopt this machine as \"wd5\".", "Key fingerprint:  0123456789abcdef"},
		"decommission_site":       {"DECOMMISSION_VERIFIED", "DECOMMISSION_FAILED_VERIFY"},
		"fleet_enroll":            {"FLEET_ENROLL=ok", "service_url=https://getjoinery.com"},
		"hosted_mail_settings":    {"HOSTED_MAIL_SETTINGS=ok", "test_trap=on"},
		"hosted_ai_settings":      {"HOSTED_AI_SETTINGS=ok"},
		"hosted_plan_notice":      {"HOSTED_PLAN_NOTICE=ok"},
		"copy_probes":             {"RESULT: PASS", "FAIL the old address still answers"},
		"refresh_site_containers": {"a run has started", "a run is already under way"},
		"provision_certificate":   {"Issued LE certificate for demo.example.org (HTTP-01)", "No origin cert issued", "drop credentials at /etc/joinery/dns/cloudflare.ini"},
		"apply_update":            {"SAME VERSION", "APPLY_RESULT: {\"outcome\":\"completed\",\"version_after\":\"0.8.768\"}"},
		"update_database":         {"UPDATE_DATABASE_RESULT: {\"migrations\":[],\"schema_changes\":[\"Added column usr_users.usr_note\"]}", "Database update script successful<br>", "Database update script failed<br>", "update_database is already running in another process."},
		"restore_database":        {"RESTORE_OK", "RESTORE_FAILED"},
		"upload_backup":           {"UPLOAD_RESULT=ok", "UPLOAD_ENVELOPE=ok", "UPLOAD_BYTES=1234567", "UPLOAD_ATTEMPTS=2"},
		"remove_site_certificate": {`{"name":"demo.example.org","letsencrypt":"removed","placeholder":"kept"}`},
		"reboot_machine":          {`{"scheduled":true,"already_scheduled":false,"in_seconds":20,"boot_id_before":"1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed","refused":false,"reason":""}`},
		"hold_container":          {`{"container":"sa","action":"stop","done":true,"held":true,"state":"exited"}`},
	} {
		keep := keepOf(t, word)
		for _, line := range lines {
			if got := maskOutput(line+"\n", keep, nil); got != line+"\n" {
				t.Errorf("%s: the plane reads this line, and it left changed\n got: %s\nwant: %s", word, got, line)
			}
		}
	}
}

// A kept line is the whole line, shape and all. The same name with another
// value, or with something after it, is masked like any other line.
func TestKeptLinesAndTheirNearMisses(t *testing.T) {
	pub := strings.Repeat("Ab1+", 405) + "Ab=="
	cases := []struct {
		word, kept string
		misses     []string
	}{
		{"site_create", "SITE_AGENT_KEY=0123456789abcdef", []string{"SITE_AGENT_KEY=0123456789abcdef0123456789abcdef", "SITE_AGENT_KEY=0123456789abcdef and more", "OTHER_KEY=0123456789abcdef"}},
		{"site_install", "SITE_AGENT_KEY=0123456789abcdef", []string{"SITE_AGENT_KEY=hunter2hunter2hu"}},
		{"upload_backup", "UPLOAD_KEY=sites/demo/chain-20261214_100000/level-1.tar.gz.enc", []string{"UPLOAD_KEY=sites/demo/x y", "UPLOAD_KEY=" + strings.Repeat("a", 600), "SECRET_KEY=sites/demo/x"}},
		{"upload_backup", "ENVELOPE_KEY=sites/demo/chain-20261214_100000/level-1.keys.json", []string{"ENVELOPE_KEY=jane@example.org"}},
		{"recovery_key_report", "RECOVERY_KEY=already fpr=" + strings.Repeat("0a", 32) + " proven=1 pub=" + pub, []string{
			"RECOVERY_KEY=already fpr=" + strings.Repeat("0a", 32) + " proven=1 pub=" + pub + " password=hunter2",
			"RECOVERY_KEY=already fpr=" + strings.Repeat("0a", 40),
			"RECOVERY_KEY=already pub=" + strings.Repeat("Ab1+", 600) + "==",
		}},
		{"recovery_key_report", "RECOVERY_KEY_KIND=xwing", []string{"RECOVERY_KEY_KIND=" + strings.Repeat("0a", 32)}},
		{"recovery_key_report", "BACKUP_SITE_KEY=xwing retired=2", []string{"BACKUP_SITE_KEY=" + strings.Repeat("0a", 32)}},
		{"restore_objects", "RESTORE_OBJECTS_WANT=a_report-3f9c.pdf,photo.jpg", []string{"RESTORE_OBJECTS_WANT=x.pdf from 203.0.113.9", "RESTORE_OBJECTS_WANT=jane@example.org"}},
	}
	for _, c := range cases {
		keep := keepOf(t, c.word)
		if got := maskOutput(c.kept+"\n", keep, nil); got != c.kept+"\n" {
			t.Errorf("%s: the declared line must leave as printed\n got: %s\nwant: %s", c.word, got, c.kept)
		}
		for _, miss := range c.misses {
			if got := maskOutput(miss+"\n", keep, nil); got == miss+"\n" {
				t.Errorf("%s: a near miss left unmasked: %s", c.word, miss)
			}
		}
		// And a word that did not declare it does not keep it (where the line
		// holds something the redactor masks at all).
		if got := maskOutput(c.kept+"\n", nil, nil); got == c.kept+"\n" && redact.Text(c.kept) != c.kept {
			t.Errorf("a line only %s declares left another word unmasked: %s", c.word, c.kept)
		}
	}
}

// The platform's own error logger writes one JSON line per logged exception,
// with the request and the visitor's address in it, and stderr is this
// stream. It is not the word's answer, whatever word it rides beside.
func TestTheErrorLoggersLineIsNeverTheAnswer(t *testing.T) {
	logged := `{"timestamp":"2026-12-14T10:00:00+00:00","level":"error","type":"DatabaseException","message":"SQLSTATE[23505]: ERROR:  duplicate key DETAIL:  Key (usr_email)=(jane.doe@example.org) already exists.","request_uri":"/profile?token=abc","ip_address":"203.0.113.9","user_agent":"Mozilla","context":{"query_params":[":usr_email"]},"password":"hunter2"}`
	for _, word := range []string{"host_report", "mailbox_status", "page_probe", "mail_test_send", "restart_unit", "listening_sockets"} {
		got := maskOutput(logged+"\n", keepOf(t, word), nil)
		for _, leak := range []string{"jane.doe", "203.0.113.9", "hunter2"} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: %q rode out in the error logger's line: %s", word, leak, got)
			}
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Errorf("%s: a masked JSON line is still JSON: %v\n%s", word, err, got)
		}
	}
}

// The answer: its declared fields leave as printed, every other string is
// masked, and only the LAST line that carries the answer's keys is it.
func TestAnswerKeepsOnlyItsDeclaredFields(t *testing.T) {
	keep := keepOf(t, "listening_sockets")
	answer := `{"generated_at":"2026-12-14T10:00:00Z","sockets":[{"address":"203.0.113.9","port":443,"program":"apache2","note":"seen from 198.51.100.7"}],"truncated":false}`
	earlier := `{"sockets":[{"address":"192.0.2.1"}]}`
	got := maskOutput("PHP Warning:  from 192.0.2.55 in x.php\n"+earlier+"\n"+answer+"\n", keep, nil)
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("three lines in, three out: %q", got)
	}
	if strings.Contains(lines[0], "192.0.2.55") {
		t.Errorf("the warning beside the answer is masked: %s", lines[0])
	}
	if strings.Contains(lines[1], "192.0.2.1") {
		t.Errorf("only the last line with the answer's keys is the answer: %s", lines[1])
	}
	want := `{"generated_at":"2026-12-14T10:00:00Z","sockets":[{"address":"203.0.113.9","port":443,"program":"apache2","note":"seen from <ip>"}],"truncated":false}`
	if lines[2] != want {
		t.Errorf("the answer:\n got: %s\nwant: %s", lines[2], want)
	}
}

func TestAnswersOfTheWordsThatDeclareOne(t *testing.T) {
	hex64 := strings.Repeat("0a", 32)
	for word, answer := range map[string]string{
		"host_report":              `{"generated_at":"x","os":{"release":"26.04"},"disk":{"avail_bytes":1},"root_ssh":{"keys":[{"fingerprint":"SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg","carry":true,"type":"ssh-ed25519","key":"AAAAC3NzaC1lZDI1NTE5AAAAIAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd","comment":"ops@build.example.org"}]},"data_root_encryption":{"identity":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefgAAA=","holder":"https://203.0.113.9","recipient_fingerprint":"` + hex64 + `","box_fingerprint":"` + hex64 + `","box_sealed":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefgAAA="},"site_security":{"filter":"` + hex64 + `"},"sshd":{"allow_users":"deploy@203.0.113.9","password_authentication":"no"},"site_refresh":{"base_id":"` + hex64 + `","holds":[{"site":"sa","base":"` + hex64 + `"}]}}`,
		"container_inventory":      `{"generated_at":1,"engine":"podman","containers":[{"name":"sa","image":"localhost/joinery@sha256:` + hex64 + `","security":{"filter":"` + hex64 + `"},"mounts":[{"type":"volume","name":"` + hex64 + `"}],"packages":{"openssl":"3.5.3.1.2"},"base_fixes":"php8.5=8.5.4.1.1"}],"truncated":false}`,
		"listening_sockets":        `{"generated_at":"x","sockets":[{"address":"203.0.113.9","port":443}],"truncated":false}`,
		"net_health":               `{"generated_at":"x","counters":{},"conntrack":{},"listen_queues":[{"address":"203.0.113.9","port":443}]}`,
		"never_do_check":           `{"format":1,"findings":[],"inventory":{"ssh_keys":["root SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"],"ports":["tcp 203.0.113.9:443 apache2"]}}`,
		"page_probe":               `{"page":"/","status":200,"structure_hash":"` + hex64 + `"}`,
		"site_census":              `CENSUS={"version":"0.8.1","tables":{"usr_users":3,"prt_password_reset_tokens":5},"secrets":{"canary":"ok","dead":0},"files":{"uploads":{"count":2,"digest":"` + hex64 + `"},".":{"count":1,"digest":"` + hex64 + `"}}}`,
		"site_validations":         `VALIDATIONS={"version":1,"checks":[{"id":"stripe.live.webhook","status":"fail","reason":"missing_events","detail":["charge.dispute.created"]}]}`,
		"request_publish":          `{"ok":true,"version":"0.8.781","published":"requested","deploy":"all"}`,
		"rollout_status":           `{"status":"halted","passed":12,"failed":1,"skipped":2,"left_out":1,"reason":"node_failed"}`,
		"package_signatures":       `SIGNATURES={"version":1,"core":"signed","packages":[{"kind":"plugin","name":"store","verdict":"unknown_key","retired":false}],"more":0,"unnamed":{"theme":{"unsigned":1}}}`,
		"install_security_updates": `{"outcome":"upgraded","upgrade_exit":0,"upgraded":[{"package":"linux-image-generic","from":"6.8.0.45.45","to":"6.8.0.48.48"}]}`,
		"mailbox_status":           `{"mailbox":"active","domain":"example.org","dns":[{"name":"example.org","node":{"answer":["v=spf1 ip4:203.0.113.9 -all"]},"authoritative":[{"nameserver":"198.51.100.7","answer":["v=DMARC1; rua=mailto:postmaster@example.org"]}]}]}`,
		"mail_test_send":           `{"domain":"example.org","sent":true,"token":"0123456789abcdef","from":"probe@example.org","to":"test@dev.example.net","transport":"smtp"}`,
		"managed_domain_prepare":   `{"ok":true,"dkim_ready":true,"records":[{"type":"TXT","name":"example.org","value":"v=spf1 ip4:203.0.113.9 -all"},{"type":"TXT","name":"_dmarc.example.org","value":"v=DMARC1; rua=mailto:postmaster@example.org"}]}`,
		"unban_address":            `{"jail":"sshd","address":"203.0.113.9","fail2ban":"ok","unbanned":true}`,
		"recreate_site":            `{"site":"sa","outcome":"replaced","reason":"","image_id":"` + hex64 + `","base_id":"` + hex64 + `","seconds":40,"down_seconds":9}`,
	} {
		keep := keepOf(t, word)
		if got := maskOutput(answer+"\n", keep, nil); got != answer+"\n" {
			t.Errorf("%s: its answer must leave as printed\n got: %s\nwant: %s", word, got, answer)
		}
		// The same line with more in it: a new field is masked until declared,
		// and so is an old NAME in a new place. A kept place is a path.
		grown := answer[:len(answer)-1] + `,"added_later":"from 203.0.113.200 by jane.doe@example.org",` +
			`"units":[{"comment":"c 203.0.113.201","key":"k 203.0.113.202","filter":"f 203.0.113.203","address":"203.0.113.204",` +
			`"from":"jane.doe@example.org","to":"jane.doe@example.org","answer":"203.0.113.205","image":"203.0.113.206","base":"203.0.113.207","digest":"` + strings.Repeat("0b", 32) + `"}]}`
		got := maskOutput(grown+"\n", keep, nil)
		if strings.Contains(got, "203.0.113.20") || strings.Contains(got, "jane.doe") || strings.Contains(got, "0b0b0b") {
			t.Errorf("%s: a place nobody declared left unmasked: %s", word, got)
		}
		if !strings.Contains(got, `"added_later":"from <ip> by <email>@example.org"`) {
			t.Errorf("%s: the undeclared field is masked in place: %s", word, got)
		}
	}
}

// A later line cannot make itself the answer with one common word, and take
// the real answer's place.
func TestALineWithOneOfTheAnswersKeysIsNotTheAnswer(t *testing.T) {
	for word, lines := range map[string][2]string{
		"managed_domain_prepare": {
			`{"ok":true,"dkim_ready":true,"records":[{"value":"v=spf1 ip4:203.0.113.9 -all"}]}`,
			`{"ok":false,"records":{"member":"jane.doe@example.org 203.0.113.77"}}`,
		},
		"listening_sockets": {
			`{"generated_at":"x","sockets":[{"address":"203.0.113.9"}],"truncated":false}`,
			`{"sockets":[{"address":"203.0.113.77"}]}`,
		},
		"mailbox_status": {
			`{"mailbox":"active","domain":"example.org","dns":[{"node":{"answer":["ip4:203.0.113.9"]}}]}`,
			`{"mailbox":"x","dns":[{"node":{"answer":["jane.doe@example.org 203.0.113.77"]}}]}`,
		},
	} {
		got := maskOutput(lines[0]+"\n"+lines[1]+"\n", keepOf(t, word), nil)
		if !strings.HasPrefix(got, lines[0]+"\n") {
			t.Errorf("%s: the real answer leaves as printed: %s", word, got)
		}
		if strings.Contains(got, "203.0.113.77") || strings.Contains(got, "jane.doe") {
			t.Errorf("%s: a line with part of the answer's keys was taken for the answer: %s", word, got)
		}
	}
}

// mailbox_status answers in two shapes, and each is its answer.
func TestMailboxStatusBothShapesAreItsAnswer(t *testing.T) {
	whole := `{"mailbox":"active","policy":{},"corpus":{"spam":3,"tokens":1200,"newest_token":"2026-12-10T15:58:02Z"},"domains":[]}`
	if got := maskOutput(whole+"\n", keepOf(t, "mailbox_status"), nil); got != whole+"\n" {
		t.Errorf("the time of the newest learned word is a time, not a credential:\n got: %s", got)
	}
}

// A NAME is masked as a value is, and a credential's name masks what is under it.
func TestMaskJSONMasksNamesAndWhatACredentialNames(t *testing.T) {
	in := `{"jane.doe@example.org":3,"203.0.113.9":{"hits":2},"plain_name":1,"db_password":"hunter2","smtp_auth_token":"plainword","client_secret":{"value":"plainword2","n":4},"password_authentication":"no","tokens":7,"pin_token":123456,"has_password":true,"old_secret":null}`
	got := maskOutput(in+"\n", nil, nil)
	for _, leak := range []string{"jane.doe", "203.0.113.9", "hunter2", "plainword", "123456"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q left: %s", leak, got)
		}
	}
	for _, same := range []string{`"<email>@example.org":3`, `"<ip>":{"hits":2}`, `"plain_name":1`, `"db_password":"********"`,
		`"client_secret":{"value":"********","n":"********"}`, `"tokens":"********"`, `"pin_token":"********"`,
		`"has_password":"********"`, `"old_secret":null`} {
		if !strings.Contains(got, same) {
			t.Errorf("expected %s in %s", same, got)
		}
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Errorf("still JSON: %v\n%s", err, got)
	}
	// Under a kept path, a name leaves as printed too.
	kept := `{"generated_at":"x","os":{},"disk":{},"sshd":{"allow_users":"deploy@203.0.113.9","password_authentication":"no"}}`
	if got := maskOutput(kept+"\n", keepOf(t, "host_report"), nil); got != kept+"\n" {
		t.Errorf("a declared place whose name reads like a credential's still leaves: %s", got)
	}
}

// A JSON line is rewritten value by value, so a rule that cuts to the end of
// a line cannot cut the JSON; and a credential's value is masked by its name.
func TestMaskJSONKeepsItJSON(t *testing.T) {
	in := `APPLY_RESULT: {"outcome":"failed","n":12345678901234567890,"f":1.50,"schema_changes":["STATEMENT:  INSERT INTO usr_users VALUES ('Jane Q. Doe') \"quoted\"","ok"],"stop":{"reason":"Key (usr_email)=(jane.doe@example.org) already exists."},"api_key":"plainword","nested":{"token":["a","b"]},"empty":"","t":true,"z":null}`
	got := maskOutput(in+"\n", nil, nil)
	if !strings.HasPrefix(got, "APPLY_RESULT: {") {
		t.Fatalf("the marker stays: %s", got)
	}
	var parsed map[string]interface{}
	dec := json.NewDecoder(strings.NewReader(strings.TrimPrefix(got, "APPLY_RESULT: ")))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("still JSON: %v\n%s", err, got)
	}
	for _, leak := range []string{"Jane Q. Doe", "jane.doe", "plainword"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q left: %s", leak, got)
		}
	}
	for _, same := range []string{`"n":12345678901234567890`, `"f":1.50`, `"t":true`, `"z":null`, `"empty":""`, `"ok"`, `"api_key":"********"`, `"token":["********","********"]`, `"outcome":"failed"`} {
		if !strings.Contains(got, same) {
			t.Errorf("expected %s in %s", same, got)
		}
	}
}

// The redactor's key and value rules reach across a line break, so a run of
// text is masked as one text, not line by line.
func TestRunsAreMaskedAsOneText(t *testing.T) {
	in := "array (\n  'password' =>\n  'hunter2',\n)\nSITE_AGENT_KEY=0123456789abcdef\n'api_key' =>\n'plainword'\n"
	got := maskOutput(in, keepOf(t, "site_create"), nil)
	if strings.Contains(got, "hunter2") || strings.Contains(got, "plainword") {
		t.Errorf("a value on the line after its key left unmasked: %q", got)
	}
	if !strings.Contains(got, "\nSITE_AGENT_KEY=0123456789abcdef\n") {
		t.Errorf("the kept line between the runs is as printed: %q", got)
	}
}

// The cut is where the cap made it, not where the notice's words are: a log
// can quote an earlier job's capped output.
func TestTheCutIsFoundByTheCapNotByItsWords(t *testing.T) {
	var b strings.Builder
	b.WriteString("a good line from 203.0.113.9\n\n\n[... 5 bytes dropped by the agent's output cap ...]\n\nquoted from an earlier job\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&b, "line %04d written for jane.doe%04d@example.org\n", i, i)
	}
	text, cut := capOutputAt([]byte(b.String()), 4096)
	if cut == nil {
		t.Fatal("the fixture should exceed the cap")
	}
	got := maskOutput(text, nil, cut)
	if !strings.Contains(got, "a good line from <ip>\n") || !strings.Contains(got, "quoted from an earlier job\n") {
		t.Errorf("a whole line beside a quoted notice was dropped: %q", got[:200])
	}
	if strings.Contains(got, "jane.doe") {
		t.Errorf("half an address survived the real cut: %q", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "line ") && !strings.HasSuffix(line, "<email>@example.org") {
			t.Errorf("a half line was left beside the real cut: %q", line)
		}
		if line != "" && !strings.HasPrefix(line, "line ") && !strings.HasPrefix(line, "[... ") &&
			line != "a good line from <ip>" && line != "quoted from an earlier job" {
			t.Errorf("a half line was left beside the real cut: %q", line)
		}
	}
}

// When the cap cut the output, the half line on each side of the cut goes: a
// shape the cut split would otherwise match no rule.
func TestTheCapsCutLinesAreDropped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&b, "line %04d written for jane.doe%04d@example.org from 203.0.113.9\n", i, i)
	}
	text, cut := capOutputAt([]byte(b.String()), 4096)
	if cut == nil {
		t.Fatal("the fixture should exceed the cap")
	}
	got := maskOutput(text, nil, cut)
	if strings.Contains(got, "jane.doe") || strings.Contains(got, "203.0.") || strings.Contains(got, "example.org from") && !strings.Contains(got, "<email>@example.org from <ip>") {
		t.Errorf("something of an address survived the cut: %q", got[:300])
	}
	for _, line := range strings.Split(got, "\n") {
		if line == "" || strings.HasPrefix(line, "[... ") {
			continue
		}
		if !strings.HasPrefix(line, "line ") || !strings.HasSuffix(line, "from <ip>") {
			t.Errorf("a half line was left beside the cut: %q", line)
		}
	}
	if !strings.Contains(got, "bytes dropped by the agent's output cap") {
		t.Error("the notice stays, so the reader knows the middle is gone")
	}
}
