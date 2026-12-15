package primitives

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"
)

// log_table_tail: the closed table list, the compiled columns, the caps, the
// switch. The load-bearing test is the one that proves an excluded column can
// never appear in any query this word builds.

func TestLogTableTailTakesOnlyTheClosedList(t *testing.T) {
	p, ok := Lookup("log_table_tail")
	if !ok {
		t.Fatal("log_table_tail should be registered")
	}
	if p.Class != ClassObserve {
		t.Fatalf("log_table_tail is %s; it reads and must be observe", p.Class)
	}
	for _, bad := range []interface{}{"users", "stg_settings", "log_logins", "logins; DROP TABLE x", ""} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": bad}); err == nil {
			t.Errorf("table=%v must be refused by the enum", bad)
		}
	}
	for _, key := range []string{"columns", "where", "order", "sql", "since"} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": "logins", key: "x"}); err == nil {
			t.Errorf("a job carrying %q must be refused; there is no pass-through", key)
		}
	}
	if _, err := Validate(p.Params, map[string]interface{}{"table": "logins", "rows": 1001}); err == nil {
		t.Error("rows above the cap must be refused")
	}
	// 201 to 1000 pass validation and are refused at run time without an
	// event (TestLogTableTailEventRead).
	if _, err := Validate(p.Params, nil); err == nil {
		t.Error("table is required")
	}
}

func TestLogTableQueriesAreCompiledAndExcludeWhatTheSpecLeavesOut(t *testing.T) {
	if len(logTableNames) != len(logTables) {
		t.Fatalf("enum has %d words, table map has %d", len(logTableNames), len(logTables))
	}
	want := map[string][]string{
		"logins":           {"log_login_id", "log_usr_user_id", "log_login_time", "log_login_type"},
		"requests":         {"rql_request_log_id", "rql_feature", "rql_action", "rql_usr_user_id", "rql_was_success", "rql_status_code", "rql_error_type", "rql_note", "rql_api_key_type", "rql_response_ms", "rql_create_time"},
		"events":           {"evl_event_log_id", "evl_event", "evl_usr_user_id", "evl_create_time", "evl_was_success", "evl_note"},
		"form_errors":      {"lfe_log_form_error_id", "lfe_error", "lfe_usr_user_id", "lfe_log_time", "lfe_page", "lfe_url", "lfe_context"},
		"webhooks":         {"wbh_webhook_log_id", "wbh_provider", "wbh_event_type", "wbh_event_id", "wbh_processed", "wbh_error_message", "wbh_create_time"},
		"errors":           {"err_general_error_id", "err_create_time", "err_level", "err_code", "err_message", "err_file", "err_line", "err_path", "err_usr_user_id"},
		"outbox":           {"equ_queued_email_id", "equ_timestamp", "equ_sent_time", "equ_given_up_time", "equ_status", "equ_retry_count", "equ_service", "equ_template", "equ_entity_type", "equ_error", "to_domain", "from_domain"},
		"mailbox_outcomes": {"hour", "to_domain", "iel_status", "messages"},
		"mailbox_reports":  {"iel_inbound_email_log_id", "iel_create_time", "reporter_domain", "to_domain", "iel_destinations"},
		"installs":         {"rin_release_install_id", "rin_create_time", "rin_from_version", "rin_to_version", "rin_outcome", "rin_detail"},
	}
	for _, word := range logTableNames {
		query, spec, ok := logTableQuery(word)
		if !ok {
			t.Fatalf("no query for %s", word)
		}
		if strings.Join(spec.columns, ",") != strings.Join(want[word], ",") {
			t.Errorf("%s columns %v, want %v", word, spec.columns, want[word])
		}
		if strings.Contains(query, "*") {
			t.Errorf("%s selects *: %s", word, query)
		}
		if strings.Count(query, "$") != 1 || !strings.HasSuffix(query, "LIMIT $1") {
			t.Errorf("%s must carry exactly one placeholder, the limit: %s", word, query)
		}
		if spec.groupBy == "" && !strings.Contains(query, "ORDER BY "+spec.timeColumn+" DESC") {
			t.Errorf("%s must order by its time column: %s", word, query)
		}
		if spec.groupBy != "" && !strings.Contains(query, "ORDER BY 1 DESC") {
			t.Errorf("%s, a count, must order by its hour, newest first: %s", word, query)
		}
		for _, excluded := range logTableExcludedColumns {
			if strings.Contains(query, excluded) {
				t.Errorf("%s query names excluded column %s: %s", word, excluded, query)
			}
		}
	}
}

func logTableEnv(t *testing.T, setting string, answers map[string]fakeRows) *ExecEnv {
	t.Helper()
	t.Setenv("AGENT_STATE_DIR", t.TempDir())
	all := settingAnswer(setting)
	for k, v := range answers {
		all[k] = v
	}
	return &ExecEnv{SiteRoot: t.TempDir(), DB: fakeDB(all, nil)}
}

func TestLogTableTailRefusesWhenTheOwnerSaysNo(t *testing.T) {
	env := logTableEnv(t, "", nil)
	// Through Execute: the switch is the dispatcher's check
	// (Primitive.RequiresLogAccess), not this word's first line.
	_, err := Execute(context.Background(), env, ShippedPolicy(),
		Request{Primitive: "log_table_tail", Params: map[string]interface{}{"table": "logins"}})
	if err == nil || !Refused(err) || err.Error() != LogAccessRefusal {
		t.Fatalf("expected the owner's refusal, got %v", err)
	}
	// A marker saying on does not help this word: it needs the database, and
	// the database said off.
	if err := ProjectLogAccess(true); err != nil {
		t.Fatal(err)
	}
	_, err = Execute(context.Background(), env, ShippedPolicy(),
		Request{Primitive: "log_table_tail", Params: map[string]interface{}{"table": "logins"}})
	if err == nil || !Refused(err) {
		t.Fatalf("setting off must win over a marker, got %v", err)
	}
}

func TestLogTableTailShapesRedactsAndCaps(t *testing.T) {
	when := time.Date(2026, 9, 17, 23, 10, 0, 0, time.UTC)
	rows := make([][]driver.Value, 0, 120)
	for i := 0; i < 120; i++ {
		rows = append(rows, []driver.Value{int64(1000 - i), "mail", "send", int64(7), true, int64(200),
			nil, []byte("sent to jane@example.com from 203.0.113.9"), "browser", int64(12), when})
	}
	env := logTableEnv(t, "1", map[string]fakeRows{
		"FROM rql_request_logs": {columns: logTables["requests"].columns, rows: rows},
	})

	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "requests"}))
	if err != nil {
		t.Fatal(err)
	}
	if res["rows_returned"] != logTableDefaultRows {
		t.Fatalf("absent rows must mean %d, got %v", logTableDefaultRows, res["rows_returned"])
	}
	if res["table"] != "requests" || res["truncated"] != false {
		t.Errorf("envelope: %v", res)
	}
	cols := res["columns"].([]interface{})
	if len(cols) != 11 || cols[0] != "rql_request_log_id" {
		t.Errorf("columns: %v", cols)
	}
	first := res["rows"].([]interface{})[0].(map[string]interface{})
	if first["rql_create_time"] != "2026-09-17T23:10:00Z" {
		t.Errorf("timestamps must be RFC3339 strings, got %v", first["rql_create_time"])
	}
	if first["rql_note"] != "sent to <email>@example.com from <ip>" {
		t.Errorf("text must be redacted, got %v", first["rql_note"])
	}
	if first["rql_error_type"] != nil || first["rql_was_success"] != true || first["rql_request_log_id"] != int64(1000) {
		t.Errorf("typed values: %v", first)
	}
	for _, excluded := range logTableExcludedColumns {
		if _, present := first[excluded]; present {
			t.Errorf("excluded column %s in the result", excluded)
		}
	}

	res, _ = runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "requests", "rows": 3}))
	if res["rows_returned"] != 3 {
		t.Fatalf("rows=3 returned %v", res["rows_returned"])
	}
}

func TestLogTableTailByteCap(t *testing.T) {
	big := strings.Repeat("z", 1000)
	rows := make([][]driver.Value, 0, 200)
	for i := 0; i < 200; i++ {
		rows = append(rows, []driver.Value{int64(i), big, int64(1), time.Now(), true, big})
	}
	env := logTableEnv(t, "1", map[string]fakeRows{
		"FROM evl_event_logs": {columns: logTables["events"].columns, rows: rows},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "events", "rows": 200}))
	if err != nil {
		t.Fatal(err)
	}
	n := res["rows_returned"].(int)
	if n >= 200 || n < 20 {
		t.Fatalf("2 KiB rows under a 48 KiB cap should stop near 23, got %d", n)
	}
	if res["truncated"] != true {
		t.Error("a byte-capped read must say truncated")
	}
}

func TestLogTableTailNeedsTheDatabase(t *testing.T) {
	t.Setenv("AGENT_STATE_DIR", t.TempDir())
	if err := ProjectLogAccess(true); err != nil {
		t.Fatal(err)
	}
	env := &ExecEnv{SiteRoot: t.TempDir(), DB: fakeDB(nil, errDown)}
	_, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "logins"}))
	if err == nil {
		t.Fatal("a down database is a legible failure, not an empty answer")
	}
	if Refused(err) {
		// The switch rule falls back to the marker, which says on; the failure
		// is then the database itself, and it must read as that.
		t.Fatalf("a down database is a failure, not a refusal: %v", err)
	}
}

// event and hours (specs/agent_event_log_filter.md).

func TestLogTableTailEventAndHoursAreClosed(t *testing.T) {
	p, _ := Lookup("log_table_tail")
	for _, bad := range []interface{}{"login", "vault_window", "vault_windows'; --", ""} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": "events", "event": bad}); err == nil {
			t.Errorf("event=%v must be refused by the enum", bad)
		}
	}
	for _, bad := range []interface{}{0, 169, -1} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": "events", "hours": bad}); err == nil {
			t.Errorf("hours=%v must be refused", bad)
		}
	}
	if _, err := Validate(p.Params, map[string]interface{}{"table": "events", "event": "vault_windows", "rows": 1001}); err == nil {
		t.Error("rows above the event ceiling must be refused")
	}
	if len(logEventNames) != len(logEvents) {
		t.Fatalf("event enum has %d words, map has %d", len(logEventNames), len(logEvents))
	}
}

func TestLogTableTailEventQueries(t *testing.T) {
	for _, event := range logEventNames {
		for _, hours := range []bool{false, true} {
			query, _, ok := logTableQueryFor("events", event, hours)
			if !ok {
				t.Fatalf("no query for event %s", event)
			}
			for _, name := range logEvents[event] {
				if !strings.Contains(query, "'"+name+"'") {
					t.Errorf("%s query does not select %s: %s", event, name, query)
				}
			}
			want := 1
			if hours {
				want = 2
				if !strings.Contains(query, "evl_create_time >= now() - make_interval(hours => $2::int)") {
					t.Errorf("hours must bound the time column with $2: %s", query)
				}
			}
			if strings.Count(query, "$") != want || !strings.HasSuffix(query, "LIMIT $1") {
				t.Errorf("%s (hours %v) must carry %d placeholders, the limit last: %s", event, hours, want, query)
			}
			for _, excluded := range logTableExcludedColumns {
				if strings.Contains(query, excluded) {
					t.Errorf("%s query names excluded column %s", event, excluded)
				}
			}
		}
	}
	if _, _, ok := logTableQueryFor("logins", "vault_windows", false); ok {
		t.Error("an event narrows table=events only")
	}
	if q, _, ok := logTableQueryFor("logins", "", true); !ok || !strings.Contains(q, "log_login_time >= now()") {
		t.Errorf("hours bounds any table by its own time column: %s", q)
	}
}

func TestLogTableTailEventRead(t *testing.T) {
	when := time.Date(2026, 11, 6, 9, 14, 0, 0, time.UTC)
	rows := make([][]driver.Value, 0, 600)
	for i := 0; i < 600; i++ {
		rows = append(rows, []driver.Value{int64(5000 - i), "vault_window_closed", int64(7), when, true,
			"scope=user reason=explicit_lock session=3f9a1c0b7d2e open_seconds=120 unwraps=14"})
	}
	env := logTableEnv(t, "1", map[string]fakeRows{
		"evl_event IN ('vault_window_opened', 'vault_window_closed')": {columns: logTables["events"].columns, rows: rows},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "events", "event": "vault_windows", "hours": 24, "rows": 600}))
	if err != nil {
		t.Fatal(err)
	}
	if res["rows_returned"] != 600 || res["truncated"] != false {
		t.Fatalf("600 vault rows fit an event read: %v rows, truncated %v", res["rows_returned"], res["truncated"])
	}
	if res["event"] != "vault_windows" || res["hours"] != int64(24) {
		t.Errorf("event and hours are echoed: %v %v", res["event"], res["hours"])
	}
	first := res["rows"].([]interface{})[0].(map[string]interface{})
	if !strings.Contains(first["evl_note"].(string), "session=3f9a1c0b7d2e") {
		t.Errorf("the session handle must survive redaction, for pairing: %v", first["evl_note"])
	}

	// Without an event, the ceiling stays 200; an event off table=events is refused.
	if _, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "events", "rows": 201})); err == nil || !Refused(err) {
		t.Errorf("rows above 200 without an event must be refused, got %v", err)
	}
	if _, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "logins", "event": "vault_windows"})); err == nil || !Refused(err) {
		t.Errorf("an event on another table must be refused, got %v", err)
	}
}

// table=errors and kind (specs/agent_recipes_and_vocabulary.md, 2026-11-21).

func TestLogTableTailErrorKindsAreClosed(t *testing.T) {
	p, _ := Lookup("log_table_tail")
	for _, bad := range []interface{}{"csp", "Exception", "script_policy' OR 1=1 --", ""} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": "errors", "kind": bad}); err == nil {
			t.Errorf("kind=%v must be refused by the enum", bad)
		}
	}
	if len(logKindNames) != len(logKinds) {
		t.Fatalf("kind enum has %d words, map has %d", len(logKindNames), len(logKinds))
	}
	for _, kind := range logKindNames {
		for _, hours := range []bool{false, true} {
			query, _, ok := logTableQueryNarrowed("errors", "", kind, hours)
			if !ok {
				t.Fatalf("no query for kind %s", kind)
			}
			if !strings.Contains(query, " WHERE "+logKinds[kind]) {
				t.Errorf("%s query does not carry its condition: %s", kind, query)
			}
			want := 1
			if hours {
				want = 2
			}
			if strings.Count(query, "$") != want || !strings.HasSuffix(query, "LIMIT $1") {
				t.Errorf("%s (hours %v) must carry %d placeholders, the limit last: %s", kind, hours, want, query)
			}
			if !strings.Contains(query, "left(err_message, 500) AS err_message") {
				t.Errorf("the message must be cut on the node: %s", query)
			}
			for _, excluded := range logTableExcludedColumns {
				if strings.Contains(query, excluded) {
					t.Errorf("%s query names excluded column %s", kind, excluded)
				}
			}
		}
	}
	if _, _, ok := logTableQueryNarrowed("logins", "", "script_policy", false); ok {
		t.Error("a kind narrows table=errors only")
	}
	if _, _, ok := logTableQueryNarrowed("errors", "vault_windows", "", false); ok {
		t.Error("an event does not narrow table=errors")
	}
}

func TestLogTableTailErrorRead(t *testing.T) {
	when := time.Date(2026, 11, 18, 1, 1, 0, 0, time.UTC)
	env := logTableEnv(t, "1", map[string]fakeRows{
		"err_file LIKE 'csp:%'": {columns: logTables["errors"].columns, rows: [][]driver.Value{
			{int64(91), when, "Warning", "0", "Strict script policy would refuse an inline script on /page/install: (()=>{var e={}",
				"csp:/page/install script-src-elem", "1", nil, nil},
		}},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "errors", "kind": "script_policy", "hours": 168}))
	if err != nil {
		t.Fatal(err)
	}
	if res["rows_returned"] != 1 || res["kind"] != "script_policy" || res["hours"] != int64(168) {
		t.Fatalf("one refusal, kind and hours echoed: %v", res)
	}
	row := res["rows"].([]interface{})[0].(map[string]interface{})
	if !strings.HasPrefix(row["err_message"].(string), "Strict script policy would refuse") || row["err_file"] != "csp:/page/install script-src-elem" {
		t.Errorf("the refusal must read as recorded: %v", row)
	}
	if _, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "events", "kind": "script_policy"})); err == nil || !Refused(err) {
		t.Errorf("a kind on another table must be refused, got %v", err)
	}
	// The owner's switch covers the error table like every other.
	off := logTableEnv(t, "", nil)
	_, err = Execute(context.Background(), off, ShippedPolicy(),
		Request{Primitive: "log_table_tail", Params: map[string]interface{}{"table": "errors"}})
	if err == nil || !Refused(err) {
		t.Errorf("errors must be refused while log access is off, got %v", err)
	}
}

// older_than_hours (specs/agent_words_outbox_email_window.md, WP1).

func TestLogTableTailOlderThanHoursIsBounded(t *testing.T) {
	p, _ := Lookup("log_table_tail")
	for _, bad := range []interface{}{0, 168, -1, "24"} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": "requests", "older_than_hours": bad}); err == nil {
			t.Errorf("older_than_hours=%v must be refused", bad)
		}
	}
	for _, good := range []interface{}{1, 167} {
		if _, err := Validate(p.Params, map[string]interface{}{"table": "requests", "older_than_hours": good}); err != nil {
			t.Errorf("older_than_hours=%v must pass: %v", good, err)
		}
	}
}

func TestLogTableTailWindowQuery(t *testing.T) {
	for _, word := range logTableNames {
		for _, hours := range []bool{false, true} {
			query, spec, ok := logTableQueryWindow(word, "", "", hours, true)
			if !ok {
				t.Fatalf("no window query for %s", word)
			}
			floor := spec.timeColumn + " >= now() - make_interval(hours => $2::int)"
			ceiling := spec.timeColumn + " < now() - make_interval(hours => $3::int)"
			if !strings.Contains(query, floor) || !strings.Contains(query, ceiling) {
				t.Errorf("%s (hours %v): a window has both a floor and an upper bound: %s", word, hours, query)
			}
			if strings.Count(query, "$") != 3 || !strings.HasSuffix(query, "LIMIT $1") {
				t.Errorf("%s: three bound ints, the limit last: %s", word, query)
			}
		}
	}
	// Without older_than_hours, nothing changes.
	q, _, _ := logTableQueryWindow("requests", "", "", true, false)
	if strings.Contains(q, "$3") {
		t.Errorf("no upper bound unless asked: %s", q)
	}
}

func windowRows(n int) [][]driver.Value {
	when := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	rows := make([][]driver.Value, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, []driver.Value{int64(i), "mail", "send", int64(7), true, int64(200), nil, nil, "browser", int64(12), when})
	}
	return rows
}

func TestLogTableTailWindowRead(t *testing.T) {
	env := logTableEnv(t, "1", map[string]fakeRows{
		"rql_create_time < now() - make_interval(hours => $3::int)": {columns: logTables["requests"].columns, rows: windowRows(4)},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "requests", "hours": 48, "older_than_hours": 24}))
	if err != nil {
		t.Fatal(err)
	}
	if res["rows_returned"] != 4 || res["hours"] != int64(48) || res["older_than_hours"] != int64(24) {
		t.Fatalf("window read and echo: %v", res)
	}
	// Without hours the floor is the week (168, bound as $2), so 167 is a
	// window and passes the hours > older_than_hours rule.
	res, err = runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "requests", "older_than_hours": 167}))
	if err != nil {
		t.Fatal(err)
	}
	if res["older_than_hours"] != int64(167) {
		t.Errorf("older_than_hours is echoed: %v", res)
	}
	if _, present := res["hours"]; present {
		t.Errorf("hours is echoed only when the job gave it: %v", res)
	}
	// The window must run somewhere.
	for _, bad := range []map[string]interface{}{
		{"table": "requests", "hours": 24, "older_than_hours": 24},
		{"table": "requests", "hours": 10, "older_than_hours": 24},
	} {
		if _, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", bad)); err == nil || !Refused(err) {
			t.Errorf("hours <= older_than_hours must be refused: %v, got %v", bad, err)
		}
	}
}

// table=outbox (the same spec, WP2).

func TestLogTableTailOutboxSelectsOnlyTheCompiledList(t *testing.T) {
	query, spec, ok := logTableQuery("outbox")
	if !ok {
		t.Fatal("outbox must have a query")
	}
	want := "SELECT equ_queued_email_id, equ_timestamp, equ_sent_time, equ_given_up_time, equ_status, equ_retry_count, " +
		"equ_service, equ_template, equ_entity_type, equ_error, " +
		`lower(substring(equ_to from '@([A-Za-z0-9.-]+)\Z')) AS to_domain, ` +
		`lower(substring(equ_from from '@([A-Za-z0-9.-]+)\Z')) AS from_domain` +
		" FROM equ_queued_emails WHERE "
	if !strings.HasPrefix(query, want) {
		t.Fatalf("outbox select list:\n got %s\nwant %s...", query, want)
	}
	if spec.timeColumn != "equ_timestamp" || !strings.HasSuffix(query, "ORDER BY equ_timestamp DESC LIMIT $1") {
		t.Errorf("outbox orders by when the mail was queued: %s", query)
	}
	if !strings.Contains(query, "equ_is_member_mail IS NOT TRUE AND NOT (equ_is_member_mail IS NULL AND equ_template IS NULL AND equ_entity_type IS NULL)") {
		t.Errorf("members' own mail, and unmarked rows with no template and no entity, must be left out: %s", query)
	}
	// equ_to and equ_from appear only inside the two domain expressions,
	// in every variant of the query.
	for _, hours := range []bool{false, true} {
		for _, older := range []bool{false, true} {
			q, _, _ := logTableQueryWindow("outbox", "", "", hours, older)
			rest := strings.Replace(strings.Replace(q, outboxToDomain, "", 1), outboxFromDomain, "", 1)
			for _, name := range []string{"equ_to", "equ_from"} {
				if strings.Contains(rest, name) {
					t.Errorf("%s named outside its domain expression: %s", name, q)
				}
			}
			for _, excluded := range logTableExcludedColumns {
				if strings.Contains(q, excluded) {
					t.Errorf("outbox query names excluded column %s", excluded)
				}
			}
		}
	}
	if _, _, ok := logTableQueryNarrowed("outbox", "vault_windows", "", false); ok {
		t.Error("an event does not narrow the outbox")
	}
	if _, _, ok := logTableQueryNarrowed("outbox", "", "database", false); ok {
		t.Error("a kind does not narrow the outbox")
	}
}

// outboxDomain is what the compiled expression gives, in Go: the run of
// hostname characters ending the string right after its last @, lowercased.
// The fixture rows are built with it, so the shapes the spec names are pinned
// to the pattern the query carries.
func outboxDomain(addr string) interface{} {
	i := strings.LastIndex(addr, "@")
	if i < 0 {
		return nil
	}
	host := addr[i+1:]
	if host == "" {
		return nil
	}
	for _, r := range host {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-') {
			return nil
		}
	}
	return strings.ToLower(host)
}

func TestLogTableTailOutboxDomainShapes(t *testing.T) {
	for addr, want := range map[string]interface{}{
		`"a@b"@c.com`:         "c.com",
		"x@y.com, jane@z.org": "z.org",
		"no-at-sign.example":  nil,
		"Jane <jane@Ex.org>":  nil,
		"jane@ex.org; drop":   nil,
		"site@GetJoinery.com": "getjoinery.com",
	} {
		if got := outboxDomain(addr); got != want {
			t.Errorf("%q gives %v, want %v", addr, got, want)
		}
	}
	if !strings.Contains(outboxToDomain, `'@([A-Za-z0-9.-]+)\Z'`) || !strings.HasPrefix(outboxToDomain, "lower(substring(equ_to from ") {
		t.Errorf("the To expression is the compiled one: %s", outboxToDomain)
	}
}

func TestLogTableTailOutboxShapesRows(t *testing.T) {
	queued := time.Date(2026, 11, 28, 0, 32, 0, 0, time.UTC)
	row := func(id int64, service, template, entity, errText string) []driver.Value {
		var e driver.Value
		if errText != "" {
			e = errText
		}
		var tpl, ent driver.Value
		if template != "" {
			tpl = template
		}
		if entity != "" {
			ent = entity
		}
		return []driver.Value{id, queued, nil, nil, "failed", int64(2), service, tpl, ent, e, nil, nil}
	}
	r1 := row(1, "smtp", "password_reset", "user", "Invalid address: (to): jane.doe@gmail")
	r1[10] = outboxDomain(`"a@b"@c.com`)
	r1[11] = outboxDomain("site@getjoinery.com")
	r2 := row(2, "mail<gun>", "<script>alert(1)</script>", "sub scription", "550 rejected <a@b>, x@y.com rcpt; 'to' is not valid: Jane Doe <...>")
	r2[10] = outboxDomain("x@y.com, jane@z.org")
	r3 := row(3, "mailgun", "welcome", "", "")
	r3[10] = outboxDomain("no-at-sign")
	env := logTableEnv(t, "1", map[string]fakeRows{
		// The fake answers by query text, so the member-mail row is the
		// query's to leave out; the condition is pinned in the select-list
		// test, and the rows here are the ones it lets through.
		"FROM equ_queued_emails WHERE equ_is_member_mail IS NOT TRUE": {columns: logTables["outbox"].columns,
			rows: [][]driver.Value{r1, r2, r3}},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail",
		map[string]interface{}{"table": "outbox", "rows": 10}))
	if err != nil {
		t.Fatal(err)
	}
	if res["table"] != "outbox" || res["rows_returned"] != 3 {
		t.Fatalf("envelope: %v", res)
	}
	got := res["rows"].([]interface{})
	first := got[0].(map[string]interface{})
	if first["equ_error"] != "Invalid address: (to): <address>" {
		t.Errorf("a malformed address is masked: %v", first["equ_error"])
	}
	if first["to_domain"] != "c.com" || first["from_domain"] != "getjoinery.com" || first["equ_template"] != "password_reset" {
		t.Errorf("domains and template: %v", first)
	}
	second := got[1].(map[string]interface{})
	if second["equ_service"] != "mailgun" || second["equ_template"] != "scriptalert1script" || second["equ_entity_type"] != "subscription" {
		t.Errorf("the word columns are reduced to words: %v", second)
	}
	if second["equ_error"] != "550 rejected <address> <address> rcpt; 'to' is not valid: Jane Doe <...>" {
		t.Errorf("every whitespace-free run with an @ is masked, a display name passes: %v", second["equ_error"])
	}
	if second["to_domain"] != "z.org" {
		t.Errorf("the last @ of a list: %v", second["to_domain"])
	}
	third := got[2].(map[string]interface{})
	if third["to_domain"] != nil || third["equ_error"] != nil || third["equ_entity_type"] != nil {
		t.Errorf("no @ means no domain; NULLs stay NULL: %v", third)
	}
	for _, r := range got {
		m := r.(map[string]interface{})
		for _, excluded := range append([]string{"equ_to", "equ_from"}, logTableExcludedColumns...) {
			if _, present := m[excluded]; present {
				t.Errorf("column %s in the result", excluded)
			}
		}
	}
}

func TestLogTableTailOutboxLeavesOutMemberMail(t *testing.T) {
	// Against a fake that ignores WHERE, the proof is the condition itself:
	// each fixture row's fate under it, evaluated here as Postgres would.
	type fixture struct {
		member           *bool
		template, entity bool
		kept             bool
	}
	yes, no := true, false
	for name, f := range map[string]fixture{
		"member mail":              {member: &yes, template: true, entity: true, kept: false},
		"system mail":              {member: &no, kept: true},
		"unmarked with a template": {member: nil, template: true, kept: true},
		"unmarked with an entity":  {member: nil, entity: true, kept: true},
		"unmarked with neither":    {member: nil, kept: false},
	} {
		notTrue := f.member == nil || !*f.member
		unmarkedBare := f.member == nil && !f.template && !f.entity
		if kept := notTrue && !unmarkedBare; kept != f.kept {
			t.Errorf("%s: kept %v, want %v", name, kept, f.kept)
		}
	}
	if logTables["outbox"].where != "equ_is_member_mail IS NOT TRUE AND NOT (equ_is_member_mail IS NULL AND equ_template IS NULL AND equ_entity_type IS NULL)" {
		t.Errorf("the condition evaluated above is the one compiled: %s", logTables["outbox"].where)
	}
}

// table=mailbox_outcomes and table=mailbox_reports (agent 1.141.0): members'
// own mail never leaves as a line, only as counts; a filed report is a line.
func TestLogTableTailMailboxReadsSelectOnlyWhatTheyMay(t *testing.T) {
	for _, hours := range []bool{false, true} {
		for _, older := range []bool{false, true} {
			q, _, ok := logTableQueryWindow("mailbox_outcomes", "", "", hours, older)
			if !ok {
				t.Fatal("mailbox_outcomes must have a query")
			}
			for _, never := range []string{"iel_from_address", "iel_subject", "iel_destinations", "iel_error_message", "iel_iea_", "iel_iem_"} {
				if strings.Contains(q, never) {
					t.Errorf("the counts name %s: %s", never, q)
				}
			}
			if strings.Count(q, "iel_to_address") != 1 || !strings.Contains(q, mailboxToDomain) {
				t.Errorf("the receiving address appears only inside its domain expression: %s", q)
			}
			if !strings.Contains(q, "count(iel_inbound_email_log_id) AS messages") || !strings.Contains(q, "GROUP BY 1, 2, 3") {
				t.Errorf("the outcomes read is a count by hour, domain and outcome: %s", q)
			}
			r, _, _ := logTableQueryWindow("mailbox_reports", "", "", hours, older)
			if !strings.Contains(r, "WHERE iel_status = 'report_filed'") {
				t.Errorf("the reports read is filed reports only: %s", r)
			}
			rest := strings.Replace(strings.Replace(r, mailboxToDomain, "", 1), mailboxReporterDomain, "", 1)
			if strings.Contains(rest, "iel_to_address") || strings.Contains(rest, "iel_from_address") || strings.Contains(rest, "iel_subject") {
				t.Errorf("no address or subject outside the two domain expressions: %s", r)
			}
		}
	}
	for _, narrowing := range [][2]string{{"vault_windows", ""}, {"", "database"}} {
		for _, word := range []string{"mailbox_outcomes", "mailbox_reports"} {
			if _, _, ok := logTableQueryNarrowed(word, narrowing[0], narrowing[1], false); ok {
				t.Errorf("an event or kind does not narrow %s", word)
			}
		}
	}
}

func TestLogTableTailMailboxReads(t *testing.T) {
	hour := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	env := logTableEnv(t, "1", map[string]fakeRows{
		"to_regclass": {columns: []string{"to_regclass"}, rows: [][]driver.Value{{"iel_inbound_email_logs"}}},
		"GROUP BY 1, 2, 3": {columns: logTables["mailbox_outcomes"].columns, rows: [][]driver.Value{
			{hour, "home.example.org", "report_filed", int64(1)},
			{hour, "home.example.org", "stored", int64(4)},
		}},
		"WHERE iel_status = 'report_filed'": {columns: logTables["mailbox_reports"].columns, rows: [][]driver.Value{
			{int64(7), hour, "google.com", "home.example.org", "dmarc_aggregate from google.com (failed) postmaster@home.example.org"},
		}},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "mailbox_outcomes"}))
	if err != nil {
		t.Fatal(err)
	}
	counts := res["rows"].([]interface{})
	if len(counts) != 2 || counts[1].(map[string]interface{})["messages"] != int64(4) {
		t.Fatalf("the counts come back as counted: %v", counts)
	}
	res, err = runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "mailbox_reports"}))
	if err != nil {
		t.Fatal(err)
	}
	line := res["rows"].([]interface{})[0].(map[string]interface{})
	if line["reporter_domain"] != "google.com" || line["iel_destinations"] != "dmarc_aggregate from google.com (failed) <address>" {
		t.Errorf("a report line carries its reporter's domain and its note with addresses masked: %v", line)
	}

	absent := logTableEnv(t, "1", map[string]fakeRows{
		"to_regclass": {columns: []string{"to_regclass"}, rows: [][]driver.Value{{nil}}},
	})
	_, err = runLogTableTail(context.Background(), absent, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "mailbox_reports"}))
	if err == nil || !strings.Contains(err.Error(), "no mailbox_reports") {
		t.Errorf("a site without the mailbox log is refused in words: %v", err)
	}

	off := logTableEnv(t, "0", nil)
	if _, err := runLogTableTail(context.Background(), off, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "mailbox_outcomes"})); err == nil {
		t.Error("the owner's switch refuses the mailbox reads too")
	}
}

// table=installs (agent 1.149.4): the site's own install history, its detail
// cut in the query and redacted as every row is; no commit or log column.
func TestLogTableTailInstallHistory(t *testing.T) {
	query, spec, ok := logTableQuery("installs")
	if !ok || !strings.Contains(query, "left(rin_detail, 500) AS rin_detail") || !strings.Contains(query, "FROM rin_release_installs") {
		t.Fatalf("the install history is read with its detail cut in the query: %s", query)
	}
	for _, column := range []string{"rin_core_commit", "rin_agent_commit", "rin_log_origin", "rin_log_index"} {
		if strings.Contains(query, column) {
			t.Errorf("%s is not selected: the plane has it from the release", column)
		}
	}
	when := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	env := logTableEnv(t, "1", map[string]fakeRows{
		"to_regclass": {columns: []string{"to_regclass"}, rows: [][]driver.Value{{"rin_release_installs"}}},
		"FROM rin_release_installs": {columns: spec.columns, rows: [][]driver.Value{
			{int64(12), when, "0.8.768", "0.8.769", "stopped", "Could not reach the upgrade source: https://jane:hunter2@updates.example.org timed out for jane.doe@example.org"},
		}},
	})
	res, err := runLogTableTail(context.Background(), env, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "installs"}))
	if err != nil {
		t.Fatal(err)
	}
	row := res["rows"].([]interface{})[0].(map[string]interface{})
	detail, _ := row["rin_detail"].(string)
	if row["rin_outcome"] != "stopped" || row["rin_to_version"] != "0.8.769" || !strings.Contains(detail, "Could not reach the upgrade source") {
		t.Errorf("a row says what the update ended as and why: %v", row)
	}
	if strings.Contains(detail, "hunter2") || strings.Contains(detail, "jane.doe") {
		t.Errorf("the reason is redacted on the node: %q", detail)
	}

	absent := logTableEnv(t, "1", map[string]fakeRows{
		"to_regclass": {columns: []string{"to_regclass"}, rows: [][]driver.Value{{nil}}},
	})
	_, err = runLogTableTail(context.Background(), absent, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "installs"}))
	if err == nil || !strings.Contains(err.Error(), "no installs: its release is older than the install history") {
		t.Errorf("a site whose release keeps no history says so, and does not blame a plugin: %v", err)
	}
	off := logTableEnv(t, "0", nil)
	if _, err := runLogTableTail(context.Background(), off, mustValidate(t, "log_table_tail", map[string]interface{}{"table": "installs"})); err == nil {
		t.Error("the owner's switch refuses the install history too")
	}
}
