package primitives

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"joinery-agent/redact"
)

// log_table_tail: the newest rows of one of the site's own log tables, from a
// compiled list with a compiled column list per table, redacted on this
// machine before they leave it (specs/agent_log_access.md §2.2).
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can do with this word? Read,
// on a node whose owner has left the switch on, any rows of the last week, 200
// at a time, of one of seven tables (six logs and the outbox) — with the
// members' addresses, the webhook payloads, the submitted forms, an error's
// stack trace and every outgoing mail's addresses, subject and body never
// selected, and every text column masked. `older_than_hours` lets it walk the
// week back an hour at a time: 167 calls, up to 33,400 rows per table (five
// times that with an event word), including the week before it was
// compromised. That is the "redacted log excerpts" cell of the accepted-limits
// table, over the week of log files the same switch already grants
// (specs/agent_words_outbox_email_window.md, WP1; owner Q2).
//
// What it cannot do:
//
//   - Name a table, a column, or a query. `table` is an ENUM of seven words
//     compiled here, each bound to ONE query string in this file whose only
//     placeholders are bound ints: the row limit and the two hour bounds. No
//     SQL, no fragment, no column name, no ORDER BY travels from the plane; a
//     job carrying any other field is refused before this code runs.
//   - See what the column lists leave out: log_ip, rql_ip_address,
//     lfe_user_agent, lfe_form, wbh_payload, err_context, err_description,
//     err_error, and of the outbox equ_to_name, equ_from_name, equ_subject,
//     equ_body, equ_recipients, equ_message_extras, equ_once_key,
//     equ_entity_id, equ_ers_recurring_email_log_id. Not masked — never
//     selected. A test pins that none of those names appears in any query
//     here.
//   - Read without the owner's leave. The switch is checked FIRST; this word
//     needs the database, so it reads the setting and nothing else.
//   - Flood the plane. At most 200 rows and 48 KiB of encoded rows; 1000 rows
//     and 160 KiB for an `event` read, under the 256 KiB result cap.
//   - Change anything.
//
// `event` and `hours` (specs/agent_event_log_filter.md). `event` narrows
// table=events to a compiled set of event names, named by a word from a
// compiled list; the names are literals in the query, never bound from the
// wire. `hours` bounds any table's read to its last 1 to 168 hours, a bound
// int. With event=vault_windows the worst the plane reads is a week of when
// each member of one site unlocked their vault, how (passkey, recovery code,
// phrase) and when each window ended: account activity of the kind
// table=logins already returns behind the same switch. VaultAudit writes no
// key, wrapping, sealed content or session id into those rows (its session
// field is a truncated one-way digest). One SELECT; observe, and a policy that accepts only
//
//	observe words can trust that.
//
// `table: errors` and `kind` (specs/agent_recipes_and_vocabulary.md, the
// 2026-11-21 entry). The site's own error table: when, level, code, the
// message cut to 500 characters, the file and line it names, the page. The
// stack trace (err_context) holds call arguments and is never selected. `kind`
// narrows table=errors to one compiled condition, a literal in the query:
// what visitors' browsers said the script policy refused, database errors, or
// exceptions. The worst the plane reads is 200 redacted error messages of a
// site whose owner allows log access: the same cell as the error LOG FILE
// site_log already returns.
//
// `older_than_hours` (specs/agent_words_outbox_email_window.md, WP1). Only rows
// earlier than that many hours ago, a bound int 1..167. The read is always a
// window with a floor: from `hours` ago, or 168 when `hours` is absent, to
// `older_than_hours` ago; `hours` must be larger. Agent 1.139.0.
//
// `table: outbox` (the same spec, WP2; agent 1.139.0). The site's
// equ_queued_emails: when a mail was queued, sent or given up, its status and
// retries, the provider, its template and entity type (each reduced to a word),
// the error the provider or mailer threw, and the domain after the LAST @ of
// its To and From, only when that is a hostname. equ_to and equ_from are named
// only inside those two domain expressions; no address, name, subject or body
// is selected. Rows the site marked as a member's own mail
// (equ_is_member_mail true) never appear, nor rows written before the mark
// with neither template nor entity type, which may be a member's. Every
// whitespace-free run containing an @ in the error becomes <address> before
// redaction; a display name a provider echoes back ("'to' is not valid: Jane
// Doe <...>") is free text and passes, as free text does in the other tables.
// Reach: template, recipient domain and time together say what the site told
// whom and when — a subscription that expired, a payment overdue, a password
// reset — which for a one-person domain is one person's account trouble: the
// same kind of account activity table=logins already returns behind the same
// switch. Members' own mail never appears.
//
// `table: mailbox_outcomes` and `table: mailbox_reports` (agent 1.141.0; the
// 2026-11-30 entries of specs/agent_recipes_and_vocabulary.md). The mailbox's
// transaction log (iel_inbound_email_logs) is members' own mail, so neither
// word returns a line about one message to a person:
//
//   - mailbox_outcomes is counts only: per hour, per receiving domain (the
//     domain after the last @ of the address it arrived at), per outcome
//     (forwarded, stored, report_filed, rejected, ...), how many. No sender,
//     subject, address or destination is selected; iel_from_address,
//     iel_subject and iel_destinations never appear in its query.
//   - mailbox_reports is one line per DMARC or TLS report filed
//     (iel_status = 'report_filed'): mail from a reporting provider to the
//     site's postmaster, not a member's. When, the reporter's domain, the
//     receiving domain, and the filing note (kind, reporter, parsed or not,
//     source count), cut to 300 characters with every address masked.
//
// Reach: when each of a site's own domains received mail and what became of
// it, an hour at a time, which for a one-person domain is when that person
// got mail: the arrival metadata the accepted-limits table grants the plane,
// the same kind mailbox_status already counts by the week. Who wrote, what
// about, and to which address never leave. A site without the mailbox plugin
// has no such table, and the word says so.
//
// `table: installs` (specs/agent_words_settings_journal_mail_update.md WP4;
// agent 1.149.4). The site's own install history (rin_release_installs): each
// update it ran, the version it came from and went to, what it ended as
// (installed, rolled_back, refused, stopped) and why, cut to 500 characters
// and redacted as every row is. It answers "did an update this node ran by
// itself stop, and why", which no transcript on the plane can. The commit
// and release-log columns are not selected. Reach: the same grade as
// table=errors, behind the same switch (reviewer2, 2026-12-14); a failed
// migration's message does not reach rin_detail, since a rollback writes the
// step it rolled back at plus only what the upgrade's own stop recorded.
func init() {
	Register(Primitive{
		Name:        "log_table_tail",
		Class:       ClassObserve,
		Description: "The newest rows of one of the site's own log tables (logins, requests, events, form_errors, webhooks, errors) or of its outbox (when it sent mail, which template, to which domain; never an address, subject or body, never members' own mail), or of its mailbox log as hourly counts per receiving domain and outcome (mailbox_outcomes) or the DMARC and TLS reports it filed (mailbox_reports; never a member's mail, sender, subject or address), from a compiled column list, redacted on the node, optionally only the last hours and only rows older than some hours, for events only one compiled kind of event (the vault's window rows), and for errors only one compiled kind of error (script policy refusals, database errors, exceptions); refused unless the site's owner allows log access. table=installs is the site's install history: each update it ran, from and to which version, what it ended as and why (500 characters, redacted).",
		Params: []ParamSpec{
			{Name: "table", Type: ParamEnum, Required: true, Values: logTableNames},
			{Name: "rows", Type: ParamInt, Min: 1, Max: logEventMaxRows},
			{Name: "event", Type: ParamEnum, Values: logEventNames},
			{Name: "kind", Type: ParamEnum, Values: logKindNames},
			{Name: "hours", Type: ParamInt, Min: 1, Max: logTableMaxHours},
			{Name: "older_than_hours", Type: ParamInt, Min: 1, Max: logTableMaxHours - 1},
		},
		RequiresLogAccess: true,
		Run:               runLogTableTail,
		Timeout:           1 * time.Minute,
	})
}

const (
	logTableMaxRows     = 200
	logTableDefaultRows = 50
	// logTableMaxBytes bounds the encoded rows. Under the framework's 64 KiB
	// cap with room for the envelope.
	logTableMaxBytes = 48 * 1024

	// An event read is one kind of row, so it may go further back: 1000 rows
	// in 160 KiB, under the 256 KiB result cap (agentMaxResultBody).
	logEventMaxRows  = 1000
	logEventMaxBytes = 160 * 1024
	// hours goes back at most a week.
	logTableMaxHours = 168
)

// logEvents is the closed list of `event` words, each naming the evl_event
// values it selects. The values are compiled literals in the query.
var logEvents = map[string][]string{
	"vault_window_opened": {"vault_window_opened"},
	"vault_window_closed": {"vault_window_closed"},
	"vault_windows":       {"vault_window_opened", "vault_window_closed"},
}

// logEventNames is the enum, in a fixed order.
var logEventNames = []string{"vault_window_opened", "vault_window_closed", "vault_windows"}

// logKinds is the closed list of `kind` words for table=errors, each one
// compiled condition. Nothing in a condition comes from the wire.
var logKinds = map[string]string{
	// CspReport records a refusal with the page and directive as the "file".
	"script_policy": "err_file LIKE 'csp:%'",
	"database":      "err_level = 'Database Error'",
	"exceptions":    "err_level = 'Exception'",
}

// logKindNames is the enum, in a fixed order.
var logKindNames = []string{"script_policy", "database", "exceptions"}

// logTable is one entry of the compiled list: the enum word, the columns
// returned in order, and the time column the tail is ordered by. selects
// holds the expression for a column that is not selected as it stands. where
// is a compiled condition every read of the table carries. shape, when set,
// reduces a row's values on the node before the row is measured and redacted.
type logTable struct {
	table      string
	columns    []string
	timeColumn string
	selects    map[string]string
	where      string
	shape      func(row map[string]interface{})
	// groupBy, when set, makes the read a count: the compiled GROUP BY list,
	// and orderBy the compiled ORDER BY in place of the time column.
	groupBy string
	orderBy string
	// optional marks a table only some sites have (a plugin's); the read
	// checks it exists before asking for rows.
	optional bool
	// absent says why an optional table is missing, where that is not a
	// plugin: the end of "this site has no WORD: ...".
	absent string
}

// logTables is the closed list. The "left out" columns of the spec's table are
// simply not here; logTableExcludedColumns names them so a test can prove it.
var logTables = map[string]logTable{
	"logins": {
		table:      "log_logins",
		columns:    []string{"log_login_id", "log_usr_user_id", "log_login_time", "log_login_type"},
		timeColumn: "log_login_time",
	},
	"requests": {
		table: "rql_request_logs",
		columns: []string{"rql_request_log_id", "rql_feature", "rql_action", "rql_usr_user_id",
			"rql_was_success", "rql_status_code", "rql_error_type", "rql_note", "rql_api_key_type",
			"rql_response_ms", "rql_create_time"},
		timeColumn: "rql_create_time",
	},
	"events": {
		table:      "evl_event_logs",
		columns:    []string{"evl_event_log_id", "evl_event", "evl_usr_user_id", "evl_create_time", "evl_was_success", "evl_note"},
		timeColumn: "evl_create_time",
	},
	"form_errors": {
		table:      "lfe_log_form_errors",
		columns:    []string{"lfe_log_form_error_id", "lfe_error", "lfe_usr_user_id", "lfe_log_time", "lfe_page", "lfe_url", "lfe_context"},
		timeColumn: "lfe_log_time",
	},
	"webhooks": {
		table:      "wbh_webhook_logs",
		columns:    []string{"wbh_webhook_log_id", "wbh_provider", "wbh_event_type", "wbh_event_id", "wbh_processed", "wbh_error_message", "wbh_create_time"},
		timeColumn: "wbh_create_time",
	},
	"errors": {
		table: "err_general_errors",
		columns: []string{"err_general_error_id", "err_create_time", "err_level", "err_code", "err_message",
			"err_file", "err_line", "err_path", "err_usr_user_id"},
		timeColumn: "err_create_time",
		// A message can carry a whole query or a page of script; the start says which error it is.
		selects: map[string]string{"err_message": "left(err_message, 500) AS err_message"},
	},
	"outbox": {
		table: "equ_queued_emails",
		columns: []string{"equ_queued_email_id", "equ_timestamp", "equ_sent_time", "equ_given_up_time",
			"equ_status", "equ_retry_count", "equ_service", "equ_template", "equ_entity_type", "equ_error",
			"to_domain", "from_domain"},
		timeColumn: "equ_timestamp",
		// The domain after the LAST @, only when it is a hostname; NULL
		// otherwise. \Z is the end of the string in a Postgres regex.
		selects: map[string]string{
			"to_domain":   outboxToDomain,
			"from_domain": outboxFromDomain,
		},
		// A member's own mail never; nor a row from before the mark with
		// nothing saying it is the site's.
		where: "equ_is_member_mail IS NOT TRUE AND NOT (equ_is_member_mail IS NULL AND equ_template IS NULL AND equ_entity_type IS NULL)",
		shape: shapeOutboxRow,
	},
	"installs": {
		table:      "rin_release_installs",
		columns:    []string{"rin_release_install_id", "rin_create_time", "rin_from_version", "rin_to_version", "rin_outcome", "rin_detail"},
		timeColumn: "rin_create_time",
		// The node keeps 4000 characters of why a run stopped; the start says which stop it was.
		selects: map[string]string{"rin_detail": "left(rin_detail, 500) AS rin_detail"},
		// The table arrives with the release that first keeps the history.
		optional: true,
		absent:   "its release is older than the install history",
	},
	"mailbox_outcomes": {
		table:      "iel_inbound_email_logs",
		columns:    []string{"hour", "to_domain", "iel_status", "messages"},
		timeColumn: "iel_create_time",
		selects: map[string]string{
			"hour":      "date_trunc('hour', iel_create_time) AS hour",
			"to_domain": mailboxToDomain,
			"messages":  "count(iel_inbound_email_log_id) AS messages",
		},
		groupBy:  "1, 2, 3",
		orderBy:  "1 DESC, 2, 3",
		optional: true,
	},
	"mailbox_reports": {
		table:      "iel_inbound_email_logs",
		columns:    []string{"iel_inbound_email_log_id", "iel_create_time", "reporter_domain", "to_domain", "iel_destinations"},
		timeColumn: "iel_create_time",
		selects: map[string]string{
			"reporter_domain":  mailboxReporterDomain,
			"to_domain":        mailboxToDomain,
			"iel_destinations": "left(iel_destinations, 300) AS iel_destinations",
		},
		where:    "iel_status = 'report_filed'",
		shape:    shapeMailboxReportRow,
		optional: true,
	},
}

// The mailbox log's two address columns are named in these expressions and
// nowhere else: the domain after the last @, only when it is a hostname (an
// address in angle brackets keeps its closing bracket out of the match).
const (
	mailboxToDomain       = `lower(substring(iel_to_address from '@([A-Za-z0-9.-]+)>?\Z')) AS to_domain`
	mailboxReporterDomain = `lower(substring(iel_from_address from '@([A-Za-z0-9.-]+)>?\Z')) AS reporter_domain`
)

// shapeMailboxReportRow masks every address in a report's filing note.
func shapeMailboxReportRow(row map[string]interface{}) {
	if s, ok := row["iel_destinations"].(string); ok {
		row["iel_destinations"] = maskOutboxAddresses(s)
	}
}

// The two expressions equ_to and equ_from are named in, and nowhere else.
const (
	outboxToDomain   = `lower(substring(equ_to from '@([A-Za-z0-9.-]+)\Z')) AS to_domain`
	outboxFromDomain = `lower(substring(equ_from from '@([A-Za-z0-9.-]+)\Z')) AS from_domain`
)

// outboxAddressRun is any whitespace-free run containing an @: an address,
// well formed or not ("jane.doe@gmail", "<a@b>,").
var outboxAddressRun = regexp.MustCompile(`\S*@\S*`)

// shapeOutboxRow reduces the three word columns to a word and masks every
// address in the error, before redact.Fields sees the row.
func shapeOutboxRow(row map[string]interface{}) {
	for _, column := range []string{"equ_service", "equ_template", "equ_entity_type"} {
		if s, ok := row[column].(string); ok {
			row[column] = safeWord(s, 64)
		}
	}
	if s, ok := row["equ_error"].(string); ok {
		row["equ_error"] = maskOutboxAddresses(s)
	}
}

func maskOutboxAddresses(s string) string {
	return outboxAddressRun.ReplaceAllString(s, "<address>")
}

// logTableNames is the enum, in a fixed order.
var logTableNames = []string{"logins", "requests", "events", "form_errors", "webhooks", "errors", "outbox", "mailbox_outcomes", "mailbox_reports", "installs"}

// logTableExcludedColumns are the columns the spec leaves out and why; the
// gate is that none appears in any query this file builds.
var logTableExcludedColumns = []string{
	"log_ip",          // a member's address is not needed to see that logins stopped
	"rql_ip_address",  // likewise
	"lfe_user_agent",  // the member's browser
	"lfe_form",        // the member's submitted data
	"wbh_payload",     // the provider's raw body: card and customer detail
	"err_context",     // the stack trace, with the arguments each call was given
	"err_description", // free text a caller attached to the error
	"err_error",       // the serialized error

	// The outbox: names, content, and what would tie a row to one member.
	"equ_to_name",
	"equ_from_name",
	"equ_subject",
	"equ_body",
	"equ_recipients",
	"equ_message_extras",
	"equ_once_key",
	"equ_entity_id",
	"equ_ers_recurring_email_log_id",

	// The install history: what the plane already has from the release itself.
	"rin_core_commit",
	"rin_agent_commit",
	"rin_log_origin",
	"rin_log_index",

	// The mailbox log: a message's subject, its sender's and receiver's
	// whole address are in no query (the two domain expressions name the
	// address columns and keep only the domain), nor the mailbox, message or
	// error a line belongs to.
	"iel_subject",
	"iel_error_message",
	"iel_iea_inbound_email_alias_id",
	"iel_iem_inbound_email_message_id",
}

// logTableQuery is the one query string per enum word. The only placeholder is
// the limit.
func logTableQuery(word string) (string, logTable, bool) {
	return logTableQueryFor(word, "", false)
}

// logTableQueryFor is the query for a table, narrowed to an event word (table
// events only) and to the last hours when withHours: $1 is the limit, $2 the
// hours. Every name in it is compiled; only the two ints are bound.
func logTableQueryFor(word, event string, withHours bool) (string, logTable, bool) {
	return logTableQueryNarrowed(word, event, "", withHours)
}

// logTableQueryNarrowed is logTableQueryFor with a kind word as well (table
// errors only): one more compiled condition.
func logTableQueryNarrowed(word, event, kind string, withHours bool) (string, logTable, bool) {
	return logTableQueryWindow(word, event, kind, withHours, false)
}

// logTableQueryWindow is logTableQueryNarrowed with an upper bound as well:
// withOlder adds "earlier than $3 hours ago". A window always has a floor, so
// withOlder implies the $2 hours condition (the caller binds 168 when the job
// gave no hours).
func logTableQueryWindow(word, event, kind string, withHours, withOlder bool) (string, logTable, bool) {
	t, ok := logTables[word]
	if !ok {
		return "", logTable{}, false
	}
	var where []string
	if t.where != "" {
		where = append(where, t.where)
	}
	if kind != "" {
		condition, ok := logKinds[kind]
		if !ok || word != "errors" {
			return "", logTable{}, false
		}
		where = append(where, condition)
	}
	if event != "" {
		names, ok := logEvents[event]
		if !ok || word != "events" {
			return "", logTable{}, false
		}
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = "'" + n + "'"
		}
		where = append(where, "evl_event IN ("+strings.Join(quoted, ", ")+")")
	}
	if withHours || withOlder {
		where = append(where, t.timeColumn+" >= now() - make_interval(hours => $2::int)")
	}
	if withOlder {
		where = append(where, t.timeColumn+" < now() - make_interval(hours => $3::int)")
	}
	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	if t.groupBy != "" {
		clause += " GROUP BY " + t.groupBy
	}
	orderBy := t.timeColumn + " DESC"
	if t.orderBy != "" {
		orderBy = t.orderBy
	}
	selected := make([]string, len(t.columns))
	for i, column := range t.columns {
		selected[i] = column
		if expression, ok := t.selects[column]; ok {
			selected[i] = expression
		}
	}
	return fmt.Sprintf("SELECT %s FROM %s%s ORDER BY %s LIMIT $1",
		strings.Join(selected, ", "), t.table, clause, orderBy), t, true
}

func runLogTableTail(ctx context.Context, env *ExecEnv, p Params) (map[string]interface{}, error) {
	word := p.String("table")
	limit := p.Int("rows")
	if !p.Has("rows") {
		limit = logTableDefaultRows
	}
	event := ""
	if p.Has("event") {
		event = p.String("event")
		if word != "events" {
			return nil, refusedf("event narrows table=events only, not %s", word)
		}
	}
	kind := ""
	if p.Has("kind") {
		kind = p.String("kind")
		if word != "errors" {
			return nil, refusedf("kind narrows table=errors only, not %s", word)
		}
	}
	if event == "" && limit > logTableMaxRows {
		return nil, refusedf("rows above %d need an event: an unfiltered read stops at %d", logTableMaxRows, logTableMaxRows)
	}
	withOlder := p.Has("older_than_hours")
	hours := int64(logTableMaxHours)
	if p.Has("hours") {
		hours = p.Int("hours")
	}
	if withOlder && hours <= p.Int("older_than_hours") {
		return nil, refusedf("hours (%d) must be more than older_than_hours (%d): the window runs from hours ago to older_than_hours ago", hours, p.Int("older_than_hours"))
	}
	query, spec, ok := logTableQueryWindow(word, event, kind, p.Has("hours"), withOlder)
	if !ok {
		// Validate already refused anything outside the enums; this is a
		// build mistake, not a bad job.
		return nil, fmt.Errorf("log_table_tail has no query for %q", word)
	}
	args := []interface{}{limit}
	if p.Has("hours") || withOlder {
		args = append(args, hours)
	}
	if withOlder {
		args = append(args, p.Int("older_than_hours"))
	}
	maxBytes := logTableMaxBytes
	if event != "" {
		maxBytes = logEventMaxBytes
	}
	if env == nil || env.DB == nil {
		return nil, fmt.Errorf("this machine has no site database to read %s from", spec.table)
	}
	db, err := env.DB()
	if err != nil {
		return nil, fmt.Errorf("the site database is not answering: %v", err)
	}
	if spec.optional {
		var present sql.NullString
		if err := db.QueryRowContext(ctx, "SELECT to_regclass($1)::text", spec.table).Scan(&present); err != nil {
			return nil, fmt.Errorf("checking for %s: %v", spec.table, err)
		}
		if !present.Valid {
			why := "the plugin that writes it is not installed here"
			if spec.absent != "" {
				why = spec.absent
			}
			return nil, refusedf("this site has no %s: %s", word, why)
		}
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %v", spec.table, err)
	}
	defer rows.Close()

	shaped, truncated, err := shapeRows(rows, spec.columns, maxBytes, spec.shape)
	if err != nil {
		return nil, err
	}
	result := map[string]interface{}{
		"table":         word,
		"rows_returned": len(shaped),
		"columns":       stringsAsInterfaces(spec.columns),
		"rows":          shaped,
		"truncated":     truncated,
	}
	if event != "" {
		result["event"] = event
	}
	if kind != "" {
		result["kind"] = kind
	}
	if p.Has("hours") {
		result["hours"] = p.Int("hours")
	}
	if withOlder {
		result["older_than_hours"] = p.Int("older_than_hours")
	}
	redact.Fields(result)
	return result, nil
}

// shapeRows turns the scanned rows into JSON-shaped maps keyed by column,
// stopping when the encoded size would pass maxBytes. Timestamps become
// RFC3339 strings, byte slices become strings, numbers and bools pass. shape,
// when set, reduces each row before it is measured.
func shapeRows(rows *sql.Rows, columns []string, maxBytes int, shape func(map[string]interface{})) ([]interface{}, bool, error) {
	out := make([]interface{}, 0)
	total := 0
	for rows.Next() {
		values := make([]interface{}, len(columns))
		ptrs := make([]interface{}, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, false, err
		}
		row := make(map[string]interface{}, len(columns))
		for i, col := range columns {
			row[col] = jsonValue(values[i])
		}
		if shape != nil {
			shape(row)
		}
		encoded, err := json.Marshal(row)
		if err != nil {
			return nil, false, err
		}
		if total+len(encoded) > maxBytes {
			return out, true, rows.Err()
		}
		total += len(encoded)
		out = append(out, row)
	}
	return out, false, rows.Err()
}

func jsonValue(v interface{}) interface{} {
	switch t := v.(type) {
	case nil:
		return nil
	case []byte:
		return string(t)
	case time.Time:
		return t.UTC().Format(time.RFC3339)
	case int64, float64, bool, string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

func stringsAsInterfaces(in []string) []interface{} {
	out := make([]interface{}, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}
