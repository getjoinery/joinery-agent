package redact

import (
	"strings"
	"testing"
)

func TestDatabaseErrorsLoseTheirValues(t *testing.T) {
	secrets := []string{"jane.doe", "Jane Q. Doe", "555-0100", "$2y$10$abcdefghijklmnopqrstuv", "hunter2", "Example Street"}
	cases := []struct{ name, in, want string }{
		{"unique key", `ERROR:  duplicate key value violates unique constraint "usr_email_key" DETAIL:  Key (usr_email)=(jane.doe@example.org) already exists.`,
			`ERROR:  duplicate key value violates unique constraint "usr_email_key" DETAIL:  Key (usr_email)=(<value>) already exists.`},
		{"key of several columns", `DETAIL:  Key (usr_first_name, usr_phone)=(Jane Q. Doe, 555-0100) already exists.`,
			`DETAIL:  Key (usr_first_name, usr_phone)=(<value>) already exists.`},
		{"key with a paren in the value", `Key (usr_note)=(Jane Q. Doe (home) 555-0100) is not present in table "usr_users".`,
			`Key (usr_note)=(<value>) is not present in table "usr_users".`},
		{"key with no known tail", `Key (usr_phone)=(555-0100) violates something new`, `Key (usr_phone)=(<value>)`},
		{"copy row", "CONTEXT:  COPY usr_users, line 5: \"5\tJane Q. Doe\tjane.doe@example.org\t$2y$10$abcdefghijklmnopqrstuv\t555-0100\"",
			`CONTEXT:  COPY usr_users, line 5`},
		{"copy column", `CONTEXT:  COPY usr_users, line 5, column usr_phone: "555-0100"`, `CONTEXT:  COPY usr_users, line 5, column usr_phone`},
		{"failing row", `DETAIL:  Failing row contains (5, Jane Q. Doe, null, $2y$10$abcdefghijklmnopqrstuv, 555-0100).`,
			`DETAIL:  Failing row contains (<row>)`},
		{"statement", `2026-12-14 10:00:00 UTC [123] STATEMENT:  INSERT INTO usr_users (usr_first_name) VALUES ('Jane Q. Doe')`,
			`2026-12-14 10:00:00 UTC [123] STATEMENT: <statement>`},
		{"query", `QUERY:  SELECT 1 FROM usr_users WHERE usr_phone = '555-0100'`, `QUERY: <statement>`},
		{"psql line echo", `LINE 1: INSERT INTO usr_users VALUES ('Jane Q. Doe', 'hunter2');`, `LINE 1: <statement>`},
		{"bound parameters", `DETAIL:  parameters: $1 = 'Jane Q. Doe', $2 = '555-0100'`, `DETAIL:  parameters: <values>`},
		{"invalid input", `ERROR:  invalid input syntax for type integer: "Jane Q. Doe"`, `ERROR:  invalid input syntax for type integer: <value>`},
		{"out of range", `ERROR:  value "555-0100" is out of range for type integer`, `ERROR:  value <value> is out of range for type integer`},
		{"one line, as PDO writes it", `SQLSTATE[23505]: Unique violation: 7 ERROR:  duplicate key value violates unique constraint "k" DETAIL:  Key (usr_phone)=(555-0100) already exists. in /var/www/x.php:12`,
			`SQLSTATE[23505]: Unique violation: 7 ERROR:  duplicate key value violates unique constraint "k" DETAIL:  Key (usr_phone)=(<value>) already exists. in /var/www/x.php:12`},
	}
	for _, c := range cases {
		got := Text(c.in)
		if got != c.want {
			t.Errorf("%s:\n got: %s\nwant: %s", c.name, got, c.want)
		}
		for _, s := range secrets {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q is still in %q", c.name, s, got)
			}
		}
	}
}

// A rule that cuts to the end of the line stops at the line: the next line is
// someone else's.
func TestDatabaseRulesStopAtTheLine(t *testing.T) {
	in := "STATEMENT:  SELECT 'Jane Q. Doe'\ncore installers: host_housekeeping.sh: ok\nKey (a)=(555-0100\nBACKUP_RESULT=ok"
	want := "STATEMENT: <statement>\ncore installers: host_housekeeping.sh: ok\nKey (a)=(<value>)\nBACKUP_RESULT=ok"
	if got := Text(in); got != want {
		t.Errorf("\n got: %q\nwant: %q", got, want)
	}
}

// What a diagnosis needs is left: the error, the table, the constraint and the
// column names. And ordinary lines that only look a little like these.
func TestDatabaseRulesLeaveTheDiagnosis(t *testing.T) {
	for _, s := range []string{
		`ERROR:  relation "usr_users" does not exist`,
		`ERROR:  column "usr_note" of relation "usr_users" does not exist`,
		`ERROR:  permission denied for table usr_users`,
		`migration 0.251: applied, 3 rows`,
		`ALTER TABLE usr_users ADD COLUMN usr_note varchar(255)`,
		`Loading dump under ON_ERROR_STOP...`,
		`the Key fingerprint: 0123456789abcdef`,
		`pipeline: 4 steps`,
	} {
		if got := Text(s); got != s {
			t.Errorf("changed a line it should leave:\n got: %s\nwant: %s", got, s)
		}
	}
}

// Two things that only look like an address.
func TestCastsAndUnitNamesAreNotAddresses(t *testing.T) {
	for _, s := range []string{
		`Column default drift: imc_source is 'sent'::character varying`,
		`DEFAULT now()::date`,
		`Stopping: postfix@-.service postgresql@18-main.service user@1000.service`,
		`systemd-fsck@dev-sda1.service: Succeeded`,
	} {
		if got := Text(s); got != s {
			t.Errorf("masked a line it should leave:\n got: %s\nwant: %s", got, s)
		}
	}
	for in, want := range map[string]string{
		`listening on ::1 port 25`:           `listening on <ip> port 25`,
		`from ::ffff:203.0.113.9`:            `from <ip>`,
		`mail for jane@mail.service.example`: `mail for <email>@mail.service.example`,
	} {
		if got := Text(in); got != want {
			t.Errorf("\n  in: %s\n got: %s\nwant: %s", in, got, want)
		}
	}
}

// reviewer2 B24 to B26.
func TestMoreDatabaseShapesLoseTheirValues(t *testing.T) {
	for in, want := range map[string]string{
		`Key (lower(usr_email::text))=(jane) already exists.`:                                       `Key (lower(usr_email::text))=(<value>) already exists.`,
		`Key (room, during)=(Jane, [a,b)) conflicts with existing key (room, during)=(Bob, [c,d)).`: `Key (room, during)=(<value>) conflicts with existing key (room, during)=(<value>)`,
		`CONTEXT:  unnamed portal parameter $1 = 'Jane Doe'`:                                        `CONTEXT:  unnamed portal parameter <values>`,
		`LOG:  statement: INSERT INTO usr_users VALUES ('Jane Doe')`:                                `LOG:  statement: <statement>`,
		`LOG:  duration: 12.3 ms  execute <unnamed>: UPDATE usr_users SET usr_first_name = 'Jane'`:  `LOG:  duration: 12.3 ms  execute <unnamed>: <statement>`,
		`LOG:  duration: 0.1 ms  bind S_1/C_2: SELECT 'Jane'`:                                       `LOG:  duration: 0.1 ms  bind S_1/C_2: <statement>`,
		`LOG:  duration: 0.1 ms  parse <unnamed>: SELECT 'Jane'`:                                    `LOG:  duration: 0.1 ms  parse <unnamed>: <statement>`,
		`ERROR:  date/time field value out of range: "Jane 31/31"`:                                  `ERROR:  date/time field value out of range: <value>`,
		`ERROR:  malformed array literal: "Jane Doe"`:                                               `ERROR:  malformed array literal: <value>`,
		`ERROR:  syntax error at or near "Doe"`:                                                     `ERROR:  syntax error at or near <value>`,
		`DETAIL:  Token "Jane" is invalid.`:                                                         `DETAIL:  Token <value> is invalid.`,
		`CONTEXT:  JSON data, line 1: {"name":"Jane Doe`:                                            `CONTEXT:  JSON data, line 1: <value>`,
	} {
		if got := Text(in); got != want {
			t.Errorf("\n  in: %s\n got: %s\nwant: %s", in, got, want)
		}
	}
	// A reason that only looks like a logged statement keeps its words.
	keep := `LOG:  could not bind IPv4 address "0.0.0.0": Address already in use`
	if got := databaseErrors(keep); got != keep {
		t.Errorf("a bind failure's reason was cut: %s", got)
	}
}

func TestAnIPv4InsideAnIPv6IsMaskedWhole(t *testing.T) {
	for _, in := range []string{"64:ff9b::203.0.113.9", "2001:db8::ffff:203.0.113.9", "::ffff:203.0.113.9", "::203.0.113.9"} {
		if got := Text("from " + in + " ok"); got != "from <ip> ok" {
			t.Errorf("%s: got %q", in, got)
		}
	}
}
