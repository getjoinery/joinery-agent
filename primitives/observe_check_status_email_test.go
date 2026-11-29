package primitives

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

// check_status email (specs/agent_words_outbox_email_window.md, WP3).

// emailFixture is one answer row for emailStatusQuery: the text settings by
// name, the switches, the included-SMTP match and the credentials set.
func emailFixture(text map[string]string, switches map[string]bool, included bool, creds ...string) []driver.Value {
	var row []driver.Value
	for _, name := range emailTextSettings {
		if v, ok := text[name]; ok {
			row = append(row, v)
		} else {
			row = append(row, nil)
		}
	}
	for _, name := range emailSwitchSettings {
		row = append(row, switches[name])
	}
	// smtp_auth reads on unless the fixture names it off.
	row = append(row, included, !switches["smtp_auth_off"])
	set := map[string]bool{}
	for _, c := range creds {
		set[c] = true
	}
	for _, name := range emailCredentialNames {
		row = append(row, set[name])
	}
	return row
}

func readEmailFixture(t *testing.T, row []driver.Value) map[string]interface{} {
	t.Helper()
	provider := fakeDB(map[string]fakeRows{
		"FROM stg_settings WHERE stg_name = 'email_service'": {columns: make([]string, len(row)), rows: [][]driver.Value{row}},
	}, nil)
	db, err := provider()
	if err != nil {
		t.Fatal(err)
	}
	out, ok := collectEmailStatus(context.Background(), db)
	if !ok {
		t.Fatal("the email section should read")
	}
	return out
}

func TestEmailStatusQueryNeverSelectsASecret(t *testing.T) {
	query := emailStatusQuery()
	// Strip every expression a secret's name may be in; what is left names
	// no secret. The expressions each yield a boolean.
	rest := strings.Replace(query, emailIncludedSmtp, "", 1)
	for _, name := range emailCredentialNames {
		expr := emailCredentialSet(name)
		if !strings.HasSuffix(expr, "<> ''") {
			t.Fatalf("a credential's expression must be a boolean: %s", expr)
		}
		if strings.Count(rest, expr) != 1 {
			t.Errorf("%s must be in exactly one boolean expression", name)
		}
		rest = strings.Replace(rest, expr, "", 1)
	}
	for _, secret := range append([]string{"smtp_username", "included_mail_identity", "_api_key", "_secret", "_token",
		"password", "signing", "email_test_recipient", "defaultemailname"}, emailCredentialNames...) {
		if strings.Contains(rest, secret) {
			t.Errorf("%s is named outside a boolean expression: %s", secret, rest)
		}
	}
	if !strings.Contains(emailIncludedSmtp, "smtp_username") || !strings.Contains(emailIncludedSmtp, "'')) = lower(") {
		t.Errorf("the included-mail match is a comparison in SQL: %s", emailIncludedSmtp)
	}
	// The only bare value columns are the compiled non-secret settings.
	for _, name := range emailTextSettings {
		if !strings.Contains(rest, emailSettingValue(name)) {
			t.Errorf("%s should be read", name)
		}
	}
	if strings.Contains(query, "$") {
		t.Errorf("nothing is bound; every name is compiled: %s", query)
	}
	for _, name := range emailSwitchSettings {
		if !strings.Contains(query, "coalesce("+emailSettingValue(name)+", '') = '1'") {
			t.Errorf("%s is on only when it is exactly 1, as EmailSender reads it (reviewer2 B3)", name)
		}
	}
	every := len(emailTextSettings) + len(emailSwitchSettings) + 2 + len(emailCredentialNames)
	if got := strings.Count(query, "SELECT max(stg_value)"); got < every {
		t.Errorf("one subquery per column at least, got %d for %d columns", got, every)
	}
}

func TestEmailStatusSmtpIncluded(t *testing.T) {
	out := readEmailFixture(t, emailFixture(map[string]string{
		"email_service": "smtp", "email_fallback_service": "", "defaultemail": "Site <info@GetJoinery.com>x",
		"smtp_sender": "bounce@getjoinery.com", "smtp_host": "mail.smtp2go.com", "smtp_port": "2525",
		"mailgun_domain": "mg.example.com",
	}, nil, true, "smtp_password"))
	if _, ok := out["active"]; ok {
		t.Errorf("no active: emails_active is the email lists plugin's campaigns switch, not sending: %v", out)
	}
	want := map[string]interface{}{
		"test_mode": false, "dry_run": false, "service": "smtp", "included_mail": true,
		"envelope_domain": "getjoinery.com", "smtp_host": "mail.smtp2go.com", "smtp_port": 2525, "credentials_set": true,
	}
	for k, v := range want {
		if out[k] != v {
			t.Errorf("%s = %v, want %v", k, out[k], v)
		}
	}
	// "info@GetJoinery.com>x" is not a hostname after the last @.
	for _, absent := range []string{"from_domain", "fallback_service", "sending_domain"} {
		if _, ok := out[absent]; ok {
			t.Errorf("%s should be absent: %v", absent, out[absent])
		}
	}
}

func TestEmailStatusSmtpHostShapes(t *testing.T) {
	for host, want := range map[string]interface{}{
		"user:pass@host":             nil,
		"ssl://host":                 nil,
		"10.0.0.5":                   "ip",
		"2001:db8::1":                "ip",
		"[2001:db8::1]":              "ip",
		"<script>alert(1)</script>":  nil,
		"Mail.Example.com":           "mail.example.com",
		"":                           nil,
		strings.Repeat("a", 254):     nil,
		"smtp.example.com:587":       nil,
		"smtp.example.com\n<b>x</b>": nil,
	} {
		out := readEmailFixture(t, emailFixture(map[string]string{"email_service": "smtp", "smtp_host": host, "smtp_port": "99999"}, nil, false))
		got, ok := out["smtp_host"]
		if want == nil && ok {
			t.Errorf("%q must be left out, got %v", host, got)
		}
		if want != nil && got != want {
			t.Errorf("%q gives %v, want %v", host, got, want)
		}
		if _, ok := out["smtp_port"]; ok {
			t.Error("a port above 65535 is left out")
		}
		if out["credentials_set"] != false {
			t.Errorf("no password set: %v", out["credentials_set"])
		}
	}
}

func TestEmailStatusOtherServicesAndDomains(t *testing.T) {
	out := readEmailFixture(t, emailFixture(map[string]string{
		"email_service": "mailgun", "email_fallback_service": "<script>", "defaultemail": `"a@b"@Ex.ORG`,
		"mailgun_domain": "mg.ex.org", "smtp_host": "10.0.0.5", "smtp_sender": "x@y.com", "smtp_port": "25",
	}, map[string]bool{"email_test_mode": true, "email_dry_run": true}, true, "mailgun_api_key"))
	if out["service"] != "mailgun" || out["fallback_service"] != "other" || out["from_domain"] != "ex.org" ||
		out["sending_domain"] != "mg.ex.org" || out["credentials_set"] != true || out["test_mode"] != true ||
		out["dry_run"] != true {
		t.Errorf("mailgun: %v", out)
	}
	if out["included_mail"] != false {
		t.Error("the SMTP identity counts only when the service is smtp")
	}
	for _, smtpOnly := range []string{"smtp_host", "smtp_port", "envelope_domain"} {
		if _, ok := out[smtpOnly]; ok {
			t.Errorf("%s is reported only for smtp", smtpOnly)
		}
	}

	out = readEmailFixture(t, emailFixture(map[string]string{"email_service": "my_own_mailer"}, nil, false))
	if out["service"] != "other" {
		t.Errorf("an unknown service is other: %v", out["service"])
	}
	if _, ok := out["credentials_set"]; ok {
		t.Error("an unknown service has no credential to report")
	}

	out = readEmailFixture(t, emailFixture(map[string]string{"email_service": "joinery_services"}, nil, false))
	if out["included_mail"] != true || out["credentials_set"] != false {
		t.Errorf("joinery_services is included mail: %v", out)
	}

	out = readEmailFixture(t, emailFixture(map[string]string{"email_service": "mailjet", "mailjet_verified_domain": "bad domain"}, nil, false, "mailjet_api_key"))
	if out["credentials_set"] != false {
		t.Error("mailjet needs both its key and its secret")
	}
	if _, ok := out["sending_domain"]; ok {
		t.Error("a sending domain that is not a hostname is left out")
	}
}

func TestEmailStatusIsNotMeasuredWhenTheSettingsCannotBeRead(t *testing.T) {
	provider := fakeDB(nil, errors.New("connection reset"))
	db, err := provider()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := collectEmailStatus(context.Background(), db); ok {
		t.Error("an unreadable settings table is not measured")
	}
}

func TestCheckStatusKeepsTheRestWhenEmailFails(t *testing.T) {
	// The database answers the other sections but not the email query: the
	// result has no email key and still has the rest.
	provider := fakeDB(map[string]fakeRows{
		"SELECT current_database()": {columns: []string{"d"}, rows: [][]driver.Value{{"joinerytest"}}},
	}, nil)
	result := map[string]interface{}{}
	collectDatabase(context.Background(), &ExecEnv{SiteRoot: t.TempDir(), DB: provider}, result)
	if result["postgres_status"] != "accepting connections" || result["current_db"] != "joinerytest" {
		t.Fatalf("the rest of check_status stands: %v", result)
	}
	if _, ok := result["email"]; ok {
		t.Error("a failed email read leaves the key out")
	}
}

func TestEmailStatusSmtpWithoutSignInNeedsNoPassword(t *testing.T) {
	out := readEmailFixture(t, emailFixture(map[string]string{"email_service": "smtp", "smtp_host": "relay.example.net"},
		map[string]bool{"smtp_auth_off": true}, false))
	if _, ok := out["credentials_set"]; ok {
		t.Errorf("smtp with smtp_auth off signs in with nothing, so no credentials_set (reviewer2 B2): %v", out)
	}
	out = readEmailFixture(t, emailFixture(map[string]string{"email_service": "smtp", "smtp_host": "relay.example.net"}, nil, false))
	if out["credentials_set"] != false {
		t.Errorf("smtp signing in with no password set: credentials_set false: %v", out)
	}
}

func TestEmailSmtpHostDigitsAndDotsAreAnAddress(t *testing.T) {
	for _, h := range []string{"010.0.0.5", "10.0.0.5.", "10.0.0.5"} {
		if got, ok := emailSmtpHost(h); !ok || got != "ip" {
			t.Errorf("%q is an address however written, so ip (reviewer2 B4); got %q", h, got)
		}
	}
	if got, _ := emailSmtpHost("mail.example.net"); got != "mail.example.net" {
		t.Errorf("a host name stays: %q", got)
	}
}
