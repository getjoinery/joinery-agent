package primitives

import (
	"context"
	"database/sql"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// collectEmailStatus reads how the site sends mail, from stg_settings by
// compiled names, in one query (specs/agent_words_outbox_email_window.md, WP3;
// agent 1.139.0). Configuration, not member data, so it rides check_status
// like the site domain and the plugins do, with no owner switch.
//
// What travels: whether mail is on, the service and fallback service (a
// provider key from the compiled list, else "other"), whether the site sends
// as the included Joinery mail, the domain of the From and of the SMTP
// envelope sender, the provider's sending domain, the SMTP host (or the word
// "ip") and port, whether the chosen service's credential is set, and the test
// mode and dry run switches. Every string is checked against a closed shape
// here and left out when it does not fit.
//
// What never enters the agent: any key, password, secret or token, and
// smtp_username. Their names appear in the query only inside expressions that
// yield a boolean (a credential is set; the SMTP identity is the included
// one), so their values stay in SQL. email_test_recipient and
// defaultemailname are not named at all.
//
// False when the settings cannot be read: the plane reads an absent email key
// as "not measured", and the rest of check_status stands.

// emailProviderKeys is the closed list of provider keys, as
// includes/email_providers/ names them (each provider's getKey()).
var emailProviderKeys = []string{"brevo", "connected_account", "joinery_services", "mailgun", "mailjet",
	"postfix", "postmark", "resend", "sendgrid", "ses", "smtp2go", "smtp"}

// emailCredentialSettings names, per service, the settings that must all be
// set for its credential to count as set. A service not here (postfix) has no
// credential, and credentials_set is left out for it.
var emailCredentialSettings = map[string][]string{
	"brevo":             {"brevo_api_key"},
	"connected_account": {"connected_account_id"},
	"joinery_services":  {"services_api_secret_key"},
	"mailgun":           {"mailgun_api_key"},
	"mailjet":           {"mailjet_api_key", "mailjet_api_secret"},
	"postmark":          {"postmark_server_token"},
	"resend":            {"resend_api_key"},
	"sendgrid":          {"sendgrid_api_key"},
	"ses":               {"ses_access_key_id", "ses_secret_access_key"},
	"smtp2go":           {"smtp2go_api_key"},
	"smtp":              {"smtp_password"},
}

// emailCredentialNames is every credential setting, in a fixed order: one
// boolean column each.
var emailCredentialNames = []string{"brevo_api_key", "connected_account_id", "services_api_secret_key",
	"mailgun_api_key", "mailjet_api_key", "mailjet_api_secret", "postmark_server_token", "resend_api_key",
	"sendgrid_api_key", "ses_access_key_id", "ses_secret_access_key", "smtp2go_api_key", "smtp_password"}

// emailTextSettings are the settings whose values the agent reads, each then
// checked against its shape. None is a secret.
var emailTextSettings = []string{"email_service", "email_fallback_service", "defaultemail", "smtp_sender",
	"mailgun_domain", "mailjet_verified_domain", "smtp_host", "smtp_port"}

// emailSwitchSettings are on/off settings, read as a boolean in SQL the way
// EmailSender reads them: on only when the value is exactly "1".
// emails_active is not one: it is the email lists plugin's "Email campaigns
// active", which says nothing about whether the site sends.
var emailSwitchSettings = []string{"email_test_mode", "email_dry_run"}

// emailSmtpAuth is whether SMTP signs in (SmtpConfig reads smtp_auth by PHP
// truthiness: absent, empty and "0" are off). With it off no password is
// needed, so credentials_set is left out for smtp.
var emailSmtpAuth = "coalesce(" + "(SELECT max(stg_value) FROM stg_settings WHERE stg_name = 'smtp_auth')" + ", '') NOT IN ('', '0')"

// emailSettingValue is the value of one compiled setting name, inside SQL.
func emailSettingValue(name string) string {
	return "(SELECT max(stg_value) FROM stg_settings WHERE stg_name = '" + name + "')"
}

// emailCredentialSet is the only expression a credential's name is in.
func emailCredentialSet(name string) string {
	return "coalesce(" + emailSettingValue(name) + ", '') <> ''"
}

// emailIncludedSmtp is the only expression smtp_username and
// included_mail_identity are in: EmailSender::usesIncludedMail()'s match of the
// recorded identity against lower(host)|username, trimmed as the site trims.
var emailIncludedSmtp = "(trim(coalesce(" + emailSettingValue("included_mail_identity") + ", '')) <> '' AND " +
	"trim(coalesce(" + emailSettingValue("included_mail_identity") + ", '')) = " +
	"lower(trim(coalesce(" + emailSettingValue("smtp_host") + ", ''))) || '|' || " +
	"trim(coalesce(" + emailSettingValue("smtp_username") + ", '')))"

// emailStatusQuery is the one query: the text settings, the switches, whether
// the SMTP identity is the included one, then one boolean per credential.
func emailStatusQuery() string {
	var cols []string
	for _, name := range emailTextSettings {
		cols = append(cols, emailSettingValue(name))
	}
	for _, name := range emailSwitchSettings {
		cols = append(cols, "coalesce("+emailSettingValue(name)+", '') = '1'")
	}
	cols = append(cols, emailIncludedSmtp, emailSmtpAuth)
	for _, name := range emailCredentialNames {
		cols = append(cols, emailCredentialSet(name))
	}
	return "SELECT " + strings.Join(cols, ", ")
}

func collectEmailStatus(ctx context.Context, db *sql.DB) (map[string]interface{}, bool) {
	text := make([]sql.NullString, len(emailTextSettings))
	switches := make([]sql.NullBool, len(emailSwitchSettings))
	var includedSmtp, smtpAuth sql.NullBool
	creds := make([]sql.NullBool, len(emailCredentialNames))
	var ptrs []interface{}
	for i := range text {
		ptrs = append(ptrs, &text[i])
	}
	for i := range switches {
		ptrs = append(ptrs, &switches[i])
	}
	ptrs = append(ptrs, &includedSmtp, &smtpAuth)
	for i := range creds {
		ptrs = append(ptrs, &creds[i])
	}
	if err := db.QueryRowContext(ctx, emailStatusQuery()).Scan(ptrs...); err != nil {
		return nil, false
	}
	value := map[string]string{}
	for i, name := range emailTextSettings {
		value[name] = strings.TrimSpace(text[i].String)
	}
	credSet := map[string]bool{}
	for i, name := range emailCredentialNames {
		credSet[name] = creds[i].Valid && creds[i].Bool
	}

	out := map[string]interface{}{
		"test_mode": switches[0].Valid && switches[0].Bool,
		"dry_run":   switches[1].Valid && switches[1].Bool,
	}
	service := emailServiceWord(value["email_service"])
	if service != "" {
		out["service"] = service
	}
	if fallback := emailServiceWord(value["email_fallback_service"]); fallback != "" {
		out["fallback_service"] = fallback
	}
	out["included_mail"] = service == "joinery_services" || (service == "smtp" && includedSmtp.Valid && includedSmtp.Bool)
	if d, ok := emailAddressDomain(value["defaultemail"]); ok {
		out["from_domain"] = d
	}
	switch service {
	case "smtp":
		if d, ok := emailAddressDomain(value["smtp_sender"]); ok {
			out["envelope_domain"] = d
		}
		if h, ok := emailSmtpHost(value["smtp_host"]); ok {
			out["smtp_host"] = h
		}
		if port, err := strconv.Atoi(value["smtp_port"]); err == nil && port >= 1 && port <= 65535 {
			out["smtp_port"] = port
		}
	case "mailgun":
		if d, ok := emailHostname(value["mailgun_domain"]); ok {
			out["sending_domain"] = d
		}
	case "mailjet":
		if d, ok := emailHostname(value["mailjet_verified_domain"]); ok {
			out["sending_domain"] = d
		}
	}
	if names, ok := emailCredentialSettings[service]; ok && !(service == "smtp" && !(smtpAuth.Valid && smtpAuth.Bool)) {
		set := true
		for _, name := range names {
			set = set && credSet[name]
		}
		out["credentials_set"] = set
	}
	return out, true
}

// emailServiceWord is a provider key from the compiled list, "other" for any
// other value, and "" when none is set.
func emailServiceWord(s string) string {
	if s == "" {
		return ""
	}
	for _, key := range emailProviderKeys {
		if s == key {
			return key
		}
	}
	return "other"
}

var emailHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

var emailDigitsAndDots = regexp.MustCompile(`^[0-9.]+$`)

// emailHostname is s, lowercased, when it is a hostname.
func emailHostname(s string) (string, bool) {
	if !emailHostnamePattern.MatchString(s) {
		return "", false
	}
	return strings.ToLower(s), true
}

// emailAddressDomain is what follows the last @ of an address, when that is a
// hostname.
func emailAddressDomain(addr string) (string, bool) {
	i := strings.LastIndex(addr, "@")
	if i < 0 {
		return "", false
	}
	return emailHostname(addr[i+1:])
}

// emailSmtpHost is "ip" for an IP literal (v4, v6, bracketed v6), checked
// first because each also fits the hostname pattern or nearly; else the host
// when it is a hostname; else nothing (user:pass@host, ssl://host).
func emailSmtpHost(s string) (string, bool) {
	literal := s
	if strings.HasPrefix(literal, "[") && strings.HasSuffix(literal, "]") {
		literal = literal[1 : len(literal)-1]
	}
	if literal != "" && net.ParseIP(literal) != nil {
		return "ip", true
	}
	// Digits and dots only is an address however it is written ("010.0.0.5",
	// "10.0.0.5."), even where ParseIP refuses it.
	if emailDigitsAndDots.MatchString(s) {
		return "ip", true
	}
	return emailHostname(s)
}
