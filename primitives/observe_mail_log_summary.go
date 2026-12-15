package primitives

import "time"

// mail_log_summary: what this machine's own Postfix did with the mail sent to
// the site over the last hours, compiled from the journal into counts — how
// many connections came, how many messages were delivered, deferred, refused
// by the delivery handler or refused by Postfix and why — and the newest 20
// outcomes with their time and the sender's and recipient's domains
// (specs/mailbox_diagnosis_words.md WP3).
//
// It exists because of beta tester Ian's node: a test message from Gmail and
// no way to ask what the mail server did with it. Postfix's raw lines are not
// something to carry: each names both full addresses, the sending server's
// address, hostname and greeting name, and the Message-ID.
//
// A SCRIPT WORD, as unit_journal is: only script.go may start a process
// (TestOnlyScriptFileStartsProcesses), and this word needs journalctl. What
// runs is maintenance_scripts/sysadmin_tools/mail_log_summary.php, verified
// against the signed release manifest before it runs as root, with one argv
// element, the hours, and no stdin. The script reads the journal and composes
// the whole answer; this file only registers the word, and the parse ships
// with the site release.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// The worst a compromised management node can do, on a node whose owner has
// left log access on: learn, over at most the last week, how much mail the
// site was sent, how much was refused and why, and the domain of each of the
// last 20 senders. For a one-person domain that names the sender, so this is
// "which domains wrote, and for a personal domain who"; less than
// log_table_tail table=requests already returns behind the same switch.
//
// And, of mail handed to Postfix on the machine itself (own_mail,
// specs/mailbox_unclaimed_and_own_mail_words.md; reviewed by reviewer2
// 2026-12-14, F1-F12): how many messages the machine's system accounts, the
// site's web user and every other account each submitted; for the system
// accounts' messages (scheduled jobs, system notices) what became of them;
// and for the newest 10 of those whether the sender or recipient was one of
// eight fixed system names (root, postmaster and the like) at one of the
// site's own mail domains. Mail the site or a person's account submitted is
// a number: no outcome and no row, and a notice about it is not followed, so
// no line is ever about one member's message.
//
// Mail a program on the machine hands over by SMTP on loopback (the site's
// mailer does; so may anything else installed there) is the same kind: how
// many, and a number per outcome (delivered, refused, waiting, sent out),
// with no row, no address and no domain. A caller learns the volume of the
// site's AND its members' outgoing mail and how much stayed on the site,
// left or failed; and, since the word takes hours=1 and can be asked again,
// roughly when the site or a member sent something. Never who sent it or to
// whom (reviewer2 ruled the totals inside the promise 2026-12-14: numbers
// over a mixed crowd, and the receiving half is already granted as hourly
// counts by log_table_tail mailbox_outcomes). mail_log_from is one minute
// time, the oldest mail line read, so a hole in the mail log shows. The web
// user's and relay sealer's submissions through sendmail carry the same
// totals (site_counts): the same crowd, the same grade.
//
// And what the mail server said was wrong with itself (problems,
// specs/agent_words_settings_journal_mail_update.md WP3; reviewed by
// reviewer2 2026-12-14, B6-B8): how many times each of Postfix's programs
// logged a warning, an error, a fatal or a panic, under one of eleven
// compiled reasons, with the first and last minute. On four reasons a row may
// name what failed: a service, a setting or a table file. That name is read
// from the line and sent only when the machine's own configuration holds it
// (postconf -n, postconf -M), so a caller learns a name file_head already
// reads behind the same switch and never anything a sender put in a line. A
// lookup key (often an address) and a setting's value are never read.
//
// And what is waiting to be sent (queue): how many messages in each queue,
// the age of the oldest as one of four bands, and for deferred mail a count
// per compiled reason. This queue holds the site's and its members' mail, so
// there is no row per message: no queue id, sender, recipient, size or
// receiving host, and no time finer than the band. A caller asking again and
// again sees the totals move, which says roughly when mail was queued and
// when it left; the same grade as site_counts above.
//
// What it cannot do:
//
//   - Name a unit, a file or a pattern. `hours` (1 to 168) is the only
//     parameter, checked again by the script; the journal matches are
//     compiled there.
//   - Read message content. Postfix logs none here (no header_checks, no
//     SASL), and the delivery handler returns only an exit code.
//   - Reach a remote server's text. Every output value is a compiled word, a
//     count, a time to the minute, or a domain read from a fixed field and
//     checked against the ASCII domain pattern (a recipient domain only when
//     it is one of the site's own). No IP, hostname, Message-ID or queue id is
//     put in the answer. Of a local part one thing only: on a row about a
//     system account's own mail, the compiled word it matched from the
//     script's list of eight system names, never the field, and only when the
//     address is at one of the site's own mail domains (or is the bare account
//     name the submission carried). A row about mail from outside never
//     carries one. So Redact is false: there is nothing for the redactor to
//     find, and it would mangle the domains.
//   - Learn who a member wrote to or heard from. Whose a submission is comes
//     from the uid on Postfix's pickup line: only a uid under 1000 that is
//     neither the web user's nor the relay sealer's is followed. The web
//     user's (everything the site sends through local sendmail), the relay
//     sealer's (members' forwards) and a person's account's are counted and
//     nothing more. A notice takes over deliveries seen before Postfix named
//     it only from a message with the null sender, so a member's message
//     cannot lend its deliveries to one even when journal lines go missing.
//   - Read without the owner's leave. RequiresLogAccess, and not a machine
//     word: on a siteless container host the word is not offered at all.
//   - Flood the plane. 20 recent rows and a fixed set of counts.
//
// OBSERVE: journalctl is a read.
func init() {
	Register(Primitive{
		Name:        "mail_log_summary",
		Class:       ClassObserve,
		Description: "What this machine's Postfix did with mail sent to the site over the last hours (1 to 168): connections, deliveries, deferrals, the handler's refusals and Postfix's refusals by compiled reason, and the newest 20 outcomes with their time and domains; never an address, IP, hostname or remote text. Also what became of mail the machine's own system accounts handed to Postfix (scheduled jobs, system notices), with the newest 10 and, for those only, whether it was to or from one of a fixed list of system names such as root at the site's own domain; mail the site, a person's account or a program connecting to the machine's own mail port submitted is numbers only. Refused unless the site's owner allows log access. Also how many times the mail server's own programs logged a warning, error, fatal or panic, per program and compiled reason, with the name of the server's own setting, table or service only when its configuration holds that name; and how many messages wait in each queue, the oldest one's age as a band and why deferred mail waits, as totals with no row per message.",
		Params: []ParamSpec{
			{Name: "hours", Type: ParamInt, Min: 1, Max: mailLogSummaryMaxHours},
		},
		RequiresLogAccess: true,

		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",
			ScriptPath:  mailLogSummaryScript,
			Args:        []string{"{hours}"},
			// Every value the script prints is compiled or pattern-checked.
			StdinFrom: nil,
		},

		// One journal read of at most 50,000 entries, two reads of the
		// configuration and one of the queue, each held to 15 seconds.
		Timeout: 2 * time.Minute,
	})
}

const (
	mailLogSummaryScript   = "maintenance_scripts/sysadmin_tools/mail_log_summary.php"
	mailLogSummaryMaxHours = 168
)
