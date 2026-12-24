package primitives

import (
	"context"
	"strconv"
	"time"
)

// unit_journal: why one systemd unit is in the state it is in — its state, the
// result systemd recorded, its exit status, and the last N lines of its
// journal, redacted on this machine before they leave it.
//
// The word specs/agent_recipes_and_vocabulary.md § First words named and
// nothing built. It exists because of a morning the running list records: a
// node's host report named man-db.service as failed, the plane could render
// that name on a card, and there was no way to ask the node why. The whole
// diagnosis had to be reconstructed from job rows on the management node, and
// the answer — a disk that was full for fifteen minutes — was one journal read
// away on the machine itself.
//
// A SCRIPT WORD, not an embedded one, because of the gate: only script.go may
// start a process, and this word needs systemctl and journalctl. The whole of
// what runs is maintenance_scripts/sysadmin_tools/unit_journal.sh, shipped in
// the platform tree, verified against the signed release manifest before it
// runs as root, with two argv elements and no stdin.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can do with this word? Read,
// on a node whose owner has left log access on, up to 200 redacted journal
// lines of ONE unit from a compiled list of twelve. That is narrower than
// site_log, which is already accepted: a unit's journal is a smaller thing
// than the site's error log, and both are masked by the same redactor before
// they leave.
//
// With a window (ago_minutes, window_minutes) the reach is larger and is said
// plainly, here and to the owner: a window is at most an hour and an answer at
// most 200 lines, and a caller may ask for any hour of the last week, so 10080
// calls of one minute each read a unit's whole week, including the week
// before a compromise. Same kind of text, same redactor, same switch as
// before; only the amount grows. The owner's wording for the switch says "any
// part of the last week, 200 lines at a time" (docs/management_node_log_access.md).
//
// What it cannot do:
//
//   - Name a unit. `unit` is an ENUM of twelve compiled names, and the script
//     re-validates against its own copy of the list: either refuses alone.
//     There is no pattern, no "all units", no path, and no way to reach a
//     unit that is not here — including sshd, whose journal is a list of who
//     connected from where and is deliberately absent.
//   - Read more than 200 lines in one answer, or anything older than a week.
//     The line count is 1..200 in the spec and clamped again in the script;
//     the script caps each line too, so the agent's 64 KiB output cap is
//     never the thing that bounds the answer.
//   - Move the window with a string. The window is two integers, minutes
//     counted back from now, each in a closed range. The script turns them
//     into the two ends in seconds itself; there is no since, until, format,
//     file, path or grep, and no text of the caller's reaches journalctl.
//   - Search. `count` is an ENUM of compiled markers, each a pattern compiled
//     into the script; the answer is one number, and no line comes back with
//     it. It is the only request that may span the whole week.
//   - Read without the owner's leave. RequiresLogAccess: on a machine with a
//     site, the dispatcher checks the agent_log_access switch before this word
//     runs, and a switch that cannot be read reads OFF. On a machine with no
//     site the units are the host's, whose only owner is the management
//     node's operator, so there is no switch to ask (log_access.go). No unit
//     on the list carries a container's own log. joinery-site-refresh quotes a
//     little from a site: the command line of the backup, restore or upgrade
//     it is busy with, a package name it declares, and the end of a failed
//     image build. The one unit whose journal
//     is about the sites' members (joinery-mail-gateway: sign-ins, addresses)
//     is refused there (SitelessRefuses).
//   - Carry anything unmasked. The node's redactor runs over the script's
//     output before it is returned (mask.go), as for every script word — credentials, the personal
//     half of an address, IP literals and opaque tokens are masked here, on
//     the machine that produced them.
//   - Change anything. systemctl show and journalctl are reads. Clearing a
//     failed unit is a different word, of a different class
//     (reset_failed_unit, operate), on purpose.
//
// OBSERVE, and the classification does real work: a node whose policy accepts
// only observe words has to be able to trust that this one writes nothing.
func init() {
	Register(Primitive{
		Name:        "unit_journal",
		Class:       ClassObserve,
		Machine:     true,
		Description: "One unit's state, result, exit status and journal lines (the newest, or the first of a window of up to an hour anywhere in the last week, 200 lines at a time), or a count of one compiled marker over up to a week, from a compiled list of units, redacted on the node; on a machine with a site, refused unless its owner allows log access.",
		Params: []ParamSpec{
			{Name: "unit", Type: ParamEnum, Required: true, Values: unitJournalUnits},
			{Name: "lines", Type: ParamInt, Min: 1, Max: unitJournalMaxLines},
			// Where the window ends, in minutes back from now. Absent: now.
			{Name: "ago_minutes", Type: ParamInt, Min: 0, Max: unitJournalMaxAgoMinutes},
			// How long the window is. At most an hour when lines come back
			// (unitJournalArgs refuses more); the whole week only for a count.
			{Name: "window_minutes", Type: ParamInt, Min: 1, Max: unitJournalMaxAgoMinutes},
			// One compiled marker, counted over the window; no line is returned.
			{Name: "count", Type: ParamEnum, Values: unitJournalCountMarkers},
		},
		RequiresLogAccess: true,
		// The mail apps gateway's journal names the members of the sites it
		// serves (who signed in, from where); on a machine with no site of
		// its own those are the container sites' members, and there is no
		// switch here that could allow reading them.
		SitelessRefuses: func(params Params) string {
			if params.String("unit") == "joinery-mail-gateway" {
				return "this machine has no site, and the mail apps gateway's journal names the members of the sites it serves, so it is not read here"
			}
			return ""
		},

		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  unitJournalScript,

			// Five positions, always five: the unit, the line count, the two
			// window integers and the marker, with "-" where the caller gave
			// none. Every one is an enum word or an integer already checked
			// against the spec above.
			ArgsFrom: unitJournalArgs,

			// The journal is the one thing in this vocabulary a script prints
			// that the script did not compose.

			StdinFrom: nil,
		},

		// Short. Two local reads; the script bounds each at 20 seconds.
		Timeout: 1 * time.Minute,
	})
}

// unitJournalUnits is the closed list, and a MIRROR of the UNITS array in
// unit_journal.sh and of UNIT_JOURNAL_UNITS on the plane. Three copies on
// purpose: the plane offers the list, this validates against it, and the node
// refuses anything outside it whatever the other two say.
//
// Four of the five units the Host card names (sshd is not among them and is
// not added: its journal is a record of who connected from where, which is
// exactly what host_report refuses to carry), the agent itself, the
// housekeeping units that turn up failed on an ordinary Debian box, the
// mail apps gateway (host_report's mail_gateway), and the host converger, whose
// journal is the only record of which installer failed a run on a host with a
// data root (host_converger.last says only that one did); and the platform's
// own timed services (the look for security fixes, the package fix builds, the
// replacement of site containers, the outbound limits), which name packages,
// sites and versions and no member.
var unitJournalUnits = []string{
	"fail2ban",
	"apache2",
	"cron",
	"postgresql",
	"joinery-agent",
	"man-db",
	"unattended-upgrades",
	"logrotate",
	"apt-daily",
	"apt-daily-upgrade",
	"fstrim",
	"e2scrub_all",
	"joinery-mail-gateway",
	"joinery-host-converger",
	"joinery-security-check",
	"joinery-package-fix-auto",
	"joinery-site-refresh",
	"joinery-limits",
}

// unitJournalCountMarkers is the closed list of things `count` counts, and a
// MIRROR of the MARKERS in unit_journal.sh and of UNIT_JOURNAL_COUNT_MARKERS
// on the plane. A marker is a name here and a compiled pattern in the script:
//
//	not_run           a root script the platform refused to run as root
//	installer_failed  an installer the runner reported as failed
//	exit_70           a process that ended with exit status 70
var unitJournalCountMarkers = []string{"not_run", "installer_failed", "exit_70"}

// unitJournalArgs composes the script's five arguments, and refuses the one
// combination the parameter ranges cannot: a window of more than an hour that
// would return lines.
func unitJournalArgs(_ context.Context, _ *ExecEnv, params Params) ([]string, error) {
	slot := func(name string) string {
		if !params.Has(name) {
			return "-"
		}
		return strconv.FormatInt(params.Int(name), 10)
	}
	count := "-"
	if params.Has("count") {
		count = params.String("count")
	}
	if count == "-" && params.Has("window_minutes") && params.Int("window_minutes") > unitJournalMaxWindowMinutes {
		return nil, refusedf("window_minutes is at most %d when lines are returned; a longer window is for count",
			unitJournalMaxWindowMinutes)
	}
	return []string{params.String("unit"), slot("lines"), slot("ago_minutes"), slot("window_minutes"), count}, nil
}

const (
	// unitJournalMaxAgoMinutes is a week: how far back a window may end, and
	// how long a counted window may be.
	unitJournalMaxAgoMinutes = 10080

	// unitJournalMaxWindowMinutes is the longest window lines are read from.
	unitJournalMaxWindowMinutes = 60

	// unitJournalMaxLines is the agent's cap; the script clamps to the same
	// figure, and the plane offers no more.
	unitJournalMaxLines = 200

	// unitJournalScript is the shipped reader, site-root relative. A constant
	// so the test asserts the same string the registration uses.
	unitJournalScript = "maintenance_scripts/sysadmin_tools/unit_journal.sh"
)
