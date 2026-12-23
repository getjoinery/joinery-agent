package primitives

import "time"

// host_report: the machine this agent runs on, as one bounded JSON object —
// failed units, the expected units and their state, fail2ban's jails and how
// many addresses each has banned, how many SSH logins failed in the last day,
// sshd's password and root-login posture, disk, memory, swap, whether a reboot
// is pending, when unattended-upgrades last ran, and the operating system with
// the release upgrade Ubuntu's own daily check last offered.
//
// It is the first observe word of specs/agent_tier1_recipes.md, and it is
// deliberately NOT part of check_status (settled question Q2 there). They
// differ in subject: check_status is the SITE — web-root disk, load, the
// Joinery version, the database list, the certificate — with keys pinned to
// the management API's stats endpoint. host_report is the MACHINE: units,
// jails, sshd, the journal, reboot-required, unattended-upgrades. It repeats
// disk, memory and swap on purpose, so a recipe reads one word per check; that
// overlap is by design and is not to be deduplicated.
//
// A SCRIPT WORD, not an embedded one, because of the gate: only script.go may
// start a process, and this word needs systemctl, fail2ban-client, sshd -T and
// journalctl. So the whole of what runs is maintenance_scripts/sysadmin_tools/
// host_report.sh, shipped in the platform tree, verified against the signed
// release manifest before it runs as root, with no argv and no stdin. The
// agent's part is this registration; the shape of the answer is the script's,
// and tests/integration/host_report_gate.sh on the platform pins it.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can do with this word?
// Learn the node's sshd posture, which jails run and how full they are, and
// which units have failed — reconnaissance. The owner accepted that on
// 2026-09-13 (agent_tier1_recipes.md, "Accepted risk" under Burn-in) as the
// price of the Host card: the accepted-limits table already grants the plane
// sight of the machine, and a card that cannot see sshd or fail2ban cannot say
// whether the guard in front of the host is standing.
//
// What it cannot do:
//
//   - Steer anything. NO PARAMETERS: not a unit name, not a jail, not a line
//     count, not a path. Params is nil, so a job carrying any field at all is
//     refused on the node before the script is reached, and Args is nil, so
//     there is no argv element for a future edit to make wire-supplied.
//   - Read what it likes. The script reads a COMPILED list of facts and prints
//     a COMPILED set of keys; there is no "read this file" and no "run this
//     unit's journal" here (unit_journal and file_head are later words with
//     closed lists of their own). What sshd -T prints is reduced to two
//     values; the config file itself never travels.
//   - Change anything. Every command the script runs is a read: systemctl
//     show/list-units, fail2ban-client status, sshd -T, journalctl, df, /proc,
//     stat. The sshd posture is reported, never written.
//   - Learn who is attacking the node, or from where. The SSH auth-failure
//     figure is a COUNT and nothing else — no usernames, no source addresses,
//     ever. The spec records that line, and the platform gate pins the script
//     to it: a report whose journal section carries anything but a number
//     fails the gate.
//   - Flood the plane. Every list is capped in the script (20 units, 20 jails),
//     every string is capped, a fact the script cannot read is the string
//     "unknown" for that key and never an error for the whole report, and the
//     framework's output cap (ReportOutputBytes, 112 KiB) sits above all of it
//     as a backstop that is never the thing that bounds the answer.
//
// OBSERVE, and that classification is doing real work: a node whose policy
// accepts only observe words has to be able to trust that this one writes
// nothing, and it does not.
func init() {
	Register(Primitive{
		Name:        "host_report",
		Class:       ClassObserve,
		Machine:     true,
		Description: "Failed units, expected units, fail2ban jails, SSH auth-failure count, sshd posture, disk, memory, swap, reboot-required, unattended-upgrades, operating system and offered release upgrade: the machine, as one bounded JSON object.",

		// Empty on purpose. See the review above: every parameter not declared
		// here is one the plane can never abuse.
		Params: nil,

		Script: &ScriptSpec{
			Interpreter: "/bin/bash",

			// Site-root relative, outside public_html: sysadmin_tools ships
			// whole in the core archive, so it resolves to the manifest at the
			// site root and is verified there before it runs as root. On a
			// siteless machine it resolves against the support bundle, which
			// lists it for the same reason.
			ScriptPath: hostReportScript,

			// On the publishing box a commit to the script is on disk before
			// the publish that signs it, and the report has to go on: a
			// reboot asked for meanwhile is recognised by it. So the last
			// signed copy runs, with signed copies of what it reads beside
			// itself (signed_copy.go).
			KeepSignedCopy: true,
			SignedCopyWith: hostReportReads,
			Keep: &KeepSpec{Answer: &AnswerSpec{
				Keys: []string{"generated_at", "os", "disk"},
				// Host configuration the plane compares or stores: root's
				// authorised keys, the data root's escrow facts, the filter's hash,
				// the base image the site containers were built from.
				Paths: []string{
					// The machine's own public addresses: its answer to
					// where it is, not anything about a person.
					"addresses",
					"root_ssh.keys.fingerprint",
					"root_ssh.keys.key",
					"root_ssh.keys.comment",
					"data_root_encryption.identity",
					"data_root_encryption.holder",
					"data_root_encryption.recipient_fingerprint",
					"data_root_encryption.box_fingerprint",
					"data_root_encryption.box_sealed",
					"site_security.filter",
					"sshd.allow_users",
					"sshd.deny_users",
					"sshd.password_authentication",
					"site_refresh.base_id",
					"site_refresh.holds.base",
				},
			}},

			// No argv at all, and no stdin. The script reads nothing from its
			// caller; a channel that exists is a channel someone will find a
			// use for.
			Args:      nil,
			StdinFrom: nil,

			// A hundred sites outgrow the ordinary 64 KiB: their largest
			// answer, every figure a number and each site failing its code
			// check, is some 91 KiB (the platform's host_report_gate holds it
			// under this ceiling with 4 KiB to spare).
			OutputBytes: ReportOutputBytes,
		},

		// Short. Every read the script makes is local and answers in
		// milliseconds; the one that can stall is journalctl over a large
		// journal, and a report still running after a minute is a report the
		// caller should stop waiting for. The script itself bounds each
		// command tighter than this.
		Timeout: 1 * time.Minute,
	})
}

// hostReportScript is the shipped report, site-root relative. A constant so the
// test asserts the same string the registration uses rather than a copy that
// can drift.
const hostReportScript = "maintenance_scripts/sysadmin_tools/host_report.sh"

// hostReportReads is what the script takes from its own tree. It sources the
// first two; from the other two it reads a line or two (a site's capabilities,
// the data root script's version and the services it names). Each is verified
// with the script before a run. A file the script starts to read belongs here
// too: one that is not is run unchecked from the tree, and the kept copy runs
// without it. It also belongs in the support bundle (SupportBundlePublisher on
// the platform), which a machine with no site runs from.
var hostReportReads = []string{
	"maintenance_scripts/install_tools/_site_engine.sh",
	"maintenance_scripts/install_tools/_kernel_settings.sh",
	"maintenance_scripts/install_tools/_site_run_spec.sh",
	"maintenance_scripts/install_tools/joinery_data_root.sh",
}
