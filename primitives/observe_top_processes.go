package primitives

import (
	"time"
)

// top_processes: what is using this machine's processor and memory right now,
// and what the kernel killed for want of memory lately.
//
// The word specs/agent_recipes_and_vocabulary.md's running list asked for on
// 2026-12-18. The publishing box sat at a load of 1.7 on its one processor
// for hours and its kernel killed three processes for memory; SSH is off
// there, check_status and host_report carry the load and a count of the
// kills, and no word could name the program or what was killed.
//
// A SCRIPT WORD. What runs is
// maintenance_scripts/sysadmin_tools/top_processes.sh, verified against the
// signed release manifest before it runs as root, with no argument and no
// stdin.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can do with this word?
// Learn which programs are running hardest on the machine and which hold the
// most memory, by their short names, the systemd unit each runs under and the
// system account it runs as; and which programs the kernel killed for memory
// in the last week. That is what the machine is doing, not a site's content,
// its members or a secret. It asks no leave of the owner's log-access switch:
// that switch is for what may hold personal information (owner, 2026-12-17),
// and a program's short name holds none.
//
// What it cannot do:
//
//   - Point anywhere. NO PARAMETERS: no process, no account, no pattern, no
//     count, no window. The script refuses any argument.
//   - Read a command line. A program's arguments can hold a password, a file
//     name or an address; /proc/PID/cmdline is never opened, nor an
//     environment, a working directory or an open file. What names a process
//     is the kernel's own short name for it, 15 characters at most, cut to
//     letters, digits and a few marks.
//   - Name a person. An account is named only when it is a system account (a
//     number below 1000); any other is "uid N".
//   - Follow a person. A login session's unit is "session.scope", without
//     its number, which counts logins since boot. No process number leaves.
//   - Read the journal. The kernel's own messages alone, and of those the
//     two lines it writes for a kill; what leaves each is when, the short
//     name, the unit and the memory held. Inside a container that record is
//     the host's and is not read.
//   - Flood the plane. Ten processes by processor, ten by memory, five
//     units, ten kills.
//   - Change anything. It stops nothing and re-prioritises nothing; it reads
//     /proc and the unit tree twice, three seconds apart.
//
// Not redacted: every value is yes or no, a number, or a name the script cut
// to a safe set.
//
// OBSERVE, and the classification does real work: a node whose policy accepts
// only observe words has to be able to trust that this one writes nothing.
func init() {
	Register(Primitive{
		Name:        "top_processes",
		Class:       ClassObserve,
		Machine:     true,
		Description: "What is using this machine's processor and memory right now: where the processor's time went over three seconds (user, system, waiting on the disk, taken by the host), the ten processes that used the most and the ten holding the most memory (the program's short name, its systemd unit, its system account, never a command line or a process number), the five busiest systemd units, and the processes the kernel killed for memory in the last seven days (ten at most).",

		// Empty on purpose. See the review above.
		Params: nil,

		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  topProcessesScript,
			Args:        nil,
			StdinFrom:   nil,
		},

		// Two passes over /proc three seconds apart, and one journal read the
		// script bounds at twenty seconds.
		Timeout: 1 * time.Minute,
	})
}

// topProcessesScript is the shipped reader, site-root relative. A constant so
// the test asserts the same string the registration uses.
const topProcessesScript = "maintenance_scripts/sysadmin_tools/top_processes.sh"
