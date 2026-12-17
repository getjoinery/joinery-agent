package primitives

import (
	"regexp"
	"time"
)

// kernel_module: whether ONE named kernel module is loaded on this machine,
// and which loaded modules hold it.
//
// The word specs/agent_recipes_and_vocabulary.md's running list asked for on
// 2026-12-17. Before tls joined the list of modules the kernel never loads
// (CVE-2026-145930), "does any machine here use it" was answered by SSH on
// four boxes and could not be answered on eight: file_head refuses
// /proc/modules, and rightly, because root reads real kernel addresses there.
//
// A SCRIPT WORD. What runs is
// maintenance_scripts/sysadmin_tools/kernel_module.sh, verified against the
// signed release manifest before it runs as root, with the one validated name
// as its only argument and no stdin.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md;
// the shape is reviewer2's privacy ruling of 2026-12-17, which refused a list
// of every loaded module as a standing hardware inventory of the machine).
//
// What is the worst a compromised management node can do with this word?
// Ask about one module name at a time and learn, for each, whether it is
// loaded and which modules are built on it. Asked for enough names that is
// the machine's hardware and what is plugged into it (a network card's
// driver, USB storage, a webcam, a VPN): configuration, not a site's content,
// its members or a secret, and each name is a job the node records. It asks
// no leave of the owner's log-access switch: that switch is for what may
// hold personal information (owner, 2026-12-17), and a module's name holds
// none.
//
// What it cannot do:
//
//   - List. One `module`, a kernel module's name: letters, digits, _ and -,
//     at most 64. No pattern, no wildcard, no second name; the script reads
//     the one line of /proc/modules whose first column is exactly that name.
//   - Read an address. Columns 3 and 4 of that line only: the holder count
//     and the holders' names. Never a size, a state, a taint flag or a load
//     address, and never /sys/module, so no module's parameters.
//   - Read a file. The name is matched against /proc/modules, the running
//     kernel's modules.builtin and modules.dep, and the machine's never-load
//     file, each answered as yes or no. It is never a path, and it cannot
//     hold a slash or a dot.
//   - Read another party's kernel. Inside a container the kernel is the
//     host's; the script reads nothing there and says so.
//   - Flood the plane. Sixteen holder names, then a count.
//   - Change anything. It loads nothing and unloads nothing: asking about a
//     module never makes the kernel load it.
//
// Not redacted: every value is yes or no, a number, or a module name the
// script held to the pattern.
//
// OBSERVE, and the classification does real work: a node whose policy accepts
// only observe words has to be able to trust that this one writes nothing.
func init() {
	Register(Primitive{
		Name:        "kernel_module",
		Class:       ClassObserve,
		Machine:     true,
		Description: "Whether one named kernel module is loaded on this machine, whether its kernel has it built in or could load it, how many things hold it and which loaded modules among them (16 names at most), and whether the machine's never-load file refuses it; never another module, a size or an address.",
		Params: []ParamSpec{
			{Name: "module", Type: ParamString, Required: true, MaxLen: kernelModuleMaxName, Pattern: kernelModuleName},
		},

		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  kernelModuleScript,
			Args:        []string{"{module}"},
			StdinFrom:   nil,
		},

		// Four file reads.
		Timeout: 1 * time.Minute,
	})
}

// kernelModuleScript is the shipped reader, site-root relative. A constant so
// the test asserts the same string the registration uses.
const kernelModuleScript = "maintenance_scripts/sysadmin_tools/kernel_module.sh"

// kernelModuleMaxName is the longest module name asked about; the kernel's own
// limit is 56.
const kernelModuleMaxName = 64

// kernelModuleName is a kernel module's name and nothing else. The script
// holds its argument to the same pattern.
var kernelModuleName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
