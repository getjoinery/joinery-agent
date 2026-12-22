package primitives

import (
	"time"
)

// php_sandbox_status: the state of the PHP service's fence and of start-up
// binding on this machine (specs/php_service_sandbox.md D8, WP6).
//
// The fence is a systemd settings file host_housekeeping.sh writes beside
// each PHP-FPM service once its conditions hold, and takes back when a site
// does not prove it can still write its folders. An operator needs one thing
// no other word gives: why a machine is not fenced, and what the fence has
// refused since PHP started.
//
// A LOOK AND NOTHING ELSE. No word takes a fence off or puts one on:
// housekeeping does that by itself, a machine opts out with a file its own
// root makes, and a management node has no say in it.
//
// What runs is maintenance_scripts/sysadmin_tools/php_sandbox.sh, verified
// against the signed release manifest before it runs as root, with one fixed
// argument and no stdin.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can learn? Whether PHP is
// fenced and binds libraries only at start-up, the one-line reason
// housekeeping left where it is not (a condition, the off switch, a failed
// proof and its release), the names of the site folders that have not proved
// themselves, when PHP last started, and per site folder a count of the
// error-log lines that say the fence refused a write. Machine facts: no log
// line leaves, only a count, so it asks no leave of the owner's log-access
// switch. NO PARAMETERS: it points nowhere.
//
// Not redacted: every value is yes or no, a number, a name from a safe set,
// or text the script cut to letters, digits and a few marks.
func init() {
	Register(Primitive{
		Name:        "php_sandbox_status",
		Class:       ClassObserve,
		Machine:     true,
		Description: "Whether this machine's PHP service runs inside its fence and binds system libraries only at start-up; where it does not, the reason; a failed proof's release and reason; the sites that have not proved themselves; and per site a count of the writes the fence refused since PHP last started.",

		// Empty on purpose. See the review above.
		Params: nil,

		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  phpSandboxScript,
			Args:        []string{"status"},
			StdinFrom:   nil,
		},

		// It reads a few small files and counts lines in each site's error log.
		Timeout: 2 * time.Minute,
	})
}

// phpSandboxScript is the shipped script, site-root relative. A constant so
// the test asserts the same string the registration uses.
const phpSandboxScript = "maintenance_scripts/sysadmin_tools/php_sandbox.sh"
