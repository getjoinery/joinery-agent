package primitives

import (
	"context"
	"time"
)

// php_sandbox_status and php_sandbox: the state of the PHP service's fence
// and of start-up binding on this machine, and the machine's off switch for
// both (specs/php_service_sandbox.md D8, WP6).
//
// The fence is a systemd settings file host_housekeeping.sh writes beside
// each PHP-FPM service once its conditions hold, and takes back when a site
// does not prove it can still write its folders. An operator needs two
// things no other word gives: to see why a machine is not fenced and what
// the fence has refused since PHP started, and to take the fence off a
// machine it is hurting without a login.
//
// TWO WORDS, ONE SCRIPT. What runs is
// maintenance_scripts/sysadmin_tools/php_sandbox.sh, verified against the
// signed release manifest before it runs as root, with one argument from a
// fixed set and no stdin. The look is its own word so a node whose policy
// accepts only observe words can still be asked.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// php_sandbox_status. What is the worst a compromised management node can
// learn? Whether PHP is fenced and binds libraries only at start-up, the
// one-line reason housekeeping left where it is not (a condition, the off
// switch, a failed proof and its release), the names of the site folders
// that have not proved themselves, when PHP last started, and per site
// folder a count of the error-log lines that say the fence refused a write.
// Machine facts: no log line leaves, only a count, so it asks no leave of
// the owner's log-access switch. NO PARAMETERS: it points nowhere.
//
// php_sandbox. What is the worst it can do with on and off?
//
//   - off takes the fence and start-up binding off this machine and keeps
//     them off. That is the harm to weigh: a caller who also holds another
//     way to run code inside PHP gets back what the fence took away. It does
//     not give that way; PHP stays the web user, with no sudo rule (those
//     files are removed whatever the switch says) and the parser jail in
//     place. The machine is then where every server was before the fence
//     existed, and its host report says "not fenced: switched off" to anyone
//     who looks.
//   - on removes the off switch and the marks a failed proof left, and
//     converges, which tries again. The worst case is the one the proof
//     exists for: PHP is restarted, a site fails to prove itself, and the
//     change is taken back within the proof's seconds. A caller can repeat
//     that, and each time costs the sites one PHP restart; a caller with
//     operate authority can already restart more than that.
//
// What neither can do:
//
//   - Choose what is written. The script writes one empty file or removes
//     three by fixed name; every settings file is host_housekeeping.sh's,
//     run through the host runner as host_converge runs it.
//   - Name a site, a path, a PHP version or a setting. ONE PARAMETER, an
//     enum of two.
//   - Ask a developer box for the fence: that is a file made on the machine.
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

	Register(Primitive{
		Name:        "php_sandbox",
		Class:       ClassOperate,
		Machine:     true,
		Description: "Take the PHP service's fence and start-up binding off this machine and keep them off (off), or remove that switch and the marks a failed proof left and try again (on). Either runs the host's housekeeping and answers with the state it left.",
		Params: []ParamSpec{
			{Name: "action", Type: ParamEnum, Required: true, Values: []string{"on", "off"}},
		},

		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  phpSandboxScript,
			ArgsFrom:    phpSandboxArgv,
			StdinFrom:   nil,
		},

		// One run of the host's housekeeping, as host_converge allows.
		Timeout: 15 * time.Minute,
	})
}

// phpSandboxScript is the shipped script, site-root relative. A constant so
// the tests assert the same string the registrations use.
const phpSandboxScript = "maintenance_scripts/sysadmin_tools/php_sandbox.sh"

// phpSandboxArgv is the one validated word, and nothing else.
func phpSandboxArgv(_ context.Context, _ *ExecEnv, params Params) ([]string, error) {
	action := params.String("action")
	if action != "on" && action != "off" {
		return nil, refusedf("php_sandbox takes on or off")
	}
	return []string{action}, nil
}
