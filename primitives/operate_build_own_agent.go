package primitives

import (
	"context"
	"strings"
	"time"
)

// build_own_agent: this machine builds the agent from the agent's own source
// and restarts into it. No release is made and nothing is offered to another
// machine.
//
// It exists for the publishing box, which takes no SSH: its agent is the only
// way in, and a new agent used to reach it only as a side effect of a publish
// that got far enough. With this word a fix in the agent has a road that does
// not need the publisher, a clean checkout or a release. The Upgrades page
// has a button for it, and a publish queues it ahead of itself, so the
// publish runs under the newest agent.
//
// NO PARAMETER. Everything it uses is on the machine or comes from where the
// agent's source checkout was cloned from: a job can name no folder, no
// commit and no address. It runs in the agent's own code (ExecEnv.
// BuildOwnAgent, the agent's own_build.go) and reads no file of the site's
// tree, so it works on the day the tree's code is the part at fault.
//
// It does something only where the site's code folder is a git checkout of an
// ordinary account, with the agent's source checked out in that account's
// home. A site installed from a release has no checkout, and there the word
// says so and changes nothing, whoever sends it.
//
// ORDER. Will anything start this agent again (restart_agent's question)?
// Then the build, which installs on trial. Then the restart is asked for, and
// the job loop exits once the result is posted. The restart is asked for
// whenever a binary went in and never otherwise: a new binary beside a
// process that goes on running the old one is the one state this must not
// leave.
func init() {
	Register(Primitive{
		Name:        "build_own_agent",
		Class:       ClassOperate,
		Description: "Build this machine's agent from the agent's own source and restart into it. No release is made.",
		Run:         runBuildOwnAgent,
		// The clone is seconds and a compile from a warm cache under a
		// minute; a cold cache fetches the compiler and every module first.
		// The plane's claim budget (ManagementJob::PRIMITIVE_CLAIM_BUDGETS)
		// stays above this.
		Timeout: 15 * time.Minute,
	})
}

func runBuildOwnAgent(ctx context.Context, env *ExecEnv, _ Params) (map[string]interface{}, error) {
	return buildOwnAgentUnder(ctx, env, liveSupervision())
}

// buildOwnAgentUnder is the body, with the supervision facts as an argument
// so the refusal can be exercised.
func buildOwnAgentUnder(ctx context.Context, env *ExecEnv, s supervision) (map[string]interface{}, error) {
	if env.BuildOwnAgent == nil {
		return nil, refusedf("this machine does not build its own agent: it has no site whose code folder it could build from")
	}
	found := s.restarters()
	if len(found) == 0 {
		return nil, refusedf(
			"this agent will not replace itself: nothing on this node would start it again. " +
				"systemd is not supervising this process (or its unit does not restart it), and the cron " +
				"keepalive is not installed or not executable")
	}

	said, installed, err := env.BuildOwnAgent(ctx)
	result := map[string]interface{}{
		"output":    strings.Join(said, "\n"),
		"installed": installed,
	}
	if installed {
		// Whatever err says: the binary on disk is the new one.
		requestRestart(strings.Join(found, " and "))
		result["restarting"] = true
		result["restarted_by"] = found
		return result, nil
	}
	return result, err
}
