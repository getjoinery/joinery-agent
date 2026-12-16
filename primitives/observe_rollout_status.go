package primitives

import "time"

// rollout_status: where this management node's own rollout of a release
// stands (specs/release_from_one_page.md WP4).
//
// The manager that asked for the rollout with request_publish reads the
// outcome here, and holds the next stage of its own rollout on it.
//
// WHAT LEAVES THE NODE: a status from five words (none, pending, running,
// completed, halted), four counts (passed, failed, skipped, left_out) and a
// reason from five words. No node name and no free text: the nodes this node
// serves are its own business, and on a node that hosts customers they are
// customers' sites. The site's RolloutReport::answer() builds the answer from
// those fixed lists; KeepSpec keeps exactly those keys.
//
// OBSERVE: it reads one setting and one rollout record.
func init() {
	Register(Primitive{
		Name:        "rollout_status",
		Class:       ClassObserve,
		Description: "Where this management node's own rollout of a release stands: a status word, four counts and a reason word.",
		Params: []ParamSpec{
			{Name: "version", Type: ParamString, Required: true, MaxLen: 32, Pattern: releaseVersionPattern},
		},
		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",
			ScriptPath:  rolloutStatusScript,
			Args:        []string{"{version}"},
			Keep: &KeepSpec{Answer: &AnswerSpec{
				Keys:  []string{"status", "passed", "failed"},
				Paths: []string{"status", "passed", "failed", "skipped", "left_out", "reason"},
			}},
			AsSiteUser: true,
		},
		Timeout: 1 * time.Minute,
	})
}

// rolloutStatusScript ships with the server_manager plugin.
const rolloutStatusScript = "public_html/plugins/server_manager/includes/rollout_status.php"
