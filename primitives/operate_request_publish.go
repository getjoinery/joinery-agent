package primitives

import "time"

// request_publish: have this management node republish the release it was
// just handed, and roll it out to its own nodes
// (specs/release_from_one_page.md WP4).
//
// A node that is itself a management node, in its manager's rollout: the
// manager applied the release, and the nodes this one serves take theirs
// from here. This word files the node's own publish request, the same one
// its Upgrades page files (RootRequest kind publish_upgrade, carried out by
// root on the node), and records how far the node is to roll the release out
// once it is published there.
//
// ONE PARAMETER, AN ENUM OF THREE WORDS. Not a version: the node publishes
// the one it runs. Not notes: they are the release's own, read by the node
// from its upgrade source. Not a node list: the node's own plan decides who
// is in each stage. So what a manager chooses through this word is WHEN a
// node passes on what it already verified and runs, and how far; never what.
//
// THE REFUSALS ARE THE SITE'S. A site that writes its own releases, one that
// does not run exactly what it received, and one no other management node
// manages each refuse in the script (RolloutReport::request()), and root
// refuses the publish kind again on its own when it carries it out.
//
// OPERATE: it queues a publish and, with first or all, upgrades of the
// node's own nodes.
func init() {
	Register(Primitive{
		Name:        "request_publish",
		Class:       ClassOperate,
		Description: "Have this management node republish the release it runs and roll it out to its own nodes (none, the first in its order, or all).",
		Params: []ParamSpec{
			{Name: "deploy", Type: ParamEnum, Required: true, Values: []string{"none", "first", "all"}},
		},
		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",
			ScriptPath:  requestPublishScript,
			Args:        []string{"{deploy}"},
			Keep: &KeepSpec{Answer: &AnswerSpec{
				Keys:  []string{"ok", "published"},
				Paths: []string{"version", "published", "deploy", "reason"}, // a release number and words from fixed lists; the refusal's sentence stays masked
			}},
			// As the site's web user, never root: the script loads the site
			// and files a request; root's part is the request runner's.
			AsSiteUser: true,
		},
		Timeout: 1 * time.Minute,
	})
}

// requestPublishScript ships with the server_manager plugin.
const requestPublishScript = "public_html/plugins/server_manager/includes/request_publish.php"
