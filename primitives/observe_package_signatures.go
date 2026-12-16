package primitives

// package_signatures: what this site's own signature check says of its code,
// one word for core and one for each plugin and theme folder
// (specs/agent_recipes_and_vocabulary.md, the 2026-12-10 row).
//
// It exists because a decided change waits on one fact about the fleet: that
// no Joinery package on a healthy node answers unknown_key. Nothing could say
// it. A host that does not refuse unsigned code runs no code check, so its
// host_report answers "none", and the publishing box judges nothing.
//
// IT INVOKES THE NODE'S OWN SHIPPED SCRIPT, as site_validations does. The
// verdicts are the site's own code (PackageSignature, the same class an
// install and an upgrade ask), so a new verdict needs a site release, not an
// agent one.
//
// OBSERVE: it hashes the site's code and reads the plugin and theme
// registries. It refuses nothing, installs nothing, removes nothing.
//
// What leaves the node is held twice. The site's PackageSignatureReport::run()
// sends a verdict as a word from a closed list, never the verifier's
// sentence (which names a file and part of a key); it sends a folder's name
// only when the site knows the folder as a package (a registry row or its own
// manifest) and the name has a package's shape, and counts every other folder
// by kind and verdict; it caps the named rows at 200. The script keeps
// everything else off stdout and stderr. Here, KeepSpec keeps the answer's
// declared keys unmasked (a package's name could look like something the
// redactor masks) and masks everything else as every script word's output is.
//
// Never a key, a key id, a fingerprint, a path or a file name.
//
// The site's own code, not member data: not behind the log access switch.
//
// No parameters: the plane cannot choose a folder, a key file or a site root.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can do with this word?
// Make the site hash its whole code tree again and again as the web user,
// and learn which packages the site has installed and whether each is signed.
// The node itself does not space the asks: an honest management node asks at
// most once in ten minutes (ObserveWordAsk::ONCE_IN_MINUTES), and a hostile
// one is bounded only by one job at a time and this word's time limit. The
// cost is reads of files the web user already serves; nothing is written.
//
// What it cannot do: point the check at a folder or a key file of its
// choosing, learn the name of a folder a person made by hand, read a key or
// a file name, or change what the site trusts (the verifier is asked for a
// verdict and never told to keep the keys a verdict proves).

import "time"

func init() {
	Register(Primitive{
		Name:        "package_signatures",
		Class:       ClassObserve,
		Description: "What this site's signature check says of its core and of each plugin and theme folder: one verdict word each, names only for folders the site knows as packages.",
		Params:      nil,
		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",
			ScriptPath:  "maintenance_scripts/sysadmin_tools/package_signatures.php",
			Keep: &KeepSpec{Answer: &AnswerSpec{
				Keys:  []string{"version", "core", "packages"},
				Paths: []string{"core", "packages", "unnamed"}, // verdict words, package names of a checked shape, counts
			}},
			Args: []string{},

			// As the site's web user, never root: this script loads the site,
			// so it runs the site's code.
			AsSiteUser: true,
		},
		// A hash of every file of the site's code; a few seconds on a large
		// site with a cold cache.
		Timeout: 5 * time.Minute,
	})
}
