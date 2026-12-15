package primitives

// site_validations: run every settings check this site's Run All Validations
// buttons run, and answer one status and one reason word per check
// (specs/site_validations_report.md WP3).
//
// Whether each Stripe and PayPal key opens and each Stripe webhook endpoint
// carries the events the site needs, live and test; the mail services and the
// From domain's SPF, DKIM and DMARC; Composer; and, on a management node that
// sells hosting, whether a hosted order can be fulfilled.
//
// IT INVOKES THE NODE'S OWN SHIPPED SCRIPT, as site_census does. The checks
// are the site's own code (SiteValidations), so a new check needs a site
// release, not an agent one.
//
// OBSERVE: it changes nothing on the node. It asks the site's own providers
// read-only questions with the site's own keys (each call is listed in the
// spec); PayPal's check mints an access token that the site throws away.
//
// What leaves the node is held twice. The site's SiteValidations::run()
// rebuilds every row from the checking classes' declared words (an id, a
// status of four, a reason word, detail words from literal lists), and the
// script keeps everything else off stdout and stderr. Here, KeepSpec keeps
// the checks unmasked (a reason word or an event name could look like
// something the redactor masks) and masks everything else as every script
// word's output is.
//
// The site's own configuration, not member data: not behind the log access
// switch.
//
// No parameters: the plane cannot choose a check, a key or a provider.
//
// On a quiet site (a dormant copy, a frozen source) the web user reaches
// nothing, and each provider check answers fail / unreachable. It does not
// set ReachesStorage, which carries storage hosts only: a site that is not
// serving has no need of its providers checked.

import "time"

func init() {
	Register(Primitive{
		Name:        "site_validations",
		Class:       ClassObserve,
		Description: "Run this site's settings checks (payment keys and webhooks, mail, Composer, hosting) and answer a status and a reason word for each.",
		Params:      nil,
		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",
			ScriptPath:  "maintenance_scripts/sysadmin_tools/site_validations.php",
			Keep: &KeepSpec{Answer: &AnswerSpec{
				Keys:  []string{"version", "checks"},
				Paths: []string{"checks"}, // ids, statuses, reasons and detail words, each declared by the site's release
			}},
			Args: []string{},

			// As the site's web user, never root: this script loads the site,
			// so it runs the site's code with the site's keys.
			AsSiteUser: true,
		},
		// A dozen provider calls, each with its own ten-second limit.
		Timeout: 2 * time.Minute,
	})
}
