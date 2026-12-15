package primitives

import "time"

// update_database: run the site's own schema pass, and nothing else.
//
// Until this word, the only way to have a node bring its tables in line with
// the release it already runs was apply_update at that same release: a whole
// redeploy, its swap window included, for one ALTER TABLE
// (specs/agent_recipes_and_vocabulary.md, the 2026-10 row on jobs 7493 and
// 7496). This runs utils/update_database.php --upgrade the way an apply runs
// it after the swap: the tables and columns the site's data classes declare,
// the migrations not yet run, and the plugin sync. It installs no release.
//
// IT TAKES NO PARAMETERS. The node updates the database of the site it holds,
// from the code it holds. There is no table, migration or statement the
// management node could name.
//
// AS THE SITE'S WEB USER, never root. The pass loads every active plugin's
// data classes, migrations and sync hook, and root runs no plugin code
// (specs/root_loads_no_plugin_class.md); it is also how an apply runs it
// (upgrade.php, DeploymentHelper::asWebUser). Nothing in it needs root: it
// reads the site's own configuration and speaks to the site's own database.
//
// ONE AT A TIME is the script's own rule: it takes a database advisory lock
// and says so when another run holds it, an apply's included. The agent's job
// lock already keeps two jobs of this node apart.
//
// THE OUTPUT is masked whole, as apply_update's is and for the same reason: a
// migration that fails on a row can print that row's value. The one
// UPDATE_DATABASE_RESULT line (each migration with its outcome, each schema
// change as the updater worded it) is text the redactor adds no quote or
// backslash to, so it still parses on the management node.
func init() {
	Register(Primitive{
		Name:        "update_database",
		Class:       ClassOperate,
		Description: "Run the site's own schema pass (its tables, columns and migrations not yet run) for the release it already has, as the site's web user. Installs no release.",

		// Empty on purpose. See above.
		Params: nil,

		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",

			// Core ships utils/, so this resolves to the manifest at the site
			// root and is verified there before it runs.
			ScriptPath: updateDatabaseScript,

			// Fixed, not a parameter: --upgrade is the mode an apply uses (it
			// repairs a column whose type no longer matches), and it is what
			// makes the script print its result line. Never --verbose, whose
			// class-loading output overruns the transcript, and never
			// --cleanup, the only mode that drops a column. --upgrade drops
			// no column and no table; it does drop and rebuild a constraint or
			// an index whose definition changed, as an apply's pass does.
			Args: []string{"--upgrade"},

			AsSiteUser: true,
		},

		// An apply allows the whole upgrade an hour; the schema pass is the
		// part of it that can run long (an index built on a large table).
		// ManagementJob::PRIMITIVE_CLAIM_BUDGETS must stay above this.
		//
		// A run cut off here is killed with its whole process group. Its
		// database lock goes with its connection, but a statement already
		// sent can still finish on the server, so a run that timed out is
		// run again to see where the database stands.
		Timeout: 30 * time.Minute,
	})
}

// updateDatabaseScript is the site's schema updater, site-root relative.
const updateDatabaseScript = "public_html/utils/update_database.php"
