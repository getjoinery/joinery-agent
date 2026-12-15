package primitives

import (
	"context"
	"database/sql"
)

// collectCronHealth counts the site's scheduled tasks by how each last ended
// (specs/agent_recipes_and_vocabulary.md, 2026-11-14: "is this node's cron
// healthy" was answered by reading the runner's raw log and counting by eye).
// cron_last_run already says when the runner last came round; this says what
// the tasks themselves did:
//
//	active     live tasks that are switched on
//	failing    of those, how many ended their last run in an error
//	never_run  of those, how many have never run
//	missing    live tasks whose code the site no longer has
//
// The runner stores the status word a task returned, as given. 'error' is the
// one failure word, the runner's own and every task's: the site's
// tests/unit/scheduled_task_status_words_test.php fails on a task that
// returns a word outside the known ones, and on this count reading another.
//
// Numbers only. No task's name, class, message or setting leaves the node
// here: a task's name is the plugin's and its last message is free text. False
// when the table cannot be read, which the plane reads as "not measured",
// never as a site whose tasks all pass.
func collectCronHealth(ctx context.Context, db *sql.DB) (map[string]interface{}, bool) {
	var active, failing, neverRun, missing int64
	err := db.QueryRowContext(ctx, "SELECT"+
		" count(*) FILTER (WHERE sct_is_active),"+
		" count(*) FILTER (WHERE sct_is_active AND sct_last_run_status = 'error'),"+
		" count(*) FILTER (WHERE sct_is_active AND sct_last_run_time IS NULL),"+
		" count(*) FILTER (WHERE sct_missing_since IS NOT NULL)"+
		" FROM sct_scheduled_tasks WHERE sct_delete_time IS NULL").Scan(&active, &failing, &neverRun, &missing)
	if err != nil {
		return nil, false
	}
	return map[string]interface{}{
		"active":    active,
		"failing":   failing,
		"never_run": neverRun,
		"missing":   missing,
	}, true
}
