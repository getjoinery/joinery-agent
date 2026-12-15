package primitives

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
)

func TestCollectCronHealthCountsTheTasks(t *testing.T) {
	provider := fakeDB(map[string]fakeRows{
		"FROM sct_scheduled_tasks WHERE sct_delete_time IS NULL": {
			columns: []string{"a", "b", "c", "d"},
			rows:    [][]driver.Value{{int64(57), int64(3), int64(2), int64(1)}},
		},
	}, nil)
	db, err := provider()
	if err != nil {
		t.Fatal(err)
	}
	health, ok := collectCronHealth(context.Background(), db)
	if !ok {
		t.Fatal("the counts should read")
	}
	if health["active"] != int64(57) || health["failing"] != int64(3) || health["never_run"] != int64(2) || health["missing"] != int64(1) {
		t.Errorf("each count takes its own column, in the query's order: %v", health)
	}
	if len(health) != 4 {
		t.Errorf("four numbers and nothing else, no task's name or message: %v", health)
	}
}

func TestCollectCronHealthIsNotMeasuredWhenTheTableCannotBeRead(t *testing.T) {
	provider := fakeDB(nil, errors.New("relation does not exist"))
	db, err := provider()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := collectCronHealth(context.Background(), db); ok {
		t.Error("an unreadable table is not measured, never a site whose tasks all pass")
	}
}
