package primitives

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func vaultCountsAnswers() map[string]fakeRows {
	return map[string]fakeRows{
		"AS every_vault": {
			columns: []string{"a", "b", "c", "d", "e", "f", "g", "h"},
			rows:    [][]driver.Value{{int64(40), int64(12), int64(15), int64(2), int64(40), int64(27), int64(0), int64(41)}},
		},
		"FROM uew_user_encryption_wrappings": {
			columns: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"},
			rows:    [][]driver.Value{{int64(30), int64(4), int64(200), int64(50), int64(7), int64(3), int64(9), int64(15), int64(1), int64(0), int64(2), int64(5)}},
		},
	}
}

func TestVaultUnlockerCountsTakesNoParameters(t *testing.T) {
	p, ok := Lookup("vault_unlocker_counts")
	if !ok {
		t.Fatal("vault_unlocker_counts is not registered")
	}
	if p.Class != ClassObserve || len(p.Params) != 0 || p.Script != nil {
		t.Errorf("an observe word with no parameters that runs no script: class %v, %d params", p.Class, len(p.Params))
	}
	if _, err := Validate(p.Params, map[string]interface{}{"user_id": 7}); err == nil {
		t.Error("a parameter must be refused: nothing chooses what is counted")
	}
}

// The three statements select count() aggregates and nothing else: no id, key,
// salt, label or scope name can leave by them.
func TestVaultUnlockerCountsSelectsOnlyCounts(t *testing.T) {
	for name, q := range map[string]string{"vaults": vaultCountsVaultsQuery, "rows": vaultCountsRowsQuery, "passphrase root": vaultCountsPassphraseRootQuery} {
		list := q[len("SELECT"):strings.Index(q, " FROM ")]
		depth, start := 0, 0
		var items []string
		for i, c := range list {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 0 {
					items = append(items, strings.TrimSpace(list[start:i]))
					start = i + 1
				}
			}
		}
		items = append(items, strings.TrimSpace(list[start:]))
		for _, item := range items {
			if !strings.HasPrefix(item, "count(") {
				t.Errorf("%s: every selected value is a count, got %q", name, item)
			}
		}
		for _, banned := range []string{"INSERT", "UPDATE", "DELETE", "$1", "uew_label", "uev_public_key", "uev_salt", "uew_salt", "GROUP BY"} {
			if strings.Contains(q, banned) {
				t.Errorf("%s: the statement must not carry %q", name, banned)
			}
		}
	}
}

func TestVaultUnlockerCountsReportsEachCountInItsPlace(t *testing.T) {
	answers := vaultCountsAnswers()
	// The third statement also reads the vault table; its own text finds it.
	answers["count(DISTINCT r.uev_usr_user_id)"] = fakeRows{columns: []string{"a"}, rows: [][]driver.Value{{int64(6)}}}
	env := &ExecEnv{DB: fakeDB(answers, nil)}
	p, _ := Lookup("vault_unlocker_counts")
	out, err := p.Run(context.Background(), env, Params{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	want := `{"passphrase_root_with_content":6,"retired_passphrase_unscrubbed":5,` +
		`"unlock_rows":{"other":0,"passkey":{"live":30,"retired":4},"passphrase":{"live":3,"retired":9},` +
		`"recovery":{"live":200,"live_used":7,"retired":50},"reserved":2,"root":{"live":15,"retired":1}},` +
		`"vaults":{"account":40,"accounts":41,"content":15,"content_scopes":2,"held_by_client":27,"held_by_other":0,"held_by_server":40,"root":12}}`
	if string(raw) != want {
		t.Errorf("each count in its own place, and nothing but numbers:\n got %s\nwant %s", raw, want)
	}
}

func TestVaultUnlockerCountsFailsWhenATableCannotBeRead(t *testing.T) {
	env := &ExecEnv{DB: fakeDB(nil, errors.New("relation does not exist"))}
	p, _ := Lookup("vault_unlocker_counts")
	if out, err := p.Run(context.Background(), env, Params{}); err == nil {
		t.Errorf("an unreadable table is an error, never a site with no vaults: %v", out)
	}
	if _, err := p.Run(context.Background(), &ExecEnv{}, Params{}); err == nil {
		t.Error("a machine with no site database is refused")
	}
}
