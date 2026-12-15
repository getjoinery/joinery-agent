package primitives

import (
	"context"
	"fmt"
	"time"
)

// vault_unlocker_counts: how the site's encryption vaults are opened, as
// counts.
//
// After the passphrase rule (specs/agent_recipes_and_vocabulary.md,
// 2026-11-22) the question was how many accounts hold browser-held content
// under a root vault a passphrase still opens, and how many removed passphrase
// rows still hold a wrapped secret. On dev it was read with psql; on a node
// with no shell it stayed uncounted, because schema_probe gives a table's row
// count and nothing about what the rows are.
//
// HOSTILE-CALLER REVIEW (rule 5 of specs/agent_recipes_and_vocabulary.md).
//
// What is the worst a compromised management node can do with this word?
// Learn how many vaults and unlock rows the site has, by kind. What that is
// worth: the counts say which sites have a root vault a passphrase opens over
// browser-held content, and which still keep a removed passphrase's wrapped
// secret. Those are the places guessing a passphrase would pay if the site's
// database were taken as well. On a site with one or two accounts a count of
// one is also a fact about a known person. That is the honest worst case; the
// word gives no key, no blob and no name to guess against.
//
// What it cannot do:
//
//   - Choose what is counted. NO PARAMETERS. Three fixed statements, each one
//     row of count() aggregates.
//   - Read a row. No user id, vault id, key, salt, label or wrapped secret is
//     selected; the wrapped secret is compared with two compiled values (empty
//     and the scrubbed marker) inside the database and only the count leaves.
//   - Learn a scope's name. A plugin declares its own vault scopes, so a
//     scope's name is not one the release ships: vaults are counted as the
//     account vault, the root vault or a content vault, with how many
//     different content scopes there are. An unlock row's type is one of the
//     four the site writes, anything else counted as other.
//   - Change anything. SELECT only, on the site's own two tables.
//
// No owner switch: counts about the site's own records, no log text and no
// content.
func init() {
	Register(Primitive{
		Name:        "vault_unlocker_counts",
		Class:       ClassObserve,
		Description: "How the site's encryption vaults are opened, as counts: vaults by kind and by who holds the key, unlock rows by type and live or retired, accounts whose root vault a passphrase opens while they hold a content vault, and retired passphrase rows not yet scrubbed. No row, user or scope name is read.",

		// Empty on purpose. See the review above.
		Params: nil,

		Run:     runVaultUnlockerCounts,
		Timeout: 1 * time.Minute,
	})
}

// The account vault is the one the server can open ('user'); the root vault is
// the browser-held one every unlocker opens ('root'); any other scope is a
// content vault hanging off the root (the site's VaultScopes).
const (
	vaultCountsVaultsQuery = "SELECT" +
		" count(*) FILTER (WHERE uev_scope = 'user')," +
		" count(*) FILTER (WHERE uev_scope = 'root')," +
		" count(*) FILTER (WHERE uev_scope NOT IN ('user', 'root'))," +
		" count(DISTINCT uev_scope) FILTER (WHERE uev_scope NOT IN ('user', 'root'))," +
		" count(*) FILTER (WHERE uev_custody = 'server')," +
		" count(*) FILTER (WHERE uev_custody = 'client')," +
		" count(*) FILTER (WHERE uev_custody NOT IN ('server', 'client'))," +
		" count(DISTINCT uev_usr_user_id)" +
		" FROM uev_user_encryption_vaults AS every_vault"

	// A live row is not retired and holds a wrapped secret. A row that is not
	// retired and holds none is reserved: made in a request that did not
	// finish, and never an unlocker. A removed passphrase row is scrubbed: its
	// wrapped secret is replaced by the word 'scrubbed', so one that still
	// holds anything else is a blob left to guess against. A passphrase row
	// counts as in use only when its secret is neither empty nor scrubbed, as
	// the site's own rule reads it (VaultClientCustody).
	vaultCountsRowsQuery = "SELECT" +
		" count(*) FILTER (WHERE uew_unlocker_type = 'passkey' AND uew_delete_time IS NULL AND uew_wrapped_secret_key <> '')," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'passkey' AND uew_delete_time IS NOT NULL)," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'recovery' AND uew_delete_time IS NULL AND uew_wrapped_secret_key <> '')," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'recovery' AND uew_delete_time IS NOT NULL)," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'recovery' AND uew_delete_time IS NULL AND uew_wrapped_secret_key <> '' AND uew_is_used)," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'passphrase' AND uew_delete_time IS NULL AND uew_wrapped_secret_key NOT IN ('', 'scrubbed'))," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'passphrase' AND uew_delete_time IS NOT NULL)," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'root' AND uew_delete_time IS NULL AND uew_wrapped_secret_key <> '')," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'root' AND uew_delete_time IS NOT NULL)," +
		" count(*) FILTER (WHERE uew_unlocker_type NOT IN ('passkey', 'recovery', 'passphrase', 'root'))," +
		" count(*) FILTER (WHERE uew_delete_time IS NULL AND uew_wrapped_secret_key = '')," +
		" count(*) FILTER (WHERE uew_unlocker_type = 'passphrase' AND uew_delete_time IS NOT NULL AND uew_wrapped_secret_key NOT IN ('scrubbed', ''))" +
		" FROM uew_user_encryption_wrappings"

	// Accounts whose root vault a passphrase still opens, and who hold at
	// least one content vault: what the passphrase rule is about.
	vaultCountsPassphraseRootQuery = "SELECT count(DISTINCT r.uev_usr_user_id)" +
		" FROM uev_user_encryption_vaults r" +
		" JOIN uew_user_encryption_wrappings w ON w.uew_uev_user_encryption_vault_id = r.uev_user_encryption_vault_id" +
		" WHERE r.uev_scope = 'root' AND w.uew_unlocker_type = 'passphrase' AND w.uew_delete_time IS NULL AND w.uew_wrapped_secret_key NOT IN ('', 'scrubbed')" +
		" AND EXISTS (SELECT 1 FROM uev_user_encryption_vaults c WHERE c.uev_usr_user_id = r.uev_usr_user_id" +
		" AND c.uev_custody = 'client' AND c.uev_scope NOT IN ('user', 'root'))"
)

func runVaultUnlockerCounts(ctx context.Context, env *ExecEnv, p Params) (map[string]interface{}, error) {
	if env == nil || env.DB == nil {
		return nil, fmt.Errorf("this machine has no site database")
	}
	db, err := env.DB()
	if err != nil {
		return nil, fmt.Errorf("the site database is not answering: %v", err)
	}

	var account, root, content, contentScopes, server, client, custodyOther, accounts int64
	if err := db.QueryRowContext(ctx, vaultCountsVaultsQuery).Scan(
		&account, &root, &content, &contentScopes, &server, &client, &custodyOther, &accounts); err != nil {
		return nil, fmt.Errorf("counting the vaults: %v", err)
	}

	var passkeyLive, passkeyRetired, recoveryLive, recoveryRetired, recoveryUsed int64
	var passphraseLive, passphraseRetired, rootLive, rootRetired, typeOther, reserved, unscrubbed int64
	if err := db.QueryRowContext(ctx, vaultCountsRowsQuery).Scan(
		&passkeyLive, &passkeyRetired, &recoveryLive, &recoveryRetired, &recoveryUsed,
		&passphraseLive, &passphraseRetired, &rootLive, &rootRetired, &typeOther, &reserved, &unscrubbed); err != nil {
		return nil, fmt.Errorf("counting the unlock rows: %v", err)
	}

	var passphraseRoot int64
	if err := db.QueryRowContext(ctx, vaultCountsPassphraseRootQuery).Scan(&passphraseRoot); err != nil {
		return nil, fmt.Errorf("counting the accounts a passphrase opens: %v", err)
	}

	pair := func(live, retired int64) map[string]interface{} {
		return map[string]interface{}{"live": live, "retired": retired}
	}
	recovery := pair(recoveryLive, recoveryRetired)
	recovery["live_used"] = recoveryUsed
	return map[string]interface{}{
		"vaults": map[string]interface{}{
			"account":        account,
			"root":           root,
			"content":        content,
			"content_scopes": contentScopes,
			"held_by_server": server,
			"held_by_client": client,
			"held_by_other":  custodyOther,
			"accounts":       accounts,
		},
		"unlock_rows": map[string]interface{}{
			"passkey":    pair(passkeyLive, passkeyRetired),
			"recovery":   recovery,
			"passphrase": pair(passphraseLive, passphraseRetired),
			"root":       pair(rootLive, rootRetired),
			"other":      typeOther,
			"reserved":   reserved,
		},
		"passphrase_root_with_content":  passphraseRoot,
		"retired_passphrase_unscrubbed": unscrubbed,
	}, nil
}
