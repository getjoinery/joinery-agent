package primitives

import (
	"encoding/json"
	"math"
	"regexp"
	"time"
)

// backup_run: take this node's backup and upload it to the management node's
// storage target. The first operate primitive, and the first script-invoking
// one (§6 Phase 2 ordering, §4 inventory).
//
// It invokes the same script the SSH path invokes — utils/run_backup.php
// --profile=manager, config on stdin — so the backup ENGINE is untouched: same
// chains, same envelope, same restore semantics. What changes is everything
// around it. The plane no longer composes a shell command; it names a primitive
// and supplies declared, bounded parameters. The node verifies the script
// against the signed release manifest before running it as the site's web user. And the
// parameter list below is the whole vocabulary — anything else is refused here,
// not passed through.
//
// A4 IS ENFORCED BY THE PARAMETER LIST, not by a check that has to run.
// The plane must never supply encryption key material: sealing to a public key
// always appears to succeed, so a compromised plane could silently re-seal
// every node's next backup — the whole database, all mail — to an attacker's
// key. Under the old shape, refusing that meant BackupRunner inspecting a config
// the plane composed. Here there is no parameter through which a key could
// arrive: recovery_public_key, recovery_private_key, recovery_fpr and recipients
// are not declared, so a job carrying one is refused as out-of-vocabulary before
// any of this runs. The node seals to its own proven key, read locally, and a
// node with no proven key refuses loudly — both of which remain the engine's job.
//
// The storage credential IS supplied by the plane, and that is the intended
// asymmetry: the bucket belongs to the management node, the encryption key
// belongs to the node. It travels on stdin rather than argv precisely so it does
// not appear in ps on every node on every run.
func init() {
	Register(Primitive{
		Name:        "backup_run",
		Class:       ClassOperate,
		Description: "Run this node's backup to the management node's storage target.",
		// A frozen source's final backup is the switch-over's last copy. Never
		// on a dormant copy: it would back up into its source's chain.
		Quiet: QuietSwitchover,
		Params: []ParamSpec{
			// What to back up, and how. Enums rather than strings: the engine
			// branches on these, and an unexpected value should be refused at
			// the boundary rather than defaulted somewhere inside.
			{Name: "type", Type: ParamEnum, Required: true, Values: []string{"project", "database"}},
			{Name: "mode", Type: ParamEnum, Required: true, Values: []string{"chain", "full"}},

			// Where it goes. The slug becomes a bucket path segment, so it is
			// pattern-bound to what can safely be one.
			{Name: "target_name", Type: ParamString, Required: true, MaxLen: 128},
			{Name: "provider", Type: ParamString, Required: true, MaxLen: 32, Pattern: regexp.MustCompile(`^[a-z0-9_-]+$`)},
			{Name: "bucket", Type: ParamString, Required: true, MaxLen: 255},
			{Name: "path_prefix", Type: ParamString, Required: true, MaxLen: 255},
			{Name: "slug", Type: ParamString, Required: true, MaxLen: 64, Pattern: regexp.MustCompile(`^[A-Za-z0-9_-]+$`)},

			// The storage credential. Bounded and base64-shaped; never logged,
			// never in argv, never in the result.
			{Name: "credentials_b64", Type: ParamString, Required: true, MaxLen: 8192, Pattern: regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)},

			// Retention and chain policy. Bounded so a wire value cannot ask for
			// a decade of local copies on a node's disk.
			{Name: "full_interval_days", Type: ParamInt, Min: 1, Max: 365},
			{Name: "keep_local_days", Type: ParamInt, Min: 0, Max: 365},
			{Name: "delete_local_after_upload", Type: ParamBool},

			// The object store — the site's offloaded files, copied to the
			// management node's shelf by the run (specs/implemented/backup_offloaded_files.md
			// § Rollout). `objects` is what makes the node store to that shelf
			// and hold local bytes for it; absent, the run behaves as it always
			// did. The node's write-only credential cannot list the shelf, so
			// what the shelf holds arrives as a signed link to the newest index
			// there, and the epoch envelopes a key rotation may need to re-seal
			// arrive as signed links too. Links, never a read credential: a
			// signature is bounded in time and in what it names.
			{Name: "objects", Type: ParamBool},
			{Name: "objects_index_url", Type: ParamString, MaxLen: 2048, Pattern: signedURLPattern},
			{Name: "epoch_envelope_urls", Type: ParamMap,
				MaxEntries: 64, MaxKeyLen: 32, MaxLen: 2048,
				KeyPattern: epochIDPattern,
				Pattern:    signedURLPattern},

			// What the management node's listing of the backup storage proved
			// absent (the storage check): the objects, as epoch/name, that this
			// run stores again from the site's copy, and the storage space the
			// listing was of, so the engine applies it only to a run that
			// writes there. Names only; the engine re-checks each against its
			// own layout and ignores the whole when either part is unreadable.
			// The two arrive together or not at all.
			{Name: "objects_missing_space", Type: ParamInt, Min: 1, Max: math.MaxInt32},
			{Name: "objects_missing", Type: ParamList,
				MaxEntries: objectsMissingMax, MaxLen: 300,
				Pattern: objectLocationPattern},
		},
		Script: &ScriptSpec{
			Interpreter: "/usr/bin/php",
			ScriptPath:  "public_html/utils/run_backup.php",
			// It writes only into backups/, the web user's folder (chainkey.go),
			// and no archive carries a root-only file (_backup_root_only_files.sh),
			// so it never runs as root.
			AsSiteUser: true,
			// A frozen source uploads its final backup (transferproxy.go).
			ReachesStorage: true,
			Args:           []string{"--profile=manager"},
			// The engine's config, composed here from validated parameters.
			StdinFrom: backupRunConfig,
		},
		// Matches the SSH step this replaces (S3Signer's transfer budget plus
		// room for the dump itself). A full project backup of a large node is
		// genuinely hours of work, and the deadline has to exceed the work or it
		// becomes a scheduled way to kill backups.
		Timeout: 4*time.Hour + 20*time.Minute,
	})
}

// objectLocationPattern: one stored object, epoch/name or epoch/namespace/name,
// as the engine's layout names it (BackupObjects::location_of).
var objectLocationPattern = regexp.MustCompile(`^epoch-[0-9]{8}_[0-9]{6}/[^/\x00-\x1f]+(/[^/\x00-\x1f]+)?$`)

// objectsMissingMax: the most missing objects one run is told of. The
// management node sends at most a page that fits in a job; the rest ride later
// runs, after the next storage check.
const objectsMissingMax = 2000

// epochIDPattern: an object-store epoch, epoch-YYYYMMDD_HHMMSS, the only key
// the envelope-link map may carry.
var epochIDPattern = regexp.MustCompile(`^epoch-[0-9]{8}_[0-9]{6}$`)

// backupRunConfig renders the engine's config object from validated parameters.
//
// This is the ONLY place a config for run_backup.php is composed on this node,
// and it composes it from a fixed set of keys. The plane cannot add a key by
// sending one: an undeclared parameter never reaches here, and a declared one
// lands in exactly the field named below. That is what makes "the plane supplies
// no key material" a property of the shape rather than a rule someone enforces.
func backupRunConfig(params Params) (string, error) {
	config := map[string]interface{}{
		"target_name":     params.String("target_name"),
		"provider":        params.String("provider"),
		"bucket":          params.String("bucket"),
		"path_prefix":     params.String("path_prefix"),
		"credentials_b64": params.String("credentials_b64"),
		"slug":            params.String("slug"),
		"type":            params.String("type"),
		"mode":            params.String("mode"),
	}
	if params.Has("full_interval_days") {
		config["full_interval_days"] = params.Int("full_interval_days")
	}
	if params.Has("keep_local_days") {
		config["keep_local_days"] = params.Int("keep_local_days")
	}
	if params.Has("delete_local_after_upload") {
		config["delete_local_after_upload"] = params.Bool("delete_local_after_upload")
	}
	if params.Has("objects") {
		config["objects"] = params.Bool("objects")
	}
	if params.Has("objects_index_url") {
		config["objects_index_url"] = params.String("objects_index_url")
	}
	if params.Has("epoch_envelope_urls") {
		config["epoch_envelope_urls"] = params.Map("epoch_envelope_urls")
	}
	if params.Has("objects_missing") != params.Has("objects_missing_space") {
		return "", refusedf("objects_missing and objects_missing_space arrive together or not at all")
	}
	if params.Has("objects_missing") {
		config["objects_missing"] = map[string]interface{}{
			"space":     params.Int("objects_missing_space"),
			"locations": params.List("objects_missing"),
		}
	}

	body, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	return string(body), nil
}
