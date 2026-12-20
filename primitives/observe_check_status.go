package primitives

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// check_status is the migration's first primitive, and it is an observe one on
// purpose: it proves the channel harmlessly (§6, Phase 2 ordering).
//
// It answers the same questions the SSH path answered with eight shell steps
// and the management API answers in PHP, and it does so without running a
// single command — disk comes from statfs, memory and load and uptime from
// /proc, and the Joinery version and database list from the node's own
// database. The result keys match the management API's stats endpoint, so a node
// reached over this channel and a node reached over the API leave
// mgn_last_status_data looking the same — with ONE deliberate exception, the
// ssl_ keys below, which the API transport cannot ever produce because
// /etc/letsencrypt/live is root-only and PHP runs as the web user. That is not a
// parity bug to be closed; it is the first thing this transport can answer that
// the other structurally cannot, and pretending otherwise would mean either
// dropping a real answer or claiming the API could give it.
func init() {
	Register(Primitive{
		Name:        "check_status",
		Class:       ClassObserve,
		Machine:     true,
		Description: "The site's web root and domain, disk, memory, load, uptime, PostgreSQL liveness, Joinery version, database list, whether Server Manager is active, the site's plugins with their versions and what each plugin's host installer did here, the site's themes with their versions and which is active, how many of its scheduled tasks are switched on, failed their last run, have never run or have lost their code (counts, never a task's name), how many script policy refusals, database errors and exceptions its error table took in the last day, how the site sends mail (service, sending domains, SMTP host and port, whether its credential is set, never a credential), a fixed list of the site's own on/off and choice settings each reduced to its shape (never a setting that holds a key, an address or free text), the site's recorded plugin checks, the release keys the agent and the site trust, the PHP packages installed and whether each php-fpm runs the binary installed, the packages a package run left half done, and the state of the site's unseal daemon.",
		Params:      nil, // takes none, so any param at all is refused
		Run:         runCheckStatus,
	})
}

func runCheckStatus(ctx context.Context, env *ExecEnv, _ Params) (map[string]interface{}, error) {
	result := map[string]interface{}{}

	// Where this node's site lives, so the plane can fill a node record that
	// was made without one. A machine with no site reports none.
	if env.WebRoot != "" {
		result["web_root"] = env.WebRoot
	}
	// And its domain, so the plane can fill a node record made without a
	// site address (a node that joined on its own). Under the key the
	// management API's stats endpoint uses.
	if d := env.siteDomain(); d != "" {
		result["site_domain"] = d
	}

	target := env.WebRoot
	if target == "" {
		target = env.SiteRoot
	}
	if target != "" {
		collectDisk(target, result)
		if env.SiteRoot != "" {
			collectDiskAllowance(env.SiteRoot, result)
		}
	}
	collectMemory(result)
	collectLoad(result)
	collectUptime(result)
	collectCertificates(letsEncryptLiveDir, time.Now(), result)
	collectPHP(result)
	collectDpkgUnfinished(result)
	if env.DB != nil {
		collectDatabase(ctx, env, result)
	}
	// The release keys this machine's agent and site trust, so each step of a
	// key rotation is a check on every node (specs/release_key_rotation.md R6).
	// Root's record of the site's recovery key beside the site's own key, so
	// the management node can show both: the record is otherwise readable
	// only as root at the machine.
	if env.RecoveryKeyRecord != nil {
		if rec := env.RecoveryKeyRecord(); len(rec) > 0 {
			result["recovery_key"] = rec
		}
	}
	if env.ReleaseTrust != nil {
		if trust := env.ReleaseTrust(); len(trust) > 0 {
			result["release_trust"] = trust
		}
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("nothing could be collected on this node")
	}
	return result, nil
}

// diskAllowanceInForce: a site whose limit is in force sees its allowance plus
// 10% as its disk; one far bigger than that is the pool, seen because the
// limit is gone (DiskAllowance::IN_FORCE_FACTOR, the same rule).
const diskAllowanceInForce = 1.25

// collectDiskAllowance measures a site on a shared host against its own disk
// allowance, the way the management API's stats endpoint does (DiskAllowance):
// the host writes the allowance to {site root}/config/disk_allowance, and the
// disk the site's uploads folder shows is its XFS project, whose size is the
// hard limit (allowance plus 10%). Against that limit a full site reads 91%;
// against the allowance, where the site stops taking uploads and stored
// mail, it reads 100%. No file, an unreadable one, or a limit not in force
// leaves the web root's figures as they are.
func collectDiskAllowance(siteRoot string, result map[string]interface{}) {
	raw, err := os.ReadFile(filepath.Join(siteRoot, "config", "disk_allowance"))
	if err != nil {
		return
	}
	allowance, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || allowance == 0 {
		return
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(filepath.Join(siteRoot, "uploads"), &fs); err != nil {
		return
	}
	blockSize := uint64(fs.Bsize)
	total := fs.Blocks * blockSize
	if total == 0 || float64(total) > float64(allowance)*diskAllowanceInForce {
		return
	}
	used := total - fs.Bavail*blockSize
	free := uint64(0)
	if used < allowance {
		free = allowance - used
	}
	result["disk_usage_percent"] = int(((used * 100) + allowance/2) / allowance)
	result["disk_total"] = formatSize(allowance)
	result["disk_used"] = formatSize(used)
	result["disk_available"] = formatSize(free)
}

// collectDisk reports the filesystem holding the web root, which is what a site
// operator actually cares about — "/" can be roomy while the site's volume is full.
func collectDisk(path string, result map[string]interface{}) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return
	}
	blockSize := uint64(fs.Bsize)
	total := fs.Blocks * blockSize
	// Available to an unprivileged writer — what df reports as "Avail", and
	// what PHP's disk_free_space returns. Used is derived from it rather than
	// from Bfree so that used + available == total: the management API's stats
	// endpoint does the same arithmetic, and this transport promising an
	// identical key set means promising identical numbers in it. Using Bfree
	// here instead silently counts the root-reserved blocks as used, and the
	// three figures stop adding up.
	available := fs.Bavail * blockSize
	if total == 0 {
		return
	}
	used := total - available
	result["disk_usage_percent"] = int(((used * 100) + total/2) / total)
	result["disk_total"] = formatSize(total)
	result["disk_used"] = formatSize(used)
	result["disk_available"] = formatSize(available)
}

// Where collectMemory reads. Variables so a test can point them at a fixture.
var (
	meminfoPath  = "/proc/meminfo"
	ownCgroupDir = "/sys/fs/cgroup"
)

// collectMemory reports the machine's memory, and inside a container the
// site's own: /proc/meminfo there is the shared server's, and says nothing
// about the site. A container's figures are its cgroup's, the way
// host_report.sh and the management API's stats endpoint read them: in use is
// everything the group holds but the inactive file cache (the kernel takes
// that back before it kills anything, as MemAvailable counts it), out of the
// group's limit, or out of the whole server where it has none, since that is
// then what it may use. Swap stays the server's: a container has no swap of
// its own.
func collectMemory(result map[string]interface{}) {
	raw, err := os.ReadFile(meminfoPath)
	if err != nil {
		return
	}
	var totalKB, availKB, swapTotalKB, swapFreeKB int64
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "MemTotal:"):
			totalKB = parseMeminfoKB(line)
		case strings.HasPrefix(line, "MemAvailable:"):
			availKB = parseMeminfoKB(line)
		case strings.HasPrefix(line, "SwapTotal:"):
			swapTotalKB = parseMeminfoKB(line)
		case strings.HasPrefix(line, "SwapFree:"):
			swapFreeKB = parseMeminfoKB(line)
		}
	}
	if totalKB <= 0 {
		return
	}
	totalMB := (totalKB + 512) / 1024
	freeMB := (availKB + 512) / 1024
	if usedBytes, limitBytes, ok := containerMemory(); ok {
		totalBytes := totalKB * 1024
		if limitBytes > 0 && limitBytes < totalBytes {
			totalBytes = limitBytes
		}
		totalMB = (totalBytes + 524288) / 1048576
		freeMB = totalMB - (usedBytes+524288)/1048576
		if freeMB < 0 {
			freeMB = 0
		}
	}
	result["memory_total_mb"] = totalMB
	result["memory_free_mb"] = freeMB
	if used := totalMB - freeMB; used > 0 {
		result["memory_used_mb"] = used
	} else {
		result["memory_used_mb"] = int64(0)
	}
	// Swap is reported even when there is none: a box running without swap
	// is a fact the dashboard shows, not a reading that failed to arrive.
	swapTotalMB := (swapTotalKB + 512) / 1024
	swapFreeMB := (swapFreeKB + 512) / 1024
	result["swap_total_mb"] = swapTotalMB
	if used := swapTotalMB - swapFreeMB; used > 0 {
		result["swap_used_mb"] = used
	} else {
		result["swap_used_mb"] = int64(0)
	}
}

// containerMemory is the site's own memory when this runs in a container:
// bytes in use, and the group's limit (0 for none). ok is false outside a
// container, or where the group's files cannot be read, and the caller then
// reports /proc/meminfo as it always has.
func containerMemory() (used int64, limit int64, ok bool) {
	if !RunsInContainer() {
		return 0, 0, false
	}
	current, err := readCgroupNumber(filepath.Join(ownCgroupDir, "memory.current"))
	if err != nil {
		return 0, 0, false
	}
	var inactive int64
	if raw, err := os.ReadFile(filepath.Join(ownCgroupDir, "memory.stat")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == "inactive_file" {
				inactive, _ = strconv.ParseInt(f[1], 10, 64)
				break
			}
		}
	}
	used = current - inactive
	if used < 0 {
		used = 0
	}
	if l, err := readCgroupNumber(filepath.Join(ownCgroupDir, "memory.max")); err == nil {
		limit = l // "max" (no limit) fails to parse and leaves 0
	}
	return used, limit, true
}

func readCgroupNumber(path string) (int64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
}

func parseMeminfoKB(line string) int64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	n, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func collectLoad(result map[string]interface{}) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return
	}
	for i, key := range []string{"load_1m", "load_5m", "load_15m"} {
		if v, err := strconv.ParseFloat(fields[i], 64); err == nil {
			result[key] = v
		}
	}
}

func collectUptime(result map[string]interface{}) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 1 {
		return
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs <= 0 {
		return
	}
	result["uptime"] = formatUptime(int64(secs))
}

// collectDatabase asks the node's own database the three questions the SSH path
// used psql for. Read-only, and every statement is a fixed literal.
func collectDatabase(ctx context.Context, env *ExecEnv, result map[string]interface{}) {
	// Resolving can fail outright now — the agent starts without a database and
	// keeps running through an outage. "Not accepting connections" is exactly
	// what the operator needs to see in that case, and it is a finding, not an
	// error: this collector's job is to report the node's health, and an
	// unreachable database IS the health report.
	db, err := env.DB()
	if err != nil || db == nil {
		result["postgres_status"] = "not accepting connections"
		return
	}

	var current string
	if err := db.QueryRowContext(ctx, "SELECT current_database()").Scan(&current); err != nil {
		result["postgres_status"] = "not accepting connections"
		return
	}
	result["postgres_status"] = "accepting connections"
	result["current_db"] = current

	rows, err := db.QueryContext(ctx,
		"SELECT datname FROM pg_database WHERE datistemplate = false AND datname NOT IN ('postgres') ORDER BY datname")
	if err == nil {
		defer rows.Close()
		var names []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err == nil {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			// db_list, not "databases": this key is read by the node overview and
			// is produced under that name by BOTH the management API's stats
			// endpoint and the SSH path's DB: lines. Reporting the same fact
			// under a different name meant the plane measured it fresh, stored it
			// where nothing reads, and carried the stale SSH value forward
			// forever. This file's own contract is that its keys match the stats
			// endpoint's.
			result["db_list"] = names
		}
	}

	var version string
	if err := db.QueryRowContext(ctx,
		"SELECT stg_value FROM stg_settings WHERE stg_name = 'system_version'").Scan(&version); err == nil && version != "" {
		result["joinery_version"] = version
	}

	var cronLastRun string
	if err := db.QueryRowContext(ctx,
		"SELECT stg_value FROM stg_settings WHERE stg_name = 'scheduled_tasks_last_cron_run'").Scan(&cronLastRun); err == nil && cronLastRun != "" {
		result["cron_last_run"] = cronLastRun
	}
	// What the scheduled tasks themselves did, as four counts
	// (observe_check_status_cron.go). Absent when the table cannot be read.
	if health, ok := collectCronHealth(ctx, db); ok {
		result["cron_health"] = health
	}

	// The site's plugin checks declared fleet_report, as its hourly Plugin
	// health report recorded them. The site runs them (they are PHP, and this
	// runs none); the agent carries the record, under the key the management
	// API's stats endpoint uses for the same record.
	var pluginReport string
	if err := db.QueryRowContext(ctx,
		"SELECT stg_value FROM stg_settings WHERE stg_name = 'plugin_fleet_report'").Scan(&pluginReport); err == nil {
		if report, ok := parsePluginFleetReport(pluginReport); ok {
			result["plugin_checks"] = report
		}
	}

	// Whether this host keeps an open vault's key off the disk, as the website
	// recorded it when a vault was last unlocked: the checks read the web
	// workers' own settings, which the agent cannot. Same key as the stats
	// endpoint.
	var vaultHost string
	if err := db.QueryRowContext(ctx,
		"SELECT stg_value FROM stg_settings WHERE stg_name = 'vault_host_report'").Scan(&vaultHost); err == nil {
		if report, ok := parseVaultHostReport(vaultHost); ok {
			result["vault_host"] = report
		}
	}

	// How far the platform's own one-time steps have run, from a compiled
	// list of settings the platform writes (never operator input). A setting
	// never written is left out, so it reads as absent, like an older agent.
	if stamps := collectStamps(ctx, db); len(stamps) > 0 {
		result["stamps"] = stamps
	}

	// The site's plugins as its own registry records them: name, version,
	// switched on or not, and the lifecycle note. Read, not guessed from an
	// apply's transcript (the running list, 2026-09-17).
	if plugins, ok := collectPlugins(ctx, db); ok {
		// And, for a plugin with a host installer, what that installer did
		// here (observe_check_status_installers.go).
		addInstallerStates(env.SiteRoot, plugins)
		result["plugins"] = plugins
	}

	// The site's themes from its own registry, as its plugins
	// (observe_check_status_themes.go).
	themes, themesRead := collectThemes(ctx, db)
	if themesRead {
		result["themes"] = themes
	}

	// A closed list of the site's own settings, each reduced to its shape
	// (observe_check_status_settings.go). A theme's name is checked against
	// the list just read.
	if !themesRead {
		themes = nil
	}
	if settings, ok := collectStatusSettings(ctx, db, themes); ok {
		result["settings"] = settings
	}

	// How many rows of each kind the site's error table took in the last day
	// (observe_check_status_errors.go).
	if counts, ok := collectErrorCounts(ctx, db); ok {
		result["errors_24h"] = counts
	}

	// How the site sends mail: the service, its domains, the SMTP host's
	// shape, whether a credential is set, never a credential
	// (observe_check_status_email.go). An unreadable section is left out.
	if email, ok := collectEmailStatus(ctx, db); ok {
		result["email"] = email
	}

	// The site's unseal daemon: the poll's word, and its crashes in the last
	// hour from the launcher's event log (unseal_daemon.go).
	if word, crashes := unsealDaemonFacts(env); word != "" {
		result["unseal_daemon"] = map[string]interface{}{"state": word, "crashes_last_hour": crashes}
	}

	// The parser jail's launcher: fenced, deny_list, not_setuid or absent,
	// its interface number and whether the jail user exists (parser_jail.go).
	result["parser_jail"] = parserJailFacts()

	// Whether this site is a management node, as a boolean either way; an
	// absent key is an agent that predates the fact, and the plane reads that
	// as "not a management node". The same answer rides every poll as
	// server_manager (ServerManagerActive), which is where the plane
	// actually learns it — nothing runs check_status on a schedule.
	active, err := serverManagerActive(ctx, db)
	result["server_manager_active"] = err == nil && active
}

// pluginListMax caps the plugins check_status carries; a site has fifteen.
const pluginListMax = 100

// pluginMetadataMax is the largest plg_metadata read for its version; a
// plugin.json is a few kilobytes, and a row past this is not one the site
// wrote from one.
const pluginMetadataMax = 256 * 1024

// collectPlugins reads plg_plugins: each plugin not uninstalled, by name, with
// the version its recorded plugin.json gives, whether it is switched on (the
// flag the site's loaders read), plg_status, whether it holds an install id
// and whether it is installed (booleans only). Every string is reduced to a
// safe character set and capped. False when the table cannot be read, which
// the plane reads as "not measured", never as a site with no plugins.
func collectPlugins(ctx context.Context, db *sql.DB) ([]map[string]interface{}, bool) {
	rows, err := db.QueryContext(ctx,
		"SELECT plg_name, plg_active, plg_status, plg_metadata, "+
			"COALESCE(plg_install_id ~ '^[0-9a-f]{32}$', false), "+
			"(plg_installed_time IS NOT NULL AND plg_uninstalled_time IS NULL) FROM plg_plugins "+
			"WHERE plg_status IS DISTINCT FROM 'uninstalled' ORDER BY plg_name LIMIT 100")
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() && len(out) < pluginListMax {
		var name string
		var active sql.NullInt64
		var status, metadata sql.NullString
		var hasID, installed sql.NullBool
		if err := rows.Scan(&name, &active, &status, &metadata, &hasID, &installed); err != nil {
			continue
		}
		name = safeWord(name, 64)
		if name == "" {
			continue
		}
		version := ""
		if metadata.Valid && len(metadata.String) <= pluginMetadataMax {
			var meta map[string]interface{}
			if json.Unmarshal([]byte(metadata.String), &meta) == nil {
				if v, ok := meta["version"].(string); ok {
					version = safeWord(v, 32)
				}
			}
		}
		out = append(out, map[string]interface{}{
			"name":    name,
			"version": version,
			"active":  pluginActive(active),
			"status":  safeWord(status.String, 20),
			// Whether the site minted this plugin's install id, never the id:
			// PluginRemoval matches a removal request against it and a
			// sandboxed plugin's file reach is scoped by it, so the value
			// stays in the database and only the yes or no crosses.
			"has_install_id": hasID.Valid && hasID.Bool,
			"installed":      installed.Valid && installed.Bool,
		})
	}
	return out, rows.Err() == nil
}

// stampSettings are the step counters check_status reports under stamps.
// Each is a number or short word the platform writes when a one-time step
// finishes. Compiled: nothing on the wire adds a name.
var stampSettings = []string{"plugin_address_moves_done"}

// collectStamps reads each stamp setting that exists and is non-empty,
// reduced to a safe word of at most 8 characters.
func collectStamps(ctx context.Context, db *sql.DB) map[string]interface{} {
	out := map[string]interface{}{}
	for _, name := range stampSettings {
		var v sql.NullString
		if err := db.QueryRowContext(ctx,
			"SELECT stg_value FROM stg_settings WHERE stg_name = $1", name).Scan(&v); err != nil || !v.Valid {
			continue
		}
		if w := safeWord(v.String, 8); w != "" {
			out[name] = w
		}
	}
	return out
}

// safeWord keeps a name, version or status word to [A-Za-z0-9._+-], capped.
func safeWord(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '+' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= max {
				break
			}
		}
	}
	return b.String()
}

// pluginFleetReportMax bounds the recorded report this carries. The site
// writes at most fifty checks with 500-character reasons, well inside it; a
// record past it is not one the site wrote and is dropped whole.
const pluginFleetReportMax = 64 * 1024

// parsePluginFleetReport reads the site's recorded plugin checks: an object
// with a checks list. Anything else (empty, oversized, not JSON, the wrong
// shape) reports nothing, and the plane reads an absent key as "not measured".
func parsePluginFleetReport(raw string) (map[string]interface{}, bool) {
	if raw == "" || len(raw) > pluginFleetReportMax {
		return nil, false
	}
	var report map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil, false
	}
	if _, ok := report["checks"].([]interface{}); !ok {
		return nil, false
	}
	return report, true
}

// vaultHostReportMax bounds the recorded vault host checks: five check names
// and a few counts.
const vaultHostReportMax = 4 * 1024

// vaultHostReport is what the website records: counts and check names. Only
// these fields are carried, so nothing else in the setting leaves the node.
type vaultHostReport struct {
	Checked       int      `json:"checked"`
	Unmet         *int     `json:"unmet"`
	UnmetChecks   []string `json:"unmet_checks"`
	Unknown       int      `json:"unknown"`
	UnknownChecks []string `json:"unknown_checks"`
	Recorded      string   `json:"recorded"`
}

// parseVaultHostReport reads the recorded vault host checks. Anything that is
// not such a record reports nothing, which the plane reads as "not measured".
func parseVaultHostReport(raw string) (*vaultHostReport, bool) {
	if raw == "" || len(raw) > vaultHostReportMax {
		return nil, false
	}
	var report vaultHostReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil || report.Unmet == nil {
		return nil, false
	}
	return &report, true
}

// ServerManagerActive answers whether the Server Manager plugin is active on
// this node: whether it is a management node, with a Publish page and an
// upgrades table it serves releases from. The plane offers "publish a release
// on this node" only to a node that says so. Every agent compiles
// publish_upgrade in, so the vocabulary cannot tell a plane from a plain site,
// and a plain site that republishes itself does a lot of work for a release
// nothing reads. The error is the database not answering, which is "no
// answer", never "inactive".
func ServerManagerActive(ctx context.Context, env *ExecEnv) (bool, error) {
	if env == nil || env.DB == nil {
		return false, fmt.Errorf("no database resolver")
	}
	db, err := env.DB()
	if err != nil || db == nil {
		return false, fmt.Errorf("database not accepting connections")
	}
	return serverManagerActive(ctx, db)
}

func serverManagerActive(ctx context.Context, db *sql.DB) (bool, error) {
	// plg_active is the flag the site's own loaders read (PluginHelper,
	// Plugin::is_active()). plg_status is a lifecycle note that says 'stale'
	// (not in the upgrade source's manifest) or 'error' while the plugin is
	// switched on and running, so it cannot answer. No row is a plugin never
	// installed here, which is a definite "inactive".
	var active sql.NullInt64
	err := db.QueryRowContext(ctx,
		"SELECT plg_active FROM plg_plugins WHERE plg_name = 'server_manager'").Scan(&active)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return pluginActive(active), nil
}

// pluginActive is the flag read the way the site reads it: switched on is
// plg_active = 1, and a row with the column unset is off.
func pluginActive(active sql.NullInt64) bool {
	return active.Valid && active.Int64 == 1
}

// formatSize renders bytes the way df -h does, so the fleet view reads the same
// whichever transport produced it.
func formatSize(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%dB", bytes)
	}
	div, exp := uint64(unit), 0
	for n := bytes / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%c", float64(bytes)/float64(div), "KMGTP"[exp])
}

func formatUptime(seconds int64) string {
	days := seconds / 86400
	hours := (seconds % 86400) / 3600
	minutes := (seconds % 3600) / 60
	switch {
	case days > 0:
		return fmt.Sprintf("%d days, %d hours", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d hours, %d minutes", hours, minutes)
	default:
		return fmt.Sprintf("%d minutes", minutes)
	}
}

// --- TLS certificates --------------------------------------------------------

// letsEncryptLiveDir is where certbot keeps the current certificate of each
// lineage. It is the ONLY place worth looking: both shipped vhost templates
// point SSLCertificateFile at /etc/letsencrypt/live/{domain}/fullchain.pem and
// wrap the whole :443 block in <IfFile> on that exact path, so a certificate
// anywhere else is a certificate Apache is not serving.
const letsEncryptLiveDir = "/etc/letsencrypt/live"

// Bounds on what one node may report. A result travels inside a body the plane
// caps, and a node with an unusual number of lineages should return a truncated
// answer that says it was truncated rather than one the far end refuses whole.
const (
	maxReportedCertificates = 25
	maxReportedDomains      = 10
)

// collectCertificates reports every certificate this node holds, and when each
// one expires.
//
// WHY THE NODE ENUMERATES RATHER THAN BEING ASKED ABOUT A DOMAIN. The SSH step
// this replaces was handed a domain computed on the plane from mgn_site_url, and
// answered SSL_CERT_FOUND or SSL_CERT_MISSING about that one name. So it could
// only ever see what the plane already believed, and a node with a certificate
// under a lineage the plane did not name looked to it exactly like a node with
// no certificate at all. That failure has a specific shape here: certbot
// re-issuing into a fresh lineage writes {domain}-0001 and leaves the vhost
// pointing at {domain}, so a node can hold a current certificate that Apache is
// not serving and a stale one that it is. Listing the lineages is what makes
// that visible; being asked about one name is what hides it.
//
// THESE ARE FACTS, NOT A VERDICT. The node says what is on its disk and when it
// runs out. Whether the site "has SSL" is the plane's to decide, because it also
// knows about the edge — a Cloudflare-terminated site is served over HTTPS with
// no origin certificate at all, which is a healthy state this collector has no
// way to see and must not report as a problem.
//
// Symlinks are FOLLOWED here, deliberately, which is the opposite of the rule
// the probe primitives apply. The difference is direction and ownership: this
// reads, in a root-only directory, a path certbot itself maintains as a symlink
// into ../../archive. Refusing to follow it would report every certbot-managed
// certificate as missing.
func collectCertificates(dir string, now time.Time, result map[string]interface{}) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// No certbot on this machine. Zero is a real answer, and a
			// different one from "could not look".
			result["ssl_certificate_count"] = 0
		} else {
			// Root should be able to read this. Failing to is itself worth
			// reporting rather than rendering as an absence.
			result["ssl_certificates_unreadable"] = true
		}
		return
	}

	var certs []map[string]interface{}
	truncated := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if len(certs) >= maxReportedCertificates {
			truncated = true
			break
		}
		summary := summariseCertificate(filepath.Join(dir, entry.Name(), "fullchain.pem"), now)
		if summary == nil {
			continue
		}
		summary["name"] = entry.Name()
		certs = append(certs, summary)
	}

	result["ssl_certificate_count"] = len(certs)
	if truncated {
		result["ssl_certificates_truncated"] = true
	}
	if len(certs) == 0 {
		return
	}

	// Soonest first: the one that matters is the one about to lapse, and a
	// fleet view sorting on a single number is what turns "eight days left on a
	// node whose renewal timer is dead" into something anyone notices.
	sort.Slice(certs, func(i, j int) bool {
		return certs[i]["expires_in_days"].(int) < certs[j]["expires_in_days"].(int)
	})
	result["ssl_certificates"] = certs
	result["ssl_soonest_expiry"] = certs[0]["not_after"]
	result["ssl_soonest_expiry_days"] = certs[0]["expires_in_days"]
}

// summariseCertificate reads the leaf certificate of a fullchain file. It
// returns nil for anything it cannot make sense of — an empty lineage
// directory, a truncated file mid-renewal — because a node with one unreadable
// lineage should still report the others.
func summariseCertificate(path string, now time.Time) map[string]interface{} {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	// The leaf is first in a fullchain; the rest is the issuer chain and says
	// nothing about when THIS site's certificate expires.
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}

	// Truncated toward zero, so the last day before expiry reads as 0 rather
	// than rounding up to a day that is not there, and an expired certificate
	// reads negative.
	days := int(cert.NotAfter.Sub(now) / (24 * time.Hour))

	summary := map[string]interface{}{
		"not_after":       cert.NotAfter.UTC().Format(time.RFC3339),
		"expires_in_days": days,
		"expired":         now.After(cert.NotAfter),
		// A self-signed placeholder is present, servable, and trusted by
		// nobody. Reported as its own fact because "a certificate exists" would
		// otherwise read as "TLS works here".
		"self_signed": bytes.Equal(cert.RawIssuer, cert.RawSubject),
	}
	if issuer := strings.TrimSpace(cert.Issuer.CommonName); issuer != "" {
		summary["issuer"] = issuer
	}
	if names := cert.DNSNames; len(names) > 0 {
		if len(names) > maxReportedDomains {
			names = names[:maxReportedDomains]
			summary["domains_truncated"] = true
		}
		// Copied rather than aliased: the slice above is a window into the
		// parsed certificate, and the result outlives it.
		summary["domains"] = append([]string(nil), names...)
	}
	return summary
}
