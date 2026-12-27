package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// updatePubKeyB64 is the Ed25519 release keys (base64, 32 raw bytes each,
// comma-separated) that agent binaries must be signed with before the agent
// will install them: the starting trusted set, which a recorded set replaces
// (releasetrust.go, specs/release_key_rotation.md R3). Injected at build time:
//
//	go build -ldflags "-X main.updatePubKeyB64=<base64>,<base64>"
//
// A build without a key never self-updates. The signature requirement is the
// security boundary: the site tree the manifest lives in is writable by the
// web user, and the agent runs as root — installing an unsigned binary from
// the tree would turn a web-layer compromise into root.
var updatePubKeyB64 = ""

// Update states surfaced through the heartbeat row (ahb_update_state).
const (
	updateStateCurrent       = "current"
	updateStatePending       = "update_pending"
	updateStateVerifyFailed  = "verify_failed"
	updateStateFetchFailed   = "fetch_failed"
	updateStateUnsignedBuild = "unsigned_build"
	updateStateNoBinary      = "no_binary"
	updateStateRejected      = "version_rejected"
	// Signed, but not shown to be in the public log, on a machine that holds
	// the keys to check: the shape of a build the publisher was made to sign
	// and nobody can see. Held apart from verify_failed (spec
	// release_transparency, Q4).
	updateStateUnlogged = "unlogged"
	// Nothing on offer, as the poll reports it: a concluded check, unlike
	// the empty state a fresh start has before its first check.
	updateStateNone = "none"
)

type distManifest struct {
	Version  string                `json:"version"`
	Binaries map[string]distBinary `json:"binaries"`
}

type distBinary struct {
	File      string `json:"file"`
	Sha256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// Updater watches the shipped agent_dist directory (delivered by platform
// releases) and replaces the running binary when a newer, correctly signed
// version appears. All checks run between jobs — never mid-job.
type Updater struct {
	// source is where the bytes come from: the shipped directory on a machine
	// a release delivers to, the channel on a machine nothing delivers to.
	// Nil when neither exists, which is a build with no config at all.
	source artifactSource

	// distDir is the shipped directory when there is one, and empty on a
	// machine that fetches. Kept beside the source because one thing besides
	// the binary lives in that directory — the systemd unit — and it is
	// converged from a file rather than fetched.
	distDir     string
	installPath string
	platform    string // e.g. linux-amd64
	// releaseKeys is the release keys compiled into this binary, the
	// starting trusted set (bakedReleaseKeys); keyDir's record wins over it.
	releaseKeys [][]byte
	running     string

	// bakedLogKeys are the release-log keys compiled into this binary, and
	// keyDir the root-owned directory holding the ones proven since
	// (releaselog.go). Together they are what this machine holds, and holding
	// both kinds is what makes the public log required here.
	bakedLogKeys releaseLogKeys
	keyDir       string

	// convergeService installs the shipped systemd unit when it differs from
	// the live one, so Restart=always is in place before the swap-and-exit.
	// Nil-able for tests.
	convergeService func(distDir string)

	// probeBinary runs a verified new binary before it is swapped in and fails
	// when it does not start far enough to say its version. Nil-able for tests,
	// whose binaries are placeholder bytes.
	probeBinary func(path, version string) error

	// swapBinary puts the new binary in place of the installed one: os.Rename
	// when nil. A test stands its own in to look at, or stop, the moment
	// just before.
	swapBinary func(from, to string) error

	mu                sync.Mutex
	bundled           string
	state             string
	checked           bool
	unloggedSince     time.Time // when the verdict on the version on offer became unlogged
	failedManifestSum string    // backoff: a release that failed verification is not retried until it changes
	recordedSum       string    // the release on offer whose set recordRunningTrust has settled, recorded or not
	// runningPath is the file holding the binary this process runs, read to
	// check it is the release's own. /proc/self/exe when empty; tests set it.
	runningPath string
	ownSum      string // sha256 of the binary this process runs, once read (runningSum)
	failedState string // the verdict the backoff holds
	later       laterTry
	warned      map[string]bool
}

// NewUpdater builds the production updater. Returns a disabled-but-harmless
// updater (with a logged reason) when the install path or key are unusable.
func NewUpdater(cfg *Config, runningVersion string) *Updater {
	distDir := ""
	if cfg != nil {
		distDir = cfg.AgentDistDir
	}
	u := &Updater{
		source:          chooseArtifactSource(cfg, distDir),
		distDir:         distDir,
		platform:        "linux-" + runtime.GOARCH,
		running:         runningVersion,
		convergeService: convergeSystemdUnit,
		bakedLogKeys:    bakedReleaseLogKeys(),
		keyDir:          agentStateDir(),
		warned:          map[string]bool{},
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err2 := filepath.EvalSymlinks(exe); err2 == nil {
			u.installPath = resolved
		} else {
			u.installPath = exe
		}
	} else {
		log.Printf("self-update disabled: cannot determine own binary path: %v", err)
	}
	u.probeBinary = u.probe
	u.releaseKeys = bakedReleaseKeys()
	return u
}

// HeartbeatInfo returns the bundled version and update state for the
// heartbeat row. Safe to call from the heartbeat goroutine.
func (u *Updater) HeartbeatInfo() (bundled, state string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.bundled, u.state
}

// UpdateReport is what the poll tells the management node about this
// machine's self-update: the version on offer and the verdict on it. ok is
// false until a check has concluded, so a fresh start says nothing rather
// than reading as a refusal cleared (spec release_transparency, O7).
func (u *Updater) UpdateReport() (offered, state string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.checked {
		return "", "", false
	}
	if u.state == "" {
		return "", updateStateNone, true
	}
	if u.state == updateStateUnlogged && reportClock().Sub(u.unloggedSince) < unloggedReportGrace {
		return "", "", false
	}
	return u.bundled, u.state, true
}

// unloggedReportGrace is how long an unlogged verdict stands before it is
// reported. Publish writes the agent's binaries and support bundle before the
// statement that records them, so a machine that asks in between refuses the
// new release beside the last release's statement and takes it a few minutes
// later; reported at once, that is a critical incident on every publish. A
// release that stays unlogged past the grace (a publish that stopped, or one
// nobody logged) is reported as ever.
const unloggedReportGrace = 15 * time.Minute

// reportClock is the clock the grace is measured by; tests move it.
var reportClock = time.Now

func (u *Updater) setState(bundled, state string) {
	u.mu.Lock()
	if state == updateStateUnlogged && (u.state != updateStateUnlogged || u.bundled != bundled) {
		u.unloggedSince = reportClock()
	}
	u.bundled = bundled
	u.state = state
	u.checked = true
	u.mu.Unlock()
}

func (u *Updater) warnOnce(key, format string, args ...interface{}) {
	if u.warned[key] {
		return
	}
	u.warned[key] = true
	log.Printf(format, args...)
}

// heldLogKeys is every release-log key this machine holds now.
func (u *Updater) heldLogKeys() releaseLogKeys {
	return heldReleaseLogKeys(u.bakedLogKeys, u.keyDir)
}

// heldReleaseLogKeys is what this machine checks the public log with: the keys
// compiled in, and the ones logged releases proved, kept in dir. The binary and
// the support bundle are judged by the same set. Once a release has recorded
// the trusted set (release_trust), the statement keys are that set's alone
// (specs/release_key_rotation.md R1); log keys only ever grow.
func heldReleaseLogKeys(baked releaseLogKeys, dir string) releaseLogKeys {
	held := baked.clone()
	if dir != "" {
		held.merge(readReleaseLogKeyFiles(dir))
		if rec, _ := readReleaseTrust(dir); rec != nil {
			held.statement = append([][]byte(nil), rec.statement...)
		}
	}
	return held
}

func (u *Updater) bakPath() string      { return u.installPath + ".bak" }
func (u *Updater) rejectedPath() string { return u.installPath + ".rejected" }
func (u *Updater) pendingPath() string  { return u.installPath + ".pending" }

// rejectedBuildPath is the file beside .rejected that says WHICH builds
// failed to keep running here: for each a version, then that binary's sha256,
// the newest failure first (readBuildRecords). .rejected names the version of
// the newest one. A file of its own and not more lines in .rejected, because
// agents before 1.156.11 compare the whole of .rejected with a version: rolled
// back to, one of them would read a longer file as no rejection, remove it,
// and install the failed build again and again.
func (u *Updater) rejectedBuildPath() string { return u.installPath + ".rejected.build" }

// ownBuildPath is the mark that the installed binary is one this machine
// built from its own source (own_build.go): the version, then its sha256.
// Where that build was installed over an earlier own build that no release
// had replaced yet, the earlier one's record follows it: that is the binary
// that comes back if the new one does not stay.
func (u *Updater) ownBuildPath() string { return u.installPath + ".selfbuilt" }

// markPendingConfirmation records that a version is about to be installed and
// has never been seen to work. The next process to start is the one on trial.
// install() writes it BEFORE the rename: a machine that stops between the two
// then holds a marker naming a version that is not running, which the next
// start removes as debris, where the other order left a new binary in place
// with no trial and no way back.
func (u *Updater) markPendingConfirmation(version string) error {
	return replaceFile(u.pendingPath(), []byte(version+"\n0\n"))
}

// recordStarts writes how many starts the version on trial has had over the
// marker that names it, which is as long. Nothing is cut off or made first, so
// a full disk neither stops it nor leaves the marker empty: an empty one names
// no version, the next start removes it as debris, and a new binary that fails
// then has no way back.
func (u *Updater) recordStarts(version string, starts int) error {
	f, err := os.OpenFile(u.pendingPath(), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt([]byte(fmt.Sprintf("%s\n%d\n", version, starts)), 0)
	return errors.Join(err, f.Close())
}

// runningSum is the sha256 of the binary this process runs.
func (u *Updater) runningSum() (string, error) {
	u.mu.Lock()
	known := u.ownSum
	u.mu.Unlock()
	if known != "" {
		return known, nil
	}
	path := u.runningPath
	if path == "" {
		path = "/proc/self/exe"
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	u.mu.Lock()
	u.ownSum = sum
	u.mu.Unlock()
	return sum, nil
}

// buildRecord names one build of the agent: its version and the sha256 of
// its binary.
type buildRecord struct {
	version, sum string
}

// buildRecordsMax is how many builds one record file keeps. A machine holds
// few at once: the own builds that may still be started here, and the builds
// that failed here and are not older than the binary running.
const buildRecordsMax = 8

// readBuildRecords reads a record file: for each build a version line, then a
// line with its sha256 in hex, the newest record first. ok is false when the
// file is not there or is not that.
func readBuildRecords(path string) (records []buildRecord, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines)%2 != 0 {
		return nil, false
	}
	for i := 0; i < len(lines); i += 2 {
		version, sum := strings.TrimSpace(lines[i]), strings.ToLower(strings.TrimSpace(lines[i+1]))
		if raw, err := hex.DecodeString(sum); version == "" || err != nil || len(raw) != sha256.Size {
			return nil, false
		}
		records = append(records, buildRecord{version, sum})
	}
	return records, true
}

// writeBuildRecords writes a record file, the newest record first, and removes
// it when there is nothing to record.
func writeBuildRecords(path string, records []buildRecord) error {
	if len(records) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if len(records) > buildRecordsMax {
		records = records[:buildRecordsMax]
	}
	var b strings.Builder
	for _, r := range records {
		b.WriteString(r.version + "\n" + r.sum + "\n")
	}
	return replaceFile(path, []byte(b.String()))
}

// failedHere says whether the build of version whose binary hashes to sum
// failed to keep running on this machine. Where the watchdog recorded which
// builds of a version failed, the rejection is theirs: another build of the
// same version (the release's, where this machine runs its own) is not held.
// Where it recorded none, the rejection is the whole version's, as it was
// before builds were recorded and as install_agent.sh still writes it.
//
// The builds are asked whatever .rejected says. .rejected names the newest
// failure only, and a machine back on its own build after a second own build
// failed is still holding back the release's build that failed before it.
func (u *Updater) failedHere(version, sum string) bool {
	records, _ := readBuildRecords(u.rejectedBuildPath())
	recorded := false
	for _, r := range records {
		if r.version != version {
			continue
		}
		if r.sum == sum {
			return true
		}
		recorded = true
	}
	if recorded {
		return false
	}
	data, err := os.ReadFile(u.rejectedPath())
	return err == nil && strings.TrimSpace(string(data)) == version
}

// versionFailedHere says whether any build of version failed to keep running
// on this machine. It is what a build of this machine's own source is asked:
// the build that failed is the one it would make again.
func (u *Updater) versionFailedHere(version string) bool {
	if data, err := os.ReadFile(u.rejectedPath()); err == nil && strings.TrimSpace(string(data)) == version {
		return true
	}
	records, _ := readBuildRecords(u.rejectedBuildPath())
	for _, r := range records {
		if r.version == version {
			return true
		}
	}
	return false
}

// forgetFailedBuildsOlderThan removes what is recorded about builds older than
// version. An older agent is never installed, so once version is running, or
// is what the releases have moved on to, those records can never be asked
// about again. What is recorded about version itself and anything newer stays.
func (u *Updater) forgetFailedBuildsOlderThan(version string) {
	if data, err := os.ReadFile(u.rejectedPath()); err == nil && versionOlder(strings.TrimSpace(string(data)), version) {
		os.Remove(u.rejectedPath())
	}
	records, ok := readBuildRecords(u.rejectedBuildPath())
	if !ok {
		return
	}
	var keep []buildRecord
	for _, r := range records {
		if !versionOlder(r.version, version) {
			keep = append(keep, r)
		}
	}
	if len(keep) != len(records) {
		writeBuildRecords(u.rejectedBuildPath(), keep)
	}
}

// forgetFailureOfThisBinary is asked by a binary that has shown it runs: a
// record that it failed here is stale. Stale only when it is about THIS
// binary. Where this machine built the version itself (own_build.go) the
// release's build of the same version is another binary, and the record that
// it failed here has to outlive this one being healthy, or it is tried again
// every minute. A hash that cannot be read keeps the records: each is asked
// about only when that same build is on offer again.
func (u *Updater) forgetFailureOfThisBinary() {
	records, _ := readBuildRecords(u.rejectedBuildPath())
	own, ownErr, asked := "", error(nil), false
	var keep []buildRecord
	others := false
	for _, r := range records {
		if r.version == u.running {
			if !asked {
				own, ownErr = u.runningSum()
				asked = true
			}
			if ownErr == nil && r.sum == own {
				continue
			}
			others = true
		}
		keep = append(keep, r)
	}
	if len(keep) != len(records) {
		writeBuildRecords(u.rejectedBuildPath(), keep)
	}
	if others {
		return
	}
	if data, err := os.ReadFile(u.rejectedPath()); err == nil && strings.TrimSpace(string(data)) == u.running {
		os.Remove(u.rejectedPath())
	}
}

// ownBuildMarked is the sha256 on the own-build mark while this process IS a
// marked build, and "" otherwise. A mark that is out of date is removed on
// the way: one that names no binary running here is left from builds that
// were rolled back or never swapped in, or from the day the release's build
// replaced this machine's own.
//
// The mark may hold two records (InstallOwnBuild): the newest own build, and
// the own build it was installed over. The second is what keeps the earlier
// build marked when the newer one does not stay.
func (u *Updater) ownBuildMarked() string {
	records, ok := readBuildRecords(u.ownBuildPath())
	if !ok {
		if _, err := os.Lstat(u.ownBuildPath()); err == nil {
			os.Remove(u.ownBuildPath()) // not a mark anyone wrote whole
		}
		return ""
	}
	// A build the mark names is installed and waiting for its first start
	// (the job that built it holds the job lock until this process has
	// exited, so this is belt and braces): the mark is that build's, and
	// this process, on its way out, is asked nothing.
	if pending, _, ok := u.pendingVersionAttempts(); ok && pending != u.running {
		for _, r := range records {
			if r.version == pending {
				return ""
			}
		}
	}
	for _, r := range records {
		if r.version != u.running {
			continue
		}
		own, err := u.runningSum()
		if err != nil {
			return "" // cannot tell: the mark waits for a check that can
		}
		if own == r.sum {
			return r.sum
		}
	}
	os.Remove(u.ownBuildPath())
	return ""
}

// CheckFailedBoot is the update watchdog, and it runs before anything else can
// go wrong. It answers one question: did the previous start of this binary die
// before proving itself?
//
// The trigger is deliberately not an error class. Classifying init failures as
// binary-attributable or not is a taxonomy nobody can keep correct — the old
// code tried, and a PostgreSQL outage was enough to make it condemn a perfectly
// good release and refuse it until a newer one shipped. Reaching ConfirmHealthy
// is a fact about the binary that no outage can fake, so the watchdog asks about
// that instead. Together with the lazy database and the config retry, which
// removed the environmental ways to exit early, "died before confirming" now
// means the binary, by construction rather than by judgement.
//
// Returns true when it restored the previous binary; the caller exits so the
// supervisor comes back on the known-good one.
func (u *Updater) CheckFailedBoot() bool {
	if u.installPath == "" {
		return false
	}
	data, err := os.ReadFile(u.pendingPath())
	if err != nil {
		return false
	}

	parts := strings.SplitN(strings.TrimSpace(string(data)), "\n", 2)
	version := strings.TrimSpace(parts[0])
	attempts := 0
	if len(parts) > 1 {
		attempts, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
	}

	// A marker naming some other version is debris from an older swap that this
	// binary has nothing to do with.
	if version != u.running {
		os.Remove(u.pendingPath())
		return false
	}

	if attempts == 0 {
		// First start on trial. Record the attempt so that if this process dies
		// before ConfirmHealthy, the next start knows to give up on it.
		if err := u.recordStarts(version, 1); err != nil {
			log.Printf("self-update: could not record boot attempt: %v", err)
		}
		return false
	}

	log.Printf("=== Self-update watchdog === v%s was installed and did not reach a healthy start; rolling back", u.running)
	// The binary first, the marker after: a machine that stops between the
	// two starts the old binary beside a marker it removes as debris (or,
	// where the old binary has this same version, takes for a second failed
	// start and finds nothing to put back). The other order left the failed
	// binary in place with no trial.
	restored := u.RestoreBackupBinary()
	os.Remove(u.pendingPath())
	return restored
}

// ConfirmHealthy is called by StartTrial: at once for a version not on trial,
// after trialUptime of running for one that is. Reaching it after an update
// means the new binary works: the previous binary is no longer needed, and a
// rejection marker for our own version is stale.
func (u *Updater) ConfirmHealthy() {
	if u.installPath == "" {
		return
	}
	// Clearing the pending marker IS the confirmation: from here the watchdog has
	// nothing to act on, and this version is one the machine has seen work.
	os.Remove(u.pendingPath())
	if err := os.Remove(u.bakPath()); err == nil {
		log.Printf("self-update: confirmed healthy on v%s — removed previous binary backup", u.running)
	}
	u.forgetFailedBuildsOlderThan(u.running)
	u.forgetFailureOfThisBinary()
}

// trialUptime is how long a version a self-update installed must keep running
// before it is trusted and the previous binary deleted. Reaching the end of
// initialisation is not enough: a binary that dies on its first poll, its first
// job or a goroutine's first tick has initialised perfectly well, and confirming
// it at once deleted the only thing that could have put it right. Uptime is a
// fact about the binary that no outage fakes, as reaching initialisation was:
// an agent whose management node or database is down keeps running.
const trialUptime = 3 * time.Minute

// pendingVersionAttempts reads the pending marker: the version on trial and
// how many starts it has had. ok is false when there is no marker.
func (u *Updater) pendingVersionAttempts() (version string, attempts int, ok bool) {
	if u.installPath == "" {
		return "", 0, false
	}
	data, err := os.ReadFile(u.pendingPath())
	if err != nil {
		return "", 0, false
	}
	parts := strings.SplitN(strings.TrimSpace(string(data)), "\n", 2)
	if len(parts) > 1 {
		attempts, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
	}
	return strings.TrimSpace(parts[0]), attempts, true
}

// OnTrial says whether the running version was installed by a self-update and
// has not yet kept running long enough to be trusted.
func (u *Updater) OnTrial() bool {
	version, _, ok := u.pendingVersionAttempts()
	return ok && version == u.running
}

// StartTrial is called once the agent has initialised. A version on trial is
// confirmed after trialUptime of running; anything else is confirmed at once,
// which also clears debris an earlier version left.
func (u *Updater) StartTrial() {
	u.startTrialAfter(trialUptime)
}

func (u *Updater) startTrialAfter(d time.Duration) {
	if !u.OnTrial() {
		u.ConfirmHealthy()
		return
	}
	log.Printf("self-update: v%s is on trial; it is trusted, and the previous binary deleted, after %s running", u.running, d)
	go func() {
		time.Sleep(d)
		if u.OnTrial() {
			u.ConfirmHealthy()
		}
	}()
}

// EndTrialCleanly is called on a deliberate exit: the operator's switch, a
// signal, a restart a job asked for, a move or a leave. Stopping on purpose
// during the trial says nothing against the binary, so the start count goes
// back to zero and the next start is a fresh trial rather than a rollback. A
// crash never reaches here, and that difference is the whole signal.
func (u *Updater) EndTrialCleanly() {
	version, attempts, ok := u.pendingVersionAttempts()
	if !ok || version != u.running || attempts == 0 {
		return
	}
	if err := u.recordStarts(version, 0); err != nil {
		log.Printf("self-update: could not record a clean stop during the trial: %v", err)
	}
}

// probeLimit is how long a new binary has to say its version; tests shorten it.
var probeLimit = 10 * time.Second

// probeNewBinary runs a verified binary with --version before it replaces the
// running one. A binary that cannot start at all (built for the wrong machine,
// a crash before main) would otherwise be swapped in, and the watchdog that
// puts the old one back lives in main, which such a binary never reaches.
//
// Three answers. A binary that does not run here while the installed one does
// is errDoesNotStart. One that names another version is not what the manifest
// says it is (errArtifactRefused). Anything else says that the machine was busy
// or full and nothing about the binary: a plain error, tried again. The
// installed binary is what tells the first from the last, because a sound
// program that is given no thread or no memory ends by itself too, with the
// exit code of any other failure.
func probeNewBinary(path, version, installed string) error {
	said, err := askVersion(path)
	if errors.Is(err, errDoesNotStart) {
		if _, own := askVersion(installed); own != nil {
			return fmt.Errorf("v%s did not answer --version, and neither did the installed binary, so it is this machine: %v; %v", version, err, own)
		}
	}
	if err != nil {
		return fmt.Errorf("v%s: %w", version, err)
	}
	if said != "joinery-agent "+version {
		return fmt.Errorf("%w: the binary says %q, the manifest says v%s", errArtifactRefused, said, version)
	}
	return nil
}

// probe is probeNewBinary beside the binary this updater keeps up to date.
func (u *Updater) probe(path, version string) error {
	return probeNewBinary(path, version, u.installPath)
}

// askVersion runs a binary with --version and returns what it says.
// errDoesNotStart where it ended by itself or this system cannot run it; a
// plain error where it had no answer in time, could not be started, or was
// stopped by the system, which does that for want of memory.
func askVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), probeLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("no answer to --version within %s", probeLimit)
	}
	if err != nil {
		var ended *exec.ExitError
		if errors.As(err, &ended) {
			if how, ok := ended.Sys().(syscall.WaitStatus); ok && how.Signaled() && how.Signal() == syscall.SIGKILL {
				return "", fmt.Errorf("stopped by the system before it answered --version: %w", err)
			}
		} else if !errors.Is(err, syscall.ENOEXEC) {
			return "", fmt.Errorf("could not be started to answer --version: %w", err)
		}
		return "", fmt.Errorf("%w: %v", errDoesNotStart, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// RestoreBackupBinary is the boot fallback: called when the agent fails fatal
// initialisation. If a .bak from a recent update exists, the running (new)
// version is recorded as rejected and the previous binary is put back so the
// supervisor restarts into a known-good agent instead of crash-looping.
// Returns true when a restore happened.
func (u *Updater) RestoreBackupBinary() bool {
	if u.installPath == "" {
		return false
	}
	if _, err := os.Stat(u.bakPath()); err != nil {
		return false
	}
	if err := os.WriteFile(u.rejectedPath(), []byte(u.running+"\n"), 0644); err != nil {
		log.Printf("self-update fallback: could not record rejected version: %v", err)
	}
	// Which build of it, too: this process is the one that failed. Without a
	// hash the rejection is the whole version's, as it always was, so no
	// record of a build of this version may stay to say otherwise. Records of
	// other versions stay: the binary that comes back may be holding one of
	// those builds back, and a failure after it must not make it forget.
	earlier, _ := readBuildRecords(u.rejectedBuildPath())
	sum, sumErr := u.runningSum()
	var failed []buildRecord
	if sumErr != nil {
		log.Printf("self-update fallback: could not read this binary to record which build failed: %v", sumErr)
	} else {
		failed = append(failed, buildRecord{u.running, sum})
	}
	for _, r := range earlier {
		if r.version == u.running && (sumErr != nil || r.sum == sum) {
			continue
		}
		failed = append(failed, r)
	}
	if err := writeBuildRecords(u.rejectedBuildPath(), failed); err != nil {
		log.Printf("self-update fallback: could not record which build failed: %v", err)
	}
	if err := os.Rename(u.bakPath(), u.installPath); err != nil {
		log.Printf("self-update fallback: could not restore previous binary: %v", err)
		return false
	}
	log.Printf("=== Self-update fallback === v%s failed to initialise; restored previous binary and marked v%s rejected", u.running, u.running)
	return true
}

// CheckAndApply looks at the shipped manifest and installs a new binary when
// one is available and verifiable. Returns true when the binary on disk was
// replaced — the caller should exit cleanly so the supervisor restarts into
// the new version.
func (u *Updater) CheckAndApply() bool {
	if u.installPath == "" || u.source == nil {
		return false
	}

	raw, err := u.source.Manifest()
	if err != nil {
		// Nothing on offer: a release that shipped no artifact, a tree that is
		// not a control plane's, or a machine that fetches and is not paired
		// to anything yet. None of those is an error, and none of them is this
		// agent's problem to solve.
		u.setState("", "")
		return false
	}
	manifestSum := fmt.Sprintf("%x", sha256.Sum256(raw))

	var m distManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		u.setState("", updateStateVerifyFailed)
		u.warnOnce("manifest-"+manifestSum, "self-update: manifest.json is unreadable: %v", err)
		return false
	}

	// A binary this machine built from its own source gives way to the
	// release's build of the same version (ownBuildGivesWay): everything
	// below then treats that build as any update on offer.
	givesWay := false
	if m.Version != "" && !u.OnTrial() {
		// Asked on every check, whatever is on offer, so a mark that is out
		// of date does not wait for a release of its own version to go. Not
		// asked of a binary still on trial: the release's build, swapped in
		// over this machine's own, is "another binary than the mark" from its
		// first check, and if it then died the own build would come back with
		// no mark, call itself current, and tell nobody that the release's
		// build had failed here. A mark is judged by a binary that has kept
		// running.
		marked := u.ownBuildMarked()
		givesWay = m.Version == u.running && u.ownBuildGivesWay(m, marked)
	}
	if m.Version == "" || (m.Version == u.running && !givesWay) {
		u.setState(m.Version, updateStateCurrent)
		if m.Version != "" {
			u.recordRunningTrust(raw, m)
		}
		return false
	}

	// Never back to an older release, however it is signed: whoever controls
	// what is on offer could otherwise put back a version with a hole a later
	// one fixed. Nothing newer is on offer, so this agent is current.
	if versionOlder(m.Version, u.running) {
		u.setState(u.running, updateStateCurrent)
		u.warnOnce("older-"+m.Version, "self-update: v%s is on offer, older than v%s running here; an older agent is never installed", m.Version, u.running)
		return false
	}

	// Never over a version still on trial: the swap would make it the .bak, so
	// a failure of the newer one would roll back onto a binary nobody has seen
	// work. The next check after the trial installs it.
	if u.OnTrial() {
		u.warnOnce("trial-"+m.Version, "self-update: v%s is on offer; holding until v%s finishes its trial", m.Version, u.running)
		return false
	}

	// A build that failed to keep running here is never reinstalled; a newer
	// release supersedes what is recorded about older ones (failedHere).
	if u.failedHere(m.Version, strings.ToLower(m.Binaries[u.platform].Sha256)) {
		u.setState(m.Version, updateStateRejected)
		if givesWay {
			u.warnOnce("rejected-"+m.Version, "self-update: the release's build of v%s previously failed to initialise here — holding at this machine's own build of v%s until a release ships another agent", m.Version, u.running)
		} else {
			u.warnOnce("rejected-"+m.Version, "self-update: v%s previously failed to initialise here — holding at v%s until a newer release ships", m.Version, u.running)
		}
		return false
	}
	u.forgetFailedBuildsOlderThan(m.Version)

	// A machine that holds the keys to check the public log asks for the
	// release's statement too; one that does not never asks, and updates on
	// the signature alone, as before the log existed.
	held := u.heldLogKeys()
	trust := heldReleaseTrust(u.keyDir, u.releaseKeys, held.statement)
	if len(trust.release) == 0 {
		u.setState(m.Version, updateStateUnsignedBuild)
		u.warnOnce("nokey", "self-update: v%s is available but this build carries no update public key — install manually once from a published build", m.Version)
		return false
	}
	var statement []byte
	if held.holds() {
		statement, err = u.source.Statement()
		if err != nil {
			u.setState(m.Version, updateStateFetchFailed)
			u.warnOnce("statement-"+manifestSum, "self-update: could not fetch the release statement for v%s from %s: %v — will retry", m.Version, u.source.Describe(), err)
			return false
		}
	}
	// A verdict holds until the release on offer changes, and the statement
	// is part of the release: a manifest seen before the statement beside it
	// was written is retried once the statement arrives.
	releaseSum := fmt.Sprintf("%x", sha256.Sum256(append(append(append([]byte{}, raw...), 0), statement...)))

	u.mu.Lock()
	backoff := u.failedManifestSum == releaseSum
	u.mu.Unlock()
	if backoff {
		u.mu.Lock()
		state := u.failedState
		u.mu.Unlock()
		u.setState(m.Version, state)
		return false
	}

	if u.later.waits(releaseSum) {
		u.setState(m.Version, updateStateFetchFailed)
		return false
	}

	entry, ok := m.Binaries[u.platform]
	if !ok {
		u.setState(m.Version, updateStateNoBinary)
		u.warnOnce("noarch-"+manifestSum, "self-update: manifest v%s has no binary for %s", m.Version, u.platform)
		return false
	}

	// The public log, before a byte of the binary is fetched: the statement
	// must record the hash the manifest gives for this platform, and the
	// binary must then hash to it and carry the release signature.
	var logged *releaseLogVerdict
	keys := trust.releasePublicKeys()
	if held.holds() {
		logged, err = verifyReleaseStatementTrust(statement, "agent/"+u.platform, entry.Sha256, held, trust)
		if err != nil {
			u.refuse(releaseSum, updateStateUnlogged)
			u.setState(m.Version, updateStateUnlogged)
			log.Printf("=== Self-update === REFUSED v%s: not shown to be in the public log: %v", m.Version, err)
			log.Printf("  The binary from %s may carry the release signature, but this machine installs only releases it can see in the public log.", u.source.Describe())
			if named := statementVersion(statement); named != "" {
				// A publish that built the agent and stopped before logging
				// leaves a new manifest beside the last release's statement.
				log.Printf("  The statement beside it names release %s (unverified).", named)
			}
			log.Printf("  Not retrying until the release changes.")
			return false
		}
		keys = logged.releaseKeys()
	}

	binary, signer, err := u.fetchAndVerify(entry, keys)
	if err != nil {
		if !errors.Is(err, errArtifactRefused) {
			// Transport, not verdict. The bytes were not all there — a
			// publish mid-swap, a request that timed out, a plane restarting
			// — and none of that says anything about the artifact. The next
			// check tries again; only a verdict holds until the manifest
			// changes. (The first live 1.16.0 rollout hit exactly this: the
			// fetch landed in the second the publisher was writing the file,
			// and the agent filed 'context canceled' as a bad signature.)
			u.setState(m.Version, updateStateFetchFailed)
			log.Printf("self-update: could not fetch v%s from %s: %v — %s", m.Version, u.source.Describe(), err, u.later.failed(releaseSum))
			return false
		}
		u.refuse(releaseSum, updateStateVerifyFailed)
		u.setState(m.Version, updateStateVerifyFailed)
		log.Printf("=== Self-update === REFUSED v%s: %v", m.Version, err)
		log.Printf("  The artifact from %s does not verify against this agent's embedded public key.", u.source.Describe())
		log.Printf("  Not retrying until the manifest changes.")
		return false
	}

	// A release that changes the trusted set must be signed by its authority
	// (specs/release_key_rotation.md R1).
	var settled releaseTrust
	if logged != nil {
		settled, err = logged.settle(signer)
		if err != nil {
			u.refuse(releaseSum, updateStateVerifyFailed)
			u.setState(m.Version, updateStateVerifyFailed)
			log.Printf("=== Self-update === REFUSED v%s: %v", m.Version, err)
			log.Printf("  It is not one of our releases. Not retrying until the release changes.")
			return false
		}
	}

	// The keys first, then the swap. They are what holds the next binary to
	// the log, and the one about to be installed may carry none of its own:
	// a swap whose keys were not kept would lower the bar it was checked
	// against. Writing them is idempotent and the chain proved them whether
	// or not the swap happens; a failure here is retried on the next check.
	if logged != nil && u.keyDir != "" {
		keep := releaseLogKeys{log: held.clone().log}
		keep.merge(releaseLogKeys{log: logged.proven.log})
		added, err := persistReleaseLogKeys(u.keyDir, keep)
		if err == nil {
			var set []string
			set, err = persistReleaseTrust(u.keyDir, settled, u.bakedLogKeys, u.releaseKeys)
			added = append(added, set...)
		}
		if err != nil {
			u.setState(m.Version, updateStateFetchFailed)
			log.Printf("=== Self-update === NOT installing v%s: the release-log keys this machine holds could not be recorded in %s: %v — %s", m.Version, u.keyDir, err, u.later.failed(releaseSum))
			return false
		}
		log.Printf("self-update: v%s is in the public log: %s index %d (release %s)", m.Version, logged.origin, logged.index, logged.version)
		for _, line := range added {
			log.Printf("self-update: release-log key recorded: %s", line)
		}
	}

	if err := u.install(binary, m.Version); err != nil {
		// The binary carried the release's signature, so it is neither damaged
		// nor altered, and only two things install() finds are a verdict on it.
		// The rest is this machine: a full disk, too little memory, too busy.
		state := updateStateFetchFailed
		switch {
		case errors.Is(err, errArtifactRefused):
			state = updateStateVerifyFailed
		case errors.Is(err, errDoesNotStart):
			state = updateStateRejected
		}
		u.setState(m.Version, state)
		if state == updateStateFetchFailed {
			log.Printf("=== Self-update === could not install v%s on this machine: %v — %s", m.Version, err, u.later.failed(releaseSum))
			return false
		}
		u.refuse(releaseSum, state)
		log.Printf("=== Self-update === REFUSED v%s: %v", m.Version, err)
		log.Printf("  Not retrying until the release changes.")
		return false
	}

	// On trial from here (install() wrote the marker before the swap) until a
	// process running it reaches ConfirmHealthy. If none ever does, the
	// watchdog on a later start puts the old binary back.

	if u.convergeService != nil {
		u.convergeService(u.distDir)
	}

	u.setState(m.Version, updateStatePending)
	if givesWay {
		log.Printf("=== Self-update === installed the release's build of v%s in place of this machine's own build; exiting for supervisor restart", m.Version)
	} else {
		log.Printf("=== Self-update === installed v%s (was v%s); exiting for supervisor restart", m.Version, u.running)
	}
	return true
}

// ownBuildGivesWay reports whether the release on offer, which carries the
// version this process runs, is to be installed over it: this process is the
// build this machine made for itself (marked is its hash, ownBuildMarked) and
// the release's binary for this platform is another.
//
// Without it the machine keeps its own build for ever. CheckAndApply stops at
// 'the version on offer is the one running', and recordRunningTrust stops at
// a running binary that is not the release's byte for byte, so the keys a
// release changes are never recorded here and the script check, which reads
// that record, would in time refuse the release's own scripts. The bytes
// differ exactly then: a release whose keys changed bakes other keys in.
//
// The same bytes end the question: the mark goes, and the caller records the
// release's trusted set for the running binary as for any other.
func (u *Updater) ownBuildGivesWay(m distManifest, marked string) bool {
	if marked == "" {
		return false
	}
	entry, ok := m.Binaries[u.platform]
	if !ok {
		return false
	}
	offered := strings.ToLower(entry.Sha256)
	if raw, err := hex.DecodeString(offered); err != nil || len(raw) != sha256.Size {
		return false
	}
	if offered == marked {
		os.Remove(u.ownBuildPath())
		log.Printf("self-update: the release's build of v%s is this machine's own build, byte for byte", m.Version)
		return false
	}
	return true
}

// OwnBuildWanted answers, before anything is compiled, whether a build of
// this machine's own source at version is to be installed (own_build.go).
// already is true when version is the one running, which is an answer and not
// a refusal. The rules are CheckAndApply's own: never an older agent, never
// one that failed to start here, never over a binary still on trial. The
// trial is asked last, so a second press with nothing new still hears
// 'already'.
func (u *Updater) OwnBuildWanted(version string) (already bool, err error) {
	if u.installPath == "" {
		return false, errors.New("this agent cannot tell where its own binary is installed")
	}
	if version == u.running {
		return true, nil
	}
	if versionOlder(version, u.running) {
		return false, fmt.Errorf("the source is v%s, older than v%s running here; an older agent is never installed", version, u.running)
	}
	if u.versionFailedHere(version) {
		return false, fmt.Errorf("v%s did not keep running here and was rolled back; fix it and give it a higher version in main.go before it is tried again", version)
	}
	if u.OnTrial() {
		return false, fmt.Errorf("v%s was installed less than %s ago and is still on trial; try again once it has run that long", u.running, trialUptime)
	}
	return false, nil
}

// InstallOwnBuild installs a binary this machine compiled from its own source
// (own_build.go), the way a release's is installed: probed, the running one
// kept as .bak, on trial until it has run trialUptime, rolled back by the
// watchdog when it does not. The caller exits afterwards so the supervisor
// starts it.
//
// The mark goes down first. Written after the swap, a machine that stopped
// between the two would run its own build with nothing to say so, and it
// would never give way to the release's. Written first, the worst a stop
// leaves is a record naming a version that is not running, which goes with
// the mark.
func (u *Updater) InstallOwnBuild(binary []byte, version string) error {
	if already, err := u.OwnBuildWanted(version); err != nil {
		return err
	} else if already {
		return fmt.Errorf("v%s is already running here", version)
	}
	sum := sha256.Sum256(binary)
	// The running binary may itself be an own build still waiting for its
	// release. Its record stays in the mark, after the new build's, so that
	// it is still this machine's own build if it comes back: the new one
	// rolled back by the watchdog, or the machine stopped before the swap.
	// Where the install does not happen at all, the mark is put back as it
	// was.
	mark := []buildRecord{{version, hex.EncodeToString(sum[:])}}
	if running := u.ownBuildMarked(); running != "" {
		mark = append(mark, buildRecord{u.running, running})
	}
	was, wasErr := os.ReadFile(u.ownBuildPath())
	if err := writeBuildRecords(u.ownBuildPath(), mark); err != nil {
		return fmt.Errorf("record that v%s is this machine's own build: %w", version, err)
	}
	if err := u.install(binary, version); err != nil {
		if wasErr == nil {
			replaceFile(u.ownBuildPath(), was)
		} else {
			os.Remove(u.ownBuildPath())
		}
		return err
	}
	// What is recorded about builds that failed here stays, unlike at a
	// release's install: the binary running now comes back if this build does
	// not keep running, and may be holding one of them back. The records go
	// at the healthy start that shows they are older (ConfirmHealthy).
	u.setState(version, updateStatePending)
	return nil
}

// recordRunningTrust records the trusted set of the release this agent is
// running, when it arrived by any way but its own self-update: a first
// install, or install_agent.sh at an upgrade's root moment, which swaps the
// binary before the self-update looks and so leaves no record (specs/
// release_key_rotation.md, rehearsal 2026-11-04 B1). It is the agent's half
// of the site's rule that a set not written is written by root's next verify
// of the live code (F15): the release on offer is this version, the binary
// this process runs is that release's binary byte for byte, and its
// statement and signature pass the same checks a self-update makes. Only
// then is its set written, as a self-update would have written it. Never
// while a self-update is on trial, whose binary may still be rolled back.
// Each release on offer is checked once.
func (u *Updater) recordRunningTrust(raw []byte, m distManifest) {
	if u.keyDir == "" || u.OnTrial() {
		return
	}
	held := u.heldLogKeys()
	if !held.holds() {
		return
	}
	entry, ok := m.Binaries[u.platform]
	if !ok {
		return
	}
	statement, err := u.source.Statement()
	if err != nil {
		return
	}
	releaseSum := fmt.Sprintf("%x", sha256.Sum256(append(append(append([]byte{}, raw...), 0), statement...)))
	u.mu.Lock()
	seen := u.recordedSum == releaseSum
	u.mu.Unlock()
	if seen {
		return
	}
	done := func() {
		u.mu.Lock()
		u.recordedSum = releaseSum
		u.mu.Unlock()
	}
	path := u.runningPath
	if path == "" {
		path = "/proc/self/exe"
	}
	binary, err := os.ReadFile(path)
	if err != nil {
		return
	}
	sum := sha256.Sum256(binary)
	if hex.EncodeToString(sum[:]) != strings.ToLower(entry.Sha256) {
		// Not the shipped binary: nothing here says which keys it came with.
		done()
		return
	}
	trust := heldReleaseTrust(u.keyDir, u.releaseKeys, held.statement)
	logged, err := verifyReleaseStatementTrust(statement, "agent/"+u.platform, entry.Sha256, held, trust)
	if err != nil {
		done()
		u.warnOnce("record-"+releaseSum, "release keys: v%s, which this agent runs, is not shown to be in the public log (%v); its set is not recorded", m.Version, err)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(entry.Signature)
	signer := signerOf(logged.releaseKeys(), binary, sig)
	if err != nil || signer == nil {
		done()
		u.warnOnce("record-"+releaseSum, "release keys: the binary this agent runs (v%s) is not signed by a key this machine trusts%s; its set is not recorded", m.Version, retiredNote(u.keyDir, binary, sig))
		return
	}
	settled, err := logged.settle(signer)
	if err != nil {
		done()
		u.warnOnce("record-"+releaseSum, "release keys: v%s, which this agent runs, changes the trusted set without the authority to: %v; its set is not recorded", m.Version, err)
		return
	}
	keep := releaseLogKeys{log: held.clone().log}
	keep.merge(releaseLogKeys{log: logged.proven.log})
	added, err := persistReleaseLogKeys(u.keyDir, keep)
	if err == nil {
		var set []string
		set, err = persistReleaseTrust(u.keyDir, settled, u.bakedLogKeys, u.releaseKeys)
		added = append(added, set...)
	}
	if err != nil {
		log.Printf("release keys: the set of v%s, which this agent runs, could not be recorded in %s: %v — will retry", m.Version, u.keyDir, err)
		return
	}
	done()
	for _, line := range added {
		log.Printf("release keys: recorded for the running v%s (release %s): %s", m.Version, logged.version, line)
	}
}

// refuse holds a verdict on a release until it changes.
func (u *Updater) refuse(releaseSum, state string) {
	u.mu.Lock()
	u.failedManifestSum = releaseSum
	u.failedState = state
	u.mu.Unlock()
}

// errArtifactRefused marks a failure that is the artifact's own fault — a wrong
// checksum, a wrong signature, a size past the ceiling, another version than the
// manifest names. That verdict holds until the manifest changes. Everything on
// the way to it (opening, reading, decompressing) is transport, and transport is
// retried.
var errArtifactRefused = errors.New("artifact refused")

// errDoesNotStart marks a verified binary that does not run on this machine. It
// is the release's own and unaltered, so it is reported as a version that failed
// here (version_rejected), never as one that failed verification.
var errDoesNotStart = errors.New("does not start on this machine")

// laterTry spaces out the tries at an artifact that keeps failing without a
// verdict on it: a line that breaks off, a disk with no room, a folder that
// cannot be cleared. Each try fetches the whole artifact, and no job runs while
// it does. It counts tries and never asks why they failed, so a cause nobody
// thought of waits like any other.
type laterTry struct {
	sum   string
	tries int
	at    time.Time
}

const laterTryAfter = 15 * time.Minute

// failed counts a try at sum that came to nothing, and says when the next one
// is. After the first it is the next check: a management node that was
// restarting, or a publish still writing, is done by then. From the second in a
// row on it is laterTryAfter.
func (l *laterTry) failed(sum string) string {
	if l.sum != sum {
		*l = laterTry{sum: sum}
	}
	l.tries++
	if l.tries == 1 {
		return "will retry at the next check"
	}
	l.at = reportClock().Add(laterTryAfter)
	return fmt.Sprintf("will retry in %s", laterTryAfter)
}

func (l *laterTry) waits(sum string) bool { return l.sum == sum && reportClock().Before(l.at) }

// machineFault says whether an error is this machine's: the file system had no
// room, was read-only, could not read. An answer that the names in a tree can
// bring about themselves (one twice, one too long, one that is not there) is
// not.
func machineFault(err error) bool {
	for _, byName := range []error{syscall.ENOENT, syscall.EEXIST, syscall.ENOTDIR, syscall.EISDIR, syscall.ENAMETOOLONG, syscall.EINVAL} {
		if errors.Is(err, byName) {
			return false
		}
	}
	var path *fs.PathError
	var link *os.LinkError
	return errors.As(err, &path) || errors.As(err, &link)
}

// fetchAndVerify opens the artifact at whichever source this agent uses and
// hands the bytes to the verification that has never moved.
func (u *Updater) fetchAndVerify(entry distBinary, keys []ed25519.PublicKey) ([]byte, ed25519.PublicKey, error) {
	r, err := u.source.Open(u.platform, entry)
	if err != nil {
		return nil, nil, fmt.Errorf("open artifact: %w", err)
	}
	defer r.Close()
	return u.loadAndVerify(entry, r, keys)
}

// loadAndVerify reads the gzipped binary, checks its sha256, and verifies the
// publisher signature over the raw binary bytes.
//
// It takes a READER, and that is the only thing about this function the channel
// changed. The keys it verifies against are this machine's trusted set (the
// compiled-in starting set, or the set its releases recorded), never anything
// the source sends, so the answer is the same whether the bytes came off a
// local disk or off a control plane — and a plane cannot sign an agent, which
// is what makes it safe for one to serve these bytes at all. Returns the key
// that signed it.
func (u *Updater) loadAndVerify(entry distBinary, r io.Reader, keys []ed25519.PublicKey) ([]byte, ed25519.PublicKey, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, fmt.Errorf("artifact is not gzip: %w", err)
	}
	// One byte past the ceiling, so an artifact that is exactly at it is not
	// mistaken for one that overran. A gzip bomb from a hostile plane is the
	// case this exists for: without it, "decompress everything you are sent"
	// is an out-of-memory condition a relay cannot recover from.
	binary, err := io.ReadAll(io.LimitReader(gz, maxAgentBinaryBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("decompress artifact: %w", err)
	}
	if len(binary) > maxAgentBinaryBytes {
		return nil, nil, fmt.Errorf("%w: the artifact decompresses to more than this agent's %d-byte limit", errArtifactRefused, maxAgentBinaryBytes)
	}

	sum := sha256.Sum256(binary)
	expected, err := hex.DecodeString(entry.Sha256)
	if err != nil || !bytes.Equal(sum[:], expected) {
		return nil, nil, fmt.Errorf("%w: sha256 mismatch", errArtifactRefused)
	}

	sig, err := base64.StdEncoding.DecodeString(entry.Signature)
	signer := signerOf(keys, binary, sig)
	if err != nil || signer == nil {
		return nil, nil, fmt.Errorf("%w: signature verification failed%s", errArtifactRefused, retiredNote(u.keyDir, binary, sig))
	}
	return binary, signer, nil
}

// install writes the verified binary next to the current one, keeps the
// current one as .bak, and renames the new one into place. Rename over the
// live path is atomic and leaves the running process on its old inode — no
// ETXTBSY, no torn binary.
func (u *Updater) install(binary []byte, version string) error {
	dir := filepath.Dir(u.installPath)
	tmp, err := os.CreateTemp(dir, ".joinery-agent-new-*")
	if err != nil {
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op after successful rename

	if _, err := tmp.Write(binary); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp binary: %w", err)
	}
	if err := tmp.Chmod(0755); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp binary: %w", err)
	}

	if u.probeBinary != nil {
		if err := u.probeBinary(tmpPath, version); err != nil {
			return err
		}
	}

	current, err := os.ReadFile(u.installPath)
	if err != nil {
		return fmt.Errorf("read current binary for backup: %w", err)
	}
	// Part of a backup is no way back, and it takes room on a disk that has none.
	if err := os.WriteFile(u.bakPath(), current, 0755); err != nil {
		os.Remove(u.bakPath())
		return fmt.Errorf("write backup binary: %w", err)
	}

	// On trial before it is in place (markPendingConfirmation). An install
	// that cannot say so does not happen: a binary with no marker has no
	// watchdog and no way back.
	if err := u.markPendingConfirmation(version); err != nil {
		os.Remove(u.bakPath())
		os.Remove(u.pendingPath())
		return fmt.Errorf("record that v%s is on trial: %w", version, err)
	}

	swap := u.swapBinary
	if swap == nil {
		swap = os.Rename
	}
	if err := swap(tmpPath, u.installPath); err != nil {
		os.Remove(u.bakPath())
		os.Remove(u.pendingPath())
		return fmt.Errorf("rename new binary into place: %w", err)
	}
	return nil
}

// embeddedUnit is the systemd unit this build was released with, the same file
// a release ships in agent_dist. A machine with no site fetches its binary and
// has no shipped directory to read a unit from, so the binary carries it.
//
//go:embed install/joinery-agent.service
var embeddedUnit []byte

// convergeSystemdUnit installs the shipped unit file when it differs from the
// live one, so Restart=always (which self-update's clean exit depends on) and
// the start guard are in place before the restart. The shipped directory's copy
// where there is one, the binary's own where there is not. No-op on
// cron-supervised hosts.
func convergeSystemdUnit(distDir string) {
	const livePath = "/etc/systemd/system/joinery-agent.service"
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return // cron supervision — the keepalive restarts us regardless of exit code
	}
	if os.Geteuid() != 0 {
		return
	}
	shipped := embeddedUnit
	if distDir != "" {
		b, err := os.ReadFile(filepath.Join(distDir, "joinery-agent.service"))
		if err != nil {
			return
		}
		shipped = b
	}
	if len(bytes.TrimSpace(shipped)) == 0 {
		return
	}
	live, _ := os.ReadFile(livePath)
	if bytes.Equal(bytes.TrimSpace(shipped), bytes.TrimSpace(live)) {
		return
	}
	if err := os.WriteFile(livePath, shipped, 0644); err != nil {
		log.Printf("self-update: could not converge systemd unit: %v", err)
		return
	}
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		log.Printf("self-update: systemctl daemon-reload failed: %v", err)
		return
	}
	if len(live) == 0 {
		log.Printf("systemd unit was missing; restored from this build's own copy")
	} else {
		log.Printf("self-update: converged systemd unit from shipped copy")
	}
}
