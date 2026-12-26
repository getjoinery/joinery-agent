package main

// The updater's half of an agent this machine built for itself (own_build.go):
// the mark that makes it give way to the release's build of its version, the
// record of WHICH build failed to start, and the order of the files written
// around a swap.
//
// The cases are the orders reviewer2's model of these files plays
// (160 orders of failed starts, failed installs and power cuts): with a hash
// noted before the swap the machine stayed on its own build for ever in 22 of
// them; with the watchdog recording the build that failed, in none.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sumOf(binary string) string {
	sum := sha256.Sum256([]byte(binary))
	return hex.EncodeToString(sum[:])
}

// ownBuildEnv is a machine running its own build of version: the installed
// binary is ownBytes, the process reads itself as those bytes, and the mark
// names them.
func ownBuildEnv(t *testing.T, version, ownBytes string) *testUpdaterEnv {
	t.Helper()
	e := newTestUpdaterEnv(t, version)
	if err := os.WriteFile(e.install, []byte(ownBytes), 0755); err != nil {
		t.Fatal(err)
	}
	e.process(t)
	if err := os.WriteFile(e.u.ownBuildPath(), []byte(version+"\n"+sumOf(ownBytes)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return e
}

// process makes e.u read "the binary this process runs" as what is installed
// at this moment, and keep reading it as that after a swap, as /proc/self/exe
// does.
func (e *testUpdaterEnv) process(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(e.install)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(t.TempDir(), "proc-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	f.Close()
	e.u.runningPath = f.Name()
	e.u.ownSum = ""
}

// restart is the next process to start from the installed binary: a new
// updater over the same files, running version.
func (e *testUpdaterEnv) restart(t *testing.T, version string) {
	t.Helper()
	e.u = &Updater{
		source:      e.u.source,
		distDir:     e.u.distDir,
		installPath: e.u.installPath,
		platform:    e.u.platform,
		releaseKeys: e.u.releaseKeys,
		running:     version,
		warned:      map[string]bool{},
	}
	e.process(t)
}

func (e *testUpdaterEnv) fileIs(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", filepath.Base(path), err)
	}
	if string(data) != want {
		t.Fatalf("%s holds %q, want %q", filepath.Base(path), data, want)
	}
}

func gone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Fatalf("%s is still there", filepath.Base(path))
	}
}

// The release that carries the version this machine built for itself, with
// another binary: its build is installed like any update, on trial, with the
// own build kept to go back to.
func TestAnOwnBuildGivesWayToTheReleasesBuildOfItsVersion(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)

	if !e.u.CheckAndApply() {
		t.Fatal("the release's build of the version running here was not installed over this machine's own build")
	}
	if got := e.installedContent(t); got != "RELEASE-BUILD" {
		t.Fatalf("installed %q, want the release's build", got)
	}
	e.fileIs(t, e.u.bakPath(), "OWN-BUILD")
	e.fileIs(t, e.u.pendingPath(), "0.3.1\n0\n")
	if _, state := e.u.HeartbeatInfo(); state != updateStatePending {
		t.Fatalf("state = %q, want update_pending", state)
	}

	// The release's build starts, keeps running, and the mark goes: it was
	// about another binary.
	e.restart(t, "0.3.1")
	if e.u.CheckFailedBoot() {
		t.Fatal("the first start on trial was rolled back")
	}
	e.u.ConfirmHealthy()
	if e.u.CheckAndApply() {
		t.Fatal("the release's own build was replaced again")
	}
	gone(t, e.u.ownBuildPath())
	gone(t, e.u.bakPath())
	if _, state := e.u.HeartbeatInfo(); state != updateStateCurrent {
		t.Fatalf("state = %q, want current", state)
	}
}

// Without the mark nothing changes: the version on offer is the one running,
// whatever its bytes (install_agent.sh's own rule, and every node's).
func TestWithNoMarkTheVersionRunningIsNeverInstalledAgain(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.1")
	e.process(t)
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if e.u.CheckAndApply() {
		t.Fatal("an agent that carries no own-build mark took another binary of its own version")
	}
	if got := e.installedContent(t); got != "OLD-BINARY" {
		t.Fatalf("installed %q", got)
	}
}

// The same bytes end the question: the mark goes and nothing is swapped.
func TestAnOwnBuildThatIsTheReleasesBytesOnlyLosesItsMark(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "SAME-BUILD")
	e.writeDist(t, "0.3.1", []byte("SAME-BUILD"), nil)
	if e.u.CheckAndApply() {
		t.Fatal("the same bytes were installed again")
	}
	gone(t, e.u.ownBuildPath())
	gone(t, e.u.bakPath())
	gone(t, e.u.pendingPath())
	if _, state := e.u.HeartbeatInfo(); state != updateStateCurrent {
		t.Fatalf("state = %q, want current", state)
	}
}

// While the own build is itself on trial the release's build waits, as any
// update waits for a trial to end.
func TestTheReleasesBuildWaitsForTheOwnBuildsTrial(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.u.markPendingConfirmation("0.3.1")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if e.u.CheckAndApply() {
		t.Fatal("the release's build was installed over an own build still on trial")
	}
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q", got)
	}
	e.u.ConfirmHealthy()
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not installed once the trial was over")
	}
}

// A mark that is out of date is removed whatever is on offer: one for a
// version that is not running, one for another binary of this version, one
// that is not a mark. One for a version installed and waiting for its first
// start is that build's, and stays.
func TestAMarkThatIsOutOfDateIsRemoved(t *testing.T) {
	for name, mark := range map[string]string{
		"another version":       "0.9.9\n" + sumOf("OWN-BUILD") + "\n",
		"another binary":        "0.3.1\n" + sumOf("SOMETHING-ELSE") + "\n",
		"not a mark":            "0.3.1\n",
		"three lines":           "0.3.1\n" + sumOf("OWN-BUILD") + "\n" + sumOf("X") + "\n",
		"a hash that is no hex": "0.3.1\nnot-a-hash\n",
	} {
		e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
		if err := os.WriteFile(e.u.ownBuildPath(), []byte(mark), 0644); err != nil {
			t.Fatal(err)
		}
		e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
		if e.u.CheckAndApply() {
			t.Fatalf("%s: a mark that is not this binary's made it give way", name)
		}
		if _, err := os.Lstat(e.u.ownBuildPath()); err == nil {
			t.Fatalf("%s: the mark is still there", name)
		}
	}

	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	mark := "0.3.2\n" + sumOf("NEXT-OWN-BUILD") + "\n"
	os.WriteFile(e.u.ownBuildPath(), []byte(mark), 0644)
	e.u.markPendingConfirmation("0.3.2") // installed, this process has not exited yet
	e.writeDist(t, "0.3.0", []byte("OLDER"), nil)
	e.u.CheckAndApply()
	e.fileIs(t, e.u.ownBuildPath(), mark)
}

// The case the record of a failed BUILD exists for. The release's build does
// not start; the watchdog puts the own build back and writes down which
// binary failed. The own build, healthy again, keeps that record, holds, and
// says version_rejected so that the management node tells a person: it does
// not try the same build every minute.
func TestAReleasesBuildThatDoesNotStartIsTriedOnceAndHeld(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not tried")
	}

	// It starts, dies before it is healthy, and starts again.
	e.restart(t, "0.3.1")
	if e.u.CheckFailedBoot() {
		t.Fatal("rolled back on the first start")
	}
	e.restart(t, "0.3.1")
	if !e.u.CheckFailedBoot() {
		t.Fatal("the second start without health did not roll back")
	}
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q after the rollback, want the own build", got)
	}
	// .rejected is the version and nothing else: an agent from before this
	// one compares the whole file with a version.
	e.fileIs(t, e.u.rejectedPath(), "0.3.1\n")
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.1\n"+sumOf("RELEASE-BUILD")+"\n")
	gone(t, e.u.pendingPath())

	// The own build is back and healthy.
	e.restart(t, "0.3.1")
	if e.u.CheckFailedBoot() {
		t.Fatal("the own build was rolled back")
	}
	e.u.ConfirmHealthy()
	e.fileIs(t, e.u.rejectedPath(), "0.3.1\n")
	for i := 0; i < 3; i++ {
		if e.u.CheckAndApply() {
			t.Fatalf("check %d: the build that failed here was installed again", i+1)
		}
		if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
			t.Fatalf("check %d: state = %q, want version_rejected", i+1, state)
		}
	}
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q", got)
	}
	e.fileIs(t, e.u.ownBuildPath(), "0.3.1\n"+sumOf("OWN-BUILD")+"\n")

	// A release carrying another build of that version is not held.
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD-TWO"), nil)
	e.restart(t, "0.3.1")
	if !e.u.CheckAndApply() {
		t.Fatal("another build of the version was held by the record of the one that failed")
	}
	if got := e.installedContent(t); got != "RELEASE-BUILD-TWO" {
		t.Fatalf("installed %q", got)
	}
}

// A newer release supersedes the record, both files.
func TestANewerReleaseSupersedesTheRecordOfAFailedBuild(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	os.WriteFile(e.u.rejectedPath(), []byte("0.3.1\n"), 0644)
	os.WriteFile(e.u.rejectedBuildPath(), []byte("0.3.1\n"+sumOf("RELEASE-BUILD")+"\n"), 0644)
	e.writeDist(t, "0.3.2", []byte("NEXT-RELEASE"), nil)
	if !e.u.CheckAndApply() {
		t.Fatal("a newer release was not installed")
	}
	gone(t, e.u.rejectedPath())
	gone(t, e.u.rejectedBuildPath())
}

// An install that returns an error says nothing about the build: no record
// that it failed is left, and the next process to look installs it. (Noting
// the hash before the swap held the machine on its own build for ever here.)
func TestAnInstallThatFailsDoesNotHoldTheReleasesBuild(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	e.u.probeBinary = func(path, version string) error {
		return errors.New("did not answer --version within 10s")
	}
	if e.u.CheckAndApply() {
		t.Fatal("installed a binary whose probe failed")
	}
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q", got)
	}
	for _, path := range []string{e.u.rejectedPath(), e.u.rejectedBuildPath(), e.u.pendingPath(), e.u.bakPath()} {
		gone(t, path)
	}
	e.fileIs(t, e.u.ownBuildPath(), "0.3.1\n"+sumOf("OWN-BUILD")+"\n")

	e.restart(t, "0.3.1")
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not installed by the next process")
	}
}

// The marker goes down before the binary, for every update. A machine that
// stops between the two holds a marker for a version that is not running,
// which the next start removes; the other order left a new binary in place
// with no trial and no way back.
func TestTheTrialMarkerIsWrittenBeforeTheSwap(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.0")
	e.writeDist(t, "0.3.1", []byte("NEW-BINARY"), nil)
	seen := false
	e.u.swapBinary = func(from, to string) error {
		seen = true
		e.fileIs(t, e.u.pendingPath(), "0.3.1\n0\n")
		e.fileIs(t, e.u.bakPath(), "OLD-BINARY")
		return errors.New("the machine stopped here")
	}
	if e.u.CheckAndApply() {
		t.Fatal("reported an install that did not happen")
	}
	if !seen {
		t.Fatal("the swap was not reached")
	}
	// An install that did not happen leaves nothing behind.
	gone(t, e.u.pendingPath())
	gone(t, e.u.bakPath())
	if got := e.installedContent(t); got != "OLD-BINARY" {
		t.Fatalf("installed %q", got)
	}

	// The stop itself: marker and backup written, binary not swapped. The
	// old binary starts and the marker is debris.
	os.WriteFile(e.u.bakPath(), []byte("OLD-BINARY"), 0755)
	e.u.markPendingConfirmation("0.3.1")
	e.restart(t, "0.3.0")
	if e.u.CheckFailedBoot() {
		t.Fatal("a marker for a version that never went in rolled the old binary back")
	}
	gone(t, e.u.pendingPath())
	e.u.StartTrial()
	gone(t, e.u.bakPath())
}

// The same stop where both binaries carry one version: the own build finds a
// marker naming its own version and takes itself to be on trial. Whatever
// follows, the machine ends on the release's build.
func TestAStopBeforeTheSwapOfASameVersionBuildEndsOnTheReleasesBuild(t *testing.T) {
	for _, crashes := range []bool{false, true} {
		e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
		e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
		os.WriteFile(e.u.bakPath(), []byte("OWN-BUILD"), 0755)
		e.u.markPendingConfirmation("0.3.1")

		e.restart(t, "0.3.1")
		if e.u.CheckFailedBoot() {
			t.Fatal("rolled back on the first start")
		}
		if crashes {
			// It is restarted before its three minutes are up, not on
			// purpose: the watchdog puts back the backup, which is itself,
			// and records itself as the build that failed.
			e.restart(t, "0.3.1")
			if !e.u.CheckFailedBoot() {
				t.Fatal("the watchdog did not act on a second start")
			}
			e.fileIs(t, e.u.rejectedBuildPath(), "0.3.1\n"+sumOf("OWN-BUILD")+"\n")
			e.restart(t, "0.3.1")
			if e.u.CheckFailedBoot() {
				t.Fatal("rolled back with no marker")
			}
		}
		// Healthy: a record that names this very binary is stale and goes.
		e.u.ConfirmHealthy()
		gone(t, e.u.rejectedPath())
		gone(t, e.u.rejectedBuildPath())
		if !e.u.CheckAndApply() {
			t.Fatalf("crashes=%v: the release's build was not installed", crashes)
		}
		if got := e.installedContent(t); got != "RELEASE-BUILD" {
			t.Fatalf("crashes=%v: installed %q", crashes, got)
		}
	}
}

// The watchdog puts the binary back before it removes the marker, so a stop
// between the two does not leave the failed binary in place with no trial.
func TestTheWatchdogPutsTheBinaryBackBeforeItDropsTheMarker(t *testing.T) {
	// The order cannot be seen from outside one call, so it is read.
	source, err := os.ReadFile("update.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(source)
	at := strings.Index(body, "func (u *Updater) CheckFailedBoot() bool {")
	end := strings.Index(body[at:], "\n}\n")
	body = body[at : at+end]
	restore, remove := strings.LastIndex(body, "u.RestoreBackupBinary()"), strings.LastIndex(body, "os.Remove(u.pendingPath())")
	if restore < 0 || remove < 0 || restore > remove {
		t.Fatal("CheckFailedBoot removes the marker before it puts the old binary back")
	}

	u := watchdogUpdater(t, "1.6.0", true)
	os.WriteFile(u.pendingPath(), []byte("1.6.0\n1\n"), 0644)
	if !u.CheckFailedBoot() {
		t.Fatal("did not roll back")
	}
	gone(t, u.pendingPath())
	data, _ := os.ReadFile(u.installPath)
	if string(data) != "OLD-BINARY" {
		t.Fatalf("installed %q after the rollback", data)
	}
}

// ConfirmHealthy: a rejection of this version is stale when it is about this
// binary, or about no binary in particular, and stays when it is about
// another build of this version.
func TestARejectionOfAnotherBuildOutlivesThisOneBeingHealthy(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	os.WriteFile(e.u.rejectedPath(), []byte("0.3.1\n"), 0644)
	os.WriteFile(e.u.rejectedBuildPath(), []byte("0.3.1\n"+sumOf("RELEASE-BUILD")+"\n"), 0644)
	e.u.ConfirmHealthy()
	e.fileIs(t, e.u.rejectedPath(), "0.3.1\n")
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.1\n"+sumOf("RELEASE-BUILD")+"\n")

	// About this binary: stale.
	os.WriteFile(e.u.rejectedBuildPath(), []byte("0.3.1\n"+sumOf("OWN-BUILD")+"\n"), 0644)
	e.u.ConfirmHealthy()
	gone(t, e.u.rejectedPath())
	gone(t, e.u.rejectedBuildPath())

	// About no binary in particular (written by an agent from before this
	// one), or with a build record for some other version: stale, as ever.
	os.WriteFile(e.u.rejectedPath(), []byte("0.3.1\n"), 0644)
	e.u.ConfirmHealthy()
	gone(t, e.u.rejectedPath())
	os.WriteFile(e.u.rejectedPath(), []byte("0.3.1\n"), 0644)
	os.WriteFile(e.u.rejectedBuildPath(), []byte("0.2.9\n"+sumOf("RELEASE-BUILD")+"\n"), 0644)
	e.u.ConfirmHealthy()
	gone(t, e.u.rejectedPath())
	gone(t, e.u.rejectedBuildPath())
}

// A rollback with no hash to give leaves no build record from an earlier
// one: the rejection is then the whole version's, as it always was.
func TestARollbackRecordsTheBuildThatFailed(t *testing.T) {
	u := watchdogUpdater(t, "1.6.0", true)
	u.runningPath = u.installPath // NEW-BINARY: the process that failed
	if !u.RestoreBackupBinary() {
		t.Fatal("no restore")
	}
	data, _ := os.ReadFile(u.rejectedBuildPath())
	if string(data) != "1.6.0\n"+sumOf("NEW-BINARY")+"\n" {
		t.Fatalf(".rejected.build holds %q", data)
	}
	data, _ = os.ReadFile(u.rejectedPath())
	if string(data) != "1.6.0\n" {
		t.Fatalf(".rejected holds %q", data)
	}

	u2 := watchdogUpdater(t, "1.6.0", true)
	os.WriteFile(u2.rejectedBuildPath(), []byte("1.6.0\n"+sumOf("AN-EARLIER-BUILD")+"\n"), 0644)
	u2.runningPath = filepath.Join(t.TempDir(), "not-there")
	if !u2.RestoreBackupBinary() {
		t.Fatal("no restore")
	}
	gone(t, u2.rejectedBuildPath())
	// Held for the whole version.
	e := newTestUpdaterEnv(t, "1.5.0")
	e.u.installPath = u2.installPath
	e.writeDist(t, "1.6.0", []byte("ANY-BUILD-OF-IT"), nil)
	if e.u.CheckAndApply() {
		t.Fatal("a version rejected with no build record was installed")
	}
	if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
		t.Fatalf("state = %q, want version_rejected", state)
	}
}

func TestWhetherAnOwnBuildIsWanted(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.1")
	e.process(t)

	if already, err := e.u.OwnBuildWanted("0.3.1"); err != nil || !already {
		t.Fatalf("the version running: already=%v err=%v", already, err)
	}
	if already, err := e.u.OwnBuildWanted("0.3.2"); err != nil || already {
		t.Fatalf("a newer version: already=%v err=%v", already, err)
	}
	if _, err := e.u.OwnBuildWanted("0.3.0"); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("an older version must be refused; got %v", err)
	}
	if _, err := e.u.OwnBuildWanted("0.10.0"); err != nil {
		t.Fatalf("0.10.0 is newer than 0.3.1, compared as numbers; got %v", err)
	}

	os.WriteFile(e.u.rejectedPath(), []byte("0.3.2\n"), 0644)
	if _, err := e.u.OwnBuildWanted("0.3.2"); err == nil || !strings.Contains(err.Error(), "higher version") {
		t.Fatalf("a version that did not keep running here must be refused; got %v", err)
	}
	if _, err := e.u.OwnBuildWanted("0.3.3"); err != nil {
		t.Fatalf("the version after a rejected one: %v", err)
	}
	os.Remove(e.u.rejectedPath())

	// On trial: a newer build waits, and a build with nothing new still
	// hears 'already'.
	e.u.markPendingConfirmation("0.3.1")
	if _, err := e.u.OwnBuildWanted("0.3.2"); err == nil || !strings.Contains(err.Error(), "on trial") {
		t.Fatalf("a build over a binary on trial must be refused; got %v", err)
	}
	if already, err := e.u.OwnBuildWanted("0.3.1"); err != nil || !already {
		t.Fatalf("the version running, on trial: already=%v err=%v", already, err)
	}
}

func TestAnOwnBuildIsInstalledOnTrialWithItsMarkFirst(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.1")
	e.process(t)
	os.WriteFile(e.u.rejectedPath(), []byte("0.2.0\n"), 0644)
	os.WriteFile(e.u.rejectedBuildPath(), []byte("0.2.0\n"+sumOf("X")+"\n"), 0644)
	mark := "0.3.2\n" + sumOf("OWN-BUILD") + "\n"
	probed := ""
	e.u.probeBinary = func(path, version string) error { probed = version; return nil }
	e.u.swapBinary = func(from, to string) error {
		e.fileIs(t, e.u.ownBuildPath(), mark)
		e.fileIs(t, e.u.pendingPath(), "0.3.2\n0\n")
		return os.Rename(from, to)
	}
	if err := e.u.InstallOwnBuild([]byte("OWN-BUILD"), "0.3.2"); err != nil {
		t.Fatal(err)
	}
	if probed != "0.3.2" {
		t.Fatalf("probed for %q: the new binary must answer --version before it goes in", probed)
	}
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q", got)
	}
	e.fileIs(t, e.u.bakPath(), "OLD-BINARY")
	e.fileIs(t, e.u.pendingPath(), "0.3.2\n0\n")
	e.fileIs(t, e.u.ownBuildPath(), mark)
	// What is recorded about builds that failed here is left as it is: the
	// binary running now comes back if this one does not stay.
	e.fileIs(t, e.u.rejectedPath(), "0.2.0\n")
	e.fileIs(t, e.u.rejectedBuildPath(), "0.2.0\n"+sumOf("X")+"\n")
	if bundled, state := e.u.HeartbeatInfo(); bundled != "0.3.2" || state != updateStatePending {
		t.Fatalf("heartbeat (%q, %q)", bundled, state)
	}

	// It does not keep running: the watchdog puts the old one back, the
	// version is rejected, and the mark is debris the old one removes. The
	// build that failed is recorded before the ones that failed earlier, and
	// the healthy start of the old binary drops those older than itself.
	e.restart(t, "0.3.2")
	e.u.CheckFailedBoot()
	e.restart(t, "0.3.2")
	if !e.u.CheckFailedBoot() {
		t.Fatal("no rollback")
	}
	e.fileIs(t, e.u.rejectedPath(), "0.3.2\n")
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.2\n"+sumOf("OWN-BUILD")+"\n0.2.0\n"+sumOf("X")+"\n")
	e.restart(t, "0.3.1")
	e.u.ConfirmHealthy()
	e.fileIs(t, e.u.rejectedPath(), "0.3.2\n")
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.2\n"+sumOf("OWN-BUILD")+"\n")
	e.writeDist(t, "0.3.1", []byte("OLD-BINARY"), nil)
	e.u.CheckAndApply()
	gone(t, e.u.ownBuildPath())
	if _, err := e.u.OwnBuildWanted("0.3.2"); err == nil {
		t.Fatal("the version that was rolled back is offered again")
	}
}

func TestAnOwnBuildThatIsNotInstalledChangesNothing(t *testing.T) {
	// The running binary is itself an own build still waiting for its
	// release: its mark comes back.
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	was := "0.3.1\n" + sumOf("OWN-BUILD") + "\n"
	e.u.probeBinary = func(path, version string) error { return errors.New("does not start on this machine") }
	if err := e.u.InstallOwnBuild([]byte("NEXT-OWN-BUILD"), "0.3.2"); err == nil {
		t.Fatal("installed a binary whose probe failed")
	}
	e.fileIs(t, e.u.ownBuildPath(), was)
	gone(t, e.u.pendingPath())
	gone(t, e.u.bakPath())
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q", got)
	}

	// No mark before: none after.
	e2 := newTestUpdaterEnv(t, "0.3.1")
	e2.process(t)
	e2.u.probeBinary = e.u.probeBinary
	if err := e2.u.InstallOwnBuild([]byte("OWN-BUILD"), "0.3.2"); err == nil {
		t.Fatal("installed a binary whose probe failed")
	}
	gone(t, e2.u.ownBuildPath())

	// The rules are asked again at the install, of a binary that would go
	// in: never the version running, never an older one.
	e2.u.probeBinary = nil
	for _, version := range []string{"0.3.1", "0.3.0"} {
		if err := e2.u.InstallOwnBuild([]byte("OWN-BUILD"), version); err == nil {
			t.Fatalf("v%s was installed over v0.3.1", version)
		}
		if got := e2.installedContent(t); got != "OLD-BINARY" {
			t.Fatalf("v%s: installed %q", version, got)
		}
	}
	gone(t, e2.u.ownBuildPath())
	gone(t, e2.u.pendingPath())
}

// What all of this is for (specs/agent_updates_itself_first.md, G1). A key is
// added to the release keys and the agent's version goes up. This machine
// builds that version for itself with the keys its running agent holds; the
// release then builds it with the new ones. Without the mark the machine kept
// its own build, never recorded the release's trusted set, and would in time
// refuse the release's own scripts. With it, the release's build goes in and
// its set is recorded, by the checks every update passes.
func TestAnOwnBuildTakesTheReleaseWhoseKeysChanged(t *testing.T) {
	k := newRotationKeys(t)
	nBin := []byte("N-BINARY")
	g, m, n, _ := k.ceremony(t, nBin)

	e := requiredUpdaterEnv(t, k.oldStatement, k.log)
	e.u.running = "1.65.0"
	e.u.releaseKeys = releaseKeysOf(k.oldRelease, k.newRelease)
	os.WriteFile(e.install, []byte("OWN-BUILD-OF-N"), 0755)
	e.process(t)
	e.priv = k.oldReleasePriv
	e.writeDist(t, "1.65.0", nBin, nil)
	e.writeStatement(t, n.doc(t, g, m))

	// No mark: the hole.
	if e.u.CheckAndApply() {
		t.Fatal("unmarked, the version running was installed again")
	}
	if rec, _ := readReleaseTrust(e.u.keyDir); rec != nil {
		t.Fatal("a set was recorded for a binary that is not the release's")
	}

	// Marked: the release's build goes in and its set is recorded.
	os.WriteFile(e.u.ownBuildPath(), []byte("1.65.0\n"+sumOf("OWN-BUILD-OF-N")+"\n"), 0644)
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not installed over this machine's own build")
	}
	if got := e.installedContent(t); got != "N-BINARY" {
		t.Fatalf("installed %q", got)
	}
	rec, _ := readReleaseTrust(e.u.keyDir)
	if rec == nil {
		t.Fatal("the release's trusted set was not recorded")
	}
	wantSet(t, "the release that replaced the own build", *rec, []ed25519.PublicKey{k.oldRelease, k.newRelease},
		[]testStatementKey{k.oldStatement, k.newStatement}, []ed25519.PublicKey{k.newRelease})
}

// The release's build runs long enough for one update check, then dies: the
// own build that comes back must still carry its mark, or nobody is told.
func TestTheMarkOutlivesATrialThatFailsAfterACheck(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not tried")
	}
	e.restart(t, "0.3.1")
	e.u.CheckFailedBoot()
	e.u.CheckAndApply() // the check a minute into its trial
	e.restart(t, "0.3.1")
	if !e.u.CheckFailedBoot() {
		t.Fatal("not rolled back")
	}
	e.restart(t, "0.3.1")
	e.u.ConfirmHealthy()
	e.u.CheckAndApply()
	if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
		t.Fatalf("state = %q, want version_rejected", state)
	}
}
