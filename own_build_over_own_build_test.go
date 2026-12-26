package main

// An own build installed over an own build that still waits for its release:
// the Update agent button pressed twice with no release between, which is what
// the button is for when the first fix was not enough. What the machine knows
// about the first build, and about any build that failed before the second,
// must outlive a second that does not stay.
//
// Found while planning the run as root on a test server (2026-12-26). The
// second build's mark replaced the first's, so a second build that was rolled
// back, or never swapped in, left the first with no mark: it called itself
// current beside a release build it was holding back, and would never have
// given way to its release's build. And a rollback replaced the one record of
// a build that failed, so the build before it was tried again.

import (
	"os"
	"strings"
	"testing"
)

// diesOnTrial is the installed binary starting once and ending before its
// trial does: the start after that is the watchdog's, which puts back the
// binary before it.
func (e *testUpdaterEnv) diesOnTrial(t *testing.T, version string) {
	t.Helper()
	e.restart(t, version)
	if e.u.CheckFailedBoot() {
		t.Fatalf("v%s was rolled back at its first start", version)
	}
	e.restart(t, version)
	if !e.u.CheckFailedBoot() {
		t.Fatalf("v%s died on trial and was not rolled back", version)
	}
}

// comesBack is the binary that was put back, started and healthy.
func (e *testUpdaterEnv) comesBack(t *testing.T, version, want string) {
	t.Helper()
	e.restart(t, version)
	if e.u.CheckFailedBoot() {
		t.Fatalf("v%s, the binary put back, was rolled back", version)
	}
	e.u.ConfirmHealthy()
	if got := e.installedContent(t); got != want {
		t.Fatalf("installed %q, want %q", got, want)
	}
}

func TestAnOwnBuildThatIsRolledBackLeavesTheOneBeforeItMarked(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	if err := e.u.InstallOwnBuild([]byte("SECOND-OWN-BUILD"), "0.3.2"); err != nil {
		t.Fatal(err)
	}
	e.diesOnTrial(t, "0.3.2")
	e.comesBack(t, "0.3.1", "OWN-BUILD")

	// The release that carries 0.3.1 arrives with another binary: the first
	// own build is still this machine's own, and gives way.
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		_, state := e.u.HeartbeatInfo()
		t.Fatalf("the own build that came back no longer gives way to its release's build (state %q)", state)
	}
	if got := e.installedContent(t); got != "RELEASE-BUILD" {
		t.Fatalf("installed %q", got)
	}
	// The version that was rolled back stays refused through all of it: here,
	// and to the publisher on this machine, which reads the same file.
	e.fileIs(t, e.u.rejectedPath(), "0.3.2\n")
	e.restart(t, "0.3.1")
	e.u.CheckFailedBoot()
	e.u.ConfirmHealthy()
	if _, err := e.u.OwnBuildWanted("0.3.2"); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("the version that was rolled back is wanted again: %v", err)
	}
}

func TestAnOwnBuildThatWasNeverSwappedInLeavesTheOneBeforeItMarked(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	// The machine stops after the mark and the trial record are written and
	// before the new binary is in place.
	e.u.swapBinary = func(from, to string) error { panic(stopped{}) }
	func() {
		defer func() {
			if _, ok := recover().(stopped); !ok {
				t.Fatal("the install did not reach the swap")
			}
		}()
		e.u.InstallOwnBuild([]byte("SECOND-OWN-BUILD"), "0.3.2")
	}()
	e.comesBack(t, "0.3.1", "OWN-BUILD")

	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		_, state := e.u.HeartbeatInfo()
		t.Fatalf("the own build that was never replaced no longer gives way to its release's build (state %q)", state)
	}
}

// The release's build of the version running failed here and is held back.
// A second own build is then tried and fails too. The machine is back on its
// first own build, still says that it holds the release's build back, does not
// try it again, and still refuses the second build's version.
func TestAFailedOwnBuildKeepsTheRecordOfTheReleaseBuildThatFailedBeforeIt(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not tried")
	}
	e.diesOnTrial(t, "0.3.1")
	e.comesBack(t, "0.3.1", "OWN-BUILD")
	e.u.CheckAndApply()
	if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
		t.Fatalf("state = %q before the second own build, want version_rejected", state)
	}

	if err := e.u.InstallOwnBuild([]byte("SECOND-OWN-BUILD"), "0.3.2"); err != nil {
		t.Fatal(err)
	}
	e.diesOnTrial(t, "0.3.2")
	e.comesBack(t, "0.3.1", "OWN-BUILD")

	for i := 0; i < 3; i++ {
		if e.u.CheckAndApply() {
			t.Fatal("the release's build that failed here was tried again")
		}
	}
	if got := e.installedContent(t); got != "OWN-BUILD" {
		t.Fatalf("installed %q", got)
	}
	if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
		t.Fatalf("state = %q, want version_rejected: the release's build is held back and nobody is told", state)
	}
	e.fileIs(t, e.u.rejectedPath(), "0.3.2\n")
	if _, err := e.u.OwnBuildWanted("0.3.2"); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("the own build that was rolled back is wanted again: %v", err)
	}
}

// The other order: the own build fails first, the release's build of the
// version running after it. The newest failure is then the release's, and the
// own build's version must stay refused all the same.
func TestAReleaseBuildThatFailsAfterAnOwnBuildLeavesTheOwnBuildRefused(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	if err := e.u.InstallOwnBuild([]byte("SECOND-OWN-BUILD"), "0.3.2"); err != nil {
		t.Fatal(err)
	}
	e.diesOnTrial(t, "0.3.2")
	e.comesBack(t, "0.3.1", "OWN-BUILD")

	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not tried")
	}
	e.diesOnTrial(t, "0.3.1")
	e.comesBack(t, "0.3.1", "OWN-BUILD")

	e.fileIs(t, e.u.rejectedPath(), "0.3.1\n")
	if _, err := e.u.OwnBuildWanted("0.3.2"); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("the own build that was rolled back is wanted again: %v", err)
	}
	if e.u.CheckAndApply() {
		t.Fatal("the release's build that failed here was tried again")
	}
	if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
		t.Fatalf("state = %q, want version_rejected", state)
	}
}

// Records of builds older than the binary that is running healthy can never
// matter again (an older agent is never installed), and go at its healthy
// start; the ones that still can stay.
func TestRecordsOfFailedBuildsOlderThanTheRunningOneAreRemoved(t *testing.T) {
	e := ownBuildEnv(t, "0.3.1", "OWN-BUILD")
	e.writeDist(t, "0.3.1", []byte("RELEASE-BUILD"), nil)
	if !e.u.CheckAndApply() {
		t.Fatal("the release's build was not tried")
	}
	e.diesOnTrial(t, "0.3.1")
	e.comesBack(t, "0.3.1", "OWN-BUILD")
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.1\n"+sumOf("RELEASE-BUILD")+"\n")

	// A second own build that stays: while it is on trial the record is kept
	// (the first build may come back), and once it is healthy it is gone.
	if err := e.u.InstallOwnBuild([]byte("SECOND-OWN-BUILD"), "0.3.2"); err != nil {
		t.Fatal(err)
	}
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.1\n"+sumOf("RELEASE-BUILD")+"\n")
	e.fileIs(t, e.u.ownBuildPath(), "0.3.2\n"+sumOf("SECOND-OWN-BUILD")+"\n0.3.1\n"+sumOf("OWN-BUILD")+"\n")
	e.restart(t, "0.3.2")
	e.u.CheckFailedBoot()
	e.fileIs(t, e.u.rejectedBuildPath(), "0.3.1\n"+sumOf("RELEASE-BUILD")+"\n")
	e.u.ConfirmHealthy()
	gone(t, e.u.rejectedPath())
	gone(t, e.u.rejectedBuildPath())
}

// A record of failed builds that is not whole says nothing about which build
// failed: the version .rejected names is then held whole, as it is where no
// build was recorded. Read as it stands, a line that is no hash would count
// as another build of that version having failed, and the build on offer
// would be tried again.
func TestAFailedBuildRecordThatIsNotWholeHoldsTheWholeVersion(t *testing.T) {
	for name, record := range map[string]string{
		"a hash that is no hex":    "0.3.2\nnot-a-hash\n",
		"a record with no version": "0.3.2\n" + sumOf("X") + "\n\n" + sumOf("Y") + "\n",
		"three lines":              "0.3.2\n" + sumOf("X") + "\n0.3.2\n",
	} {
		e := newTestUpdaterEnv(t, "0.3.1")
		e.process(t)
		os.WriteFile(e.u.rejectedPath(), []byte("0.3.2\n"), 0644)
		os.WriteFile(e.u.rejectedBuildPath(), []byte(record), 0644)
		e.writeDist(t, "0.3.2", []byte("ANY-BUILD-OF-IT"), nil)
		if e.u.CheckAndApply() {
			t.Fatalf("%s: a version rejected with no readable record of its build was installed", name)
		}
		if _, state := e.u.HeartbeatInfo(); state != updateStateRejected {
			t.Fatalf("%s: state = %q, want version_rejected", name, state)
		}
	}
}
