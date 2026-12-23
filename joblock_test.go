package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The job lock. One binary, one job at a time, and the promise that matters:
// nothing swaps the binary or its scripts out from under a job that is running.
// The remote source holds this lock across a job; the self-update, bundle and
// manifest-heal checks each try for it and skip rather than wait.

func TestSelfUpdateNeverSwapsTheBinaryUnderARunningJob(t *testing.T) {
	var jobLock sync.Mutex
	jobLock.Lock() // a job is running — the remote source holds this too
	defer jobLock.Unlock()

	checked := false
	applied := attemptUpdate(&jobLock, func() bool {
		checked = true
		return true
	})

	if checked {
		t.Fatal("the update check ran while a job held the lock")
	}
	if applied {
		t.Fatal("a skipped check must not report an applied update")
	}
}

func TestSelfUpdateRunsWhenNoJobIsRunning(t *testing.T) {
	var jobLock sync.Mutex

	applied := attemptUpdate(&jobLock, func() bool { return true })

	if !applied {
		t.Fatal("an idle agent must run the update check and report the result")
	}
	if !jobLock.TryLock() {
		t.Fatal("the job lock was not released after the update check")
	}
	jobLock.Unlock()
}

func TestSelfUpdateReleasesTheLockWhenTheCheckPanics(t *testing.T) {
	// A wedged job lock would stop all work on the machine, so the release has
	// to survive the check blowing up.
	var jobLock sync.Mutex

	func() {
		defer func() { _ = recover() }()
		attemptUpdate(&jobLock, func() bool { panic("bad manifest") })
	}()

	if !jobLock.TryLock() {
		t.Fatal("a panicking update check left the job lock held")
	}
	jobLock.Unlock()
}

// The poll loop takes the job lock BEFORE it claims, and skips the tick when
// it cannot. A claim marks the job running on the plane, and the self-update
// exits the process after its swap: a claim made while the updater held the
// lock was a job nobody would ever run or report. Pinned on the plane's own
// node after a publish shipped agent 1.26.0 (job 18324, 2026-09-14).
func TestPollNeverClaimsWhileTheUpdaterHoldsTheLock(t *testing.T) {
	claims := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == pathClaim {
			claims++
		}
		w.Write([]byte(`{"api_version":"1.0","data":{"job":null}}`))
	}))
	defer server.Close()

	src := testSource(t, testIdentity(t, server.URL, 7))
	src.jobLock.Lock() // the updater is mid-swap, or a job is running
	defer src.jobLock.Unlock()

	done := make(chan struct{})
	go func() {
		src.pollOnce(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pollOnce waited for the lock; it must skip the tick, since the holder may be about to exit")
	}
	if claims != 0 {
		t.Fatalf("the poll claimed %d job(s) while the lock was held; a claim is a promise only the lock holder can keep", claims)
	}
}

// The lock is held from before the claim request leaves until the outcome is
// posted, and released afterwards.
func TestPollHoldsTheLockFromClaimThroughTheReport(t *testing.T) {
	var src *RemoteSource
	lockHeldDuring := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// From the plane's side of the wire: is the agent holding its lock
		// while it talks to us?
		held := !src.jobLock.TryLock()
		if !held {
			src.jobLock.Unlock()
		}
		lockHeldDuring[req.URL.Path] = held
		switch req.URL.Path {
		case pathClaim:
			w.Write([]byte(`{"api_version":"1.0","data":{"job":{"job_id":11,"node_id":7,"primitive":"definitely_not_a_primitive"}}}`))
		default:
			w.Write([]byte(`{"api_version":"1.0","data":{}}`))
		}
	}))
	defer server.Close()

	src = testSource(t, testIdentity(t, server.URL, 7))
	src.pollOnce(context.Background())

	if !lockHeldDuring[pathClaim] {
		t.Fatal("the claim went out before the job lock was taken")
	}
	if seen, ok := lockHeldDuring[pathResult]; !ok {
		t.Fatal("the claimed job was never reported")
	} else if !seen {
		t.Fatal("the job lock was released before the outcome was posted")
	}
	if !src.jobLock.TryLock() {
		t.Fatal("the job lock was not released after the poll")
	}
	src.jobLock.Unlock()
}

// The machine's half of the lock: install_agent.sh replaces and restarts this
// agent from outside, and holds the same file while it does.

// otherProcess is a second holder of the lock file. flock is per open file, so
// one opened apart excludes this process as another program would.
func otherProcess(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func lockFree(f *os.File) bool {
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return true
}

func TestTheJobLockExcludesAnInstallerWhileItIsHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "joinery-agent", "job.lock")
	lock := newMachineJobLock(path)

	if !lock.TryLock() {
		t.Fatal("a free lock could not be taken")
	}
	installer := otherProcess(t, path)
	if lockFree(installer) {
		t.Fatal("the installer could take the lock while the agent holds it")
	}
	if lock.TryLock() {
		t.Fatal("the lock was taken twice in one process")
	}
	lock.Unlock()
	if !lockFree(installer) {
		t.Fatal("the lock outlived its release; every installer run would defer")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the lock file must stay: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the lock file is %o; anyone who can read it can hold it", info.Mode().Perm())
	}
	if !lock.TryLock() {
		t.Fatal("the lock could not be taken a second time")
	}
	lock.Unlock()
}

// The case that lost jobs: the installer has checked, and is about to restart.
func TestPollNeverClaimsWhileAnInstallerHoldsTheLock(t *testing.T) {
	claims := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == pathClaim {
			claims++
		}
		w.Write([]byte(`{"api_version":"1.0","data":{"job":null}}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "job.lock")
	src := testSource(t, testIdentity(t, server.URL, 7))
	src.jobLock = newMachineJobLock(path)

	installer := otherProcess(t, path)
	if err := syscall.Flock(int(installer.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	src.pollOnce(context.Background())
	if claims != 0 {
		t.Fatalf("the poll claimed %d job(s) an installer was about to kill", claims)
	}
	syscall.Flock(int(installer.Fd()), syscall.LOCK_UN)
	src.pollOnce(context.Background())
	if claims != 1 {
		t.Fatalf("with the installer done the poll asks again; it asked %d time(s)", claims)
	}
}

// From the plane's side of the wire: an installer cannot get in from the
// moment a job is asked for until its outcome is posted.
func TestAnInstallerIsKeptOutFromTheClaimThroughTheReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "job.lock")
	installer := otherProcess(t, path)
	free := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		free[req.URL.Path] = lockFree(installer)
		if req.URL.Path == pathClaim {
			w.Write([]byte(`{"api_version":"1.0","data":{"job":{"job_id":11,"node_id":7,"primitive":"definitely_not_a_primitive"}}}`))
			return
		}
		w.Write([]byte(`{"api_version":"1.0","data":{}}`))
	}))
	defer server.Close()
	src := testSource(t, testIdentity(t, server.URL, 7))
	src.jobLock = newMachineJobLock(path)

	src.pollOnce(context.Background())
	for _, step := range []string{pathClaim, pathResult} {
		if open, asked := free[step]; !asked || open {
			t.Errorf("at %s an installer could take the lock (asked: %v)", step, asked)
		}
	}
	if !lockFree(installer) {
		t.Error("the lock was not released after the report")
	}
}

// Nothing a job starts may keep the lock: a daemon that did would keep every
// later installer, and this agent after a restart, out for good.
func TestAChildDoesNotKeepTheJobLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "job.lock")
	lock := newMachineJobLock(path)
	lock.Lock()
	child := exec.Command("sleep", "20")
	if err := child.Start(); err != nil {
		t.Skip("no sleep on this machine")
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	// Released the way a killed agent releases it: the descriptor just goes.
	lock.held.Close()
	if !lockFree(otherProcess(t, path)) {
		t.Fatal("a child process inherited the lock")
	}
}

func TestAnUnusableLockFileStillLetsTheAgentWork(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lock := newMachineJobLock(filepath.Join(blocked, "job.lock"))
	if !lock.TryLock() {
		t.Fatal("an agent that cannot open its lock file must still take jobs")
	}
	if lock.TryLock() {
		t.Fatal("the process's own half must still hold")
	}
	lock.Unlock()
	lock.Lock()
	lock.Unlock()
}

// An agent the installer has just started finds the lock held by it. The check
// it makes at its start waits; it is not put off to the next slow tick.
func TestTheStartCheckWaitsForTheInstaller(t *testing.T) {
	path := filepath.Join(t.TempDir(), "job.lock")
	installer := otherProcess(t, path)
	if err := syscall.Flock(int(installer.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ran := make(chan struct{})
	go whenJobLockIsFree(newMachineJobLock(path), func() bool { close(ran); return false })
	select {
	case <-ran:
		t.Fatal("the check ran while the installer held the lock")
	case <-time.After(100 * time.Millisecond):
	}
	syscall.Flock(int(installer.Fd()), syscall.LOCK_UN)
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never ran once the installer was done")
	}
}
