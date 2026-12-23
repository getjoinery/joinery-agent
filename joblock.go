package main

import (
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// jobLocker is the job lock as everything that takes it sees it: whoever holds
// it may run a job, run a recipe's repair, or replace this program. A plain
// *sync.Mutex is one, which is what the tests pass.
type jobLocker interface {
	Lock()
	TryLock() bool
	Unlock()
}

// jobLockPath is the machine's half of the job lock. The two scripts that
// restart this agent, install_agent.sh and unjoined_refresh.sh, take the same
// file, and the path is pinned identically in both. The file is never removed:
// a lock is on the file, not on its name, and two holders of two files of one
// name would exclude nobody.
const jobLockPath = "/etc/joinery-agent/job.lock"

// machineJobLock is the agent's one job lock, held in this process and on the
// machine at once.
//
// THE PROBLEM. The mutex keeps this agent from replacing itself under a job,
// and it is held from before a job is asked for until its outcome is posted.
// install_agent.sh replaces and restarts the agent too, from outside, and could
// see only the job marker: written once a job is in hand, and read once, a
// second or more before the restart. A job the management node handed over in
// between died with the process: never run, never reported, and failed there as
// lost. A lost request_publish halted a whole rollout.
//
// THE LOCK is a kernel flock, so both sides hold the same thing for the whole
// of what they do, and it is gone the moment its holder is, however that ended.
// The descriptor is close-on-exec (every file Go opens is), so nothing a job
// starts can keep it. The file is root's alone: whoever can read a file can
// lock it, and holding this one stops the agent's work.
//
// WHERE THE FILE CANNOT BE LOCKED, the mutex alone is held and the log says so
// once. Refusing the work would turn an unwritable directory into a node that
// takes no jobs.
type machineJobLock struct {
	mu     sync.Mutex
	path   string
	held   *os.File
	warned bool
}

func newMachineJobLock(path string) *machineJobLock {
	return &machineJobLock{path: path}
}

// TryLock takes the lock if nobody holds it, here or on the machine.
func (l *machineJobLock) TryLock() bool {
	if !l.mu.TryLock() {
		return false
	}
	if !l.takeFile(syscall.LOCK_NB) {
		l.mu.Unlock()
		return false
	}
	return true
}

// Lock waits for it.
func (l *machineJobLock) Lock() {
	l.mu.Lock()
	l.takeFile(0)
}

func (l *machineJobLock) Unlock() {
	if l.held != nil {
		// Unlocked before it is closed: a child being started at this moment
		// may hold a copy of the descriptor until its exec.
		_ = syscall.Flock(int(l.held.Fd()), syscall.LOCK_UN)
		_ = l.held.Close()
		l.held = nil
	}
	l.mu.Unlock()
}

// takeFile takes the machine's half; the caller holds mu. False only when
// another process holds it and flags say not to wait.
func (l *machineJobLock) takeFile(flags int) bool {
	_ = os.MkdirAll(filepath.Dir(l.path), 0o755)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		l.warn(err)
		return true
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|flags)
		if err != syscall.EINTR {
			break
		}
	}
	if err == nil {
		l.held = f
		return true
	}
	_ = f.Close()
	if err == syscall.EWOULDBLOCK {
		return false
	}
	l.warn(err)
	return true
}

func (l *machineJobLock) warn(err error) {
	if l.warned {
		return
	}
	l.warned = true
	log.Printf("job lock: %s cannot be locked: %v — an installer run from outside may restart the agent under a job", l.path, err)
}
