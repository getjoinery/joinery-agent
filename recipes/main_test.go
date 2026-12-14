package recipes

import (
	"os"
	"path/filepath"
	"time"

	"joinery-agent/primitives"
	"testing"
)

// TestMain points the site state root at an empty folder, so no test passes
// or fails by what the machine running it holds in /etc/joinery/sites. A test
// about site state sets its own.
func TestMain(m *testing.M) {
	sweepStaleSiteStateDirs()
	dir, err := os.MkdirTemp("", "agent-site-state-")
	if err != nil {
		panic(err)
	}
	primitives.SiteStateDir = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// sweepStaleSiteStateDirs removes the empty folders that runs which panicked or
// timed out left behind (os.Exit skips the RemoveAll above). os.Remove refuses a
// folder with anything in it, and the age guard leaves a parallel run's alone.
func sweepStaleSiteStateDirs() {
	old, _ := filepath.Glob(filepath.Join(os.TempDir(), "agent-site-state-*"))
	for _, d := range old {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() && time.Since(fi.ModTime()) > time.Hour {
			os.Remove(d)
		}
	}
}
