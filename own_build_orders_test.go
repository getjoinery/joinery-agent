package main

import (
	"fmt"
	"os"
	"testing"
)

// stopped is the panic that stands for the machine stopping at that write.
type stopped struct{}

// Every order: this machine's own build installed (or stopped part way), the
// release's build of the same version on offer with the same bytes or others,
// update checks during a trial or none, and failed installs and power cuts at
// the probe (after the mark is written), and at the swap before and after the
// rename. 160 orders. In none may the machine end with no agent, stay off a
// release's build that works, try a failed build again and again, or hold a
// failed release build back without reporting it. Written by the reviewer of
// this change, after its model of the files missed the checks that run inside
// a trial.
//
// Each order is played three times over (480): with a release's binary
// running first, as the reviewer wrote it; with an own build running first
// that no release has replaced yet; and with that own build holding back the
// release's build of its version, which failed here. The last two are the
// Update agent button pressed twice with no release between. In them the
// first own build must still be marked wherever it is the one left running,
// and the release build that failed is never tried again.

func TestEveryOrderOfStartsAndStops(t *testing.T) {
	bad := map[string]int{}
	ex := map[string]string{}
	n := 0
	ver := map[string]string{"A": "1.0.0", "RA": "1.0.0", "OWN": "1.1.0", "REL": "1.1.0"}
	for _, first := range []string{"", "own", "held"} {
		for _, relWorks := range []bool{true, false} {
			for _, same := range []bool{false, true} {
				for _, stopB := range []string{"", "probe", "beforeswap", "afterswap"} {
					for _, stopR := range []string{"", "fails", "probe", "beforeswap", "afterswap"} {
						for _, ticks := range []int{0, 1} { // checks that ran while a build that fails was still up
							n++
							rel := "REL"
							if same {
								rel = "OWN"
							}
							works := map[string]bool{"A": true, "RA": false, "OWN": true, "REL": relWorks}
							e := newTestUpdaterEnv(t, "1.0.0")
							os.WriteFile(e.install, []byte("A"), 0755)
							e.process(t)
							if first != "" {
								os.WriteFile(e.u.ownBuildPath(), []byte("1.0.0\n"+sumOf("A")+"\n"), 0644)
							}
							heldAgain := 0 // the release build that failed here, swapped in again
							arm := func(stop string) {
								e.u.probeBinary = func(string, string) error {
									if stop == "probe" {
										panic(stopped{})
									}
									if stop == "fails" {
										return fmt.Errorf("too slow")
									}
									return nil
								}
								e.u.swapBinary = func(a, b string) error {
									if stop == "beforeswap" {
										panic(stopped{})
									}
									if staged, _ := os.ReadFile(a); string(staged) == "RA" {
										heldAgain++
									}
									err := os.Rename(a, b)
									if stop == "afterswap" {
										panic(stopped{})
									}
									return err
								}
							}
							try := func(f func()) {
								defer func() {
									if r := recover(); r != nil {
										if _, ok := r.(stopped); !ok {
											panic(r)
										}
									}
								}()
								f()
							}
							// start until something keeps running; "" when nothing does
							start := func() string {
								for i := 0; i < 12; i++ {
									bin := e.installedContent(t)
									e.restart(t, ver[bin])
									if e.u.CheckFailedBoot() {
										continue
									}
									if !e.u.OnTrial() {
										e.u.ConfirmHealthy() // StartTrial, at once
									}
									left := false // a check that installs ends this process
									for k := 0; k < ticks && !left; k++ {
										left = e.u.CheckAndApply()
									}
									if left {
										continue
									}
									if works[bin] {
										if e.u.OnTrial() {
											e.u.ConfirmHealthy()
										}
										return bin
									}
								}
								return ""
							}
							if first == "held" {
								// Played, not written: the release's build of the
								// version running is tried, dies, and is put back.
								e.writeDist(t, "1.0.0", []byte("RA"), nil)
								arm("")
								if !e.u.CheckAndApply() {
									t.Fatal("setting up: the release's build of the first version was not tried")
								}
								if got := start(); got != "A" {
									t.Fatalf("setting up: %q runs after the release's build of the first version failed", got)
								}
								heldAgain = 0
							}
							arm(stopB)
							try(func() { e.u.InstallOwnBuild([]byte("OWN"), "1.1.0") })
							run := start()
							e.writeDist(t, "1.1.0", []byte(rel), nil)
							swaps := 0
							for k := 0; k < 8; k++ {
								if k == 0 {
									arm(stopR)
								} else {
									arm("")
								}
								went := false
								before := e.installedContent(t)
								try(func() { went = e.u.CheckAndApply() })
								if went || e.installedContent(t) != before {
									swaps++
								}
								run = start()
							}
							e.u.CheckAndApply()
							_, state := e.u.HeartbeatInfo()
							note := func(s string) {
								bad[s]++
								if ex[s] == "" {
									ex[s] = fmt.Sprintf("first=%q release works=%v same bytes=%v B stopped=%q release install=%q checks during trial=%d: runs %s state %s", first, relWorks, same, stopB, stopR, ticks, run, state)
								}
							}
							if run == "" {
								note("no agent")
							}
							if (relWorks || same) && run != rel {
								note("stays off the release's working build")
							}
							if swaps > 3 {
								note("tries again and again")
							}
							if run != rel && state != updateStateRejected {
								note("holds the failed release build back and says nothing (state " + state + ")")
							}
							if first != "" && run == "A" && e.u.ownBuildMarked() == "" {
								note("its first own build is left running with no mark")
							}
							if heldAgain > 0 {
								note("tries the release build that failed here again")
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d orders", n)
	for k, v := range bad {
		t.Errorf("%d x %s\n   first: %s", v, k, ex[k])
	}
}
