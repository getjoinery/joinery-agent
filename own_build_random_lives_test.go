package main

import (
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
)

// halt is the panic that stands for the machine stopping at that write.
type halt struct{}

// Random lives of a publishing box, on the real Updater: own builds, releases
// with the same bytes or others, binaries that work, die at once or die after
// a check, power cuts and failed installs at every write, power cuts inside a
// good trial. What must hold at the end of each life: an agent runs; it
// settles; an own build no release carried is marked; a release build that
// never failed here is taken; one that failed is held and reported; no build
// that died here is installed again; and the publisher's question (the
// version in .rejected or .rejected.build) refuses every version that died
// here.
//
// Written by the reviewer of this change after a list of orders had twice
// missed a case: once the checks that run inside a trial, once an own build
// installed over an own build. Each life is played from its own seed, so a
// failure names a life that can be played again. 300 lives run with the
// suite; R_N and R_SEED play more, or others (the reviewer played 20,000).
func TestRandomLivesOfAPublishingBox(t *testing.T) {
	was := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(was) })
	N, _ := strconv.Atoi(os.Getenv("R_N"))
	if N == 0 {
		N = 300
	}
	base, _ := strconv.Atoi(os.Getenv("R_SEED"))
	if base == 0 {
		base = 1
	}
	bad, ex := map[string]int{}, map[string]string{}
	ops := 0
	for s := 0; s < N; s++ {
		r := rand.New(rand.NewSource(int64(base + s)))
		var tr []string
		say := func(f string, a ...any) { tr = append(tr, fmt.Sprintf(f, a...)) }
		note := func(k string) {
			bad[k]++
			if ex[k] == "" || len(ex[k]) > len(strings.Join(tr, "; ")) {
				ex[k] = strings.Join(tr, "; ")
			}
		}
		e := newTestUpdaterEnv(t, "1.0.0")
		os.WriteFile(e.install, []byte("rel-0"), 0755)
		e.process(t)
		verOf := func(bin string) string { return "1." + strings.Split(bin, "-")[1] + ".0" }
		// how a binary behaves: 0 works, 1 dies at once, 2 dies after a check
		kind := map[string]int{"rel-0": 0}
		how := func(bin string) int {
			if _, ok := kind[bin]; !ok {
				kind[bin] = []int{0, 0, 0, 1, 2, 2}[r.Intn(6)]
			}
			return kind[bin]
		}
		died := map[string]bool{}     // rolled back here
		released := map[string]bool{} // bytes some release carried
		swappedBack := ""
		try := func(f func()) (cut bool) {
			defer func() {
				if x := recover(); x != nil {
					if _, ok := x.(halt); !ok {
						panic(x)
					}
					cut = true
				}
			}()
			f()
			return
		}
		arm := func() string {
			w := ""
			if r.Intn(5) == 0 {
				w = []string{"probe", "fails", "before", "after"}[r.Intn(4)]
			}
			e.u.probeBinary = func(string, string) error {
				if w == "probe" {
					panic(halt{})
				}
				if w == "fails" {
					return fmt.Errorf("slow")
				}
				return nil
			}
			e.u.swapBinary = func(a, b string) error {
				if w == "before" {
					panic(halt{})
				}
				err := os.Rename(a, b)
				if w == "after" {
					panic(halt{})
				}
				return err
			}
			return w
		}
		quiet := false
		sumOfBin := func(bin string) bool { return died[bin] }
		// boot until one stays; cuts: a power cut inside a good build's trial
		boot := func() string {
			for i := 0; i < 40; i++ {
				bin := e.installedContent(t)
				e.restart(t, verOf(bin))
				if e.u.CheckFailedBoot() {
					died[bin] = true
					say("%s rolled back", bin)
					continue
				}
				if !e.u.OnTrial() {
					e.u.ConfirmHealthy()
					// a start that is not on trial is of a binary seen to work
					return bin
				}
				k := how(bin)
				if k == 0 && r.Intn(12) == 0 {
					k = 1 + r.Intn(2)
					say("power cut in trial of %s", bin)
				}
				if k != 1 {
					e.u.CheckAndApply()
				}
				if k == 0 {
					e.u.CheckAndApply()
					e.u.ConfirmHealthy()
					return bin
				}
			}
			return ""
		}
		tick := func() string {
			w := ""
			if quiet {
				e.u.probeBinary, e.u.swapBinary = nil, nil
			} else {
				w = arm()
			}
			before := e.installedContent(t)
			went := false
			cut := try(func() { went = e.u.CheckAndApply() })
			after := e.installedContent(t)
			if after != before {
				say("update to %s (%s)", after, w)
				if sumOfBin(after) {
					swappedBack = after
				}
			}
			if went || cut {
				return boot()
			}
			return before
		}
		src, offered := 0, -1
		run := "rel-0"
		steps := 3 + r.Intn(10)
		for i := 0; i < steps && run != ""; i++ {
			ops++
			switch r.Intn(6) {
			case 0, 1: // Update agent, perhaps after a new version was pushed
				if r.Intn(4) > 0 {
					src++
				}
				own := fmt.Sprintf("own-%d", src)
				w := arm()
				var err error
				if verOf(own) != e.u.running && died[own] {
					if already, werr := e.u.OwnBuildWanted(verOf(own)); werr == nil && !already {
						say("own %s wanted again", own)
						note("an own build that died here is wanted again")
					}
				}
				before := e.installedContent(t)
				cut := try(func() { err = e.u.InstallOwnBuild([]byte(own), verOf(own)) })
				say("own %s (%s) err=%v", own, w, err != nil)
				if cut || e.installedContent(t) != before {
					run = boot()
				}
			case 2, 3: // a release of the source as it stands
				if src < 1 || src < offered {
					continue
				}
				bin := []string{"own", "rel", "alt"}[r.Intn(3)]
				b := fmt.Sprintf("%s-%d", bin, src)
				// the publisher's question (H2)
				files := ""
				for _, f := range []string{e.u.rejectedPath(), e.u.rejectedBuildPath()} {
					d, _ := os.ReadFile(f)
					files += "\n" + string(d) + "\n"
				}
				refused := strings.Contains(files, "\n"+verOf(b)+"\n")
				deadHere := died["own-"+strconv.Itoa(src)] || died["rel-"+strconv.Itoa(src)] || died["alt-"+strconv.Itoa(src)]
				if deadHere && !refused && !(died[run] && verOf(run) == verOf(b)) {
					say("publish %s", b)
					note("a publish ships a version that died here")
				}
				if refused {
					continue
				}
				offered = src
				released[b] = true
				say("release %s", b)
				e.writeDist(t, verOf(b), []byte(b), nil)
			default:
				run = tick()
			}
		}
		quiet = true
		run = func() string { e.u.EndTrialCleanly(); return boot() }() // a restart ends the wait after a failed install
		same := 0
		for i := 0; i < 40 && same < 4 && run != ""; i++ {
			was := run
			if run = tick(); run == was {
				same++
			} else {
				same = 0
			}
		}
		say("ends on %s", run)
		if run == "" {
			note("no agent")
			continue
		}
		if same < 4 {
			note("never settles")
		}
		if swappedBack != "" && !strings.Contains(strings.Join(tr, " "), "power cut") {
			note("a build that died here was installed again")
		}
		e.u.CheckAndApply()
		_, state := e.u.HeartbeatInfo()
		if strings.HasPrefix(run, "own-") && !released[run] {
			d, _ := os.ReadFile(e.u.ownBuildPath())
			if !strings.Contains(string(d), sumOf(run)) {
				note("an own build runs with no mark")
			}
		}
		if offered >= 0 {
			var on string
			for b := range released {
				if e2, _ := os.ReadFile(e.distDir + "/manifest.json"); strings.Contains(string(e2), sumOf(b)) {
					on = b
				}
			}
			if on != "" && !versionOlder(verOf(on), verOf(run)) && on != run {
				if released[run] && verOf(on) == verOf(run) {
					// a release's own binary is not replaced by another of its version: every node's rule
				} else if !died[on] {
					say("offered %s state %s", on, state)
					note("stays off a release build that never failed here")
				} else if state != updateStateRejected {
					say("offered %s state %s", on, state)
					note("holds a failed release build back and says nothing")
				}
			}
		}
	}
	t.Logf("%d lives, %d steps", N, ops)
	for k, v := range bad {
		t.Errorf("%d x %s\n     e.g. %s", v, k, ex[k])
	}
}
