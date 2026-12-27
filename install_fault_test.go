package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An update or a support bundle that this machine could not take in, for want
// of room, memory or time, or that did not arrive whole, says nothing about the
// release. It is tried again, and never reported as one that failed
// verification: that report opens a critical incident which says the files were
// damaged or altered.

func TestAFullDiskIsNotAVerdictOnTheRelease(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.0")
	probes := 0
	e.u.probeBinary = func(path, version string) error { probes++; return nil }
	e.writeDist(t, "0.3.1", []byte("NEW-BINARY"), nil)
	// The backup of the running binary goes to a device that is always full.
	tryWhileFull := func() {
		t.Helper()
		if err := os.Symlink("/dev/full", e.u.bakPath()); err != nil {
			t.Fatal(err)
		}
		if e.u.CheckAndApply() || e.installedContent(t) != "OLD-BINARY" {
			t.Fatal("nothing may be swapped in without a whole backup of the running binary")
		}
	}
	tryWhileFull()
	if _, state := e.u.HeartbeatInfo(); state != updateStateFetchFailed {
		t.Fatalf("state = %q, want %q: the disk was full, the release is sound", state, updateStateFetchFailed)
	}
	if _, err := os.Lstat(e.u.bakPath()); !os.IsNotExist(err) {
		t.Fatal("part of a backup stayed")
	}

	// Not every minute: each try fetches the whole binary. Then again, by itself.
	tryWhileFull()
	if e.u.CheckAndApply() || probes != 2 {
		t.Fatalf("tried again at once (%d tries)", probes)
	}
	if _, state := e.u.HeartbeatInfo(); state != updateStateFetchFailed {
		t.Fatalf("state while it waits = %q", state)
	}
	moveReportClock(t, laterTryAfter+time.Second)
	if !e.u.CheckAndApply() || e.installedContent(t) != "NEW-BINARY" {
		t.Fatal("once there is room the update installs, with nobody restarting the agent")
	}
}

func TestANewerReleaseIsNotHeldByTheWait(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.0")
	busy := true
	e.u.probeBinary = func(path, version string) error {
		if busy {
			return errors.New("did not answer --version in time")
		}
		return nil
	}
	e.writeDist(t, "0.3.1", []byte("NEW-BINARY"), nil)
	if e.u.CheckAndApply() || e.u.CheckAndApply() {
		t.Fatal("a binary that has not answered is not installed")
	}
	busy = false
	e.writeDist(t, "0.3.2", []byte("NEWER-BINARY"), nil)
	if !e.u.CheckAndApply() || e.installedContent(t) != "NEWER-BINARY" {
		t.Fatal("the wait is for the release that could not be installed, not for the next")
	}
}

func TestABinaryThatNamesAnotherVersionFailsVerification(t *testing.T) {
	e := newTestUpdaterEnv(t, "0.3.0")
	e.u.probeBinary = func(path, version string) error { return fmt.Errorf("%w: it says 0.2.0", errArtifactRefused) }
	e.writeDist(t, "0.3.1", []byte("AN-OLD-SIGNED-BINARY"), nil)
	if e.u.CheckAndApply() {
		t.Fatal("an older signed binary under a newer name must not be installed")
	}
	if _, state := e.u.HeartbeatInfo(); state != updateStateVerifyFailed {
		t.Fatalf("state = %q, want %q", state, updateStateVerifyFailed)
	}
}

func TestTheProbeTellsABusyMachineFromABadBinary(t *testing.T) {
	saved := probeLimit
	probeLimit = 300 * time.Millisecond
	t.Cleanup(func() { probeLimit = saved })
	for name, body := range map[string]string{
		"no answer in time":                "#!/bin/sh\nexec sleep 20\n",
		"stopped by the system for memory": "#!/bin/sh\nkill -9 $$\n",
	} {
		bin := filepath.Join(t.TempDir(), "bin")
		os.WriteFile(bin, []byte(body), 0755)
		err := probeNewBinary(bin, "9.9.9", "/bin/true")
		if err == nil || errors.Is(err, errDoesNotStart) || errors.Is(err, errArtifactRefused) {
			t.Errorf("%s: must be tried again, got %v", name, err)
		}
	}
	notRunnable := filepath.Join(t.TempDir(), "bin")
	os.WriteFile(notRunnable, []byte("#!/bin/sh\n"), 0644)
	if err := probeNewBinary(notRunnable, "9.9.9", "/bin/true"); err == nil || errors.Is(err, errDoesNotStart) || errors.Is(err, errArtifactRefused) {
		t.Errorf("a file this machine would not let run: must be tried again, got %v", err)
	}
}

// fetched is how many times the machine asked for the bytes of one kind.
func (p *planeArtifact) fetched(kind string) (n int) {
	for _, r := range p.requests {
		if r["kind"] == kind {
			n++
		}
	}
	return n
}

func (p *planeArtifact) bundlesFetched() int { return p.fetched(artifactKindBundleBody) }

// bundleFromPlane is a machine with no site, asking a plane that offers raw.
func bundleFromPlane(t *testing.T, raw []byte, pub ed25519.PublicKey) (*BundleSync, *planeArtifact) {
	t.Helper()
	plane := &planeArtifact{bundleGz: raw}
	_, _ = channelUpdater(t, plane, pub, "1.0.0")
	b := fileBundleSync(t, pub)
	b.source = newChannelSource(false)
	return b, plane
}

func TestABundleThatDidNotArriveIsTriedAgain(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := signedBundle(t, priv, map[string]string{"a.sh": strings.Repeat("echo a line of a script\n", 4096)}, nil)
	for name, answer := range map[string]http.HandlerFunc{
		"the management node is restarting": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"the connection breaks off": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
			w.Write(raw[:len(raw)/2])
		},
		"half of it, sent as all of it": func(w http.ResponseWriter, r *http.Request) { w.Write(raw[:len(raw)/2]) },
	} {
		t.Run(name, func(t *testing.T) {
			b, plane := bundleFromPlane(t, raw, pub)
			plane.bundleBody = answer
			if b.CheckAndApply() || bundleTreePresent() {
				t.Fatal("nothing arrived whole, so nothing may be installed")
			}
			if state, ok := b.Report(); ok {
				t.Fatalf("reported %q: a transfer that failed is no verdict on the bundle", state)
			}
			plane.bundleBody = nil
			if !b.CheckAndApply() || !bundleTreePresent() {
				t.Fatal("the next check installs it, with nobody restarting the agent")
			}
		})
	}
}

// Whatever stands in the way, a bundle that cannot be put in place is fetched
// at two checks in a row and then every quarter of an hour: no job runs while a
// download does, and each check is a minute after the last.
func TestABundleThatKeepsFailingIsNotFetchedEveryMinute(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a folder closed to writing")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := signedBundle(t, priv, map[string]string{"a.sh": strings.Repeat("echo a line of a script\n", 4096)}, nil)
	closed := func(dir string) func() {
		os.MkdirAll(dir, 0755)
		os.WriteFile(filepath.Join(dir, "kept"), nil, 0644)
		os.Chmod(dir, 0555)
		return func() { os.Chmod(dir, 0755) }
	}
	for name, block := range map[string]func(plane *planeArtifact) (clear func()){
		"it never arrives whole": func(plane *planeArtifact) func() {
			plane.bundleBody = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
				w.Write(raw[:len(raw)/2])
			}
			return func() { plane.bundleBody = nil }
		},
		"no place to unpack it": func(*planeArtifact) func() {
			os.WriteFile(BundleRoot()+".lock", nil, 0600)
			return closed(filepath.Dir(BundleRoot()))
		},
		"the lock cannot be made": func(*planeArtifact) func() { return closed(filepath.Dir(BundleRoot())) },
		"the tree before last cannot be cleared": func(*planeArtifact) func() {
			os.MkdirAll(BundleRoot(), 0755)
			return closed(filepath.Join(BundleRoot()+".old", "stuck"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, plane := bundleFromPlane(t, raw, pub)
			clear := block(plane)
			t.Cleanup(clear)
			for i := 0; i < 5; i++ {
				if b.CheckAndApply() {
					t.Fatal("installed")
				}
			}
			if n := plane.bundlesFetched(); n != 2 {
				t.Fatalf("fetched %d times in five checks, want 2", n)
			}
			if state, ok := b.Report(); ok {
				t.Fatalf("reported %q: nothing is known against the bundle", state)
			}
			moveReportClock(t, laterTryAfter+time.Second)
			if b.CheckAndApply() || b.CheckAndApply() || plane.bundlesFetched() != 3 {
				t.Fatalf("fetched %d times: after the wait, one try and the next wait", plane.bundlesFetched())
			}
			clear()
			moveReportClock(t, laterTryAfter+time.Second)
			if !b.CheckAndApply() || !bundleTreePresent() {
				t.Fatal("later it installs by itself")
			}
		})
	}
}

func TestABundleWhoseStampCannotBeWrittenIsNotFetchedEveryMinute(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, plane := bundleFromPlane(t, signedBundle(t, priv, map[string]string{"a.sh": "x"}, nil), pub)
	os.MkdirAll(filepath.Join(bundleStampPath(), "in the way"), 0755)
	for i := 0; i < 5; i++ {
		b.CheckAndApply()
	}
	if n := plane.bundlesFetched(); n != 2 || !bundleTreePresent() {
		t.Fatalf("fetched %d times in five checks, want 2, and the scripts are there", n)
	}
}

func TestABinaryThatNeverArrivesWholeIsNotFetchedEveryMinute(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	manifest, whole := signedAgentArtifact(t, priv, "2.0.0", bytes.Repeat([]byte("NEW-BINARY-CONTENTS "), 4096))
	plane := &planeArtifact{manifest: manifest, binaryGz: whole[:len(whole)/2]}
	u, _ := channelUpdater(t, plane, pub, "1.11.0")
	for i := 0; i < 5; i++ {
		if u.CheckAndApply() {
			t.Fatal("installed half a binary")
		}
		if _, state := u.HeartbeatInfo(); state != updateStateFetchFailed {
			t.Fatalf("state = %q, want %q", state, updateStateFetchFailed)
		}
	}
	if n := plane.fetched(artifactKindAgentBinary); n != 2 {
		t.Fatalf("fetched %d times in five checks, want 2", n)
	}
	plane.binaryGz = whole
	moveReportClock(t, laterTryAfter+time.Second)
	if !u.CheckAndApply() {
		t.Fatal("later it installs by itself")
	}
}

func TestEachReasonATryFailedIsLogged(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, plane := bundleFromPlane(t, signedBundle(t, priv, map[string]string{"a.sh": "x"}, nil), pub)
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	plane.bundleBody = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	b.CheckAndApply()
	plane.bundleBody = nil
	os.MkdirAll(BundleRoot()+".lock", 0755)
	b.CheckAndApply()
	if !strings.Contains(said.String(), "503") || !strings.Contains(said.String(), ".lock: is a directory — will retry in 15m0s") {
		t.Fatalf("the second reason is another one and is said too:\n%s", said.String())
	}
}

func TestASignedFileThisMachineCannotReadIsNoVerdict(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file closed to reading")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := signedBundle(t, priv, map[string]string{"a.sh": "x"}, nil)
	for _, name := range []string{primitivesManifestName, primitivesSignatureName, "a.sh"} {
		dir := filepath.Join(t.TempDir(), "tree")
		if err := unpackBundle(bytes.NewReader(raw), dir); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(dir, name), 0)
		if _, _, err := verifyBundleTree(dir, []ed25519.PublicKey{pub}); err == nil || !machineFault(err) {
			t.Errorf("%s cannot be read: the machine's fault, got %v", name, err)
		}
		os.Remove(filepath.Join(dir, name))
		if _, _, err := verifyBundleTree(dir, []ed25519.PublicKey{pub}); err == nil || machineFault(err) {
			t.Errorf("%s is not there: the bundle's fault, got %v", name, err)
		}
	}
}

// The first start on trial is recorded where no file can be made: without the
// record a binary that keeps dying is never rolled back.
func TestAStartOnTrialIsRecordedWithoutRoomForAnotherFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a folder closed to writing")
	}
	e := newTestUpdaterEnv(t, "0.3.1")
	if err := e.u.markPendingConfirmation("0.3.1"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(e.install)
	os.Chmod(dir, 0555)
	t.Cleanup(func() { os.Chmod(dir, 0755) })
	if e.u.CheckFailedBoot() {
		t.Fatal("the first start is no failure")
	}
	if version, starts, ok := e.u.pendingVersionAttempts(); !ok || version != "0.3.1" || starts != 1 {
		t.Fatalf("marker says %q %d %v, want the version on trial and one start", version, starts, ok)
	}
	e.u.EndTrialCleanly()
	if version, starts, ok := e.u.pendingVersionAttempts(); !ok || version != "0.3.1" || starts != 0 {
		t.Fatalf("after a deliberate stop the marker says %q %d %v, want no start", version, starts, ok)
	}
}

// Marking a version leaves the marker that is there, or puts a whole one in its
// place: never part of one.
func TestAMarkerThatCannotBeWrittenLeavesTheOneBefore(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a folder closed to writing")
	}
	e := newTestUpdaterEnv(t, "0.3.0")
	if err := e.u.markPendingConfirmation("0.3.1"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(e.install)
	os.Chmod(dir, 0555)
	t.Cleanup(func() { os.Chmod(dir, 0755) })
	if err := e.u.markPendingConfirmation("0.3.2"); err == nil {
		t.Fatal("no file can be made here")
	}
	if version, _, ok := e.u.pendingVersionAttempts(); !ok || version != "0.3.1" {
		t.Fatalf("the marker says %q %v, want the one before, whole", version, ok)
	}
}

func TestABundleThatIsWrongIsStillRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, planeKey, _ := ed25519.GenerateKey(rand.Reader)
	files := map[string]string{"a.sh": "x"}
	for name, raw := range map[string][]byte{
		"not an archive":             []byte("not an archive"),
		"signed by the plane":        signedBundle(t, planeKey, files, nil),
		"a listed file is not there": signedBundle(t, priv, files, func(shipped map[string]string, _ *string) { delete(shipped, "a.sh") }),
		"a file is changed":          signedBundle(t, priv, files, func(shipped map[string]string, _ *string) { shipped["a.sh"] = "y" }),
		"a file is there twice":      makeBundleTar(t, []tarEntry{{name: "a.sh", body: "x"}, {name: "a.sh", body: "y"}}),
		"a name too long to write":   makeBundleTar(t, []tarEntry{{name: strings.Repeat("n", 300), body: "x"}}),
	} {
		t.Run(name, func(t *testing.T) {
			b, plane := bundleFromPlane(t, raw, pub)
			if b.CheckAndApply() || bundleTreePresent() {
				t.Fatal("installed")
			}
			if state, ok := b.Report(); !ok || state != bundleStateVerifyFailed {
				t.Fatalf("reported %q %v, want %q", state, ok, bundleStateVerifyFailed)
			}
			asked := len(plane.requests)
			moveReportClock(t, laterTryAfter+time.Second)
			b.CheckAndApply()
			if len(plane.requests) != asked+1 {
				t.Fatal("fetched again: a refusal holds until other bytes are on offer")
			}
		})
	}
}

// The updater a real agent runs asks a new binary before it swaps it in, and
// tells its answer from the machine's by the binary that is installed. Without
// the first it would skip the question without a word.
func TestTheRealUpdaterAsksANewBinary(t *testing.T) {
	u := NewUpdater(nil, "0.3.0")
	if u.probeBinary == nil {
		t.Fatal("no probe")
	}
	dir := t.TempDir()
	bad, sound := filepath.Join(dir, "bad"), filepath.Join(dir, "sound")
	os.WriteFile(bad, []byte("#!/bin/sh\nexit 2\n"), 0755)
	os.WriteFile(sound, []byte("#!/bin/sh\n"), 0755)
	u.installPath = sound
	if err := u.probeBinary(bad, "0.3.1"); !errors.Is(err, errDoesNotStart) {
		t.Fatalf("beside a sound installed binary: %v", err)
	}
	u.installPath = bad
	if err := u.probeBinary(bad, "0.3.1"); err == nil || errors.Is(err, errDoesNotStart) {
		t.Fatalf("beside one that does not run either: %v", err)
	}
}
