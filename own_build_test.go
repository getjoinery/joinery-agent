package main

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// ownBuildFixture is a machine that can build its own agent: an account with
// a home, the agent's source checked out there from an origin, a stand-in for
// the machine's Go that writes down what it was started with, and an updater
// running the version before the source's.
type ownBuildFixture struct {
	t       *testing.T
	account *checkoutAccount
	origin  string // the repository the source checkout was cloned from
	seed    string // a working copy that commits to origin, for the fixture only
	source  string // the agent's source checkout in the account's home
	log     string // what the stand-in Go and its compiler were started with
	mode    string // a file saying how the stand-in compiler behaves
	e       *testUpdaterEnv
}

const (
	ownFixMain = "package main\n\nvar version = \"9.9.9\"\n"
	ownFixMod  = "module joinery-agent\n\ngo 1.26\n\ntoolchain go1.27.2\n"
)

func newOwnBuildFixture(t *testing.T) *ownBuildFixture {
	t.Helper()
	if _, err := os.Stat(gitProgram); err != nil {
		t.Skipf("no git at %s", gitProgram)
	}
	if os.Geteuid() == 0 {
		t.Skip("run as root: the folders this test makes would be root's")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := strconv.ParseUint(me.Gid, 10, 32)
	home := t.TempDir()
	f := &ownBuildFixture{
		t:       t,
		account: &checkoutAccount{name: me.Username, uid: uint32(os.Geteuid()), gid: uint32(gid), home: home},
		origin:  filepath.Join(t.TempDir(), "origin.git"),
		seed:    filepath.Join(t.TempDir(), "seed"),
		source:  filepath.Join(home, ownBuildSourceFolder),
		e:       newTestUpdaterEnv(t, "9.9.8"),
	}
	f.e.process(t)

	f.git("", "init", "-q", "--bare", "-b", "main", f.origin)
	f.git("", "init", "-q", "-b", "main", f.seed)
	f.commit(map[string]string{"main.go": ownFixMain, "go.mod": ownFixMod}, "agent 9.9.9")
	f.git("", "clone", "-q", f.origin, f.source)

	// The stand-ins. The machine's Go answers `env GOROOT GOVERSION` by
	// putting a compiler where the official one would be unpacked; the
	// compiler writes a file of an agent's size that ends with the main.go it
	// was started beside.
	tools := t.TempDir()
	f.log = filepath.Join(tools, "started.log")
	f.mode = filepath.Join(tools, "mode")
	record := `{ echo "$kind"; for a in "$@"; do echo "ARG $a"; done; echo "DIR $(pwd)"; env | sort | sed 's/^/ENV /'; echo END; } >> '` + f.log + `'` + "\n"
	compiler := filepath.Join(tools, "compiler")
	writeScript(t, compiler, "#!/bin/sh\nkind=COMPILE\n"+record+`
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; fi
  shift
done
case "$(cat '`+f.mode+`' 2>/dev/null)" in
  fail) echo "./main.go:12:2: undefined: nonsense" >&2; exit 1 ;;
  link) ln -s /etc/hostname "$out"; exit 0 ;;
  twonames) head -c 1100000 /dev/zero > "$out"; ln "$out" "$out.second"; exit 0 ;;
  small) echo tiny > "$out"; exit 0 ;;
  nothing) exit 0 ;;
esac
head -c 1100000 /dev/zero > "$out"
printf 'BUILT FROM %s' "$(cat main.go)" >> "$out"
`)
	downloader := filepath.Join(tools, "go")
	writeScript(t, downloader, "#!/bin/sh\nkind=FETCH\n"+record+`
if [ "$(cat '`+f.mode+`' 2>/dev/null)" = self ]; then echo /usr/lib/go; echo "$GOTOOLCHAIN"; exit 0; fi
if [ "$(cat '`+f.mode+`' 2>/dev/null)" = nofetch ]; then echo "go: download go1.27.2: checksum mismatch" >&2; exit 1; fi
root="$GOMODCACHE/golang.org/toolchain@v0.0.1-$GOTOOLCHAIN.linux-amd64"
mkdir -p "$root/bin"
cp '`+compiler+`' "$root/bin/go"
echo "$root"
echo "$GOTOOLCHAIN"
`)

	prevDownloaders, prevEnvFile := ownBuildDownloaders, agentEnvFile
	prevKeys := []string{updatePubKeyB64, releaseStatementKeysB64, releaseLogKeysB64}
	ownBuildDownloaders = []string{filepath.Join(tools, "not-there"), downloader}
	agentEnvFile = filepath.Join(tools, "joinery-agent.env") // not there: the home's folder is the source
	updatePubKeyB64, releaseStatementKeysB64, releaseLogKeysB64 = "RELEASEKEYA=,RELEASEKEYB=", "STATEMENTKEY=", "log.example.test:LOGKEY="
	t.Cleanup(func() {
		ownBuildDownloaders, agentEnvFile = prevDownloaders, prevEnvFile
		updatePubKeyB64, releaseStatementKeysB64, releaseLogKeysB64 = prevKeys[0], prevKeys[1], prevKeys[2]
	})
	return f
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// git runs git the way a person would, for the fixture only.
func (f *ownBuildFixture) git(dir string, args ...string) string {
	f.t.Helper()
	cmd := exec.Command(gitProgram, append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files in the seed, commits them and pushes to origin's main.
func (f *ownBuildFixture) commit(files map[string]string, message string) {
	f.t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(f.seed, name), []byte(body), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	f.git(f.seed, "add", "-A")
	f.git(f.seed, "commit", "-q", "-m", message)
	f.git(f.seed, "push", "-q", f.origin, "main")
}

func (f *ownBuildFixture) build() ([]string, bool, error) {
	f.t.Helper()
	return buildOwnAgentAs(context.Background(), f.account, f.e.u)
}

func (f *ownBuildFixture) cache() string {
	return filepath.Join(f.account.home, ".cache", "joinery", ownBuildCacheName)
}

// started is what the stand-ins were started with: one entry per start, its
// kind, arguments, folder and environment.
type startedProgram struct {
	kind string
	args []string
	dir  string
	env  []string
}

func (f *ownBuildFixture) started() []startedProgram {
	f.t.Helper()
	data, err := os.ReadFile(f.log)
	if err != nil {
		return nil
	}
	var all []startedProgram
	var cur *startedProgram
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case line == "FETCH" || line == "COMPILE":
			cur = &startedProgram{kind: line}
		case cur == nil:
		case strings.HasPrefix(line, "ARG "):
			cur.args = append(cur.args, line[4:])
		case strings.HasPrefix(line, "DIR "):
			cur.dir = line[4:]
		case strings.HasPrefix(line, "ENV "):
			// What sh itself adds is not what it was handed.
			name, _, _ := strings.Cut(line[4:], "=")
			if name != "PWD" && name != "OLDPWD" && name != "SHLVL" && name != "_" {
				cur.env = append(cur.env, line[4:])
			}
		case line == "END":
			all = append(all, *cur)
			cur = nil
		}
	}
	return all
}

func (f *ownBuildFixture) nothingCompiled() {
	f.t.Helper()
	for _, p := range f.started() {
		if p.kind == "COMPILE" {
			f.t.Fatal("the compiler was started")
		}
	}
}

func (f *ownBuildFixture) nothingInstalled() {
	f.t.Helper()
	if got := f.e.installedContent(f.t); got != "OLD-BINARY" {
		f.t.Fatalf("the installed binary changed: %.40q", got)
	}
	for _, path := range []string{f.e.u.ownBuildPath(), f.e.u.pendingPath(), f.e.u.bakPath()} {
		gone(f.t, path)
	}
}

func (f *ownBuildFixture) workFolderGone() {
	f.t.Helper()
	gone(f.t, filepath.Join(f.cache(), ownBuildWorkName))
}

func sorted(list []string) []string {
	out := append([]string{}, list...)
	sort.Strings(out)
	return out
}

func TestTheAgentBuildsItselfFromOriginsMain(t *testing.T) {
	f := newOwnBuildFixture(t)
	head := f.git(f.source, "rev-parse", "HEAD")

	said, installed, err := f.build()
	if err != nil || !installed {
		t.Fatalf("installed=%v err=%v\n%s", installed, err, strings.Join(said, "\n"))
	}
	text := strings.Join(said, "\n")
	for _, want := range []string{"commit " + head[:12], "Compiled v9.9.9 with the official go1.27.2", "as " + f.account.name,
		"Installed v9.9.9 in place of v9.9.8", "No release was made"} {
		if !strings.Contains(text, want) {
			t.Errorf("the job's output does not say %q:\n%s", want, text)
		}
	}

	// What went in is what the compiler wrote from origin's main.go, on
	// trial, the old binary kept, marked as this machine's own.
	built := f.e.installedContent(t)
	if !strings.HasSuffix(built, "BUILT FROM "+strings.TrimSpace(ownFixMain)) || len(built) < ownBuildBinaryMin {
		t.Fatalf("installed %d bytes ending %.60q", len(built), built[len(built)-60:])
	}
	f.e.fileIs(t, f.e.u.bakPath(), "OLD-BINARY")
	f.e.fileIs(t, f.e.u.pendingPath(), "9.9.9\n0\n")
	f.e.fileIs(t, f.e.u.ownBuildPath(), "9.9.9\n"+sumOf(built)+"\n")

	// The account's copy is gone; its caches stay for the next build.
	f.workFolderGone()
	if _, err := os.Stat(filepath.Join(f.cache(), "gomodcache")); err != nil {
		t.Fatal("the module cache was removed with the copy")
	}

	// The two starts, to the letter: the publisher's recipe.
	cache := f.cache()
	copyDir := filepath.Join(cache, ownBuildWorkName, "src")
	started := f.started()
	if len(started) != 2 || started[0].kind != "FETCH" || started[1].kind != "COMPILE" {
		t.Fatalf("started %+v, want the fetch and then the compile", started)
	}
	base := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	fetch := started[0]
	if !reflect.DeepEqual(fetch.args, []string{"env", "GOROOT", "GOVERSION"}) || fetch.dir != copyDir {
		t.Errorf("the fetch was started with %v in %s", fetch.args, fetch.dir)
	}
	wantFetchEnv := append([]string{
		"HOME=" + cache, "GOMODCACHE=" + filepath.Join(cache, "gomodcache"), "GOTOOLCHAIN=go1.27.2",
		"GOFLAGS=-modcacherw", "GOSUMDB=sum.golang.org", "GONOSUMDB=", "GOPRIVATE=", "GONOPROXY=", "GOINSECURE=",
		"GOPROXY=https://proxy.golang.org",
	}, base...)
	if !reflect.DeepEqual(sorted(fetch.env), sorted(wantFetchEnv)) {
		t.Errorf("the fetch's environment is\n%v\nwant\n%v", sorted(fetch.env), sorted(wantFetchEnv))
	}
	compile := started[1]
	wantArgs := []string{"build", "-buildvcs=false", "-trimpath", "-ldflags",
		"-X main.version=9.9.9 -X main.updatePubKeyB64=RELEASEKEYA=,RELEASEKEYB= -X main.releaseStatementKeysB64=STATEMENTKEY= -X main.releaseLogKeysB64=log.example.test:LOGKEY=",
		"-o", filepath.Join(cache, ownBuildWorkName, "joinery-agent-"+strings.TrimPrefix(f.e.u.platform, "linux-")), "."}
	if strings.TrimPrefix(f.e.u.platform, "linux-") != "amd64" {
		wantArgs[6] = compile.args[6] // the test updater's platform is fixed; the build's is this machine's
	}
	if !reflect.DeepEqual(compile.args, wantArgs) || compile.dir != copyDir {
		t.Errorf("the compiler was started with\n%q\nin %s, want\n%q", compile.args, compile.dir, wantArgs)
	}
	wantCompileEnv := append([]string{
		"HOME=" + cache, "GOCACHE=" + filepath.Join(cache, "gocache"), "GOMODCACHE=" + filepath.Join(cache, "gomodcache"),
		"GOARCH=" + strings.TrimPrefix(filepath.Base(compile.args[6]), "joinery-agent-"),
		"GOTOOLCHAIN=local", "CGO_ENABLED=0", "GOOS=linux",
	}, base...)
	if !reflect.DeepEqual(sorted(compile.env), sorted(wantCompileEnv)) {
		t.Errorf("the compiler's environment is\n%v\nwant\n%v", sorted(compile.env), sorted(wantCompileEnv))
	}
	// The compiler is the one unpacked in the account's module cache.
	if _, err := os.Stat(filepath.Join(cache, "gomodcache", "golang.org", "toolchain@v0.0.1-go1.27.2.linux-amd64", "bin", "go")); err != nil {
		t.Fatal("the compiler was not the one in the module cache")
	}
}

// The source checkout is asked its address and nothing else: nothing is
// fetched into it, and neither an edit that is not committed nor a commit
// that is not pushed is built.
func TestTheSourceCheckoutIsOnlyAskedItsAddress(t *testing.T) {
	f := newOwnBuildFixture(t)
	os.WriteFile(filepath.Join(f.source, "main.go"), []byte("package main\n\nvar version = \"9.9.11\"\n"), 0o644)
	f.git(f.source, "commit", "-q", "-am", "not pushed")
	os.WriteFile(filepath.Join(f.source, "main.go"), []byte("package main\n\nvar version = \"9.9.12\"\n"), 0o644)
	head, status := f.git(f.source, "rev-parse", "HEAD"), f.git(f.source, "status", "--porcelain")
	before := gitFolderListing(t, f.source)

	said, installed, err := f.build()
	if err != nil || !installed {
		t.Fatalf("installed=%v err=%v", installed, err)
	}
	if !strings.Contains(strings.Join(said, "\n"), "v9.9.9") {
		t.Fatalf("built something other than origin's main:\n%s", strings.Join(said, "\n"))
	}
	if built := f.e.installedContent(t); !strings.Contains(built, `version = "9.9.9"`) {
		t.Fatal("the binary was built from the checkout's files, not from origin's main")
	}
	// Read before this test's own git status, which rewrites the index.
	if after := gitFolderListing(t, f.source); !reflect.DeepEqual(before, after) {
		t.Fatalf("something was written into the checkout's .git:\nbefore %v\nafter  %v", before, after)
	}
	if got := f.git(f.source, "rev-parse", "HEAD"); got != head {
		t.Fatal("the checkout's HEAD moved")
	}
	if got := f.git(f.source, "status", "--porcelain"); got != status {
		t.Fatalf("the checkout's status changed: %q -> %q", status, got)
	}
}

// gitFolderListing is every file under a checkout's .git with its size and
// time of change.
func gitFolderListing(t *testing.T, root string) []string {
	t.Helper()
	var all []string
	filepath.Walk(filepath.Join(root, ".git"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			all = append(all, path+" "+strconv.FormatInt(info.Size(), 10)+" "+info.ModTime().String())
		}
		return nil
	})
	return all
}

func TestNothingNewIsAnAnswerAndNotARefusal(t *testing.T) {
	f := newOwnBuildFixture(t)
	f.e.u.running = "9.9.9"
	// Also while the running agent is on trial: a second press with nothing
	// new still hears 'already'.
	f.e.u.markPendingConfirmation("9.9.9")

	said, installed, err := f.build()
	if err != nil || installed {
		t.Fatalf("installed=%v err=%v", installed, err)
	}
	if text := strings.Join(said, "\n"); !strings.Contains(text, "This agent is already v9.9.9. An agent change needs a higher version in main.go.") {
		t.Fatalf("the job's output:\n%s", text)
	}
	if len(f.started()) != 0 {
		t.Fatal("something was fetched or compiled for a version already running")
	}
	if got := f.e.installedContent(t); got != "OLD-BINARY" {
		t.Fatal("the installed binary changed")
	}
	gone(t, f.e.u.ownBuildPath())
	f.workFolderGone()
}

func TestWhatIsNotWantedIsRefusedBeforeAnythingIsCompiled(t *testing.T) {
	// Older than what runs.
	f := newOwnBuildFixture(t)
	f.e.u.running = "9.9.10"
	if _, installed, err := f.build(); err == nil || installed || !strings.Contains(err.Error(), "older than v9.9.10") {
		t.Fatalf("an older source: installed=%v err=%v", installed, err)
	}
	f.nothingCompiled()
	f.workFolderGone()

	// Did not keep running here before.
	f = newOwnBuildFixture(t)
	os.WriteFile(f.e.u.rejectedPath(), []byte("9.9.9\n"), 0o644)
	if _, installed, err := f.build(); err == nil || installed || !strings.Contains(err.Error(), "higher version") {
		t.Fatalf("a rejected version: installed=%v err=%v", installed, err)
	}
	f.nothingCompiled()

	// The running agent is still on trial.
	f = newOwnBuildFixture(t)
	f.e.u.markPendingConfirmation("9.9.8")
	if _, installed, err := f.build(); err == nil || installed || !strings.Contains(err.Error(), "on trial") {
		t.Fatalf("over a binary on trial: installed=%v err=%v", installed, err)
	}
	f.nothingCompiled()
	if got := f.e.installedContent(t); got != "OLD-BINARY" {
		t.Fatal("the installed binary changed")
	}
}

func TestASourceThatIsNotAnAgentIsRefused(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"names no version":       {"main.go": "package main\n"},
		"a version of two parts": {"main.go": "package main\n\nvar version = \"9.9\"\n"},
		"a version with a word":  {"main.go": "package main\n\nvar version = \"9.9.9-rc1\"\n"},
		"no toolchain line":      {"go.mod": "module joinery-agent\n\ngo 1.26\n"},
	} {
		f := newOwnBuildFixture(t)
		f.commit(files, name)
		_, installed, err := f.build()
		if err == nil || installed {
			t.Fatalf("%s: installed=%v err=%v", name, installed, err)
		}
		f.nothingCompiled()
		f.nothingInstalled()
		f.workFolderGone()
	}

	// main.go as a link: root does not follow it out of the copy.
	f := newOwnBuildFixture(t)
	os.Remove(filepath.Join(f.seed, "main.go"))
	if err := os.Symlink("/etc/hostname", filepath.Join(f.seed, "main.go")); err != nil {
		t.Fatal(err)
	}
	f.commit(nil, "main.go is a link")
	if _, installed, err := f.build(); err == nil || installed || !strings.Contains(err.Error(), "main.go of the copy could not be read") {
		t.Fatalf("main.go as a link: installed=%v err=%v", installed, err)
	}
	f.nothingInstalled()
}

func TestWhatTheCompilerLeavesIsTakenOnlyAsAPlainFileOfTheAccounts(t *testing.T) {
	for mode, want := range map[string]string{
		"fail":     "does not compile: ./main.go:12:2: undefined: nonsense",
		"link":     "left no agent to take",
		"twonames": "left no agent to take",
		"small":    "which is not an agent",
		"nothing":  "left no agent to take",
		"self":     "is itself go1.27.2",
		"nofetch":  "could not be fetched",
	} {
		f := newOwnBuildFixture(t)
		os.WriteFile(f.mode, []byte(mode), 0o644)
		_, installed, err := f.build()
		if err == nil || installed || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: installed=%v err=%v", mode, installed, err)
		}
		f.nothingInstalled()
		f.workFolderGone()
	}
}

func TestTheAgentIsNotBuiltInACacheOthersCanWrite(t *testing.T) {
	for _, open := range []string{".cache", filepath.Join(".cache", "joinery"), filepath.Join(".cache", "joinery", ownBuildCacheName)} {
		f := newOwnBuildFixture(t)
		dir := filepath.Join(f.account.home, open)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_, installed, err := f.build()
		if err == nil || installed || !strings.Contains(err.Error(), "can write") {
			t.Fatalf("%s open to others: installed=%v err=%v", open, installed, err)
		}
		if len(f.started()) != 0 {
			t.Fatalf("%s open to others: the machine's Go was started under it", open)
		}
		f.nothingInstalled()
	}

	// The cache as a link to a folder elsewhere.
	f := newOwnBuildFixture(t)
	elsewhere := t.TempDir()
	os.MkdirAll(filepath.Join(f.account.home, ".cache", "joinery"), 0o755)
	if err := os.Symlink(elsewhere, f.cache()); err != nil {
		t.Fatal(err)
	}
	if _, installed, err := f.build(); err == nil || installed {
		t.Fatalf("the cache as a link: installed=%v err=%v", installed, err)
	}
	if len(f.started()) != 0 {
		t.Fatal("the machine's Go was started in a cache that is a link")
	}
}

func TestWhatAKilledJobLeftIsRemovedFirst(t *testing.T) {
	f := newOwnBuildFixture(t)
	left := filepath.Join(f.cache(), ownBuildWorkName, "src", "sub")
	if err := os.MkdirAll(left, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(left, "half-a-clone"), []byte("x"), 0o644)
	if _, installed, err := f.build(); err != nil || !installed {
		t.Fatalf("installed=%v err=%v", installed, err)
	}
	f.workFolderGone()
}

func TestWhereTheAgentsSourceIs(t *testing.T) {
	f := newOwnBuildFixture(t)

	// The home's folder, when root's file names no other.
	if got, err := ownBuildSource(f.account); err != nil || got != f.source {
		t.Fatalf("got %q, %v", got, err)
	}

	// Another account's folder is not built from.
	other := *f.account
	other.uid++
	if _, err := ownBuildSource(&other); err == nil || !strings.Contains(err.Error(), "is not "+f.account.name+"'s") {
		t.Fatalf("a folder of another account: %v", err)
	}

	// Root's file names another place.
	moved := filepath.Join(t.TempDir(), "agent-src")
	f.git("", "clone", "-q", f.origin, moved)
	os.WriteFile(agentEnvFile, []byte("JOINERY_CONFIG=/x\n"+ownBuildSourceKey+"="+moved+"\n"), 0o644)
	if got, err := ownBuildSource(f.account); err != nil || got != moved {
		t.Fatalf("got %q, %v", got, err)
	}
	// A file others can write decides nothing.
	os.Chmod(agentEnvFile, 0o666)
	if _, err := ownBuildSource(f.account); err == nil || !strings.Contains(err.Error(), "not root's own file") {
		t.Fatalf("an environment file others can write: %v", err)
	}
	os.Chmod(agentEnvFile, 0o644)
	// Not a full path.
	os.WriteFile(agentEnvFile, []byte(ownBuildSourceKey+"=agent-src\n"), 0o644)
	if _, err := ownBuildSource(f.account); err == nil || !strings.Contains(err.Error(), "not a full path") {
		t.Fatalf("a relative folder: %v", err)
	}
	// A file that does not name the key is not asked whose it is.
	os.WriteFile(agentEnvFile, []byte("JOINERY_CONFIG=/x\n"), 0o666)
	os.Chmod(agentEnvFile, 0o666)
	if got, err := ownBuildSource(f.account); err != nil || got != f.source {
		t.Fatalf("got %q, %v", got, err)
	}

	// Not a checkout.
	os.Remove(agentEnvFile)
	os.Rename(filepath.Join(f.source, ".git"), filepath.Join(f.source, "git-moved"))
	if _, err := ownBuildSource(f.account); err == nil || !strings.Contains(err.Error(), "not checked out") {
		t.Fatalf("no .git: %v", err)
	}
	if _, installed, err := f.build(); err == nil || installed {
		t.Fatalf("no .git: installed=%v err=%v", installed, err)
	}
}

// The address of origin can carry a token. It is handed to git and never
// shown, and neither is a line of git's that holds it.
func TestTheAddressOfOriginIsNeverShown(t *testing.T) {
	f := newOwnBuildFixture(t)
	f.git(f.source, "remote", "set-url", "origin", "https://someone:SECRETTOKEN@127.0.0.1:9/agent.git")
	said, installed, err := f.build()
	if err == nil || installed {
		t.Fatalf("installed=%v err=%v", installed, err)
	}
	all := err.Error() + "\n" + strings.Join(said, "\n")
	for _, never := range []string{"SECRETTOKEN", "someone", "127.0.0.1"} {
		if strings.Contains(all, never) {
			t.Fatalf("the job's words hold %q:\n%s", never, all)
		}
	}
	if !strings.Contains(err.Error(), "could not be taken from where "+f.source+" was cloned from") {
		t.Fatalf("the refusal does not say what failed: %v", err)
	}
	f.nothingInstalled()

	// An origin that is an option and not an address is not handed to git.
	f = newOwnBuildFixture(t)
	f.git(f.source, "config", "remote.origin.url", "--upload-pack=/bin/true")
	if _, installed, err := f.build(); err == nil || installed || !strings.Contains(err.Error(), "not an address") {
		t.Fatalf("an option as origin: installed=%v err=%v", installed, err)
	}

	// No origin at all.
	f = newOwnBuildFixture(t)
	f.git(f.source, "remote", "remove", "origin")
	if _, installed, err := f.build(); err == nil || installed || !strings.Contains(err.Error(), "does not say where it was cloned from") {
		t.Fatalf("no origin: installed=%v err=%v", installed, err)
	}

	for said, want := range map[string]string{
		"fatal: unable to access 'https://x:tok@host/a.git/': Could not resolve host: host": "not shown",
		"fatal: repository '/srv/agent.git' does not exist":                                 "not shown",
		"git@github.com: Permission denied (publickey).":                                    "not shown",
		"warning: one\nfatal: Remote branch main not found in upstream origin":              "fatal: Remote branch main not found in upstream origin",
	} {
		got := withoutAddress(said, exec.ErrNotFound, "/srv/agent.git")
		if !strings.Contains(got, want) || strings.Contains(got, "tok") || strings.Contains(got, "/srv/agent.git") {
			t.Errorf("withoutAddress(%q) = %q", said, got)
		}
	}
}

func TestRootReadsOnlyAPlainFileOfTheAccounts(t *testing.T) {
	dir := t.TempDir()
	uid := uint32(os.Geteuid())
	plain := filepath.Join(dir, "plain")
	os.WriteFile(plain, []byte("twelve bytes"), 0o644)

	if data, err := readAccountFile(plain, uid, 12); err != nil || string(data) != "twelve bytes" {
		t.Fatalf("a plain file at the limit: %q, %v", data, err)
	}
	if _, err := readAccountFile(plain, uid, 11); err == nil {
		t.Fatal("a file over the limit was read")
	}
	if _, err := readAccountFile(plain, uid+1, 100); err == nil {
		t.Fatal("a file of another account was read")
	}
	link := filepath.Join(dir, "link")
	os.Symlink(plain, link)
	if _, err := readAccountFile(link, uid, 100); err == nil {
		t.Fatal("a link was followed")
	}
	second := filepath.Join(dir, "second-name")
	os.Link(plain, second)
	if _, err := readAccountFile(plain, uid, 100); err == nil {
		t.Fatal("a file with two names was read")
	}
	os.Remove(second)
	if _, err := readAccountFile(dir, uid, 100); err == nil {
		t.Fatal("a folder was read")
	}
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o644); err == nil {
		if _, err := readAccountFile(pipe, uid, 100); err == nil {
			t.Fatal("a pipe was read")
		}
	}
	if _, err := readAccountFile(filepath.Join(dir, "not-there"), uid, 100); err == nil {
		t.Fatal("a missing file was read")
	}
}

// The programs are the security boundary of this file: three, each by full
// path, and git only with the three subcommands this file names.
func TestTheProgramsTheOwnBuildStarts(t *testing.T) {
	source, err := os.ReadFile("own_build.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if n := strings.Count(text, "exec.Command"); n != 1 {
		t.Fatalf("own_build.go starts a program in %d places, want the one in runAs", n)
	}

	var programs []string
	for _, call := range regexp.MustCompile(`\brun\(\w+, [^,]+, [^,]+, (\w+)`).FindAllStringSubmatch(text, -1) {
		programs = append(programs, call[1])
	}
	if want := []string{"downloader", "goBin", "rmProgram"}; !reflect.DeepEqual(sorted(programs), want) {
		t.Fatalf("own_build.go starts %v through runAs, want %v: the account's rm, the machine's Go, the official Go it fetched", programs, want)
	}
	if !strings.Contains(text, `run(ctx, "/", nil, rmProgram, "-rf", "--", work)`) {
		t.Fatal("rm is started with something other than -rf -- and this job's own folder")
	}
	if rmProgram != "/usr/bin/rm" || !reflect.DeepEqual([]string{ownBuildGoA, ownBuildGoB}, []string{"/usr/bin/go", "/usr/local/go/bin/go"}) {
		t.Fatal("the programs are named by other paths than the reviewed ones")
	}

	var subs []string
	for _, call := range regexp.MustCompile(`gitAs\([^)]*\)\(\w+, "([a-z-]+)"`).FindAllStringSubmatch(text, -1) {
		subs = append(subs, call[1])
	}
	if want := []string{"remote", "clone", "rev-parse"}; !reflect.DeepEqual(subs, want) || strings.Count(text, "gitAs(") != len(want) {
		t.Fatalf("own_build.go starts git with %v (%d calls of gitAs), want %v", subs, strings.Count(text, "gitAs("), want)
	}
	for _, sub := range subs {
		if !slices.Contains(gitMayRun, sub) {
			t.Fatalf("git %s is not on the list the runner allows", sub)
		}
	}
	for _, want := range []string{
		`"remote", "get-url", "origin")`,
		`"clone", "-q", "--depth", "1", "--single-branch", "--branch", "main", "--", address, copyDir)`,
		`"rev-parse", "--verify", "HEAD")`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("own_build.go no longer starts git with %s", want)
		}
	}

	// A program not named by its full path is not started.
	f := newOwnBuildFixture(t)
	if _, _, err := runAs(f.account)(context.Background(), "/", nil, "go", "version"); err == nil || !strings.Contains(err.Error(), "not a full path") {
		t.Fatalf("a program by name alone must be refused before anything starts; got %v", err)
	}
	// Nothing of this process's environment reaches a program it starts.
	t.Setenv("JOINERY_SECRET_OF_ROOT", "must-not-cross")
	out, _, err := runAs(f.account)(context.Background(), "/", []string{"ONLY=this"}, "/usr/bin/env")
	if err != nil {
		t.Skipf("no /usr/bin/env to look at the environment with: %v", err)
	}
	if got := sorted(strings.Fields(string(out))); !reflect.DeepEqual(got, sorted(append([]string{"ONLY=this"}, ownBuildBaseEnv...))) {
		t.Fatalf("a started program sees %v", got)
	}
}

// A machine with no checkout does nothing, whoever sends the word.
func TestAMachineWithNoCheckoutBuildsNothing(t *testing.T) {
	if ownBuilder("", func() *Updater { return nil }) != nil {
		t.Fatal("a machine with no site was given a builder")
	}
	e := newTestUpdaterEnv(t, "9.9.8")
	site := t.TempDir() // a site installed from a release: no .git
	said, installed, err := ownBuilder(site, func() *Updater { return e.u })(context.Background())
	if err == nil || installed || len(said) != 0 || !strings.Contains(err.Error(), "does not build its own agent") {
		t.Fatalf("installed=%v said=%v err=%v", installed, said, err)
	}
	// An agent still starting has no updater to install with.
	if _, installed, err := ownBuilder(site, func() *Updater { return nil })(context.Background()); err == nil || installed {
		t.Fatalf("installed=%v err=%v", installed, err)
	}
}
