package main

// own_build.go: this machine builds the agent from the agent's own source and
// installs it (ExecEnv.BuildOwnAgent, the word build_own_agent).
//
// WHY. The publishing box takes no SSH: its agent is the only way in. A new
// agent used to reach it only as a side effect of a publish that got far
// enough, so on the day a publish is what is broken and the fix is in the
// agent, the fix had no road of its own (build, 2026-12-26: two agents arrived
// because two failed publishes happened to stop after writing VERSION, which
// is what makes the host converger install the bundle). This is that road: one
// job, no release, nothing signed, nothing offered to another machine.
//
// WHAT IT DOES. It takes a fresh copy of origin's main from where the agent's
// source checkout was cloned from, compiles it as the account that owns the
// site's checkout, with the publisher's own recipe and the keys the running
// agent was built with, and installs the result as a self-update installs a
// release's: probed, the running binary kept, on trial, rolled back by the
// watchdog when it does not keep running (Updater.InstallOwnBuild). Until the
// next release's build of that version replaces it, a mark beside the binary
// says it is this machine's own (Updater.ownBuildGivesWay).
//
// THE SOURCE CHECKOUT IS ONLY ASKED ITS ADDRESS. Nothing is fetched into it:
// follow_main.sh fetches there every minute, and of two fetches at once one
// fails. None of its working files is read: an edit that is not committed and
// pushed is not built. A damaged repository there does not stop this.
//
// SAME BYTES AS A RELEASE. The compiler is the official Go the go.mod pins,
// fetched and checked against Go's checksum database, and the switches are
// GoBinaryPublisher::goBuild()'s and AgentDistPublisher::buildBinary()'s, so
// the release that later carries this version builds this binary again, byte
// for byte, unless the release keys changed in between. Core's
// tests/unit/agent_own_build_recipe_test.php holds the two recipes together
// by reading the lists below; change one side and it fails.
//
// HOSTILE-CALLER REVIEW. Nothing on the wire reaches this file: the word
// takes no parameter. What is compiled and then run as root is decided by
// who can push to the agent's repository and by the account that owns the
// checkouts, which is who decides what a publish compiles; a click is still
// needed. The source folder comes from root's own files (the account of the
// site's checkout, root's environment file), never from a setting, which the
// web user can write. Root never compiles and never runs git: both run as
// that account, with a fixed environment, by full path. Root reads three
// files out of the account's folders (main.go, go.mod and the built binary),
// each opened without following a link and only as that account's plain
// file, and deletes nothing there: the account removes its own copy. The
// address of origin is never printed, and neither is a line of git's that
// could hold it: an https address can carry a token. git, go and rm are
// programs of the machine, which no signed manifest lists;
// TestTheProgramsTheOwnBuildStarts pins what they may be started with.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	// The Go that fetches the pinned toolchain: the machine's own, by full
	// path. AgentDistPublisher::findGo()'s two places, without its search of
	// PATH.
	ownBuildGoA = "/usr/bin/go"
	ownBuildGoB = "/usr/local/go/bin/go"
	// rm, for the account to remove its own copy of the source.
	rmProgram = "/usr/bin/rm"

	// One limit for the whole job, under the word's own.
	ownBuildTimeout = 14 * time.Minute
	// The clone alone: a few megabytes.
	ownBuildCloneTimeout = 3 * time.Minute

	// The agent's source checkout in the account's home, and the line of
	// root's environment file that names another place for it.
	ownBuildSourceFolder = "joinery-agent"
	ownBuildSourceKey    = "AGENT_SOURCE_DIR"

	// The account's build cache, the one a publish compiles the agent in
	// (AgentDistPublisher::BUILD_CACHE under GoBinaryPublisher::
	// privateCacheRoot()), and this job's own folder in it.
	ownBuildCacheName = "joinery-agent-build"
	ownBuildWorkName  = "own"

	// What root reads out of the copy.
	ownBuildSourceFileMax = 1 << 20
	// A build smaller than this is not an agent (AgentDistPublisher::publish()).
	ownBuildBinaryMin = 1 << 20
)

// ownBuildDownloaders is where the machine's Go is looked for, in order. A
// variable so a test can stand its own in.
var ownBuildDownloaders = []string{ownBuildGoA, ownBuildGoB}

// The recipe. Each list is what the publisher's command line holds, and
// core's agent_own_build_recipe_test.php reads them out of this file.
var (
	// GoBinaryPublisher::ACCOUNT_ENV: what a command of the build account
	// starts with, and nothing of root's.
	ownBuildBaseEnv = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
	}
	// GoBinaryPublisher::officialGo(): the checksum database is named, not
	// inherited. HOME, GOMODCACHE and GOTOOLCHAIN are added where it runs.
	ownBuildFetchEnv = []string{
		"GOFLAGS=-modcacherw",
		"GOSUMDB=sum.golang.org",
		"GONOSUMDB=",
		"GOPRIVATE=",
		"GONOPROXY=",
		"GOINSECURE=",
		"GOPROXY=https://proxy.golang.org",
	}
	ownBuildFetchArgs = []string{"env", "GOROOT", "GOVERSION"}
	// GoBinaryPublisher::goBuild(). HOME, GOCACHE, GOMODCACHE and GOARCH are
	// added where it runs; -ldflags and -o follow the switches.
	ownBuildCompileEnv = []string{
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
		"GOOS=linux",
	}
	ownBuildCompileArgs = []string{"build", "-buildvcs=false", "-trimpath"}
)

// ownBuildLdflags is AgentDistPublisher::buildBinary()'s: the version, the
// release keys, the statement keys, the log keys, in that order.
const ownBuildLdflags = "-X main.version=%s -X main.updatePubKeyB64=%s -X main.releaseStatementKeysB64=%s -X main.releaseLogKeysB64=%s"

var (
	// AgentDistPublisher::readSourceVersion() and VERSION_PATTERN.
	ownBuildVersionLine = regexp.MustCompile(`var\s+version\s*=\s*"([^"]+)"`)
	ownBuildVersionForm = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	// GoBinaryPublisher::pinnedToolchain().
	ownBuildToolchainLine = regexp.MustCompile(`(?m)^toolchain\s+(go\d+\.\d+(?:\.\d+)?)\s*$`)
	ownBuildCommitForm    = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	// A baked value travels inside one -ldflags argument, which the linker
	// splits at spaces.
	ownBuildBakedValue = regexp.MustCompile(`^[A-Za-z0-9+/=_.,:-]*$`)
)

// ownBuilder is ExecEnv.BuildOwnAgent for the site at siteRoot: nil on a
// machine with no site. updater hands over the running process's updater,
// which is made after the env this goes into.
func ownBuilder(siteRoot string, updater func() *Updater) func(ctx context.Context) ([]string, bool, error) {
	if siteRoot == "" {
		return nil
	}
	return func(ctx context.Context) ([]string, bool, error) {
		u := updater()
		if u == nil {
			return nil, false, errors.New("this agent has not finished starting; try again in a moment")
		}
		return buildOwnAgent(ctx, siteRoot, u)
	}
}

// buildOwnAgent is the job. said is the job's output, line by line; installed
// is true when a new binary went in and this process must exit so that it
// starts. An error says which step refused and why; nothing of the agent's
// own is changed before the install, the last step.
func buildOwnAgent(ctx context.Context, siteRoot string, u *Updater) (said []string, installed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, ownBuildTimeout)
	defer cancel()
	if u.installPath == "" {
		return nil, false, errors.New("this agent cannot tell where its own binary is installed")
	}

	// Whose is the source? The account root's record names for the site's
	// checkout; a site installed from a release has no checkout and ends here.
	account, err := checkoutAccountOf(siteRoot)
	if err != nil {
		return nil, false, fmt.Errorf("this machine does not build its own agent: %v. Only a site whose code folder is a git checkout does", err)
	}
	return buildOwnAgentAs(ctx, account, u)
}

// buildOwnAgentAs is the job once the account is known.
func buildOwnAgentAs(ctx context.Context, account *checkoutAccount, u *Updater) (said []string, installed bool, err error) {
	source, err := ownBuildSource(account)
	if err != nil {
		return nil, false, err
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return nil, false, fmt.Errorf("no agent is built for this machine's processor (%s)", arch)
	}

	cache := filepath.Join(filepath.Clean(account.home), ".cache", "joinery", ownBuildCacheName)
	work := filepath.Join(cache, ownBuildWorkName)
	copyDir := filepath.Join(work, "src")
	built := filepath.Join(work, "joinery-agent-"+arch)
	run := runAs(account)

	// The account removes what this job, or one that was killed, left: root
	// deletes nothing in a folder another account controls. Before, so the
	// clone has an empty place; after, on its own clock, so a job that ran
	// out of time still tidies up.
	remove := func(ctx context.Context) error {
		_, _, err := run(ctx, "/", nil, rmProgram, "-rf", "--", work)
		return err
	}
	if err := remove(ctx); err != nil {
		return nil, false, fmt.Errorf("%s could not empty its build folder %s: %v", account.name, work, err)
	}
	defer func() {
		tidy, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = remove(tidy)
	}()

	// A fresh copy of origin's main.
	commit, err := ownBuildCopy(ctx, account, source, copyDir)
	if err != nil {
		return nil, false, err
	}
	// Only now: git made the folders above the copy where they were missing,
	// and nothing in them has been read or run yet.
	if err := ownBuildCacheIsPrivate(account, cache, work); err != nil {
		return nil, false, err
	}
	said = append(said, fmt.Sprintf("Agent source: a fresh copy of main from where %s was cloned from, at commit %s.", source, shortCommit(commit)))

	// What is it?
	mainGo, err := readAccountFile(filepath.Join(copyDir, "main.go"), account.uid, ownBuildSourceFileMax)
	if err != nil {
		return said, false, fmt.Errorf("main.go of the copy could not be read: %v", err)
	}
	m := ownBuildVersionLine.FindSubmatch(mainGo)
	if m == nil || !ownBuildVersionForm.Match(m[1]) {
		return said, false, errors.New("main.go of the copy names no version of three numbers (var version = \"X.Y.Z\")")
	}
	version := string(m[1])
	goMod, err := readAccountFile(filepath.Join(copyDir, "go.mod"), account.uid, ownBuildSourceFileMax)
	if err != nil {
		return said, false, fmt.Errorf("go.mod of the copy could not be read: %v", err)
	}
	t := ownBuildToolchainLine.FindSubmatch(goMod)
	if t == nil {
		return said, false, errors.New("go.mod of the copy has no toolchain line, so nothing says which Go compiles it")
	}
	pinned := string(t[1])

	// Is it wanted? Before anything is compiled.
	already, err := u.OwnBuildWanted(version)
	if err != nil {
		return said, false, err
	}
	if already {
		said = append(said, fmt.Sprintf("This agent is already v%s. An agent change needs a higher version in main.go.", version))
		return said, false, nil
	}

	// Compile, as the account, the way a publish does.
	baked := []string{version, updatePubKeyB64, releaseStatementKeysB64, releaseLogKeysB64}
	for _, v := range baked {
		if !ownBuildBakedValue.MatchString(v) {
			return said, false, errors.New("a key this agent was built with holds a character that cannot be handed to the compiler")
		}
	}
	goBin, err := ownBuildOfficialGo(ctx, run, copyDir, cache, pinned)
	if err != nil {
		return said, false, err
	}
	ldflags := fmt.Sprintf(ownBuildLdflags, baked[0], baked[1], baked[2], baked[3])
	env := append([]string{
		"HOME=" + cache,
		"GOCACHE=" + filepath.Join(cache, "gocache"),
		"GOMODCACHE=" + filepath.Join(cache, "gomodcache"),
		"GOARCH=" + arch,
	}, ownBuildCompileEnv...)
	args := append(append([]string{}, ownBuildCompileArgs...), "-ldflags", ldflags, "-o", built, ".")
	if out, errOut, err := run(ctx, copyDir, env, goBin, args...); err != nil {
		return said, false, fmt.Errorf("the agent source at %s does not compile: %s", shortCommit(commit), lastLines(string(out)+"\n"+errOut, err))
	}
	binary, err := readAccountFile(built, account.uid, maxAgentBinaryBytes)
	if err != nil {
		return said, false, fmt.Errorf("the compiler left no agent to take: %v", err)
	}
	if len(binary) < ownBuildBinaryMin {
		return said, false, fmt.Errorf("the compiler left %d bytes, which is not an agent", len(binary))
	}
	said = append(said, fmt.Sprintf("Compiled v%s with the official %s (checked against Go's checksum database), as %s.", version, pinned, account.name))

	// Install. From here the machine is changed.
	was := u.running
	if err := u.InstallOwnBuild(binary, version); err != nil {
		return said, false, fmt.Errorf("v%s was built and not installed: %v", version, err)
	}
	said = append(said,
		fmt.Sprintf("Installed v%s in place of v%s. This agent restarts into it now; if it does not keep running for %s, v%s is put back.", version, was, trialUptime, was),
		"No release was made. The next release builds this version again for every machine.")
	return said, true, nil
}

// ownBuildSource is the agent's source checkout: the folder root's
// environment file names, else joinery-agent in the account's home. It must
// be a git checkout of that account's own. Never a site setting: the web user
// can write settings, and what this folder points at is run as root.
func ownBuildSource(account *checkoutAccount) (string, error) {
	dir := filepath.Join(account.home, ownBuildSourceFolder)
	if named, err := rootEnvFileValue(agentEnvFile, ownBuildSourceKey); err != nil {
		return "", err
	} else if named != "" {
		if !filepath.IsAbs(named) {
			return "", fmt.Errorf("%s in %s is not a full path", ownBuildSourceKey, agentEnvFile)
		}
		dir = named
	}
	dir = filepath.Clean(dir)
	for _, path := range []string{dir, filepath.Join(dir, ".git")} {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() {
			return "", fmt.Errorf("the agent's source is not checked out on this machine: %s is not a folder", path)
		}
		if uid, ok := ownerOf(st); !ok || uid != account.uid {
			return "", fmt.Errorf("%s is not %s's, the account that owns the site's checkout; the agent is not built from another account's folder", path, account.name)
		}
	}
	return dir, nil
}

// rootEnvFileValue is envFileValue for a value that decides what root runs:
// the file must be root's own (or this process's, where it is not root) and
// writable by nobody else. No file, or no such line, is "".
func rootEnvFileValue(path, key string) (string, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a file this agent can read", path)
	}
	if envFileValue(path, key) == "" {
		return "", nil
	}
	if uid, ok := ownerOf(st); !ok || (uid != 0 && uid != uint32(os.Geteuid())) || st.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%s names %s and is not root's own file (it is another account's, or others can write it)", path, key)
	}
	return envFileValue(path, key), nil
}

// ownBuildCopy clones origin's main, as the account, into copyDir and answers
// the commit it holds. The address is read and handed on, never shown.
func ownBuildCopy(ctx context.Context, account *checkoutAccount, source, copyDir string) (string, error) {
	answer, _, err := gitAs(source, account)(ctx, "remote", "get-url", "origin")
	address := strings.TrimSpace(string(answer))
	if err != nil || address == "" || strings.ContainsAny(address, "\n\r\x00") {
		return "", fmt.Errorf("the agent's source checkout %s does not say where it was cloned from (git remote get-url origin)", source)
	}
	if strings.HasPrefix(address, "-") {
		return "", fmt.Errorf("the agent's source checkout %s names an origin that is not an address", source)
	}
	cloneCtx, cancel := context.WithTimeout(ctx, ownBuildCloneTimeout)
	defer cancel()
	// From "/", not from inside the checkout: its settings are not this
	// clone's.
	_, said, err := gitAs("/", account)(cloneCtx, "clone", "-q", "--depth", "1", "--single-branch", "--branch", "main", "--", address, copyDir)
	if err != nil {
		return "", fmt.Errorf("a fresh copy of the agent's source could not be taken from where %s was cloned from: %s", source, withoutAddress(said, err, address))
	}
	answer, said, err = gitAs(copyDir, account)(ctx, "rev-parse", "--verify", "HEAD")
	commit := strings.TrimSpace(string(answer))
	if err != nil || !ownBuildCommitForm.MatchString(commit) {
		return "", fmt.Errorf("the fresh copy of the agent's source does not name its commit: %s", withoutAddress(said, err, address))
	}
	return commit, nil
}

// withoutAddress is what git said, for a person, when that cannot hold the
// address of origin: its last line, unless the line names the address or
// looks as if it holds one.
func withoutAddress(said string, err error, address string) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "git did not finish in time"
	}
	lines := strings.Split(strings.TrimSpace(said), "\n")
	last := firstLine(lines[len(lines)-1])
	if last == "" || strings.Contains(last, address) || strings.Contains(last, "://") || strings.Contains(last, "@") {
		if err != nil {
			return "git refused (" + err.Error() + "); its own words name the address, which is not shown"
		}
		return "git's own words name the address, which is not shown"
	}
	return last
}

// ownBuildCacheIsPrivate is GoBinaryPublisher::privateCacheRoot()'s rule for
// an account's cache: the cache and this job's folder in it are that
// account's real folders, and no folder from its home down can be written by
// anyone but it or root. What Go unpacks there is the compiler, and what the
// compiler writes there is run as root.
func ownBuildCacheIsPrivate(account *checkoutAccount, cache, work string) error {
	home := filepath.Clean(account.home)
	for _, above := range []string{home, filepath.Join(home, ".cache"), filepath.Join(home, ".cache", "joinery")} {
		uid, ok := closedFolderOwner(above)
		if !ok || (uid != 0 && uid != account.uid) {
			return fmt.Errorf("%s, above the build cache, is not a folder only %s can write; the agent is not built under it", above, account.name)
		}
	}
	for _, own := range []string{cache, work} {
		uid, ok := closedFolderOwner(own)
		if !ok || uid != account.uid {
			return fmt.Errorf("%s is not a folder of %s's that only it can write; the agent is not built in it", own, account.name)
		}
	}
	return nil
}

// closedFolderOwner is the owner of path when it is a real folder, not a link
// to one, that its group and others cannot write.
func closedFolderOwner(path string) (uint32, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0o022 != 0 {
		return 0, false
	}
	return ownerOf(st)
}

// ownBuildOfficialGo is GoBinaryPublisher::officialGo(): the official Go the
// go.mod pins, as the path of its go program. The machine's own Go fetches it
// as a module, checked against Go's public checksum database, into the
// cache's module folder; a Go from anywhere else is refused, the machine's
// own included, because another build of the same version compiles other
// bytes.
func ownBuildOfficialGo(ctx context.Context, run accountRun, copyDir, cache, pinned string) (string, error) {
	downloader := ""
	for _, candidate := range ownBuildDownloaders {
		if st, err := os.Stat(candidate); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			downloader = candidate
			break
		}
	}
	if downloader == "" {
		return "", fmt.Errorf("this machine has no Go to fetch the official %s with (looked for %s)", pinned, strings.Join(ownBuildDownloaders, ", "))
	}
	modcache := filepath.Join(cache, "gomodcache")
	env := append([]string{
		"HOME=" + cache,
		"GOMODCACHE=" + modcache,
		"GOTOOLCHAIN=" + pinned,
	}, ownBuildFetchEnv...)
	out, errOut, err := run(ctx, copyDir, env, downloader, ownBuildFetchArgs...)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err != nil || len(lines) < 2 || strings.TrimSpace(lines[len(lines)-1]) != pinned {
		return "", fmt.Errorf("the official %s could not be fetched with %s: %s", pinned, downloader, lastLines(string(out)+"\n"+errOut, err))
	}
	goroot := strings.TrimSpace(lines[len(lines)-2])
	real, err := filepath.EvalSymlinks(modcache)
	if err != nil {
		real = modcache // not there: nothing was unpacked in it
	}
	official := strings.TrimRight(real, "/") + "/golang.org/toolchain@v0.0.1-" + pinned + "."
	if !strings.HasPrefix(goroot, official) {
		return "", fmt.Errorf("%s is itself %s, so Go builds with it and does not fetch the official %s, and another build of the same version compiles other bytes; this machine needs a Go of any other version to fetch with", downloader, pinned, pinned)
	}
	goBin := filepath.Join(goroot, "bin", "go")
	if st, err := os.Stat(goBin); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("the official %s at %s has no go program to run", pinned, goroot)
	}
	return goBin, nil
}

// accountRun starts one program as the account and hands back what it wrote,
// what it said on its error stream, and how it ended.
type accountRun func(ctx context.Context, dir string, env []string, program string, args ...string) (out []byte, said string, err error)

// runAs starts go and rm as account: by full path, with the build account's
// fixed environment and what the caller adds, none of this process's, its own
// groups, no input, and a process group that is killed whole when the time is
// up. git has its own runner (gitAs), with git's environment.
func runAs(account *checkoutAccount) accountRun {
	return func(ctx context.Context, dir string, env []string, program string, args ...string) ([]byte, string, error) {
		if !filepath.IsAbs(program) {
			return nil, "", fmt.Errorf("%s is not a program this agent starts: not a full path", program)
		}
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Dir = dir
		cmd.Env = append(append([]string{}, ownBuildBaseEnv...), env...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if uint32(os.Geteuid()) != account.uid {
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: account.uid, Gid: account.gid, Groups: account.groups}
		}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		out := &boundedBuffer{max: gitOutputMax}
		said := &boundedBuffer{max: gitOutputMax}
		cmd.Stdout = out
		cmd.Stderr = said
		err := cmd.Run()
		return out.buf.Bytes(), strings.TrimSpace(said.buf.String()), err
	}
}

// readAccountFile reads a file out of a folder another account controls: only
// its bytes come across. The file must be that account's plain file with one
// name, opened without following a link, and no longer than max
// (GoBinaryPublisher::takeBack()). A link left in its place cannot make root
// read a file only root can.
func readAccountFile(path string, uid uint32, max int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("it is not there, or it is a link")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("it is not a plain file")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != uid || sys.Nlink != 1 {
		return nil, errors.New("it is not a file of the building account's own with one name")
	}
	if st.Size() > int64(max) {
		return nil, fmt.Errorf("it is larger than the %d bytes this agent reads", max)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, errors.New("it could not be read")
	}
	if len(data) > max {
		return nil, fmt.Errorf("it is larger than the %d bytes this agent reads", max)
	}
	return data, nil
}

// lastLines is the end of what a program said, on one line, or how it ended
// when it said nothing.
func lastLines(text string, err error) string {
	var kept []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			kept = append(kept, firstLine(line))
		}
	}
	if len(kept) > 5 {
		kept = kept[len(kept)-5:]
	}
	if len(kept) == 0 {
		if err != nil {
			return err.Error()
		}
		return "it said nothing"
	}
	return strings.Join(kept, " | ")
}

func shortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}
