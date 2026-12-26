package main

// publish_leftovers.go: put back what a publish that stopped part way left in
// the source checkout it publishes from (ExecEnv.PutBackPublishLeftovers).
//
// A publish writes a few files into the checkout before it commits them as
// 'Release X': VERSION, the install SQL, the programs it builds. One that
// stops between the write and the commit leaves them changed, and a checkout
// with a changed file takes no commit: follow_main.sh does not pull over it,
// and the publisher's own catch-up does not either. On a box nobody signs in
// to, the fix for whatever stopped the publish then cannot arrive (build,
// 2026-12-26: 0.8.811 stopped with VERSION written).
//
// The tree puts these back itself (ReleaseCommit::restoreWrites(),
// follow_main.sh). This is the same act from outside the tree, for the day the
// tree's code is the part at fault: the publisher that runs is the last
// release's signed copy (primitives/signed_copy.go), so a fault in it stays
// for one release, and nothing in the tree that could repair the checkout is
// signed yet. The agent arrives another way.
//
// WHAT IS PUT BACK. Only files that nothing but a publish writes
// (publishOnlyFiles, publishOnlyFolders), and only when they are ALL that
// differs from the last commit. One other changed or untracked path and
// nothing is touched: that is somebody's work. A plugin's or theme's manifest
// is not on the list though a publish raises its version, because a person
// raises one by hand too, and this word also runs on a box where people work.
//
// HOSTILE-CALLER REVIEW. Nothing on the wire reaches this file: it takes no
// parameter, and every path it hands to git came out of git's own status and
// matched the fixed list first. git reads the repository's configuration, so
// it never runs as root: it runs as the account that owns .git, which can
// already run anything in its own checkout, with hooks and the file-system
// monitor switched off, a fixed environment and an absolute path. Root itself
// reads three inodes (.git, .git/index, config/tree_owner) and writes nothing.
// git is a program of the machine, which no signed manifest lists. It is
// named by its full path, takes nothing from a job, and gitMayRun is every
// subcommand it may be started with. primitives.TestOnlyScriptFileStartsProcesses
// says why this is not a script behind a ScriptSpec.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// gitProgram is git by its full path: the agent's PATH is never searched.
const gitProgram = "/usr/bin/git"

// gitMayRun is every git subcommand the agent starts: the first five here,
// the last three in own_build.go. The runner refuses any other, and
// publish_leftovers_test.go pins the list.
var gitMayRun = []string{"status", "ls-tree", "restore", "rm", "clean", "remote", "clone", "rev-parse"}

const (
	// One limit for the whole put-back: a status of the site tree is seconds.
	publishLeftoversTimeout = 2 * time.Minute
	// What one git command may say. A status naming every file of a tree full
	// of work is a few hundred kilobytes.
	gitOutputMax = 4 << 20
	// The site's web user. A checkout it owns is not one to run git in.
	checkoutWebUser = "www-data"
)

// publishOnlyFiles and publishOnlyFolders are the paths, relative to the
// repository root, that only a publish writes: ReleaseCommit::publishWrite()
// without the plugin and theme manifests (see the file comment).
var publishOnlyFiles = []string{
	"public_html/VERSION",
	"maintenance_scripts/install_tools/joinery-install.sql.gz",
	"maintenance_scripts/install_tools/site_engine/ENGINE", // SiteEnginePublisher's record
	"maintenance_scripts/install_tools/fixes/ACTIVE",       // PackageFixPublisher's record
}

var publishOnlyFolders = []string{
	"maintenance_scripts/install_tools/joinery_jail/bin/",   // ParserJailPublisher::BIN_SUBDIR
	"maintenance_scripts/install_tools/joinery_unseal/bin/", // UnsealDaemonPublisher::BIN_SUBDIR
}

// publishOnly reports whether rel, as git status names it, is a file only a
// publish writes.
func publishOnly(rel string) bool {
	if slices.Contains(publishOnlyFiles, rel) {
		return true
	}
	for _, dir := range publishOnlyFolders {
		if strings.HasPrefix(rel, dir) && len(rel) > len(dir) {
			return true
		}
	}
	return false
}

// publishRunning reports whether a publish is running on this machine, the way
// follow_main.sh asks (pgrep -f). A variable so a test can say either.
var publishRunning = func() bool { return publishRunningIn("/proc") }

// publishRunningIn reads the process list under procDir. A list that cannot be
// read answers yes: not knowing is a reason to leave the checkout alone.
func publishRunningIn(procDir string) bool {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join(procDir, e.Name(), "cmdline"))
		if err == nil && bytes.Contains(cmdline, []byte("publish_upgrade.php")) {
			return true
		}
	}
	return false
}

// publishLeftoversPutter is ExecEnv.PutBackPublishLeftovers for the site at
// siteRoot: nil on a machine with no site.
func publishLeftoversPutter(siteRoot string) func(ctx context.Context) ([]string, string, error) {
	if siteRoot == "" {
		return nil
	}
	return func(ctx context.Context) ([]string, string, error) {
		return putBackPublishLeftovers(ctx, siteRoot)
	}
}

// putBackPublishLeftovers puts back, in the checkout at root, the files a
// publish that stopped part way left changed.
//
// putBack is the paths put back, each as the last commit holds it. leftAlone
// says why changes that are there were left as they are, and is "" when there
// were none or all were put back. err is set only when a put-back was begun
// and the checkout still differs from its commit: no publish should run on it.
func putBackPublishLeftovers(ctx context.Context, root string) (putBack []string, leftAlone string, err error) {
	// Only a repository whose root is the site root: the paths above are
	// relative to it.
	if st, statErr := os.Lstat(filepath.Join(root, ".git")); statErr != nil || !st.IsDir() {
		return nil, "", nil
	}
	if publishRunning() {
		return nil, "another publish is running", nil
	}
	account, acctErr := checkoutAccountOf(root)
	if acctErr != nil {
		return nil, "git was not run, because " + acctErr.Error(), nil
	}
	ctx, cancel := context.WithTimeout(ctx, publishLeftoversTimeout)
	defer cancel()
	return putBackLeftoversWith(ctx, gitAs(root, account))
}

// putBackLeftoversWith is the put-back itself, asked of git: read what
// differs, put back when all of it is a publish's, read again.
func putBackLeftoversWith(ctx context.Context, git gitRun) (putBack []string, leftAlone string, err error) {
	paths, why := checkoutChanges(ctx, git)
	if why != "" {
		return nil, why, nil
	}
	if len(paths) == 0 {
		return nil, "", nil
	}
	var others []string
	for _, p := range paths {
		if !publishOnly(p) {
			others = append(others, p)
		}
	}
	if len(others) > 0 {
		return nil, describePaths(others) + ", which no publish writes", nil
	}

	for _, p := range paths {
		if stepErr := putBackOne(ctx, git, p); stepErr != nil {
			return putBack, "", fmt.Errorf("%s could not be put back as the last commit holds it (%v)", p, stepErr)
		}
		putBack = append(putBack, p)
	}
	// Read again: what was put back is only what git now calls unchanged.
	left, why := checkoutChanges(ctx, git)
	if why != "" {
		return putBack, "", errors.New("the checkout could not be read after the put-back: " + why)
	}
	if len(left) > 0 {
		return putBack, "", errors.New("the checkout still differs from its last commit after the put-back: " + describePaths(left))
	}
	return putBack, "", nil
}

// describePaths names up to three of paths and counts the rest.
func describePaths(paths []string) string {
	shown := paths
	if len(shown) > 3 {
		shown = shown[:3]
	}
	out := strings.Join(shown, ", ")
	if more := len(paths) - len(shown); more > 0 {
		out += fmt.Sprintf(" and %d more", more)
	}
	if len(paths) == 1 {
		return out + " is changed"
	}
	return out + " are changed"
}

// gitRun runs one git subcommand in the checkout and hands back what it
// answered, what it said on its error stream, and how it ended.
type gitRun func(ctx context.Context, sub string, args ...string) (answer []byte, said string, err error)

// checkoutChanges is every path git status reports in the checkout, changed
// or untracked. why is set, and no path is, when the checkout cannot be read
// in full: a status that says anything on its error stream has left something
// out (ReleaseCommit::parseStatus()).
func checkoutChanges(ctx context.Context, git gitRun) (paths []string, why string) {
	answer, said, err := git(ctx, "status", "--porcelain", "-z", "--untracked-files=all", "--no-renames")
	if err != nil {
		return nil, "git status failed (" + gitFailure(said, err) + ")"
	}
	if said != "" {
		return nil, "git could not read all of the checkout (" + firstLine(said) + ")"
	}
	for _, entry := range bytes.Split(answer, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		// Two status letters, a space, the path.
		if len(entry) < 4 || entry[2] != ' ' || !bytes.ContainsRune([]byte(" MADRCUT?!"), rune(entry[0])) ||
			!bytes.ContainsRune([]byte(" MADRCUT?!"), rune(entry[1])) || (entry[0] == ' ' && entry[1] == ' ') {
			return nil, "git status answered a line this agent cannot read"
		}
		paths = append(paths, string(entry[3:]))
	}
	return paths, ""
}

// putBackOne makes path what the last commit holds, in the index and on disk:
// restored when the commit has the file, removed when it does not.
func putBackOne(ctx context.Context, git gitRun, path string) error {
	// ls-tree and not cat-file -e: that one ends the same way for "the commit
	// has no such file" and for a commit it could not read, and the second
	// must never be taken for the first, which removes the file.
	answer, said, err := git(ctx, "ls-tree", "-z", "--name-only", "HEAD", "--", path)
	if err != nil {
		return errors.New(gitFailure(said, err))
	}
	inCommit := false
	for _, name := range bytes.Split(answer, []byte{0}) {
		if string(name) == path {
			inCommit = true
		}
	}
	if inCommit {
		if _, said, err := git(ctx, "restore", "--source=HEAD", "--staged", "--worktree", "--", path); err != nil {
			return errors.New(gitFailure(said, err))
		}
		return nil
	}
	if _, said, err := git(ctx, "rm", "--cached", "--quiet", "--ignore-unmatch", "--", path); err != nil {
		return errors.New(gitFailure(said, err))
	}
	if _, said, err := git(ctx, "clean", "-f", "-q", "--", path); err != nil {
		return errors.New(gitFailure(said, err))
	}
	return nil
}

func gitFailure(said string, err error) string {
	if said != "" {
		return firstLine(said)
	}
	return err.Error()
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	line = strings.ToValidUTF8(line, "?")
	if len(line) > 300 {
		line = strings.ToValidUTF8(line[:300], "")
	}
	return line
}

// checkoutAccount is the account git runs as in a checkout.
type checkoutAccount struct {
	name   string
	uid    uint32
	gid    uint32
	groups []uint32
	home   string
}

// checkoutAccountOf is the account that owns the checkout at root, or why git
// is not to be run there.
//
// The owner of .git and of .git/index, which must be one account, not root
// and not the web user. Where root's record of the tree's owner is there
// (config/tree_owner, written by fix_permissions.sh), it must be root's own
// file, writable by nobody else, and name that same account: the rule of
// _tree_trust.sh, not ReleaseCommit::repoOwner()'s, which believes the record
// whoever wrote it. Any disagreement and nothing is run.
func checkoutAccountOf(root string) (*checkoutAccount, error) {
	gitDir, err := os.Lstat(filepath.Join(root, ".git"))
	if err != nil || !gitDir.IsDir() {
		return nil, errors.New("the checkout's .git is not a folder")
	}
	index, err := os.Lstat(filepath.Join(root, ".git", "index"))
	if err != nil || !index.Mode().IsRegular() {
		return nil, errors.New("the checkout's .git/index is not a file")
	}
	dirUID, ok1 := ownerOf(gitDir)
	indexUID, ok2 := ownerOf(index)
	if !ok1 || !ok2 {
		return nil, errors.New("the owner of the checkout's .git cannot be read")
	}
	if dirUID != indexUID {
		return nil, fmt.Errorf("the checkout's .git and .git/index have different owners (uid %d and uid %d)", dirUID, indexUID)
	}
	if dirUID == 0 {
		return nil, errors.New("the checkout's .git is root's")
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(dirUID), 10))
	if err != nil {
		return nil, fmt.Errorf("no account on this machine has uid %d, the owner of the checkout's .git", dirUID)
	}
	if u.Username == checkoutWebUser {
		return nil, errors.New("the checkout's .git is the web server's")
	}
	if err := treeOwnerRecordAgrees(root, u.Username); err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("the group of %s (%s) is not usable", u.Username, u.Gid)
	}
	account := &checkoutAccount{name: u.Username, uid: dirUID, gid: uint32(gid), home: u.HomeDir}
	if account.home == "" {
		return nil, fmt.Errorf("%s has no home folder for git to read its settings from", u.Username)
	}
	if uint32(os.Geteuid()) == dirUID {
		// Already that account (a test, or an agent that is not root): there
		// is nothing to change into.
		return account, nil
	}
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("the checkout is %s's and this agent is not root", u.Username)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("the groups of %s cannot be read (%v)", u.Username, err)
	}
	for _, id := range ids {
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("a group of %s (%s) is not usable", u.Username, id)
		}
		account.groups = append(account.groups, uint32(n))
	}
	return account, nil
}

// treeOwnerRecordAgrees checks root's record of who owns the tree against
// name. No record is agreement: the two owners above already agree.
func treeOwnerRecordAgrees(root, name string) error {
	f, err := os.OpenFile(filepath.Join(root, "config", "tree_owner"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("config/tree_owner cannot be read")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("config/tree_owner is not a file")
	}
	if uid, ok := ownerOf(st); !ok || uid != 0 || st.Mode().Perm()&0o022 != 0 {
		return errors.New("config/tree_owner is not root's own record (it is another account's, or others can write it)")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return errors.New("config/tree_owner cannot be read")
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	recorded := strings.Join(strings.Fields(line), "")
	if recorded != name {
		return fmt.Errorf("config/tree_owner names %q and the checkout's .git is %s's", recorded, name)
	}
	return nil
}

func ownerOf(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// gitAs runs git in the checkout at root as account.
//
// No safe.directory: as the account that owns the repository git needs none,
// and without it git refuses by itself a repository that is somebody else's.
func gitAs(root string, account *checkoutAccount) gitRun {
	return func(ctx context.Context, sub string, args ...string) ([]byte, string, error) {
		if !slices.Contains(gitMayRun, sub) {
			return nil, "", fmt.Errorf("git %s is not a command this agent starts", sub)
		}
		cmd := exec.CommandContext(ctx, gitProgram, gitArgv(sub, args)...)
		cmd.Dir = root
		cmd.Env = []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME=" + account.home,
			"LC_ALL=C", // what git says is read, so it says it in one language
			"GIT_TERMINAL_PROMPT=0",
			// Reading the checkout writes nothing into it. A command that
			// changes it takes the index lock whatever this says.
			"GIT_OPTIONAL_LOCKS=0",
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if uint32(os.Geteuid()) != account.uid {
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: account.uid, Gid: account.gid, Groups: account.groups}
		}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		answer := &boundedBuffer{max: gitOutputMax}
		said := &boundedBuffer{max: gitOutputMax}
		cmd.Stdout = answer
		cmd.Stderr = said
		err := cmd.Run()
		if err == nil && (answer.over || said.over) {
			err = errors.New("git said more than this agent reads")
		}
		return answer.buf.Bytes(), strings.TrimSpace(said.buf.String()), err
	}
}

// gitArgv is what git is started with for one subcommand.
func gitArgv(sub string, args []string) []string {
	argv := []string{
		// A path is a path: a file named with a * is not a pattern.
		"--literal-pathspecs",
		// Modes are the host converger's on every box, so one that differs
		// from git is not a change anyone made (ReleaseCommit::gitCommand()).
		"-c", "core.fileMode=false",
		// Nothing the repository names is started: no hook, no monitor.
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		sub,
	}
	return append(argv, args...)
}

// boundedBuffer keeps the first max bytes written to it and notes that there
// were more.
type boundedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	room := b.max - b.buf.Len()
	if room < len(p) {
		b.over = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}
