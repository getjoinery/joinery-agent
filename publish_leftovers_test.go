package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A publish that stopped part way leaves files changed in the checkout, and a
// changed checkout takes no commit (publish_leftovers.go). Each test names one
// thing the put-back must do, or must leave alone.

const (
	leftVersion = "public_html/VERSION"
	leftSQL     = "maintenance_scripts/install_tools/joinery-install.sql.gz"
	leftJail    = "maintenance_scripts/install_tools/joinery_jail/bin/joinery-jail"
	leftWork    = "public_html/includes/Example.php"
	leftPlugin  = "public_html/plugins/example/plugin.json"
)

// leftoverCheckout is a repository laid out as a site root, with one commit.
type leftoverCheckout struct {
	t    *testing.T
	root string
}

func newLeftoverCheckout(t *testing.T) *leftoverCheckout {
	t.Helper()
	if _, err := os.Stat(gitProgram); err != nil {
		t.Skipf("no git at %s", gitProgram)
	}
	if os.Geteuid() == 0 {
		// A checkout made here would be root's, and git is never run in one.
		t.Skip("run as root: the checkout this test makes would be root's")
	}
	prev := publishRunning
	publishRunning = func() bool { return false }
	t.Cleanup(func() { publishRunning = prev })

	c := &leftoverCheckout{t: t, root: t.TempDir()}
	c.git("init", "-q", "-b", "main")
	c.write(leftVersion, "0.8.810\n")
	c.write(leftSQL, "install sql of 0.8.810\n")
	c.write(leftJail, "program built for 0.8.810\n")
	c.write(leftWork, "<?php // somebody's work\n")
	c.write(leftPlugin, "{\n  \"name\": \"example\",\n  \"version\": \"1.0.3\"\n}\n")
	c.git("add", "-A")
	c.git("commit", "-q", "-m", "Release 0.8.810")
	return c
}

// git runs git in the checkout the way a person would, for the fixture only.
func (c *leftoverCheckout) git(args ...string) string {
	c.t.Helper()
	cmd := exec.Command(gitProgram, append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Dir = c.root
	out, err := cmd.CombinedOutput()
	if err != nil {
		c.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func (c *leftoverCheckout) write(rel, body string) {
	c.t.Helper()
	p := filepath.Join(c.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		c.t.Fatal(err)
	}
}

func (c *leftoverCheckout) read(rel string) string {
	b, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(rel)))
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

// status is what differs from the last commit, as git says it.
func (c *leftoverCheckout) status() string {
	return strings.TrimSpace(c.git("status", "--porcelain", "--untracked-files=all"))
}

func (c *leftoverCheckout) putBack() ([]string, string, error) {
	return putBackPublishLeftovers(context.Background(), c.root)
}

func TestAStoppedPublishIsPutBack(t *testing.T) {
	c := newLeftoverCheckout(t)
	c.write(leftVersion, "0.8.811\n")
	c.write(leftSQL, "install sql of 0.8.811\n")

	putBack, leftAlone, err := c.putBack()
	if err != nil || leftAlone != "" {
		t.Fatalf("a stopped publish's files should be put back; left alone %q, error %v", leftAlone, err)
	}
	slices.Sort(putBack)
	if want := []string{leftSQL, leftVersion}; !reflect.DeepEqual(putBack, want) {
		t.Fatalf("put back %v, want %v", putBack, want)
	}
	if c.read(leftVersion) != "0.8.810\n" || c.read(leftSQL) != "install sql of 0.8.810\n" {
		t.Fatalf("the files should read as the last commit holds them; VERSION %q", c.read(leftVersion))
	}
	if s := c.status(); s != "" {
		t.Fatalf("the checkout should not differ from its commit; git status says %q", s)
	}
}

func TestACleanCheckoutIsLeftUntouched(t *testing.T) {
	c := newLeftoverCheckout(t)
	putBack, leftAlone, err := c.putBack()
	if putBack != nil || leftAlone != "" || err != nil {
		t.Fatalf("nothing is changed, so nothing is said; got %v, %q, %v", putBack, leftAlone, err)
	}
}

// Each of these is somebody's work beside the stopped publish's VERSION. One
// such path and nothing at all is touched, VERSION included.
func TestSomebodysWorkStopsThePutBack(t *testing.T) {
	cases := map[string]struct {
		change func(c *leftoverCheckout)
		named  string
	}{
		"a changed file no publish writes": {
			func(c *leftoverCheckout) { c.write(leftWork, "<?php // edited\n") }, leftWork},
		"a new file no publish writes": {
			func(c *leftoverCheckout) { c.write("public_html/notes.txt", "a note\n") }, "public_html/notes.txt"},
		"a deleted file": {
			func(c *leftoverCheckout) { os.Remove(filepath.Join(c.root, filepath.FromSlash(leftWork))) }, leftWork},
		// A publish raises a plugin's version too, and so does a person.
		"a plugin whose version was raised": {
			func(c *leftoverCheckout) {
				c.write(leftPlugin, "{\n  \"name\": \"example\",\n  \"version\": \"1.0.4\"\n}\n")
			}, leftPlugin},
		"a file beside a folder a publish writes": {
			func(c *leftoverCheckout) {
				c.write("maintenance_scripts/install_tools/joinery_jail/main.c", "int main;\n")
			}, "maintenance_scripts/install_tools/joinery_jail/main.c"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newLeftoverCheckout(t)
			c.write(leftVersion, "0.8.811\n")
			tc.change(c)
			before := c.status()

			putBack, leftAlone, err := c.putBack()
			if err != nil || putBack != nil {
				t.Fatalf("nothing should be put back and no publish refused; got %v, error %v", putBack, err)
			}
			if !strings.Contains(leftAlone, tc.named) || !strings.Contains(leftAlone, "no publish writes") {
				t.Fatalf("the reason should name %s; got %q", tc.named, leftAlone)
			}
			if c.read(leftVersion) != "0.8.811\n" || c.status() != before {
				t.Fatalf("nothing may be touched; git status before %q, after %q", before, c.status())
			}
		})
	}
}

func TestAModeThatDiffersIsNoChange(t *testing.T) {
	c := newLeftoverCheckout(t)
	if err := os.Chmod(filepath.Join(c.root, filepath.FromSlash(leftWork)), 0o755); err != nil {
		t.Fatal(err)
	}
	c.write(leftVersion, "0.8.811\n")
	putBack, leftAlone, err := c.putBack()
	if err != nil || leftAlone != "" || !reflect.DeepEqual(putBack, []string{leftVersion}) {
		t.Fatalf("a mode is the converger's and stops nothing; got %v, %q, %v", putBack, leftAlone, err)
	}
}

func TestProgramsAPublishBuiltArePutBack(t *testing.T) {
	c := newLeftoverCheckout(t)
	const fresh = "maintenance_scripts/install_tools/joinery_jail/bin/joinery-jail-arm64"
	const staged = "maintenance_scripts/install_tools/joinery_unseal/bin/joinery-unseal"
	c.write(leftJail, "program built for 0.8.811\n")
	c.write(fresh, "a program the last commit never had\n")
	c.write(staged, "another, already added\n")
	c.git("add", "--", staged)

	putBack, leftAlone, err := c.putBack()
	if err != nil || leftAlone != "" || len(putBack) != 3 {
		t.Fatalf("all three should be put back; got %v, %q, %v", putBack, leftAlone, err)
	}
	if c.read(leftJail) != "program built for 0.8.810\n" {
		t.Fatalf("the built program should read as the commit holds it; got %q", c.read(leftJail))
	}
	for _, rel := range []string{fresh, staged} {
		if _, err := os.Stat(filepath.Join(c.root, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Fatalf("%s is not in the last commit and should be gone", rel)
		}
	}
	if s := c.status(); s != "" {
		t.Fatalf("git status should be empty; got %q", s)
	}
}

func TestALeftoverAlreadyAddedIsPutBack(t *testing.T) {
	c := newLeftoverCheckout(t)
	c.write(leftVersion, "0.8.811\n")
	c.git("add", "--", leftVersion)
	putBack, leftAlone, err := c.putBack()
	if err != nil || leftAlone != "" || !reflect.DeepEqual(putBack, []string{leftVersion}) {
		t.Fatalf("got %v, %q, %v", putBack, leftAlone, err)
	}
	if c.read(leftVersion) != "0.8.810\n" || c.status() != "" {
		t.Fatalf("VERSION should be back in the index and on disk; git status %q", c.status())
	}
}

// A file whose name is a pattern is that one file to git, and every path
// follows a "--".
func TestAPathIsNeverAPattern(t *testing.T) {
	argv := gitArgv("clean", []string{"-f", "-q", "--", "x/*"})
	if argv[0] != "--literal-pathspecs" {
		t.Fatalf("git must be told paths are literal before anything else; argv %v", argv)
	}
	for _, off := range []string{"core.hooksPath=/dev/null", "core.fsmonitor=false", "core.fileMode=false"} {
		if !slices.Contains(argv, off) {
			t.Fatalf("git must run with %s; argv %v", off, argv)
		}
	}

	c := newLeftoverCheckout(t)
	const star = "maintenance_scripts/install_tools/joinery_jail/bin/*"
	c.write(star, "a file named as a pattern\n")
	var calls [][]string
	account, err := checkoutAccountOf(c.root)
	if err != nil {
		t.Fatal(err)
	}
	real := gitAs(c.root, account)
	recording := func(ctx context.Context, sub string, args ...string) ([]byte, string, error) {
		calls = append(calls, append([]string{sub}, args...))
		return real(ctx, sub, args...)
	}
	if err := putBackOne(context.Background(), recording, star); err != nil {
		t.Fatal(err)
	}
	if c.read(leftJail) != "program built for 0.8.810\n" {
		t.Fatal("the file beside it must still be there")
	}
	if _, err := os.Stat(filepath.Join(c.root, filepath.FromSlash(star))); !os.IsNotExist(err) {
		t.Fatal("the file named as a pattern should be gone")
	}
	for _, call := range calls {
		at := slices.Index(call, star)
		if at < 1 || call[at-1] != "--" {
			t.Fatalf("the path must follow a --; git %v", call)
		}
	}
}

func TestALockedIndexRefusesThePublish(t *testing.T) {
	c := newLeftoverCheckout(t)
	c.write(leftVersion, "0.8.811\n")
	if err := os.WriteFile(filepath.Join(c.root, ".git", "index.lock"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	putBack, _, err := c.putBack()
	if err == nil || len(putBack) != 0 {
		t.Fatalf("git cannot put the file back, so the publish must not run; got %v, error %v", putBack, err)
	}
	if !strings.Contains(err.Error(), leftVersion) {
		t.Fatalf("the refusal should name the file; got %v", err)
	}
	if c.read(leftVersion) != "0.8.811\n" {
		t.Fatal("nothing may be touched")
	}
}

func TestAFolderGitCannotReadLeavesTheCheckoutAlone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	c := newLeftoverCheckout(t)
	c.write(leftVersion, "0.8.811\n")
	closed := filepath.Join(c.root, "public_html", "closed")
	if err := os.Mkdir(closed, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })

	putBack, leftAlone, err := c.putBack()
	if err != nil || putBack != nil || !strings.Contains(leftAlone, "could not read all of the checkout") {
		t.Fatalf("a status with a gap answers for nothing; got %v, %q, %v", putBack, leftAlone, err)
	}
	if c.read(leftVersion) != "0.8.811\n" {
		t.Fatal("nothing may be touched")
	}
}

func TestNothingIsDoneWhileAPublishRuns(t *testing.T) {
	c := newLeftoverCheckout(t)
	c.write(leftVersion, "0.8.811\n")
	publishRunning = func() bool { return true }
	putBack, leftAlone, err := c.putBack()
	if err != nil || putBack != nil || leftAlone != "another publish is running" {
		t.Fatalf("got %v, %q, %v", putBack, leftAlone, err)
	}
	if c.read(leftVersion) != "0.8.811\n" {
		t.Fatal("a running publish's file may not be touched")
	}
}

func TestOnlyARepositoryAtTheSiteRoot(t *testing.T) {
	prev := publishRunning
	publishRunning = func() bool { return false }
	t.Cleanup(func() { publishRunning = prev })

	// A site installed from a release.
	root := t.TempDir()
	if got, why, err := putBackPublishLeftovers(context.Background(), root); got != nil || why != "" || err != nil {
		t.Fatalf("no repository, nothing said; got %v, %q, %v", got, why, err)
	}
	// A git worktree leaves a file named .git: not a repository this reads.
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: /elsewhere\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, why, err := putBackPublishLeftovers(context.Background(), root); got != nil || why != "" || err != nil {
		t.Fatalf("a .git that is a file, nothing said; got %v, %q, %v", got, why, err)
	}
	if publishLeftoversPutter("") != nil {
		t.Fatal("a machine with no site has no checkout to put back")
	}
}

// Who git runs as. A record of the tree's owner that root did not write is a
// disagreement, and then git is not run at all.
func TestTheAccountGitRunsAs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root every file made here is root's")
	}
	c := newLeftoverCheckout(t)
	account, err := checkoutAccountOf(c.root)
	if err != nil || account.uid != uint32(os.Geteuid()) {
		t.Fatalf("the owner of .git is this account; got %+v, %v", account, err)
	}

	c.write(leftVersion, "0.8.811\n")
	if err := os.MkdirAll(filepath.Join(c.root, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(c.root, "config", "tree_owner")
	if err := os.WriteFile(record, []byte(account.name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkoutAccountOf(c.root); err == nil || !strings.Contains(err.Error(), "not root's own record") {
		t.Fatalf("a record root did not write must stop it; got %v", err)
	}
	putBack, leftAlone, err := c.putBack()
	if err != nil || putBack != nil || !strings.Contains(leftAlone, "git was not run") {
		t.Fatalf("git must not be run; got %v, %q, %v", putBack, leftAlone, err)
	}
	if c.read(leftVersion) != "0.8.811\n" {
		t.Fatal("nothing may be touched")
	}
	os.Remove(record)

	if err := os.Remove(filepath.Join(c.root, ".git", "index")); err != nil {
		t.Fatal(err)
	}
	if _, err := checkoutAccountOf(c.root); err == nil {
		t.Fatal("no .git/index, no owner to agree with")
	}
}

func TestWhatOnlyAPublishWrites(t *testing.T) {
	for rel, want := range map[string]bool{
		"public_html/VERSION": true,
		"maintenance_scripts/install_tools/joinery-install.sql.gz":        true,
		"maintenance_scripts/install_tools/site_engine/ENGINE":            true,
		"maintenance_scripts/install_tools/fixes/ACTIVE":                  true,
		"maintenance_scripts/install_tools/joinery_jail/bin/joinery-jail": true,
		"maintenance_scripts/install_tools/joinery_unseal/bin/x/y":        true,
		"maintenance_scripts/install_tools/joinery_jail/bin/":             false,
		"maintenance_scripts/install_tools/joinery_jail/main.c":           false,
		"maintenance_scripts/install_tools/fixes/openssl/RECIPE":          false,
		"public_html/VERSION.bak":                                         false,
		"VERSION":                                                         false,
		"public_html/plugins/example/plugin.json":                         false,
		"public_html/theme/example/theme.json":                            false,
		"public_html/plugins/server_manager/includes/publish_upgrade.php": false,
		"": false,
	} {
		if got := publishOnly(rel); got != want {
			t.Errorf("publishOnly(%q) = %v, want %v", rel, got, want)
		}
	}
}

// The subcommands are the security boundary of this file: the list is pinned,
// the runner refuses any other, and every call in the source names one.
func TestTheGitCommandsThisFileStarts(t *testing.T) {
	// The last three are own_build.go's (TestTheProgramsTheOwnBuildStarts).
	want := []string{"status", "ls-tree", "restore", "rm", "clean"}
	if all := append(append([]string{}, want...), "remote", "clone", "rev-parse"); !reflect.DeepEqual(gitMayRun, all) {
		t.Fatalf("gitMayRun is %v, want %v. Adding one is a change to what root's agent starts: review it", gitMayRun, all)
	}

	c := newLeftoverCheckout(t)
	account, err := checkoutAccountOf(c.root)
	if err != nil {
		t.Fatal(err)
	}
	git := gitAs(c.root, account)
	for _, sub := range []string{"commit", "push", "fetch", "config", "checkout", "reset", "-c"} {
		if _, _, err := git(context.Background(), sub); err == nil || !strings.Contains(err.Error(), "not a command this agent starts") {
			t.Fatalf("git %s must be refused before anything starts; got %v", sub, err)
		}
	}

	source, err := os.ReadFile("publish_leftovers.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := regexp.MustCompile(`\bgit\(ctx, ("[^"]*"|[^,)]+)`).FindAllStringSubmatch(string(source), -1)
	if len(calls) < 5 {
		t.Fatalf("expected to find the git calls in publish_leftovers.go; found %d", len(calls))
	}
	for _, call := range calls {
		if sub := strings.Trim(call[1], `"`); call[1] == sub || !slices.Contains(want, sub) {
			t.Errorf("publish_leftovers.go starts git with %s: every call names its subcommand as one of %v", call[1], want)
		}
	}
	if n := strings.Count(string(source), "exec.Command"); n != 1 {
		t.Fatalf("publish_leftovers.go starts a program in %d places, want the one in gitAs", n)
	}
}

func TestAStatusLineThisAgentCannotReadAnswersForNothing(t *testing.T) {
	for _, answer := range []string{"M", "XY path\x00", " Mpath\x00", "   path\x00"} {
		git := func(ctx context.Context, sub string, args ...string) ([]byte, string, error) {
			return []byte(answer), "", nil
		}
		if paths, why := checkoutChanges(context.Background(), git); paths != nil || why == "" {
			t.Errorf("status %q should not be read; got %v, %q", answer, paths, why)
		}
	}
	git := func(ctx context.Context, sub string, args ...string) ([]byte, string, error) {
		return []byte(" M a b\x00?? c\x00D  d\x00"), "", nil
	}
	paths, why := checkoutChanges(context.Background(), git)
	if why != "" || !reflect.DeepEqual(paths, []string{"a b", "c", "d"}) {
		t.Fatalf("got %v, %q", paths, why)
	}
}

// standInGit answers for git without starting it, and records what was asked.
type standInGit struct {
	asked  []string
	answer func(sub string, nth int) (answer string, said string, err error)
	count  map[string]int
}

func (g *standInGit) run(ctx context.Context, sub string, args ...string) ([]byte, string, error) {
	if g.count == nil {
		g.count = map[string]int{}
	}
	g.count[sub]++
	g.asked = append(g.asked, sub)
	answer, said, err := g.answer(sub, g.count[sub])
	return []byte(answer), said, err
}

// A commit git could not read is not a commit without the file. Read as one,
// the file would be taken out of the index and removed from disk.
func TestACommitThatCannotBeReadRemovesNothing(t *testing.T) {
	const fresh = "maintenance_scripts/install_tools/joinery_jail/bin/joinery-jail"
	failing := func(sub string, nth int) (string, string, error) {
		switch sub {
		case "status":
			return "?? " + fresh + "\x00", "", nil
		case "ls-tree":
			return "", "fatal: not a valid object name HEAD", errors.New("exit status 128")
		}
		return "", "", nil
	}

	git := &standInGit{answer: failing}
	if err := putBackOne(context.Background(), git.run, fresh); err == nil || !strings.Contains(err.Error(), "not a valid object name") {
		t.Fatalf("a commit that cannot be read must stop the put-back of that file; got %v", err)
	}
	if !reflect.DeepEqual(git.asked, []string{"ls-tree"}) {
		t.Fatalf("nothing may be asked of git after the commit could not be read; asked %v", git.asked)
	}

	git = &standInGit{answer: failing}
	putBack, leftAlone, err := putBackLeftoversWith(context.Background(), git.run)
	if err == nil || len(putBack) != 0 || leftAlone != "" || !strings.Contains(err.Error(), fresh) {
		t.Fatalf("the publish must be refused and nothing reported as put back; got %v, %q, %v", putBack, leftAlone, err)
	}
	for _, sub := range git.asked {
		if sub == "rm" || sub == "clean" || sub == "restore" {
			t.Fatalf("git %s was asked though the commit could not be read; asked %v", sub, git.asked)
		}
	}
}

// What was put back is only what git afterwards calls unchanged.
func TestAFileStillChangedAfterThePutBackRefuses(t *testing.T) {
	// A restore that says it worked and changed nothing.
	git := &standInGit{answer: func(sub string, nth int) (string, string, error) {
		switch sub {
		case "status":
			return " M " + leftVersion + "\x00", "", nil
		case "ls-tree":
			return leftVersion + "\x00", "", nil
		}
		return "", "", nil
	}}
	putBack, leftAlone, err := putBackLeftoversWith(context.Background(), git.run)
	if err == nil || leftAlone != "" || !strings.Contains(err.Error(), "still differs") || !strings.Contains(err.Error(), leftVersion) {
		t.Fatalf("a checkout that still differs must refuse the publish; got %v, %q, %v", putBack, leftAlone, err)
	}
	if !reflect.DeepEqual(git.asked, []string{"status", "ls-tree", "restore", "status"}) {
		t.Fatalf("git should be asked for the status again after the put-back; asked %v", git.asked)
	}

	// The second status cannot be read in full: that is no answer either.
	git = &standInGit{answer: func(sub string, nth int) (string, string, error) {
		switch {
		case sub == "status" && nth == 1:
			return " M " + leftVersion + "\x00", "", nil
		case sub == "status":
			return "", "warning: could not open directory 'public_html/closed/': Permission denied", nil
		case sub == "ls-tree":
			return leftVersion + "\x00", "", nil
		}
		return "", "", nil
	}}
	if _, _, err := putBackLeftoversWith(context.Background(), git.run); err == nil || !strings.Contains(err.Error(), "could not be read after the put-back") {
		t.Fatalf("a second status with a gap must refuse the publish; got %v", err)
	}
}

// The repair is only there if the agent hands it to its words.
func TestTheAgentHandsItsWordsThePutBack(t *testing.T) {
	c := newLeftoverCheckout(t)
	c.write(leftVersion, "0.8.811\n")
	env := execEnvFor(&Config{SiteRoot: c.root, WebRoot: filepath.Join(c.root, "public_html")}, nil)
	if env.PutBackPublishLeftovers == nil {
		t.Fatal("execEnvFor must set PutBackPublishLeftovers on a machine with a site: without it the publisher's word puts nothing back and says nothing")
	}
	putBack, leftAlone, err := env.PutBackPublishLeftovers(context.Background())
	if err != nil || leftAlone != "" || !reflect.DeepEqual(putBack, []string{leftVersion}) || c.read(leftVersion) != "0.8.810\n" {
		t.Fatalf("the function handed over must be the put-back for this site's checkout; got %v, %q, %v", putBack, leftAlone, err)
	}
	if execEnvFor(&Config{Siteless: true}, nil).PutBackPublishLeftovers != nil {
		t.Fatal("a machine with no site has no checkout")
	}
}

func TestAProcessListThatCannotBeReadCountsAsAPublishRunning(t *testing.T) {
	if !publishRunningIn(filepath.Join(t.TempDir(), "not-there")) {
		t.Fatal("not knowing is a reason to leave the checkout alone")
	}
	proc := t.TempDir()
	write := func(pid, cmdline string) {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, pid, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("101", "/usr/sbin/apache2\x00-k\x00start\x00")
	write("self", "php\x00/var/www/x/public_html/plugins/server_manager/includes/publish_upgrade.php\x00")
	if publishRunningIn(proc) {
		t.Fatal("no process here is a publish: only numbered folders are processes")
	}
	write("202", "php\x00/var/www/x/public_html/plugins/server_manager/includes/publish_upgrade.php\x000.8.811\x00notes\x00")
	if !publishRunningIn(proc) {
		t.Fatal("a running publish_upgrade.php is a publish running")
	}
}
