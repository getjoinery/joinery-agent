package primitives

// script.go is the ONLY file in this package permitted to start a process.
// Every process it starts leads its own process group, and a timeout kills
// the group: see runScriptPrimitive.
// gate_test.go asserts that: it fails the build's tests if any other file here
// imports os/exec, and it fails if the string "-c" ever appears next to a shell
// name anywhere in the package. A future primitive that wants to run something
// therefore cannot quietly grow its own exec call — it has to come through here,
// past the manifest verification below, in a change a reviewer will see.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// processGroupWaitDelay bounds how long Wait lingers on an output pipe held
// open by something that escaped the process-group kill. See the cancel
// block in runScriptPrimitive.
const processGroupWaitDelay = 5 * time.Second

// MaxScriptOutputBytes bounds what one script may hand back. Output beyond it
// is dropped and reported as dropped — the count is what the caller reads, not
// the length of what survived.
//
// Sized to leave room: this output travels inside a result body that also
// carries a log and an envelope, and the whole thing has to fit under the
// plane's inbound cap. A ceiling equal to that cap would guarantee that a
// chatty script's result is refused at the far end and lost.
const MaxScriptOutputBytes = 64 * 1024

// ReportOutputBytes is the ceiling for a report whose script bounds every part
// of what it prints and whose largest answer has outgrown MaxScriptOutputBytes:
// host_report, whose hundred sites at the longest name, every figure a number
// and each one failing its code check, come to some 91 KiB. A word declares it
// as its Script.OutputBytes. Doubled, the most JSON escaping can make of a
// report that prints JSON, it stays under agentMaxResultBody with room for
// the envelope, and the log is shed before the data when it would not: the
// main package's report_output_cap_test.go holds that sum.
const ReportOutputBytes = 112 * 1024

// ScriptSpec is a fixed argv template. The interpreter and the script are
// chosen at compile time; the only thing a job supplies is the values for the
// named parameter slots, each of which has already been validated against the
// primitive's declared spec.
//
// There is no shell anywhere in this path. Argv is passed to the kernel as a
// list, so a parameter containing a semicolon is a parameter containing a
// semicolon — there is nothing to parse it.
type ScriptSpec struct {
	// Interpreter is the absolute path to the program that runs the script,
	// e.g. /usr/bin/php or /bin/bash for a platform .sh file. It is not
	// verified against the manifest (it is not ours), but it is compiled in.
	Interpreter string

	// ScriptPath is the tree-relative path of the platform script, resolved
	// against ExecEnv.SiteRoot. This is the file verified against the signed
	// release manifest before anything runs.
	ScriptPath string

	// KeepSignedCopy: keep the script's bytes each time they verify, and on a
	// source checkout run that kept, re-verified copy when the file on disk has
	// been edited since it was signed (signed_copy.go). Two words set it: the
	// publisher, which signs its own next release, and host_report, which has to
	// go on answering between a commit and the publish that signs it.
	KeepSignedCopy bool

	// PutsBackPublishLeftovers: before the script is chosen and checked, put
	// back what a publish that stopped part way left in this machine's source
	// checkout (ExecEnv.PutBackPublishLeftovers). The publisher sets it, and
	// nothing else: a checkout with VERSION still written takes no commit, and
	// the publisher that runs is the last release's, which cannot be taught
	// to put it back until a release has been published.
	PutsBackPublishLeftovers bool

	// SignedCopyWith names the files the script reads or sources from its own
	// tree, tree-relative. Each is verified with the script before every run, on
	// every machine, and one that fails is the script failing (verifyScript).
	// Where a copy is kept, each is kept and re-verified with it, and the copies
	// are laid out as a tree named after the site's folder, because a script
	// like this finds its site by where it sits (signed_copy.go).
	SignedCopyWith []string

	// Args is the fixed argument template. An element of the form "{param}"
	// is replaced by that validated parameter's value; every other element is
	// passed through literally. A "{param}" naming an absent optional
	// parameter drops the element.
	Args []string

	// ArgsFrom composes argv from validated params AND the node's own resolved
	// environment. Set this OR Args, never both; Register refuses a spec that
	// sets both, so there is one answer to "where did this argv come from".
	//
	// It is the exact twin of StdinFrom, and it exists for the exact twin of
	// StdinFrom's reason. Some platform scripts want a composed object on
	// stdin; others want an ABSOLUTE PATH in argv — and a path is the one thing
	// the plane must never be able to express (§ upload_backup, delete_backup).
	// A "{param}" slot can only ever emit a value the wire supplied, so a
	// template alone would leave exactly two ways to give restore_database.sh
	// the file it must read: let the plane send a path, or hardcode a directory
	// that is wrong on every container node (see backupdirs.go, which exists
	// because that hardcoding was the bug). This is the third way: the wire
	// supplies a NAME, and the node — which is the only party that knows where
	// its own backups live — turns it into a path here.
	//
	// It widens nothing that StdinFrom did not already widen. It receives the
	// same validated Params, it cannot see the raw wire object, and every
	// element it returns goes to the kernel as a list element. There is still
	// no shell, and script.go is still the only file that may start a process.
	ArgsFrom func(ctx context.Context, env *ExecEnv, params Params) ([]string, error)

	// AsSiteUser runs the script as the site's web user (siteUserName) instead
	// of root. Set on a script whose whole job is writing into a folder that
	// user owns, such as a chain download into backups/: there root would be
	// writing where the web user can plant links, and nothing in the job needs
	// root. On an agent not running as root (tests) it has no effect.
	AsSiteUser bool

	// ReachesStorage says this AsSiteUser script has to reach backup or file
	// storage on a quiet site, where the web user reaches nothing. There the
	// agent carries its connections for as long as it runs, as a proxy on
	// loopback handed to it in https_proxy (transferproxy.go). On a live site
	// it changes nothing. transfer_proxy_test.go names every word that sets
	// it.
	ReachesStorage bool

	// StorageHosts names the only hosts a ReachesStorage word may reach on a
	// quiet site, from its validated parameters. Nil: any public host on port
	// 443, for a word whose storage the agent cannot name.
	StorageHosts func(params Params) []string

	// Keep declares the only parts of this script's output that leave this
	// machine unmasked. Nil, which is nearly every word: nothing is kept, and
	// the whole output is masked (mask.go). There is no way to switch masking
	// off; a word that needs a value the redactor would mask declares exactly
	// that line or that field, and TestScriptOutputKeepIsDeliberate pins it.
	Keep *KeepSpec

	// StdinFrom builds what the script reads on standard input, from validated
	// params. Nil means the script gets no stdin.
	//
	// A builder rather than a "{param}" template because what these scripts want
	// on stdin is a composed object, not one value — and composing it HERE, from
	// a fixed set of declared parameters, is what stops the plane adding a field
	// by sending one.
	//
	// This exists because some platform scripts take their configuration on
	// stdin deliberately, and say so: run_backup.php's header reads "Stdin
	// rather than an argument on purpose. Anything in argv is visible to every
	// [process on the box]." Its config carries a storage credential, so an
	// argv template would leak it into ps on every node on every run.
	//
	// Stdin is DATA, never a command channel. The interpreter always receives a
	// manifest-verified ScriptPath as its program, so what arrives here is input
	// to that script and cannot become the thing executed. It is also never
	// logged: not in the agent log, not in the posted result, not on failure —
	// the whole reason it is not in argv is that it must not be visible, and a
	// log line is as visible as ps.
	StdinFrom func(params Params) (string, error)

	// Release names the release whose tree this script is run from, instead
	// of this machine's own site tree or support bundle: the published core
	// archive of that version, fetched through the management node and
	// verified before anything in it runs (ExecEnv.FetchRelease), and removed
	// when the run ends. ScriptPath resolves inside it and is verified against
	// that release's manifest like any other. Only a word that installs from
	// a release sets it (site_install).
	Release func(ctx context.Context, env *ExecEnv, params Params) (version string, err error)

	// OutputBytes is what the script may hand back: 0 for MaxScriptOutputBytes,
	// or ReportOutputBytes for a report whose script bounds all it prints.
	// Two sizes, not a dial; Register refuses any other value.
	OutputBytes int
}

// outputCap is the byte ceiling on this script's output.
func (s *ScriptSpec) outputCap() int {
	if s.OutputBytes == ReportOutputBytes {
		return ReportOutputBytes
	}
	return MaxScriptOutputBytes
}

// runScriptPrimitive verifies the script against the signed release manifest,
// then runs it with an explicit argv.
func runScriptPrimitive(ctx context.Context, env *ExecEnv, p Primitive, params Params) (result map[string]interface{}, err error) {
	if env == nil {
		return nil, refusedf("primitive %q has no execution environment", p.Name)
	}

	// Which tree this script lives in, and which manifest speaks for it.
	//
	// A site root wins wherever there is one, so nothing changes for a machine
	// that has a site: same tree, same manifest, same refusals. A machine with
	// no site uses the signed support bundle instead — and a machine with
	// NEITHER refuses exactly as it always did. The script path is the same
	// string in both cases, because bundle paths are recorded relative to a
	// site root too, so no primitive has to know which posture it is running in.
	root, verifier := env.ScriptTree()
	if p.Script.Release != nil {
		if env.FetchRelease == nil {
			return nil, refusedf("primitive %q cannot run: this agent cannot fetch and verify a release", p.Name)
		}
		version, err := p.Script.Release(ctx, env, params)
		if err != nil {
			return nil, err
		}
		r, v, cleanup, err := env.FetchRelease(ctx, version)
		if err != nil {
			return nil, refusedf("primitive %q refused: release %s: %v", p.Name, version, err)
		}
		defer cleanup()
		root, verifier = r, v
	}
	if root == "" {
		return nil, refusedf("primitive %q cannot run: this machine has no site root and no support bundle, so there is no tree to resolve %s in", p.Name, p.Script.ScriptPath)
	}
	if verifier == nil {
		return nil, refusedf("primitive %q cannot run: this agent has no manifest verifier, so it cannot prove the script it would execute as root is the one the publisher shipped", p.Name)
	}

	// Before the script is chosen and checked, so that what is checked is the
	// tree the script runs in.
	leftovers := ""
	// What was done to the checkout is said whatever comes next. A refusal
	// further down (a script that does not verify, a tree root may not run)
	// ends with it, after a space: the plane reads a file's name out of a
	// refusal up to the next space (NodeMonitorHealth::refused_path).
	defer func() {
		if refusal, ok := err.(*RefusalError); ok && leftovers != "" {
			err = &RefusalError{Reason: refusal.Reason + " (" + strings.TrimSuffix(leftovers, ".") + ")"}
		}
	}()
	if p.Script.PutsBackPublishLeftovers && p.Script.Release == nil && root == env.SiteRoot && env.PutBackPublishLeftovers != nil {
		note, noteErr := publishLeftoversNote(ctx, env)
		if noteErr != nil {
			return nil, refusedf("primitive %q refused: %v. Nothing was run", p.Name, noteErr)
		}
		if note != "" {
			log.Printf("primitive %s: %s", p.Name, note)
		}
		leftovers = note
	}

	scriptPath := filepath.Join(root, filepath.FromSlash(p.Script.ScriptPath))
	ranSignedCopy := ""
	verifyErr := verifyScript(verifier, root, p.Script)
	if p.Script.KeepSignedCopy && p.Script.Release == nil {
		if verifyErr == nil {
			keepIfSigned(verifier, root, p.Script)
		} else if IsSourceCheckout(root) {
			var missing *NotInManifestError
			if !errors.As(verifyErr, &missing) {
				copyPath, err := signedCopyFor(verifier, root, p.Script)
				if err != nil {
					// A space after the file's name, never a mark: the plane reads
					// the name out of this refusal up to the next space, and one it
					// cannot read turns the publishing site's own commit into an
					// alarm (NodeMonitorHealth::refused_path).
					return nil, refusedf("primitive %q refused: %v (and the signed copy cannot stand in: %v)", p.Name, verifyErr, err)
				}
				ranSignedCopy = verifyErr.Error()
				scriptPath, verifyErr = copyPath, nil
			}
		}
	}
	if err := verifyErr; err != nil {
		// A script the support bundle does not carry is a primitive that has
		// no meaning on a machine with no site — the bundle lists the host
		// installers and nothing that reads a site's config or database. That
		// is a posture, not a file that fails to match its release, and the
		// refusal says so in words the plane does not read as a trust event.
		// A file the bundle DOES list and that does not match stays the
		// mismatch it is.
		var missing *NotInManifestError
		if env.SiteRoot == "" && errors.As(err, &missing) && missing.Rel == p.Script.ScriptPath {
			return nil, refusedf("primitive %q cannot run here: this machine has no site, and its support bundle does not carry %s", p.Name, missing.Rel)
		}
		return nil, refusedf("primitive %q refused: %v", p.Name, err)
	}

	// The script is the publisher's, and most of them load more of the site's
	// tree once they run. See siteTreeRefusal.
	if root == env.SiteRoot && !p.Script.AsSiteUser && len(p.Script.SignedCopyWith) == 0 {
		if why := siteTreeRefusal(ctx, root); why != "" {
			return nil, refusedf("primitive %q refused: %s. Root runs nothing of this site until a person has settled it (docs/deploy_and_upgrade.md, 'A site whose code the web server could write')", p.Name, why)
		}
		if plugin := rootScriptPlugin(p.Script); plugin != "" {
			if why := pluginCopyRefusal(ctx, root, plugin); why != "" {
				return nil, refusedf("primitive %q refused: %s. Root runs a file of a plugin only out of the copy this site's own release holds: upgrade the site, which puts that copy back (a local fork first needs Updates from Joinery turned on)", p.Name, why)
			}
		}
	}

	argv, err := resolveArgv(ctx, env, p, params)
	if err != nil {
		return nil, err
	}

	// An upgrade replaces its own deployment files before it deploys anything.
	// The agent keeps the signed copies first and settles the files afterwards,
	// however the run ends, so a stopped upgrade cannot leave a node that can
	// no longer be upgraded (release_files.go).
	if p.Name == "apply_update" {
		guard := BeginSelfUpdateGuard(env)
		defer guard.Finish()
	}

	cmd := exec.CommandContext(ctx, p.Script.Interpreter, append([]string{scriptPath}, argv...)...)

	// THE WHOLE PROCESS GROUP DIES ON TIMEOUT, not only the interpreter.
	//
	// exec.CommandContext on its own kills the direct child when the context
	// ends. A script that backgrounded something and hung waiting on it — an
	// installer's keepalive, a stuck apt, a sleep in a fixture — leaves that
	// grandchild running under init, and after _plugin_installers_start.sh 2.16
	// a surviving grandchild is a surviving holder of the runner lock: the lock
	// is a kernel flock on a descriptor every child inherits, so the next
	// runner waits its full bound on a process nobody started on purpose.
	//
	// So the script starts as the leader of its own process group, and cancel
	// signals the group (the negative pid) rather than the one pid. Every
	// script word inherits this; there is no per-primitive switch, because a
	// primitive that opted out would be a primitive that could leave a root
	// process behind. What it does not cover is a process that calls setsid
	// and leaves the group on purpose — that is a script deciding to outlive
	// its caller, and the platform's host_installer contract forbids it.
	//
	// WaitDelay is the second half. Wait blocks until the output pipe closes,
	// and a process that escaped the group still holds the write end; the
	// delay bounds that wait so a runaway costs the job seconds, not the
	// primitive's whole timeout a second time.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	siteHome := ""
	if p.Script.AsSiteUser && os.Geteuid() == 0 {
		cred, home, err := siteUserCredential()
		if err != nil {
			return nil, refusedf("primitive %q runs as the site's web user, and %v", p.Name, err)
		}
		cmd.SysProcAttr.Credential = cred
		siteHome = home
		// The agent's own working directory is /root, which the site user
		// cannot enter. A child left there fails anything that needs its
		// starting directory back: find exits 1 with "Failed to restore
		// initial working directory", which failed every incremental backup
		// on a Starter host at its code-tree check. It starts in its own home.
		cmd.Dir = home
	}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = processGroupWaitDelay

	// On a quiet site the agent carries a storage word's connections itself
	// (transferproxy.go), and stops when the word returns.
	proxyURL, stopCarrying, err := carryTransfer(env, p, params)
	if err != nil {
		return nil, refusedf("primitive %q: %v", p.Name, err)
	}
	defer stopCarrying()

	// Resolved here and handed straight to the process. It is deliberately not
	// held anywhere that gets logged, returned, or attached to an error — see
	// ScriptSpec.StdinFrom.
	if p.Script.StdinFrom != nil {
		stdin, err := p.Script.StdinFrom(params)
		if err != nil {
			return nil, err
		}
		cmd.Stdin = strings.NewReader(stdin)
	}

	// The child's environment, with one thing guaranteed: a HOME.
	//
	// systemd sets $HOME only for units that set User= (systemd.exec: "$HOME,
	// $LOGNAME, and $SHELL are only set for the units that have User= set").
	// joinery-agent.service sets no User= — it runs as root because it is a
	// system agent — so the agent process, and every root process it starts,
	// inherits NO HOME at all.
	//
	// That is not cosmetic. The platform scripts resolve the node's own backup
	// key through it, and they fail two different ways on an empty value:
	// restore_database.sh runs under `set -o pipefail` alone, so
	// "$HOME/.joinery_backup_key" quietly becomes "/.joinery_backup_key" and the
	// node reports having no key; restore_project.sh runs under `set -euo
	// pipefail`, where an UNSET $HOME is an unbound variable and the script dies
	// mid-restore. A node that decrypts its own backups perfectly by hand would
	// have failed to over the agent, and the reason would have been nowhere in
	// the output.
	//
	// The value is resolved from the passwd database, never from a job: it is a
	// property of the account this process runs as, and nothing on the wire can
	// influence it.
	//
	// A script that runs as the site's web user starts from nothing instead
	// (scriptEnv): the agent's own environment carries its database password
	// and its paths, and that script runs the site's code, plugins included.
	cmd.Env = scriptEnv(os.Environ(), siteHome, proxyURL)

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	if p.Script.KeepSignedCopy && p.Script.Release == nil {
		// The run may have signed the files on disk: its own, and every other
		// script's that has a copy (signed_copy.go).
		keepIfSigned(verifier, root, p.Script)
		KeepSignedCopies(env)
	}

	text, cut := capOutputAt(out.Bytes(), p.Script.outputCap())
	dropped := cut != nil
	// Masking happens HERE, on the node, for every script word, before the
	// bytes are anywhere a caller can see them: not in the result the plane
	// posts, not in the agent log, not in an error. The cap is applied first so
	// the masker's cost is bounded by the same figure everything else here is.
	text = maskOutput(text, p.Script.Keep, cut)
	if ranSignedCopy != "" && p.Script.Keep != nil && p.Script.Keep.Answer != nil {
		// The output is one JSON object, and a line in front of it would leave
		// the plane and the recipes with nothing they can read.
		log.Printf("primitive %s: ran the signed copy of %s (%s)", p.Name, p.Script.ScriptPath, ranSignedCopy)
	} else if ranSignedCopy != "" {
		text = "Ran the signed copy of " + p.Script.ScriptPath + ", because the file on disk has been edited since it was signed (" +
			ranSignedCopy + "). The release this builds carries the edited file, which runs from the next publish on.\n\n" + text
	}
	if leftovers != "" && (p.Script.Keep == nil || p.Script.Keep.Answer == nil) {
		// Not in front of an answer that is one JSON object: it is in the log.
		text = leftovers + "\n\n" + text
	}
	result = map[string]interface{}{
		"output":       text,
		"output_bytes": out.Len(),
	}
	if ranSignedCopy != "" {
		result["ran_signed_copy"] = true
	}
	if dropped {
		result["output_truncated"] = true
	}
	if runErr != nil {
		return result, fmt.Errorf("%s exited with an error: %w", p.Script.ScriptPath, runErr)
	}
	return result, nil
}

// publishLeftoversNote asks the agent to put back what a publish that stopped
// part way left in the checkout, and says in a line what came of it: "" when
// the checkout held no change. An error is a put-back that was begun and left
// the checkout still changed.
func publishLeftoversNote(ctx context.Context, env *ExecEnv) (string, error) {
	putBack, leftAlone, err := env.PutBackPublishLeftovers(ctx)
	if err != nil {
		if len(putBack) > 0 {
			return "", fmt.Errorf("%v (put back before that: %s)", err, strings.Join(putBack, ", "))
		}
		return "", err
	}
	switch {
	case len(putBack) > 0:
		return "Put back what a publish that stopped part way left changed in the checkout: " + strings.Join(putBack, ", ") + ".", nil
	case leftAlone != "":
		return "The checkout was left as it is: " + leftAlone + ".", nil
	}
	return "", nil
}

// hostConverger is root's own copy of the host converger, outside every site's
// tree (install_host_converger.sh).
const hostConverger = "/usr/local/sbin/joinery-host-converger"

// treeAnswerer is the program siteTreeRefusal asks. Empty, for the tests that
// run scripts of a tree of their own, asks nothing.
var treeAnswerer = hostConverger

// SetTreeAnswererForTests redirects the question. Test-only.
func SetTreeAnswererForTests(path string) func() {
	prev := treeAnswerer
	treeAnswerer = path
	return func() { treeAnswerer = prev }
}

// siteTreeRefusal is why root may not run the code of the site at root, or ""
// when it may.
//
// verifyScript speaks for the script alone. A script of the platform loads
// classes, helpers and libraries from the tree around it, and in a tree the web
// server's account can write those are the web server's words, run as root. The
// host converger already answers whether a tree is such a one
// (_plugin_installers_start.sh --check-tree) and runs nothing of it; this asks
// the same program, so there is one answer. A script whose every file is
// verified (SignedCopyWith) needs no answer, so the host report goes on telling
// the management node about a site that is refused.
//
// "" as well where there is no converger, or one from before it could be asked:
// the site's next tick brings it up to its release.
func siteTreeRefusal(ctx context.Context, root string) string {
	return askConverger(ctx, root, "--check-tree)", "--check-tree")
}

// pluginCopyRefusal is why root may not start a file of this plugin, or "" when
// it may: only out of the copy the site's own release holds. verifyScript is
// not that question. An earlier copy carries its own signed manifest, and with
// it whatever was wrong in it.
func pluginCopyRefusal(ctx context.Context, root, plugin string) string {
	return askConverger(ctx, root, "--check-package=", "--check-package="+plugin)
}

// rootScriptPlugin is the plugin whose own file this script is; "" for a core
// script.
func rootScriptPlugin(spec *ScriptSpec) string {
	rest, inPlugin := strings.CutPrefix(spec.ScriptPath, "public_html/plugins/")
	if !inPlugin {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// askConverger puts one question about the site at root to the host converger:
// "" for yes, else its words. known is the text a converger that can be asked
// carries; to one without it the question would be a site's name.
func askConverger(ctx context.Context, root, known, question string) string {
	if treeAnswerer == "" || (treeAnswerer == hostConverger && os.Geteuid() != 0) {
		return ""
	}
	program, err := os.ReadFile(treeAnswerer)
	if err != nil || !bytes.Contains(program, []byte(known)) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	said, err := exec.CommandContext(ctx, "/bin/bash", treeAnswerer, question, filepath.Base(root), root).CombinedOutput()
	if err == nil {
		return ""
	}
	why := strings.TrimSpace(strings.ToValidUTF8(string(said), "?"))
	if len(why) > 500 {
		why = strings.ToValidUTF8(why[:500], "")
	}
	if why == "" {
		why = "the host converger did not say whether root may run this site's code (" + err.Error() + ")"
	}
	return why
}

// verifyScript checks a script, and every file it names in SignedCopyWith,
// against the signed manifest, and returns the first failure, which names its
// file. A script that verifies and then sources a file nobody checked runs that
// file as root all the same.
//
// A file the manifest does not list and the tree does not hold is no failure:
// a release from before that file existed, whose script does without it. One
// the tree holds and the manifest does not list is refused like the script.
func verifyScript(verifier ManifestVerifier, root string, spec *ScriptSpec) error {
	if err := verifier.Verify(filepath.Join(root, filepath.FromSlash(spec.ScriptPath))); err != nil {
		return err
	}
	for _, rel := range spec.SignedCopyWith {
		path := filepath.Join(root, filepath.FromSlash(rel))
		err := verifier.Verify(path)
		var unlisted *NotInManifestError
		if errors.As(err, &unlisted) {
			if _, statErr := os.Lstat(path); os.IsNotExist(statErr) {
				continue
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// resolveArgv produces the argument list for one run, from whichever of the two
// mechanisms the primitive declared. Neither one is reachable from the wire: a
// template can only emit validated values, and a builder is compiled-in code.
func resolveArgv(ctx context.Context, env *ExecEnv, p Primitive, params Params) ([]string, error) {
	if p.Script.ArgsFrom != nil {
		return p.Script.ArgsFrom(ctx, env, params)
	}
	return resolveArgs(p.Script.Args, params)
}

// resolveArgs fills the "{param}" slots of a fixed template from validated
// params. A slot naming a parameter the primitive never declared is a build
// mistake and refuses rather than passing a literal "{typo}" to a root process.
func resolveArgs(template []string, params Params) ([]string, error) {
	out := make([]string, 0, len(template))
	for _, element := range template {
		if !strings.HasPrefix(element, "{") || !strings.HasSuffix(element, "}") {
			out = append(out, element)
			continue
		}
		name := element[1 : len(element)-1]
		if !params.Has(name) {
			continue
		}
		switch v := params.values[name].(type) {
		case string:
			out = append(out, v)
		case int64:
			out = append(out, fmt.Sprintf("%d", v))
		case bool:
			if v {
				out = append(out, "true")
			} else {
				out = append(out, "false")
			}
		default:
			return nil, refusedf("argument slot %q has no usable value", name)
		}
	}
	return out, nil
}

// capOutput trims to max bytes, reporting whether anything was dropped.
//
// It keeps BOTH ENDS, and the tail is the larger share. Keeping only the head —
// which is what this did first — throws away the part of a transcript that says
// how it turned out. Every script this package runs puts its verdict last:
// upgrade.php's version lines and its "PLEASE RE-RUN THE UPGRADE" request, the
// installer runner's per-plugin results, run_backup.php's manifest summary. A
// head-only cap on a chatty run therefore returns the part nobody needs and
// drops the part the plane parses, which reads as an upgrade that produced no
// verdict rather than one whose verdict was discarded.
//
// The head is kept as well because the start of a transcript says what the run
// was doing — which release, which tree — and a tail alone can be a page of
// output with no idea what produced it.
//
// The notice between them is counted against the budget, so the result is never
// larger than max. It names the byte count rather than saying "truncated": the
// caller also reports output_bytes, and the two together let a reader tell a
// slightly-over run from one that produced megabytes.
func capOutput(b []byte, max int) (string, bool) {
	text, cut := capOutputAt(b, max)
	return text, cut != nil
}

// capOutputAt is capOutput, also saying where it cut (nil when it did not):
// the masker drops the half line on each side, and must be told where the
// sides are, not find them by the notice's words.
func capOutputAt(b []byte, max int) (string, *capCut) {
	if len(b) <= max {
		return string(b), nil
	}

	notice := fmt.Sprintf("\n\n[... %d bytes dropped by the agent's output cap ...]\n\n", len(b)-max)
	room := max - len(notice)
	if room <= 0 {
		// A cap too small to hold the notice: keep the end, which is the half
		// that carries the outcome. The cut is at the start.
		return string(trimPartialRuneAtStart(b[len(b)-max:])), &capCut{}
	}

	head := room / 4
	tail := room - head
	kept := string(trimPartialRuneAtEnd(b[:head]))
	return kept + notice + string(trimPartialRuneAtStart(b[len(b)-tail:])),
		&capCut{headEnd: len(kept), tailStart: len(kept) + len(notice)}
}

// trimPartialRuneAtEnd and trimPartialRuneAtStart drop a multi-byte character
// left half-written by cutting at a byte offset. Both seams need it now that
// there are two of them, and a mangled rune at a seam is the kind of thing that
// gets read as corruption in the transcript rather than as an artifact of the
// cap.
// Both give up after UTFMax-1 bytes. A longer run of undecodable bytes is not a
// seam artefact, it is output that was never text — and eating it would turn a
// script that printed binary into a script that printed nothing.
func trimPartialRuneAtEnd(b []byte) []byte {
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size > 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return b
}

func trimPartialRuneAtStart(b []byte) []byte {
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeRune(b); r != utf8.RuneError || size > 1 {
			break
		}
		b = b[1:]
	}
	return b
}

// EnvWithHome returns env unchanged when it already carries a usable HOME, and
// otherwise appends one resolved from the passwd entry of the account this
// process runs as. A later assignment wins in execve, so appending is enough.
//
// It falls back to /root only when the passwd lookup itself fails, which on a
// managed node means a broken account database — and a root process with no
// home at all is worse than one pointed at the conventional answer.
func EnvWithHome(env []string) []string {
	for _, entry := range env {
		if strings.HasPrefix(entry, "HOME=") && len(entry) > len("HOME=") {
			return env
		}
	}
	home := "/root"
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		home = u.HomeDir
	}
	return append(env, "HOME="+home)
}

// siteUserPath is the PATH a script run as the site's web user is given: the
// one the site's own code gives a command it runs as that user
// (DeploymentHelper::WEB_USER_ENV), so a word and an upgrade find the same
// programs.
const siteUserPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// scriptEnv is the environment a script word's process starts with. A pure
// function of what it is handed, so the rule below is tested without starting
// anything.
//
// Run as root (siteHome empty), the script gets the agent's environment with a
// HOME guaranteed, as EnvWithHome explains.
//
// Run as the site's web user (siteHome is that user's home), it gets NOTHING
// of the agent's: a PATH, that HOME and a locale, the same three the site
// gives a command it runs as the web user. The agent's unit loads
// /etc/joinery-agent/joinery-agent.env, so its environment holds the database
// password and the agent's own paths, and a script run as the web user loads
// the site's code: for update_database, every active plugin's migrations.
// Root's environment is not the web user's to read. No word that runs as the
// site user reads a variable from it; each finds what it needs in the site's
// own configuration.
//
// proxyURL, when set, is the loopback proxy a storage word on a quiet site
// sends through (transferproxy.go); the variables that would steer libcurl
// elsewhere are removed.
func scriptEnv(agentEnv []string, siteHome, proxyURL string) []string {
	var env []string
	if siteHome != "" {
		env = []string{"PATH=" + siteUserPath, "HOME=" + siteHome, "LANG=C.UTF-8"}
	} else {
		env = EnvWithHome(append([]string(nil), agentEnv...))
	}
	if proxyURL != "" {
		for _, name := range []string{"https_proxy", "HTTPS_PROXY"} {
			env = withEnv(env, name, proxyURL)
		}
		for _, name := range []string{"no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"} {
			env = withoutEnv(env, name)
		}
	}
	return env
}

// siteUserName is the site's web user, the one the host converger hands the
// site's data folders to.
const siteUserName = "www-data"

// siteUserCredential is siteUserName's uid and gid, with no other groups,
// and its home directory.
func siteUserCredential() (*syscall.Credential, string, error) {
	u, err := user.Lookup(siteUserName)
	if err != nil {
		return nil, "", fmt.Errorf("this machine has no %s account: %v", siteUserName, err)
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return nil, "", fmt.Errorf("the %s account's ids (%s:%s) are not usable", siteUserName, u.Uid, u.Gid)
	}
	home := u.HomeDir
	if home == "" {
		home = "/"
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}, home, nil
}

// withoutEnv removes name from env.
func withoutEnv(env []string, name string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		if !strings.HasPrefix(e, name+"=") {
			out = append(out, e)
		}
	}
	return out
}

// withEnv sets name=value in env, replacing any earlier entry.
func withEnv(env []string, name, value string) []string {
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if !strings.HasPrefix(e, name+"=") {
			out = append(out, e)
		}
	}
	return append(out, name+"="+value)
}
