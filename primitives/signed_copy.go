package primitives

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// THE SIGNED COPY of a script that an edit takes out of its own trust: the
// publisher, and the host report.
//
// The agent runs a script as root only when its bytes match the signed release
// manifest. For the publisher that rule has a corner: publish_upgrade.php is the
// script that signs the next manifest, so once someone edits it on the
// publishing box, nothing can ever sign the edit except the edited file, which
// the agent will not run. The way out used to be one publish from a shell under
// sudo, on a box that should never need a shell.
//
// So a word that sets ScriptSpec.KeepSignedCopy has the agent keep the bytes of
// its script each time they verify, in a directory only root can write. When
// the file on disk no longer matches, and the box is a source checkout (the
// publishing site, whose tree legitimately moves between publishes), the agent
// runs the kept copy instead — after checking those bytes against the hash the
// signed manifest lists, every time. The signed publisher then builds and signs
// a release that carries the edited one, which verifies on the next publish.
// The price: an edit to the publisher takes effect one release later.
//
// The copy is kept whenever the file on disk verifies: before a run, as the
// run ends (a publish has just signed the edited file it built from), and on
// the agent's settle tick. Kept only before a run, a publisher edited in a
// release and again after it left the copy one release behind: the file on
// disk was the third version, the copy the first, the manifest listed the
// second, and no publish could run.
//
// Nothing here widens what runs as root: the copy is the exact file the
// manifest signed, and the agent would have run those bytes from the tree an
// hour earlier.
//
// THE HOST REPORT has the milder form of the same corner. The publishing box
// follows the main branch by itself, so a commit to host_report.sh is on its
// disk before the publish that signs it, and until that publish the box said
// nothing about itself: a reboot asked for through the platform read as one
// nobody asked for. The last signed report runs instead. It is not alone in
// its file: it sources two scripts of its own tree as root and reads two more
// (ScriptSpec.SignedCopyWith), so those are kept, checked and refused with it:
// an edit to any of the five has the copy of all five run, and the copy never
// reaches the edited ones on disk. It runs on every machine
// there is, so its copies are kept on a source checkout only.
//
// WHEN IT CANNOT STAND IN. No copy yet, or one the manifest on disk does not
// list (a release signed other bytes before the agent could keep them): the
// edited file is refused as it always was, and the refusal says why.
//
// WHERE IT LIVES. The publisher's sits at signedCopyDir/<ScriptPath>, mirroring the
// tree, with signedCopyDir/public_html/includes a link to the live tree's
// includes/. The publisher finds its tree through
// __DIR__/../../../includes/PathHelper.php; PHP resolves that link, so
// PathHelper names the live tree as root and the copy builds the real tree.
//
// The host report takes the folder two levels above it as its site, and that
// folder's name as the site's name (its vhost, its state). So a script with
// SignedCopyWith has its copies at signedCopyDir/trees/<the site folder's
// name>/<path>, with public_html there a link to the live one, whose
// filesystem it measures. Its disk path is the only answer that names the copy.

var signedCopyDir = "/var/lib/joinery-agent/signed-copies"

// SetSignedCopyDirForTests redirects the kept copies. Test-only.
func SetSignedCopyDirForTests(dir string) func() {
	prev := signedCopyDir
	signedCopyDir = dir
	return func() { signedCopyDir = prev }
}

// signedCopyFiles is what the copy of a script is made of: the script, then
// the files of its tree it reads.
func signedCopyFiles(spec *ScriptSpec) []string {
	return append([]string{spec.ScriptPath}, spec.SignedCopyWith...)
}

// signedCopyRoot is the folder the copies of spec's files sit in, each at its
// place in the tree.
func signedCopyRoot(spec *ScriptSpec, root string) string {
	if len(spec.SignedCopyWith) == 0 {
		return signedCopyDir
	}
	return filepath.Join(signedCopyDir, "trees", filepath.Base(root))
}

// keepSignedCopy records the bytes of a signed file at dest.
func keepSignedCopy(dest string, body []byte) error {
	if len(body) > maxReleaseFileBytes {
		return errors.New("it is larger than a script copy may be")
	}
	if kept, err := os.ReadFile(dest); err == nil && bytes.Equal(kept, body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(signedCopyDir, 0o700); err != nil {
		return err
	}
	return writePlain(dest, body)
}

// keepIfSigned keeps the bytes of each of the script's files that is, now, the
// one the signed manifest lists, and leaves the copy of any other alone. The
// bytes kept are the bytes checked: the tree moves under a running agent. Best
// effort: a failure costs only the fallback, and is logged.
func keepIfSigned(verifier ManifestVerifier, root string, spec *ScriptSpec) {
	artifacts, ok := verifier.(*ArtifactManifests)
	if !ok || artifacts == nil {
		return
	}
	if len(spec.SignedCopyWith) > 0 && !IsSourceCheckout(root) {
		return
	}
	for _, rel := range signedCopyFiles(spec) {
		want, err := artifacts.ExpectedHash(rel)
		if err != nil {
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || relSHA(body) != want {
			continue
		}
		if err := keepSignedCopy(filepath.Join(signedCopyRoot(spec, root), filepath.FromSlash(rel)), body); err != nil {
			log.Printf("signed copies: could not keep a copy of the signed %s: %v", rel, err)
		}
	}
}

// KeepSignedCopies brings the kept copy of every script that has one up to the
// file on disk, where that file verifies. For the agent's settle tick and the
// end of a publish, on a source checkout only: nowhere else is a copy ever run.
func KeepSignedCopies(env *ExecEnv) {
	if env == nil || env.SiteRoot == "" || !IsSourceCheckout(env.SiteRoot) {
		return
	}
	root, verifier := env.ScriptTree()
	if root == "" || verifier == nil {
		return
	}
	for _, p := range registry {
		if p.Script != nil && p.Script.KeepSignedCopy && p.Script.Release == nil {
			keepIfSigned(verifier, root, p.Script)
		}
	}
}

// signedCopyFor returns the path of the kept copy of the script, ready to run
// against the tree at root, or why there is none. Every file it is made of is
// checked against the hash the signed manifest lists for it here, on every
// call, and one that fails refuses them all.
func signedCopyFor(verifier ManifestVerifier, root string, spec *ScriptSpec) (string, error) {
	artifacts, ok := verifier.(*ArtifactManifests)
	if !ok || artifacts == nil {
		return "", errors.New("this agent has no manifest-backed verifier")
	}
	base := signedCopyRoot(spec, root)
	for _, rel := range signedCopyFiles(spec) {
		want, err := artifacts.ExpectedHash(rel)
		if err != nil {
			return "", err
		}
		body, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(rel)))
		if err != nil {
			return "", fmt.Errorf("no copy of the signed %s has been kept here yet", rel)
		}
		if relSHA(body) != want {
			return "", fmt.Errorf("the kept copy of %s is not the file the signed manifest lists", rel)
		}
	}
	live := "public_html"
	if len(spec.SignedCopyWith) == 0 {
		live = filepath.Join("public_html", "includes")
	}
	link, target := filepath.Join(base, live), filepath.Join(root, live)
	if cur, err := os.Readlink(link); err != nil || cur != target {
		_ = os.Remove(link)
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			return "", err
		}
		if err := os.Symlink(target, link); err != nil {
			return "", err
		}
	}
	return filepath.Join(base, filepath.FromSlash(spec.ScriptPath)), nil
}
