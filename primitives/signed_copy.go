package primitives

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// THE SIGNED COPY of a script that edits itself out of its own trust.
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
// WHERE IT LIVES. The copy sits at signedCopyDir/<ScriptPath>, mirroring the
// tree, with signedCopyDir/public_html/includes a link to the live tree's
// includes/. The publisher finds its tree through
// __DIR__/../../../includes/PathHelper.php; PHP resolves that link, so
// PathHelper names the live tree as root and the copy builds the real tree.

var signedCopyDir = "/var/lib/joinery-agent/signed-copies"

// SetSignedCopyDirForTests redirects the kept copies. Test-only.
func SetSignedCopyDirForTests(dir string) func() {
	prev := signedCopyDir
	signedCopyDir = dir
	return func() { signedCopyDir = prev }
}

// keepSignedCopy records the bytes of a script that has just verified. Best
// effort: a failure costs only the fallback, and is returned for the log.
func keepSignedCopy(scriptPath, rel string) error {
	body, err := os.ReadFile(scriptPath)
	if err != nil {
		return err
	}
	if len(body) > maxReleaseFileBytes {
		return fmt.Errorf("%s is larger than a script copy may be", rel)
	}
	dest := filepath.Join(signedCopyDir, filepath.FromSlash(rel))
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

// keepIfSigned keeps the script's bytes when they verify now, and leaves the
// copy there is alone when they do not.
func keepIfSigned(verifier ManifestVerifier, root, rel string) {
	scriptPath := filepath.Join(root, filepath.FromSlash(rel))
	if verifier.Verify(scriptPath) != nil {
		return
	}
	if err := keepSignedCopy(scriptPath, rel); err != nil {
		log.Printf("signed copies: could not keep a copy of the signed %s: %v", rel, err)
	}
}

// KeepSignedCopies brings the kept copy of every script that has one up to the
// file on disk, where that file verifies. For the agent's settle tick, on a
// source checkout only: nowhere else is a copy ever run.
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
			keepIfSigned(verifier, root, p.Script.ScriptPath)
		}
	}
}

// signedCopyFor returns the path of the kept copy of rel, ready to run against
// the tree at root, or why there is none. The copy's bytes are checked against
// the hash the signed manifest lists for rel here, on every call.
func signedCopyFor(verifier ManifestVerifier, root, rel string) (string, error) {
	artifacts, ok := verifier.(*ArtifactManifests)
	if !ok || artifacts == nil {
		return "", errors.New("this agent has no manifest-backed verifier")
	}
	want, err := artifacts.ExpectedHash(rel)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(signedCopyDir, filepath.FromSlash(rel))
	body, err := os.ReadFile(dest)
	if err != nil {
		return "", errors.New("no copy of the signed file has been kept here yet")
	}
	if relSHA(body) != want {
		return "", errors.New("the kept copy is not the file the signed manifest lists")
	}
	link := filepath.Join(signedCopyDir, "public_html", "includes")
	target := filepath.Join(root, "public_html", "includes")
	if cur, err := os.Readlink(link); err != nil || cur != target {
		_ = os.Remove(link)
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			return "", err
		}
		if err := os.Symlink(target, link); err != nil {
			return "", err
		}
	}
	return dest, nil
}
