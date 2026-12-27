package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"joinery-agent/primitives"
)

// The support bundle: a signed tree of the scripts a machine with no site
// invokes, and the answer to a problem that looked like three problems.
//
// A script-invoking primitive verifies its script against the signed release
// manifest before running it as root. That check is what stops a web-layer
// compromise becoming root, and it resolves everything against the site tree —
// so a machine with NO site tree has nothing to verify against and therefore no
// script primitives at all. Its entire vocabulary is embedded Go. That is the
// constraint that made "rewrite the relay provisioning in Go" look necessary,
// and it is a constraint about verification rather than about language: what a
// relay needs is not Go instead of a script, it is a script it can prove.
//
// So the same channel that serves the agent binary serves a small signed tree,
// unpacked root-owned to /opt/joinery-agent/tree. It carries its own
// RELEASE_MANIFEST and .sig, signed with the release key, and script primitives
// resolve against it when there is no site root.
//
// THE TRUST ROOT IS INSIDE THE BUNDLE, NOT ON THE WIRE. The plane serves bytes
// it cannot sign — it does not hold the release key — so nothing it says about
// those bytes is believed. The sha256 it advertises is used for exactly one
// thing: skipping a download this machine already has. What makes the tree
// usable is the signature INSIDE it, verified against the key compiled into
// this binary, and then every file in the tree hashed against that manifest.
// A plane that lies about the sha256 achieves a wasted download; a plane that
// serves a tampered tree achieves a refusal.
//
// AND THE CHECK IS TWO-SIDED. Every file the manifest lists must match its
// hash, AND no file may exist in the tree that the manifest does not list — a
// tarball can add a file as easily as it can change one, and a bundle carrying
// an unlisted executable beside a listed one would otherwise unpack happily.

// bundleRootDefault is where the verified tree lives. Root-owned, outside any
// web tree, and deliberately not under the site root a node might have.
const bundleRootDefault = "/opt/joinery-agent/tree"

const (
	// maxBundleArtifactBytes bounds the compressed bundle on the wire. It
	// carries shell scripts and, later, a prebuilt sealer binary.
	maxBundleArtifactBytes = 32 << 20

	// maxBundleUnpackedBytes bounds what those bytes become, which is the
	// number a decompression bomb attacks.
	maxBundleUnpackedBytes = 128 << 20

	// maxBundleEntries bounds the file count, because a million empty files is
	// a denial of service that no byte ceiling notices.
	maxBundleEntries = 4096
)

// BundleRoot is the installed tree's path, overridable for tests.
func BundleRoot() string {
	if v := os.Getenv("AGENT_TOOL_ROOT"); v != "" {
		return v
	}
	return bundleRootDefault
}

func bundleStampPath() string { return BundleRoot() + ".version" }

// bundleStamp records what is installed. Two values, because they answer two
// different questions: SourceSha256 is what the plane served (so a redundant
// download can be skipped) and Version identifies the VERIFIED CONTENT (so
// what the plane is told is a fact about the tree rather than about the
// delivery).
type bundleStamp struct {
	Version      string `json:"version"`
	SourceSha256 string `json:"source_sha256"`
	// Release is the release whose logged statement recorded this bundle,
	// where the machine checks the public log: a bundle of an older release
	// is refused (WP2 of specs/security_fixes_on_relay_and_dns.md). Empty
	// where nothing logged says which release it was.
	Release string `json:"release,omitempty"`
}

func readBundleStamp() *bundleStamp {
	raw, err := os.ReadFile(bundleStampPath())
	if err != nil {
		return nil
	}
	var s bundleStamp
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil
	}
	return &s
}

// installedBundleVersion is what this machine reports on claim. Empty means
// "no bundle here", which is the honest answer on every machine that has a site
// tree to verify against and needs none.
func installedBundleVersion() string {
	if stamp := readBundleStamp(); stamp != nil {
		return stamp.Version
	}
	return ""
}

// BundleSync keeps the installed tree current. It runs on the same clock and
// under the same lock as the self-updater, for the same reason: swapping the
// scripts under a job that is running one of them is the file-level version of
// swapping the binary under a running job.
type BundleSync struct {
	source *channelSource
	// releaseKeys is the release keys compiled into this binary, the
	// starting trusted set; keyDir's record wins over it (releasetrust.go).
	releaseKeys [][]byte
	siteless    bool
	// The release-log keys this machine holds: the ones compiled in and the
	// ones a logged release proved, kept in keyDir. Holding them, a bundle is
	// installed only when the release's statement in the public log records
	// its bytes, the bar the self-update holds the binary to.
	bakedLogKeys releaseLogKeys
	keyDir       string

	mu     sync.Mutex
	warned map[string]bool
	// lastSha suppresses re-fetching a bundle that failed verification until
	// the plane offers different bytes. Same backoff shape the updater applies
	// to a manifest that would not verify.
	failedSha string
	// state is the verdict on the bundle on offer, reported on every claim
	// (Report): empty until a check concludes, then current, unlogged or
	// verify_failed. A refusal holds while failedSha does.
	state string
	// An unlogged refusal holds only while the statement beside the bundle is
	// the one it was judged against. Publish writes the new bundle before the
	// statement that records it, so an agent that asks in between sees the new
	// bytes beside the last release's statement; when the statement changes,
	// the same bytes are tried again (the self-update's release sum, for the
	// same reason). lastStatementSum is the statement checkLogged last read.
	unloggedSha      string
	unloggedStmtSum  string
	lastStatementSum string
	unloggedSince    time.Time
	later            laterTry
}

// Bundle verdicts, reported on claim as bundle_state.
const (
	bundleStateCurrent      = "current"
	bundleStateUnlogged     = "unlogged"
	bundleStateVerifyFailed = "verify_failed"
)

// Report is the bundle verdict for the claim: not ok until a check has
// concluded, so an agent that has not looked yet leaves the last answer
// standing on the plane.
func (b *BundleSync) Report() (string, bool) {
	if b == nil {
		return "", false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == bundleStateUnlogged && reportClock().Sub(b.unloggedSince) < unloggedReportGrace {
		return "", false // the self-update's grace, for the same publish window
	}
	return b.state, b.state != ""
}

func (b *BundleSync) setState(state string) {
	b.mu.Lock()
	if state == bundleStateUnlogged && b.state != bundleStateUnlogged {
		b.unloggedSince = reportClock()
	}
	b.state = state
	b.mu.Unlock()
}

// NewBundleSync returns nil when this machine has no business holding a
// bundle: one with a site tree verifies scripts against its own release, and
// giving it a second script root would be a second answer to a question that
// already has one. A build with no release key cannot verify a bundle and so
// must not install one.
func NewBundleSync(cfg *Config) *BundleSync {
	if cfg == nil || !cfg.Siteless {
		return nil
	}
	keys := bakedReleaseKeys()
	if len(keys) == 0 {
		log.Printf("support bundle unavailable: this build carries no usable release key, so it could not verify one")
		return nil
	}
	return &BundleSync{
		source:       newChannelSource(cfg.PlaneTLSInsecure),
		releaseKeys:  keys,
		siteless:     true,
		bakedLogKeys: bakedReleaseLogKeys(),
		keyDir:       agentStateDir(),
		warned:       map[string]bool{},
	}
}

func (b *BundleSync) warnOnce(key, format string, args ...interface{}) {
	if b.warned[key] {
		return
	}
	b.warned[key] = true
	log.Printf(format, args...)
}

// CheckAndApply fetches, verifies and installs the bundle when the plane offers
// one this machine does not already have. Returns true when the tree changed.
func (b *BundleSync) CheckAndApply() bool {
	if b == nil {
		return false
	}
	id, err := b.source.identity()
	if err != nil {
		return false // not paired, or no usable credential: nothing to ask
	}

	ctx, cancel := context.WithTimeout(context.Background(), remoteHTTPTimeout)
	raw, err := signedArtifactEnvelope(ctx, b.source.client, id, artifactKindBundleInfo, "")
	cancel()
	if err != nil {
		b.warnOnce("info", "support bundle: could not ask %s what it has (retrying quietly): %v", id.PlaneURL, err)
		return false
	}

	var offer struct {
		Available bool   `json:"available"`
		Sha256    string `json:"sha256"`
		Bytes     int64  `json:"bytes"`
	}
	if err := json.Unmarshal(raw, &offer); err != nil {
		b.warnOnce("info-shape", "support bundle: %s described its bundle in a way this agent cannot read", id.PlaneURL)
		return false
	}
	if !offer.Available || offer.Sha256 == "" {
		return false // the plane's release ships no bundle
	}

	stamp := readBundleStamp()
	if stamp != nil && strings.EqualFold(stamp.SourceSha256, offer.Sha256) && bundleTreePresent() {
		b.setState(bundleStateCurrent)
		return false // already installed
	}
	if b.failedSha != "" && strings.EqualFold(offer.Sha256, b.failedSha) {
		return false // refused once; not retried until the plane offers different bytes
	}
	if b.unloggedHolds(offer.Sha256, b.source.Statement) {
		return false // unlogged against this statement; retried when the statement changes
	}
	if b.later.waits(strings.ToLower(offer.Sha256)) {
		return false // failed twice in a row a moment ago
	}
	if offer.Bytes > maxBundleArtifactBytes {
		b.warnOnce("size-"+offer.Sha256, "support bundle: %s offers a %d-byte bundle, over this agent's %d-byte limit — not fetched",
			id.PlaneURL, offer.Bytes, maxBundleArtifactBytes)
		b.failedSha = offer.Sha256
		return false
	}

	version, err := b.install(id, offer.Sha256)
	if err != nil && errors.Is(err, errBundleRetry) {
		// Transport or this machine, not verdict: the bundle or its statement
		// could not be fetched, or there was no room for it. Nothing is known
		// against the bytes.
		log.Printf("support bundle: %v — %s", err, b.later.failed(strings.ToLower(offer.Sha256)))
		return false
	}
	if err != nil && errors.Is(err, errBundleUnlogged) {
		b.unloggedSha, b.unloggedStmtSum = offer.Sha256, b.lastStatementSum
		b.setState(bundleStateUnlogged)
		log.Printf("=== Support bundle === REFUSED: %v", err)
		log.Printf("  Not retrying until the management node offers a different bundle or release statement.")
		return false
	}
	if err != nil {
		b.failedSha = offer.Sha256
		b.setState(bundleStateVerifyFailed)
		log.Printf("=== Support bundle === REFUSED: %v", err)
		log.Printf("  Not retrying until the management node offers a different bundle.")
		return false
	}

	b.unloggedSha, b.unloggedStmtSum = "", ""
	b.setState(bundleStateCurrent)
	if stamp := readBundleStamp(); stamp == nil || !strings.EqualFold(stamp.SourceSha256, offer.Sha256) {
		// In place, but nothing on disk says which one it is, so the next
		// check would fetch it again, and the one after that.
		b.later.failed(strings.ToLower(offer.Sha256))
	}
	log.Printf("=== Support bundle === installed %s at %s — script primitives are available on this machine",
		version, BundleRoot())
	return true
}

// install fetches the bundle from the management node and installs it.
func (b *BundleSync) install(id *NodeIdentity, wantSha string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), artifactHTTPTimeout)
	defer cancel()

	body, err := signedArtifactStream(ctx, b.source.client, id, artifactKindBundleBody, "", maxBundleArtifactBytes)
	if err != nil {
		return "", fmt.Errorf("%w: fetching the bundle: %w", errBundleRetry, err)
	}
	defer body.Close()
	return b.installFrom(body, wantSha, b.source.Statement)
}

// installFrom does the whole dance on bytes from wherever they came (the
// management node, or a release's own file: joinery-agent bundle install):
// integrity-check the delivery when a hash was advertised, unpack into a
// staging tree, verify that tree against its own signed manifest, hold it to
// the public log, and only then put it in place.
func (b *BundleSync) installFrom(body io.Reader, wantSha string, fetchStatement func() ([]byte, error)) (string, error) {
	root := BundleRoot()
	if err := os.MkdirAll(filepath.Dir(root), 0o755); err != nil {
		return "", fmt.Errorf("%w: cannot create %s: %w", errBundleRetry, filepath.Dir(root), err)
	}
	// One install at a time, across processes: the daemon and a hand-run
	// joinery-agent bundle install share the staging tree, and one clearing it
	// while the other renames it would put an unverified tree in place. The
	// lock dies with its holder, so it leaves nothing stale; held, it is a
	// retry, never a verdict on the bytes.
	unlock, err := lockBundleInstall(root + ".lock")
	if err != nil {
		return "", err
	}
	defer unlock()

	// Hash what actually arrived, and compare it to what was advertised. This
	// is a DELIVERY check, not a trust check — the signature below is the trust
	// check — and it earns its place by telling a transfer that broke off from a
	// bundle that is wrong: what arrived is hashed to its end, and asked first,
	// however the unpacking went. A file read from this machine advertises
	// nothing, so there is nothing to compare.
	hasher := sha256.New()
	delivered := io.TeeReader(body, hasher)
	staging := root + ".new"
	if err := removeTree(staging); err != nil {
		return "", fmt.Errorf("%w: %w", errBundleRetry, err)
	}
	unpackErr := unpackBundle(delivered, staging)
	if unpackErr != nil && machineFault(unpackErr) {
		removeTree(staging)
		return "", fmt.Errorf("%w: %w", errBundleRetry, unpackErr)
	}
	if _, err := io.Copy(io.Discard, delivered); err != nil {
		removeTree(staging)
		if errors.Is(err, errOverArtifactLimit) {
			return "", err
		}
		return "", fmt.Errorf("%w: the bundle did not arrive whole: %w", errBundleRetry, err)
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if wantSha != "" && !strings.EqualFold(got, wantSha) {
		removeTree(staging)
		// A retry, never a verdict on the bundle on offer: a publish swaps the
		// bundle and then its record, so a fetch across the swap carries one
		// release's bytes under the other's hash. Held as a verdict, the
		// machine would never fetch that bundle again.
		return "", fmt.Errorf("%w: the bytes that arrived do not match the hash they were offered under", errBundleRetry)
	}
	if unpackErr != nil {
		removeTree(staging)
		return "", unpackErr
	}
	if wantSha == "" {
		wantSha = got
	}

	// The public log first: its key chain may carry the release keys the
	// manifest is signed with (specs/release_key_rotation.md R2).
	held := heldReleaseLogKeys(b.bakedLogKeys, b.keyDir)
	trust := heldReleaseTrust(b.keyDir, b.releaseKeys, held.statement)
	logged, err := b.checkLogged(got, fetchStatement, held, trust)
	if err != nil {
		removeTree(staging)
		return "", err
	}
	keys := trust.releasePublicKeys()
	release := ""
	if logged != nil {
		keys = logged.releaseKeys()
		release = logged.version
		// Never back to an older release's bundle: its scripts are the
		// publisher's, and may carry a hole a later release fixed.
		if prev := readBundleStamp(); prev != nil && prev.Release != "" && versionOlder(release, prev.Release) {
			removeTree(staging)
			return "", fmt.Errorf("the bundle is release %s's, older than release %s's in place; an older release's bundle is never put back", release, prev.Release)
		}
	}
	version, signer, err := verifyBundleTree(staging, keys)
	if err != nil {
		if machineFault(err) {
			err = fmt.Errorf("%w: %w", errBundleRetry, err)
		} else {
			err = fmt.Errorf("%w%s", err, treeRetiredNote(b.keyDir, staging))
		}
		removeTree(staging)
		return "", err
	}
	if logged != nil {
		if err := b.keepLogged(logged, held, signer, version); err != nil {
			removeTree(staging)
			return "", err
		}
	}

	// Swap. The previous tree is kept only until the new one is in place; there
	// is no rollback to it, because a bundle that verified is by construction
	// the publisher's and a bundle that did not never got here.
	old := root + ".old"
	removeTree(old)
	if _, statErr := os.Stat(root); statErr == nil {
		if err := os.Rename(root, old); err != nil {
			removeTree(staging)
			return "", fmt.Errorf("%w: cannot move the previous bundle aside: %w", errBundleRetry, err)
		}
	}
	if err := os.Rename(staging, root); err != nil {
		os.Rename(old, root)
		removeTree(staging)
		return "", fmt.Errorf("%w: cannot move the new bundle into place: %w", errBundleRetry, err)
	}
	removeTree(old)

	stamp, _ := json.Marshal(bundleStamp{Version: version, SourceSha256: strings.ToLower(wantSha), Release: release})
	if err := replaceFile(bundleStampPath(), append(stamp, '\n')); err != nil {
		// The tree is in place and usable; only the record of it failed. Say
		// so rather than tearing down working scripts over a bookkeeping file.
		// The earlier stamp goes: it names a tree that is no longer here.
		os.Remove(bundleStampPath())
		log.Printf("support bundle: installed, but the version stamp could not be written: %v", err)
	}
	return version, nil
}

// lockBundleInstall takes the bundle install lock without waiting.
func lockBundleInstall(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open %s: %w", errBundleRetry, path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: another bundle install is in progress (%s)", errBundleRetry, path)
	}
	return func() { f.Close() }, nil
}

// checkLogged holds a bundle to the public log: a machine that holds the keys
// to read it installs only a bundle whose release statement records these
// bytes (artifact support_bundle), the bar the self-update holds the binary
// to. It walks the statement's key chain from the trusted set held (trust),
// and its verdict says which release keys the manifest must be signed with.
// A machine holding no keys installs on the signature alone, as before the log
// existed, never asks, and gets nil.
func (b *BundleSync) checkLogged(sha256Hex string, fetchStatement func() ([]byte, error), held releaseLogKeys, trust releaseTrust) (*releaseLogVerdict, error) {
	if !held.holds() {
		return nil, nil
	}
	statement, err := fetchStatement()
	if err != nil {
		return nil, fmt.Errorf("%w: could not fetch the release statement: %v", errBundleRetry, err)
	}
	b.lastStatementSum = statementSum(statement)
	logged, err := verifyReleaseStatementTrust(statement, "support_bundle", sha256Hex, held, trust)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errBundleUnlogged, err)
	}
	return logged, nil
}

// keepLogged settles a logged bundle's trusted set once its manifest's signer
// is known, refusing a set change without the authority to
// (specs/release_key_rotation.md R1), and keeps the keys before the swap, as
// the self-update keeps them before its own.
func (b *BundleSync) keepLogged(logged *releaseLogVerdict, held releaseLogKeys, signer ed25519.PublicKey, version string) error {
	settled, err := logged.settle(signer)
	if err != nil {
		return fmt.Errorf("%w: %v", errBundleUnlogged, err)
	}
	if b.keyDir != "" {
		keep := releaseLogKeys{log: held.clone().log}
		keep.merge(releaseLogKeys{log: logged.proven.log})
		added, err := persistReleaseLogKeys(b.keyDir, keep)
		if err == nil {
			var set []string
			set, err = persistReleaseTrust(b.keyDir, settled, b.bakedLogKeys, b.releaseKeys)
			added = append(added, set...)
		}
		if err != nil {
			return fmt.Errorf("%w: the release-log keys could not be recorded in %s: %v", errBundleRetry, b.keyDir, err)
		}
		for _, line := range added {
			log.Printf("support bundle: release-log key recorded: %s", line)
		}
	}
	log.Printf("support bundle: %s is in the public log: %s index %d (release %s)", version, logged.origin, logged.index, logged.version)
	return nil
}

// unloggedHolds reports whether the bundle on offer was refused as unlogged
// against the statement the plane serves now. A statement that cannot be
// fetched holds the refusal until it can be.
func (b *BundleSync) unloggedHolds(offerSha string, fetchStatement func() ([]byte, error)) bool {
	if b.unloggedSha == "" || !strings.EqualFold(offerSha, b.unloggedSha) {
		return false
	}
	statement, err := fetchStatement()
	if err != nil {
		return true
	}
	return statementSum(statement) == b.unloggedStmtSum
}

func statementSum(statement []byte) string {
	sum := sha256.Sum256(statement)
	return hex.EncodeToString(sum[:])
}

// errBundleRetry marks an install that stopped for a reason that says nothing
// about the bundle's bytes; the next check tries the same bytes again.
var errBundleRetry = errors.New("not installed yet")

// errBundleUnlogged is the refusal of a bundle that carries the release
// signature but whose release statement in the public log does not record it.
var errBundleUnlogged = errors.New("not shown to be in the public log (unlogged)")

func bundleTreePresent() bool {
	info, err := os.Stat(filepath.Join(BundleRoot(), primitivesManifestName))
	return err == nil && info.Mode().IsRegular()
}

// primitivesManifestName is the file the signed tree carries, and it is spelled
// the same on both sides of the wire on purpose: a bundle is verified by the
// very machinery a site tree is, so there is one manifest format in this system
// rather than a second one for machines that happen to have no site.
const primitivesManifestName = "RELEASE_MANIFEST"
const primitivesSignatureName = "RELEASE_MANIFEST.sig"

// unpackBundle extracts a gzipped tar into dest, refusing everything a tar can
// contain that a bundle has no business containing.
//
// The sender is hostile by assumption, so the rules are stated as refusals
// rather than sanitisations: a name that would escape the destination is not
// cleaned up and accepted, it ends the unpack. Symlinks and hard links are
// refused outright — a link is how an extraction writes outside its tree even
// when every name looks innocent, and a bundle of scripts needs none.
func unpackBundle(r io.Reader, dest string) error {
	return unpackTree(r, dest, treeLimits{what: "the bundle", entries: maxBundleEntries, bytes: maxBundleUnpackedBytes})
}

// treeLimits bounds one signed tree as it is unpacked, and names it in every
// refusal.
type treeLimits struct {
	what    string
	entries int
	bytes   int64
}

// unpackTree unpacks a gzipped tar of plain files and directories into dest:
// the support bundle, or a release's core archive (release_archive.go). Every
// path is checked before it is made, modes are masked, and anything but a
// plain file or a directory refuses the whole tree.
func unpackTree(r io.Reader, dest string, lim treeLimits) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("%s is not gzip: %w", lim.what, err)
	}
	defer gz.Close()

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return fmt.Errorf("cannot create %s: %w", dest, err)
	}

	tr := tar.NewReader(io.LimitReader(gz, lim.bytes+1))
	entries, written := 0, int64(0)

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%s is not a readable tar: %w", lim.what, err)
		}
		entries++
		if entries > lim.entries {
			return fmt.Errorf("%s holds more than %d entries", lim.what, lim.entries)
		}

		name, err := safeTreePath(lim.what, header.Name)
		if err != nil {
			return err
		}
		if name == "" {
			// The archive's own root entry ("./"), which every tar of a
			// directory carries. It names the destination, which already
			// exists; there is nothing to create and nothing wrong.
			continue
		}
		target := filepath.Join(dest, name)

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("cannot create %s in %s: %w", name, lim.what, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("cannot create the directory for %s: %w", name, err)
			}
			// Mode is masked, never taken as sent: 0755 keeps a script
			// executable and drops setuid, setgid and the sticky bit, none of
			// which a shipped script needs and any of which would be a
			// privilege escalation delivered by tar.
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, os.FileMode(header.Mode)&0o755)
			if err != nil {
				return fmt.Errorf("cannot write %s from %s: %w", name, lim.what, err)
			}
			n, err := io.Copy(f, tr)
			f.Close()
			if err != nil {
				return fmt.Errorf("cannot write %s from %s: %w", name, lim.what, err)
			}
			written += n
			if written > lim.bytes {
				return fmt.Errorf("%s unpacks to more than this agent's %d-byte limit", lim.what, lim.bytes)
			}
		default:
			// Symlinks, hard links, devices, fifos. A bundle carries scripts
			// and directories; anything else is either an attack or a mistake,
			// and the two are indistinguishable from here.
			return fmt.Errorf("%s carries %q, which is not a plain file or directory — refused", lim.what, header.Name)
		}
	}
	if entries == 0 {
		return fmt.Errorf("%s is empty", lim.what)
	}
	return nil
}

// safeBundlePath turns a tar entry name into a relative path inside the tree,
// refuses it, or reports it as the archive's own root.
//
// An empty return with no error means the ROOT ENTRY — "./", which every tar of
// a directory begins with. It is not an error and not a file: it names the
// destination itself. Treating it as either (refusing it, or trying to create
// it) would make a correctly built bundle fail on its first entry, which is a
// fine way to ship a mechanism that never works.
func safeBundlePath(name string) (string, error) { return safeTreePath("the bundle", name) }

// safeTreePath is safeBundlePath for any signed tree, named in its refusals.
func safeTreePath(what, name string) (string, error) {
	clean := filepath.ToSlash(strings.TrimSpace(name))
	if strings.Contains(clean, `\`) {
		return "", fmt.Errorf("%s carries a backslash in %q — refused", what, name)
	}
	if strings.HasPrefix(clean, "/") || filepath.IsAbs(clean) {
		return "", fmt.Errorf("%s carries an absolute path %q — refused", what, name)
	}
	// A climb is refused wherever it appears, not only at the front: a check on
	// the prefix alone misses "scripts/../../escaped.sh".
	for _, segment := range strings.Split(clean, "/") {
		if segment == ".." {
			return "", fmt.Errorf("%s carries a path that climbs out of the tree: %q — refused", what, name)
		}
	}

	clean = strings.TrimPrefix(clean, "./")
	clean = strings.TrimSuffix(clean, "/")
	if clean == "" || clean == "." {
		return "", nil // the root entry
	}

	// Belt and braces. filepath.Clean is what a caller would reach for and is
	// NOT sufficient on its own — it happily returns "../x" — so the segment
	// walk above is the real check and this only catches what it could not
	// have produced.
	final := filepath.Clean(clean)
	if final == "." || final == ".." || strings.HasPrefix(final, "../") || filepath.IsAbs(final) {
		return "", fmt.Errorf("%s carries an unusable path %q — refused", what, name)
	}
	return final, nil
}

// verifyBundleTree is where the bundle earns the right to be executed as root.
//
// The manifest's signature is checked against the key compiled into this binary
// — no network call, nothing fetched, nothing the plane could influence. Then
// every listed file is hashed, and the tree is walked to prove it holds nothing
// the manifest did not list. Returns the bundle's version: the hash of the
// manifest body, which identifies the verified content rather than the delivery.
func verifyBundleTree(root string, keys []ed25519.PublicKey) (string, ed25519.PublicKey, error) {
	body, signer, err := verifySignedTree(root, keys, "the bundle", nil)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])[:16], signer, nil
}

// verifySignedTree checks a tree against the RELEASE_MANIFEST at its root,
// both ways, and returns the manifest's body and the release key that signed
// it, one of keys. unlisted, when set, names the paths a manifest never lists
// (a release's, PackageSignature::excluded); the manifest and its signature
// are never listed.
func verifySignedTree(root string, keys []ed25519.PublicKey, what string, unlisted func(rel string) bool) ([]byte, ed25519.PublicKey, error) {
	return verifySignedDir(root, root, keys, what, unlisted)
}

// verifySignedDir is the same for one directory of a tree: the manifest and
// its signature are in dir and list every file of dir, each by its path from
// tree (a plugin's says public_html/plugins/NAME/...).
func verifySignedDir(tree, dir string, keys []ed25519.PublicKey, what string, unlisted func(rel string) bool) ([]byte, ed25519.PublicKey, error) {
	body, err := os.ReadFile(filepath.Join(dir, primitivesManifestName))
	if err != nil {
		return nil, nil, fmt.Errorf("%s carries no %s, so nothing in it can be verified: %w", what, primitivesManifestName, err)
	}
	sigRaw, err := os.ReadFile(filepath.Join(dir, primitivesSignatureName))
	if err != nil {
		return nil, nil, fmt.Errorf("%s's manifest carries no signature: %w", what, err)
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigRaw)))
	if err != nil {
		return nil, nil, fmt.Errorf("%s's manifest signature is not readable base64", what)
	}

	verifier, err := primitives.NewSignedTreeVerifierKeys(tree, body, signature, keys)
	if err != nil {
		return nil, nil, fmt.Errorf("%s's manifest does not verify: %w", what, err)
	}

	listed := map[string]bool{}
	for rel := range verifier.Hashes {
		listed[rel] = true
		if err := verifier.Verify(filepath.Join(tree, filepath.FromSlash(rel))); err != nil {
			kind := treeFaultTampered
			if errors.Is(err, fs.ErrNotExist) {
				kind = treeFaultMissing
			}
			return nil, nil, &treeFault{kind: kind, err: fmt.Errorf("%s does not match its own manifest: %w", what, err)}
		}
	}

	// The other side of the check. A tar can ADD a file as easily as change
	// one, and an unlisted script sitting beside a listed one would be a file
	// nothing verified in a tree the agent otherwise trusts.
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if path == filepath.Join(dir, primitivesManifestName) || path == filepath.Join(dir, primitivesSignatureName) {
			return nil
		}
		rel, relErr := filepath.Rel(tree, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if !listed[rel] && (unlisted == nil || !unlisted(rel)) {
			return &treeFault{kind: treeFaultExtra, err: fmt.Errorf("%s carries %s, which its own manifest does not list", what, rel)}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return body, verifier.Key, nil
}

// treeFault is verifySignedTree's refusal of a tree whose files are not the
// ones its verified manifest lists: kind says which way (a listed file
// changed or absent, an unlisted one present). Its text is the error's.
type treeFault struct {
	kind string
	err  error
}

const (
	treeFaultTampered = "tampered"
	treeFaultMissing  = "missing_file"
	treeFaultExtra    = "extra_file"
)

func (f *treeFault) Error() string { return f.err.Error() }
func (f *treeFault) Unwrap() error { return f.err }

func removeTree(path string) error {
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("cannot clear %s: %w", path, err)
	}
	return nil
}
