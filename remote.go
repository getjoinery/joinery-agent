package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"joinery-agent/primitives"
	"joinery-agent/recipes"
)

// The node-posture job source: the agent polls its control plane outbound over
// HTTPS, claims one primitive job at a time, executes it under the node's own
// policy, and posts the result back. Polling doubles as the heartbeat — the
// plane's record of the last poll is what makes node liveness centrally visible
// without any inbound reachability (§3.1).

const (
	// agentMaxJobBody is the largest plane→agent response this agent will read.
	// It defends the NODE from its plane. Deliberately smaller than the plane's
	// own inbound cap: a job is a name and a few validated parameters, while a
	// result carries collected output.
	agentMaxJobBody = 64 * 1024

	// agentMaxClaimBody is the cap on the one answer that hands this node a
	// job: the claim. It is larger than agentMaxJobBody for the two words that
	// carry a whole long backup chain's signed links (stage_chain,
	// verify_backup — primitives.ChainParamsBytes, 4 KiB under this). Every other word is still
	// held to primitives.MaxParamsBytes when its params are validated, so the
	// size of an ordinary job is bounded where it always was; this only lets a
	// chain job arrive to be validated at all. Every other plane answer keeps
	// agentMaxJobBody. The claim reports it (claim_bytes), and the plane sends
	// no claim larger than the node reports — an agent that reports none reads
	// agentMaxJobBody.
	agentMaxClaimBody = 1024 * 1024

	// agentMaxResultBody is the plane's inbound cap, compiled in here too. The
	// agent checks its own result against it BEFORE posting: a result that
	// arrives too large is refused at the far end and lost, and a lost result
	// is a job that sits claimed until it times out. Trimming here means the
	// outcome is always reported, even when what it has to say is large.
	agentMaxResultBody = 256 * 1024

	// agentMaxLogBytes bounds the log text the agent posts back. What travels is
	// bounded by construction: past this the agent stops keeping bytes and
	// reports the real total separately, so the plane reads how much there was
	// rather than inferring it from how much arrived.
	agentMaxLogBytes = 128 * 1024

	// Poll interval bounds. The plane suggests a value; the node clamps it.
	// Everything from the wire is validated, including numbers that merely tune
	// this agent — a hostile plane must not be able to set 0 (a hot loop against
	// its own endpoint) or an hour (a channel that is dead but looks configured).
	minPollInterval     = 5 * time.Second
	maxPollInterval     = 300 * time.Second
	defaultPollInterval = 15 * time.Second

	// Backoff bounds for an unreachable or unhappy plane.
	maxRemoteBackoff = 5 * time.Minute

	remoteHTTPTimeout = 60 * time.Second
)

// Wire paths. Their own family, not under /api/v1/management/* — that family is
// the opposite direction (plane calls into a node's web tier) and is pinned
// status-only by §3.5.4.
const (
	pathClaim     = "/api/v1/agent/claim"
	pathResult    = "/api/v1/agent/result"
	pathArtifact  = "/api/v1/agent/artifact"
	pathJobStatus = "/api/v1/agent/job_status"
)

// What the artifact endpoint may be asked for. A flat, compiled-in set: the
// node names one of these six things and nothing else, so there is no shape
// in which a request from here becomes a path over there.
const (
	artifactKindAgentManifest   = "agent_manifest"
	artifactKindAgentBinary     = "agent_binary"
	artifactKindBundleInfo      = "bundle_manifest"
	artifactKindBundleBody      = "bundle_body"
	artifactKindReleaseManifest = "release_manifest"
	artifactKindReleaseFile     = "release_file"
	artifactKindReleaseArchive  = "release_archive" // a release's whole core archive, for site_install
	artifactKindAgentStatement  = "agent_statement"
)

// RemoteJob is one unit of work as the plane offers it. A primitive name and
// validated parameters — never a command string (§3.1).
type RemoteJob struct {
	JobID     int64                  `json:"job_id"`
	NodeID    int64                  `json:"node_id"`
	Primitive string                 `json:"primitive"`
	Params    map[string]interface{} `json:"params"`
	IssuedAt  string                 `json:"issued_at"`
}

// RemoteSource is the node-posture job source.
type RemoteSource struct {
	identity *NodeIdentity
	// kemMintFailed: minting the KEM key failed once; not tried at every poll.
	kemMintFailed bool
	policy        *primitives.Policy
	env           *primitives.ExecEnv
	client        *http.Client

	pollInterval time.Duration
	backoff      time.Duration

	// jobLock serialises against the plane-local job source. One agent binary
	// may serve both postures (a control plane paired to itself is exactly how
	// this channel is tested), and two jobs running at once on one machine is
	// not something either source's concurrency guard was built to expect.
	jobLock jobLocker

	// warned suppresses repeat logging of a steady-state complaint.
	warned map[string]bool

	// planeAnswered is told what each claim's answer says of this machine:
	// the management node's words when it does not know it, "" when it
	// answered as usual. Not called when it gave no answer of its own (no
	// network, a 5xx). Nil on a machine with no site to report to.
	planeAnswered func(disownedWords string)

	// refusedFields are the claim fields a plane refused by name as
	// undeclared; they are left off every later claim to that plane.
	//
	// A plane from before 2026-09-23 validates a claim STRICTLY — an
	// undeclared key refuses the whole claim — so a field this agent added
	// after its management node's release is fatal to the poll. A node can be
	// newer than the self-hosted plane it answers
	// (specs/agent_recipes_and_vocabulary.md, Different agent versions), so
	// the agent drops the one field the refusal names and keeps the rest of
	// its report: above all its vocabulary, without which the plane can route
	// it nothing. A plane from that date on sets an unknown field aside
	// itself, and this set stays empty.
	refusedFields map[string]bool

	// extrasDropped latches when a refusal names no field this agent can
	// identify (or too many): the older fallback, which drops every capability
	// field and claims bare. Dropping the report costs the plane a fact;
	// dropping the claim costs it the node.
	extrasDropped bool

	// agentVersion travels on every claim. The plane recorded a node's agent
	// version once, at approval, and then never again — so a fleet that had
	// self-updated three times still read as the version it first paired with,
	// and the dashboard was confidently wrong for exactly the operation during
	// which someone needs it: a rollout. The poll is the one moment the node is
	// provably speaking for itself, so it is where the fact belongs.
	agentVersion string
}

// NewRemoteSource builds the source. Returns nil when this agent has no node
// identity, which is the normal state of a control-plane-only agent.
func NewRemoteSource(id *NodeIdentity, policy *primitives.Policy, env *primitives.ExecEnv, jobLock jobLocker, agentVersion string) *RemoteSource {
	if id == nil {
		return nil
	}
	// The plane SUGGESTS a cadence; the node decides one. Anything the plane
	// sends — including a number that merely tunes this agent — goes through
	// the clamp, so a hostile plane cannot set 0 and get a hot loop against its
	// own endpoint, or set an hour and get a channel that is dead but looks
	// configured.
	interval := defaultPollInterval
	if id.PollSeconds != 0 {
		interval = clampPollInterval(id.PollSeconds)
	}

	r := &RemoteSource{
		identity:     id,
		policy:       policy,
		env:          env,
		client:       newPlaneClient(id.TLSInsecure),
		pollInterval: interval,
		jobLock:      jobLock,
		warned:       map[string]bool{},
		agentVersion: agentVersion,
	}
	setPlaneJobWithdrawn(r.jobWithdrawn)
	return r
}

// jobWithdrawnTimeout bounds one job_status question, so a plane that does not
// answer costs a waiting approval one poll, not its wait.
const jobWithdrawnTimeout = 10 * time.Second

// jobWithdrawn asks the management node whether a job this node holds was
// withdrawn there (cancelled or removed). Only an explicit yes for this job
// counts; an older plane, an unknown job or no answer is an error, and the
// caller keeps waiting.
func (r *RemoteSource) jobWithdrawn(ctx context.Context, jobID int64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, jobWithdrawnTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]interface{}{"node_id": r.identity.NodeID, "job_id": jobID})
	if err != nil {
		return false, err
	}
	raw, err := r.signedPost(ctx, pathJobStatus, body)
	if err != nil {
		return false, err
	}
	var answer struct {
		JobID     int64 `json:"job_id"`
		Withdrawn bool  `json:"withdrawn"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return false, err
	}
	return answer.JobID == jobID && answer.Withdrawn, nil
}

// The job source's withdrawal question, for the approval gates to ask while
// they wait. Set once a remote source exists; nil on a machine with none.
var (
	planeJobWithdrawnMu sync.RWMutex
	planeJobWithdrawnFn func(ctx context.Context, jobID int64) (bool, error)
)

// selfUpdateReport is the running updater's UpdateReport, set once at start
// before any remote source polls. Nil in tests and before it is set: the
// claim then carries no update fields, which the plane reads as no answer.
var (
	selfUpdateReportMu sync.RWMutex
	selfUpdateReportFn func() (offered, state string, ok bool)
)

func setSelfUpdateReport(fn func() (offered, state string, ok bool)) {
	selfUpdateReportMu.Lock()
	defer selfUpdateReportMu.Unlock()
	selfUpdateReportFn = fn
}

func selfUpdateReport() func() (offered, state string, ok bool) {
	selfUpdateReportMu.RLock()
	defer selfUpdateReportMu.RUnlock()
	return selfUpdateReportFn
}

// bundleReport is the support bundle's Report on a siteless machine, set once
// it is built; nil elsewhere, and the claim then carries no bundle_state.
var (
	bundleReportMu sync.RWMutex
	bundleReportFn func() (string, bool)
)

func setBundleReport(fn func() (string, bool)) {
	bundleReportMu.Lock()
	defer bundleReportMu.Unlock()
	bundleReportFn = fn
}

func bundleReport() func() (string, bool) {
	bundleReportMu.RLock()
	defer bundleReportMu.RUnlock()
	return bundleReportFn
}

func setPlaneJobWithdrawn(fn func(ctx context.Context, jobID int64) (bool, error)) {
	planeJobWithdrawnMu.Lock()
	defer planeJobWithdrawnMu.Unlock()
	planeJobWithdrawnFn = fn
}

func planeJobWithdrawn() func(ctx context.Context, jobID int64) (bool, error) {
	planeJobWithdrawnMu.RLock()
	defer planeJobWithdrawnMu.RUnlock()
	return planeJobWithdrawnFn
}

func newPlaneClient(tlsInsecure bool) *http.Client {
	return &http.Client{
		Timeout: remoteHTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: tlsInsecure},
			TLSHandshakeTimeout: 15 * time.Second,
		},
	}
}

// clampPollInterval keeps a plane-supplied tuning value inside the range this
// binary was compiled to accept.
func clampPollInterval(seconds int) time.Duration {
	d := time.Duration(seconds) * time.Second
	if d < minPollInterval {
		return minPollInterval
	}
	if d > maxPollInterval {
		return maxPollInterval
	}
	return d
}

// Run polls until the context is cancelled.
func (r *RemoteSource) Run(ctx context.Context) {
	log.Printf("node posture: paired to %s as node #%d (%s); policy %s",
		r.identity.PlaneURL, r.identity.NodeID, r.identity.NodeSlug, r.policy.Describe())
	log.Printf("vocabulary compiled into this agent: %s", strings.Join(primitives.Names(), ", "))

	// A poll that stops coming round is the hang the liveness watch exists for
	// (liveness.go): to the management node it is an agent gone silent.
	agentLiveness.watch("poll", pollQuietLimit)
	for {
		wait := r.pollInterval
		if r.backoff > 0 {
			wait = r.backoff
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}

		r.pollOnce(ctx)
	}
}

// pollOnce claims at most one job and runs it, holding the job lock across
// BOTH steps.
//
// The lock is taken before the claim, not after, and it is tried rather than
// waited for. A claim is a promise to the plane: the job is marked running
// the moment the plane hands it over, and only this process can keep that
// promise. The self-update holds the same lock while it swaps the binary and
// then exits the process. Claiming first and locking second let this loop
// make the promise while the updater held the lock, and the updater's exit
// then took the claimed job down with it: never run, never reported, stuck in
// running until the plane's claim budget gave it back. Seen on the plane's own
// node after a publish that shipped a new agent version, since the publish
// queues a converge job seconds after the artifact appears.
//
// Skipping the tick is the right answer when the lock is held: whoever holds
// it is either running a job (so this agent is busy anyway) or about to exit
// (so the next process polls). The job waits in the queue a poll interval
// longer and is claimed by a process that will live to report it.
func (r *RemoteSource) pollOnce(ctx context.Context) {
	if !r.jobLock.TryLock() {
		return
	}
	defer r.jobLock.Unlock()
	// Counted once the plane has been asked, not merely when the tick fired: a
	// lock held for ever by something else is a poll that never reaches the
	// plane, and the plane sees exactly that silence. A word running within its
	// deadline is the lock held legitimately, and the watch allows for it.
	defer agentLiveness.beat("poll")

	// A result still owed is delivered before anything is claimed, and while
	// one cannot be, nothing is: the claim below says idle, and the management
	// node fails as lost whatever it still has running for this node. See
	// outbox.go.
	if !r.deliverKeptResults(ctx) {
		return
	}

	job, err := r.claim(ctx)
	if err != nil {
		if words := planeDisowns(err); words != "" && r.planeAnswered != nil {
			r.planeAnswered(words)
		}
		r.noteFailure(err)
		return
	}
	if r.planeAnswered != nil {
		r.planeAnswered("")
	}
	r.backoff = 0
	if job == nil {
		return
	}
	r.runJobLocked(ctx, job)
}

// noteFailure backs off exponentially and logs the first occurrence of each
// distinct complaint, so an unreachable plane does not fill the log.
func (r *RemoteSource) noteFailure(err error) {
	if r.backoff == 0 {
		r.backoff = r.pollInterval
	} else {
		r.backoff *= 2
	}
	if r.backoff > maxRemoteBackoff {
		r.backoff = maxRemoteBackoff
	}
	key := err.Error()
	if !r.warned[key] {
		r.warned[key] = true
		log.Printf("plane poll failed (retrying, backoff now %s): %v", r.backoff, err)
	}
}

// scriptTrust is this node's own answer to whether it can verify the scripts it
// would run as root — the state that otherwise only becomes visible when a job
// is dispatched and refused.
//
// It reports on the MANIFEST, never on a file, for the same reason recovery
// fires only on the manifest: a file that fails its hash is a different event
// with an opposite remedy, and flattening the two into one health colour would
// have the dashboard recommend the wrong thing.
//
// It answers for the tree this machine runs scripts from: a site tree where
// there is one, the signed support bundle on a machine with none. Empty when
// there is nothing to report on — a siteless machine whose bundle has not
// landed yet, or a verifier that is not manifest-backed — and while an upgrade
// runs on the site (primitives.UpgradeRunning): upgrade.php replaces itself
// minutes before the manifest changes, so a file differs on the way through. An
// upgrade this agent runs is never seen half-way (pollOnce skips while a job
// holds the lock); one started by hand is. Silence, not a claim of health.
func (r *RemoteSource) scriptTrust() string {
	if r.env == nil {
		return ""
	}
	// The tree this machine actually runs scripts from: the site where there
	// is one, the support bundle where there is not. A machine with no site
	// and no bundle yet has been handed nothing to verify, so it has nothing
	// to say — the bundle lands on its own clock minutes after the join, and
	// a red "cannot be managed" across that gap would be the plane reading a
	// pause as a fault.
	root, verifier := r.env.ScriptTree()
	if root == "" {
		return ""
	}
	if r.env.SiteRoot == "" && installedBundleVersion() == "" {
		return ""
	}
	if primitives.UpgradeRunning(r.env) {
		return ""
	}
	artifacts, ok := verifier.(*primitives.ArtifactManifests)
	if !ok || artifacts == nil {
		return ""
	}
	if err := artifacts.Usable(""); err != nil {
		return "untrusted_manifest"
	}
	// The manifest is fine; are the files the next upgrade starts from? A site
	// only: the five deployment files live in a site tree, not the bundle.
	if r.env.SiteRoot != "" {
		if names, checked := primitives.DifferingSelfUpdateFiles(r.env); checked && len(names) > 0 {
			return "untrusted_file"
		}
	}
	return "ok"
}

// scriptTrustFiles names the self-update files that differ from the signed
// manifest, and whether it looked at all. Checked with an empty list is the node
// saying every one matches, which is how the plane learns to clear a file state
// that a repair has fixed; not checked sends nothing, as an older agent does, and
// so does a site an upgrade is running on (see scriptTrust).
func (r *RemoteSource) scriptTrustFiles() ([]string, bool) {
	if r.env == nil || r.env.SiteRoot == "" || primitives.UpgradeRunning(r.env) {
		return nil, false
	}
	return primitives.DifferingSelfUpdateFiles(r.env)
}

// claim asks the plane for one job.
func (r *RemoteSource) claim(ctx context.Context) (*RemoteJob, error) {
	casesDelivered := func() {}
	claimBody := map[string]interface{}{
		"node_id":       r.identity.NodeID,
		"agent_version": r.agentVersion,
	}
	if !r.extrasDropped {
		// The node's own account of what it can do, sent on every poll for the
		// same reason the version is: this is the one moment the machine speaks
		// for itself, and the plane must never GUESS a node's vocabulary. The
		// first apply_update rollout dispatched the new primitive to nine
		// agents that predated it and all nine refused — a plane reading a
		// version number and inferring a capability from it. A machine with
		// no site reports only the words it can run (RunnableNames).
		claimBody["primitives"] = strings.Join(primitives.RunnableNames(r.env), ",")
		// And the recipes it runs on its own clock, each with its mode, for
		// the same reason: the plane must never guess which recipes a node
		// has or whether they act, and the node page shows a person that a
		// node is report-only (specs/agent_tier1_recipes.md, "Rules of the
		// loop" — reported at poll beside the vocabulary).
		claimBody["recipes"] = recipes.Report()
		// A site agent inside a container says so, as its join does: a site
		// that paired before agents reported it is grouped under its container
		// host from this claim.
		if r.env != nil && reportsContainer(r.env.SiteRoot != "") {
			claimBody["container"] = true
		}
		// And its cases: for each recipe, the most recent escalation, open or
		// closed, with the body until a claim carrying it has succeeded. The
		// one thing a node pushes at the plane on its own initiative
		// (specs/agent_tier1_recipes.md, "The case"); the plane stores it,
		// appends to it, records its close — and never tells this node a
		// fault is gone. Nothing in the claim response is read for it.
		if cases, ack := recipes.ClaimCases(); cases != nil {
			claimBody["cases"] = cases
			casesDelivered = ack
		}
		// Empty on a machine with no support bundle, which is every machine
		// that has a site tree to verify scripts against. It is the only
		// evidence the plane gets that the bundle actually landed somewhere.
		claimBody["bundle_version"] = installedBundleVersion()
		// This machine's own X-Wing key and the identity key's signature over
		// it (specs/post_quantum_sealing.md R6): what a copy export to this
		// machine is sealed to. Minted the first time an agent runs without
		// one; the plane keeps it only when the signature verifies.
		if r.identity.KEMSeed == "" && !r.kemMintFailed {
			if err := r.identity.EnsureKEM(IdentityPath()); err != nil {
				r.kemMintFailed = true
				log.Printf("could not make this machine's post-quantum key: %v", err)
			}
		}
		if pub, sig, err := r.identity.KEMStatement(); err == nil {
			claimBody["kem_public_key"] = pub
			claimBody["kem_signature"] = sig
		}
		// Where the owner's log-access switch stands (specs/agent_log_access.md
		// §1, "reported at poll"): "on" or "off", from the one rule the log
		// words themselves use, so the plane can show the switch and disable
		// its Logs action with the owner's reason instead of dispatching a job
		// the node will refuse. A machine with no site reports "on": its
		// machine log words need no switch (primitives/log_access.go).
		if primitives.ReportedLogAccess(ctx, r.env) {
			claimBody["log_access"] = "on"
		} else {
			claimBody["log_access"] = "off"
		}
		// Whether the Server Manager plugin is active here — whether this is
		// a management node, the only kind the plane offers a publish to.
		// check_status reports the same fact, but nothing runs check_status
		// on a schedule; the poll is where every node speaks every cycle. A
		// database that does not answer sends nothing, and the plane keeps
		// the last answer rather than reading silence as "plain site".
		if active, err := primitives.ServerManagerActive(ctx, r.env); err == nil {
			if active {
				claimBody["server_manager"] = "active"
			} else {
				claimBody["server_manager"] = "inactive"
			}
		}
		// The release this machine's site runs, from its VERSION file. A site
		// does not say it in public, so this is how the management node knows
		// it from one check-in to the next. Left out on a machine with no
		// site, or when the file is missing or no release number, so the
		// plane keeps the last; and over its cap, which would refuse the poll.
		if v := primitives.InstalledVersion(r.env); v != "" && len(v) <= maxSiteReleaseBytes {
			claimBody["site_release"] = v
		}
		// How far the site's setup wizard has got (specs/wizard_help_from_getjoinery.md,
		// section 3): step keys and closed-set words the site recorded, no text.
		// Left out when there is no good record, so the plane keeps the last.
		if v := primitives.SetupProgressReport(ctx, r.env); v != nil {
			claimBody["setup_progress"] = v
		}
		// The site's unseal daemon in one word (specs/unseal_daemon.md, Managed
		// nodes): absent, running, restarting, down, previous, held, unlocked.
		// Read from the files root left and the process table, never the
		// socket. Empty on a machine with no site.
		if v := primitives.UnsealDaemonReport(r.env); v != "" {
			claimBody["unseal_daemon"] = v
		}
		// Whether this node can verify the scripts it would run as root.
		//
		// The plane can already work this out from a refusal, but only for a
		// node it has sent a job to. A node that is refusing and has nothing
		// dispatched to it says nothing at all — and it polls every cycle, so
		// this is the one moment it can. Empty means "no answer", which is what
		// an older agent and a siteless machine still waiting for its bundle
		// both look like; the plane must not read that as good news.
		if v := r.scriptTrust(); v != "" {
			claimBody["script_trust"] = v
		}
		// And which files, by name, when it looked at them (at most the five
		// deployment files): the plane lists them on the incident and offers
		// the repair for each.
		if names, checked := r.scriptTrustFiles(); checked {
			claimBody["script_trust_files"] = names
		}
		// Where this machine's own self-update stands: the version on offer
		// and the verdict on it. A refused update is otherwise seen only on
		// the machine itself, as an agent version that never moves; the plane
		// raises it as an incident (spec release_transparency, O7). Sent only
		// once a check has concluded, and a closed set of words.
		if report := selfUpdateReport(); report != nil {
			if offered, state, ok := report(); ok {
				claimBody["update_state"] = state
				claimBody["update_offered"] = offered
			}
		}
		if report := bundleReport(); report != nil {
			if state, ok := report(); ok {
				claimBody["bundle_state"] = state
			}
		}
		// The largest claim this agent reads. The plane holds every job it
		// hands out to it, so a chain job too large for an older agent is
		// refused at dispatch, naming the update, rather than sent to be
		// refused unread.
		claimBody["claim_bytes"] = agentMaxClaimBody
		// This process runs no job and owes no result: a claim is made only
		// with the job lock held and the outbox delivered (pollOnce). So a
		// job the management node still has as running for this node was
		// lost — this agent or its machine restarted before it reported, or
		// the hand-out never arrived — and it fails it now instead of holding
		// the node's queue for the job's whole budget (1.72.0).
		//
		// Not while a unit a primitive started outlives this process (the
		// data root move runs in its own): the machine is still doing that
		// job's work, and the node's queue must stay held until it reports
		// or its budget runs out (reviewer2 F7).
		if !detachedWorkRunning(ctx) {
			claimBody["idle"] = true
		}
		for field := range r.refusedFields {
			delete(claimBody, field)
		}
		if r.refusedFields["cases"] {
			casesDelivered = func() {}
		}
	}
	body, _ := json.Marshal(claimBody)

	raw, err := signedPlanePostCapped(ctx, r.client, r.identity, pathClaim, body, agentMaxClaimBody)
	if err != nil {
		if r.dropExtrasIfRefused(err) {
			return nil, nil
		}
		return nil, err
	}
	casesDelivered()

	var payload struct {
		Job *RemoteJob `json:"job"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("plane sent an unreadable claim response: %w", err)
	}
	if payload.Job == nil {
		return nil, nil
	}

	// The plane routes; the node checks. A job whose node is not this node is
	// refused rather than run, whatever the plane's routing believed — the
	// signature already proves who asked, and this proves who was answered.
	if payload.Job.NodeID != r.identity.NodeID {
		log.Printf("REFUSED job #%d: the plane offered a job addressed to node #%d, and this is node #%d",
			payload.Job.JobID, payload.Job.NodeID, r.identity.NodeID)
		r.postResult(ctx, payload.Job.JobID, "refused", nil, "",
			fmt.Sprintf("this job is addressed to node #%d; this agent is node #%d",
				payload.Job.NodeID, r.identity.NodeID))
		return nil, nil
	}
	if payload.Job.JobID <= 0 {
		return nil, fmt.Errorf("plane offered a job with no id")
	}

	return payload.Job, nil
}

// dropExtrasIfRefused reads one refusal and decides whether this agent is
// talking to a plane that predates the fields it just sent. Reports whether it
// latched, in which case the caller simply tries again next poll with the older
// shape.
//
// It matches on the plane's own words for an undeclared field, which is a
// narrow thing to depend on — and the failure of the match is not silent
// breakage but the status quo: the node keeps reporting the error it is already
// reporting, until the plane it answers is upgraded.
func (r *RemoteSource) dropExtrasIfRefused(err error) bool {
	if r.extrasDropped || !strings.Contains(err.Error(), "undeclared field") {
		return false
	}
	// The plane names the field it refused. Dropping that one field keeps
	// everything else this agent reports; the required two are never dropped,
	// and a name that is not one of ours, or one too many, falls back to
	// claiming bare.
	if m := undeclaredFieldName.FindStringSubmatch(err.Error()); m != nil {
		field := m[1]
		if field != "node_id" && field != "agent_version" && !r.refusedFields[field] && len(r.refusedFields) < maxRefusedFields {
			if r.refusedFields == nil {
				r.refusedFields = map[string]bool{}
			}
			r.refusedFields[field] = true
			log.Printf("this management node does not accept the claim field %q (it predates it) — "+
				"claiming without it; upgrade the plane to restore that report", field)
			return true
		}
	}
	r.extrasDropped = true
	log.Printf("this management node does not accept the capability fields this agent sends " +
		"(it predates them) — claiming without them; upgrade the plane to restore vocabulary reporting")
	return true
}

// undeclaredFieldName reads the field an older plane's refusal names
// ("The request carries an undeclared field: server_manager").
var undeclaredFieldName = regexp.MustCompile(`undeclared field: ([a-z][a-z0-9_]{0,39})\b`)

// maxRefusedFields bounds the per-field fallback: a plane refusing more than
// this is not an older plane missing a field or two.
const maxRefusedFields = 8

// maxSiteReleaseBytes is the longest release number the plane takes on a claim.
const maxSiteReleaseBytes = 20

// runJob executes one primitive and reports the outcome, taking the job lock
// for the duration. The poll loop does not use it: it holds the lock from
// before the claim (see pollOnce) and calls runJobLocked directly.
func (r *RemoteSource) runJob(ctx context.Context, job *RemoteJob) {
	r.jobLock.Lock()
	defer r.jobLock.Unlock()
	r.runJobLocked(ctx, job)
}

// runJobLocked executes one primitive and reports the outcome. The caller
// holds the job lock.
func (r *RemoteSource) runJobLocked(ctx context.Context, job *RemoteJob) {
	// Held for as long as the lock is, because they answer the same question
	// from two sides: the lock stops this agent swapping its own binary
	// mid-job, and the marker stops install_agent.sh doing it from the outside
	// when a job runs the upgrade or the host installers. See jobmarker.go.
	clearJobMarker := markJobRunning(job.JobID)
	defer clearJobMarker()

	log.Printf("claimed job #%d from plane: primitive=%s", job.JobID, job.Primitive)

	result, err := primitives.Execute(ctx, r.env, r.policy, primitives.Request{
		JobID:     job.JobID,
		Primitive: job.Primitive,
		Params:    job.Params,
	})

	var answer json.RawMessage
	var postErr error
	switch {
	case primitives.Refused(err):
		log.Printf("REFUSED job #%d (%s): %v", job.JobID, job.Primitive, err)
		answer, postErr = r.postResult(ctx, job.JobID, "refused", nil, "", err.Error())
	case err != nil:
		log.Printf("job #%d (%s) FAILED: %v", job.JobID, job.Primitive, err)
		answer, postErr = r.postResult(ctx, job.JobID, "failed", result, "", err.Error())
	default:
		log.Printf("job #%d (%s) completed", job.JobID, job.Primitive)
		answer, postErr = r.postResult(ctx, job.JobID, "completed", result, "", "")
	}

	// take_node_id staged this machine's identity under its source's node id.
	// It becomes the live one only when the management node's answer to the
	// result says it swapped the node rows; then this process exits and its
	// supervisor starts it as the node (the word refused unless one would).
	// Anything else deletes the staged file: this machine stays what it was.
	if takeID := primitives.ConsumeIdentityTake(); takeID != 0 {
		if r.settleIdentityTake(job.JobID, takeID, answer, postErr) {
			clearJobMarker()
			cleanExit()
		}
	}

	// A primitive may ask this process to end — restart_agent is the one that
	// does. It cannot exit from inside itself: the result has to be posted
	// first, or the job stays claimed until the plane's timeout returns it to
	// pending and the restarted agent runs it again, which reads as a hang and
	// then repeats. So the primitive records the intent and it is acted on here,
	// after the post above has returned.
	//
	// The exit is unconditional once requested. Whether anything will start this
	// agent again was settled inside the primitive, which refuses when the answer
	// is no; re-deciding it here would be a second opinion on a question already
	// answered with better information.
	if restart, by := primitives.ConsumeRestartRequest(); restart {
		log.Printf("job #%d asked this agent to restart — exiting; %s", job.JobID, by)
		// Explicitly, because os.Exit runs no deferred function. A marker left
		// behind by a deliberate exit names a pid that is gone, so the installer
		// would clear it as stale anyway — but leaving one is leaving a lie
		// about this node on its own disk.
		clearJobMarker()
		cleanExit()
	}
}

// detachedWorkRunning reports whether a unit a primitive started is still
// active (primitives.DetachedUnits): the machine is then doing a job's work
// that this process no longer runs. No systemctl (a site container) means none
// can be. A var so the tests can say what the machine is doing without a
// systemd.
var detachedWorkRunning = func(ctx context.Context) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	for _, unit := range primitives.DetachedUnits {
		if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil {
			return true
		}
	}
	return false
}

// postResult reports a terminal outcome. The result is kept in the outbox
// before it is posted, and removed once the management node has taken it or
// refused it for good; a post that fails otherwise leaves it there, and the
// next poll delivers it before this agent takes another job (outbox.go).
func (r *RemoteSource) postResult(ctx context.Context, jobID int64, status string, data map[string]interface{}, logText, reason string) (json.RawMessage, error) {
	kept, total := capLog(logText)

	payload := map[string]interface{}{
		"node_id":         r.identity.NodeID,
		"job_id":          jobID,
		"status":          status,
		"log":             kept,
		"log_total_bytes": total,
	}
	if len(kept) < total {
		payload["log_truncated"] = true
	}
	if data != nil {
		payload["data"] = data
	}
	if reason != "" {
		payload["refusal_reason"] = reason
	}

	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("ERROR: could not encode result for job #%d: %v", jobID, err)
		return nil, err
	}

	// Shed, in order of what the plane can most afford to lose: the log first,
	// then the collected data. The STATUS always survives — a job whose outcome
	// never arrives is a job that sits claimed until it times out, and a
	// timeout says nothing about what actually happened.
	if len(body) > agentMaxResultBody {
		log.Printf("job #%d result is %d bytes, over the %d-byte limit — shedding the log",
			jobID, len(body), agentMaxResultBody)
		payload["log"] = ""
		payload["log_truncated"] = true
		body, _ = json.Marshal(payload)
	}
	if len(body) > agentMaxResultBody {
		log.Printf("job #%d result is still %d bytes — reporting the outcome without its data", jobID, len(body))
		delete(payload, "data")
		payload["refusal_reason"] = "the result was too large to post; the outcome is reported without it"
		body, _ = json.Marshal(payload)
	}

	keepResult(jobID, body)
	answer, err := r.signedPost(ctx, pathResult, body)
	switch {
	case err == nil:
		dropResult(jobID)
	case planeAnsweredForGood(err):
		log.Printf("the management node will not take the result of job #%d: %v", jobID, err)
		dropResult(jobID)
	default:
		log.Printf("ERROR: could not post result for job #%d; it is kept and sent again before this agent takes another job: %v", jobID, err)
	}
	return answer, err
}

// settleIdentityTake ends a take_node_id job's identity question once its
// result was posted, and reports whether this process must restart as the
// node it took.
//
// A take's result must never outlive its staged identity. A post that failed
// leaves this machine what it was (finishIdentityTake deletes the staged file),
// so the kept result goes too: delivered later, it would have the management
// node swap the node rows while this machine still signs as the copy, and
// neither row would name it again (reviewer2 F1). The job is lost at the next
// claim, and the copy step is run again.
func (r *RemoteSource) settleIdentityTake(jobID, takeID int64, answer json.RawMessage, postErr error) bool {
	if postErr != nil {
		dropResult(jobID)
	}
	return r.finishIdentityTake(takeID, answer, postErr)
}

// finishIdentityTake acts on a staged node id once the result is posted: it
// promotes the staged identity when the plane's answer confirms the swap
// (node_id_taken equal to the staged id), and deletes it otherwise. True when
// the live identity changed and this process must restart to answer as it.
func (r *RemoteSource) finishIdentityTake(nodeID int64, answer json.RawMessage, postErr error) bool {
	if postErr != nil || !planeConfirmedTake(answer, nodeID) {
		_ = os.Remove(PendingIdentityPath())
		log.Printf("node id %d was staged, but the management node did not confirm the swap; this machine stays node #%d",
			nodeID, r.identity.NodeID)
		return false
	}
	if err := promoteStagedIdentity(r.identity, nodeID); err != nil {
		log.Printf("ERROR: the management node swapped the node records, but this machine could not take node id %d: %v",
			nodeID, err)
		return false
	}
	log.Printf("this machine is now node #%d; restarting to answer as it", nodeID)
	return true
}

// planeConfirmedTake reads the plane's answer to a take_node_id result.
func planeConfirmedTake(answer json.RawMessage, nodeID int64) bool {
	var data struct {
		NodeIDTaken int64 `json:"node_id_taken"`
	}
	if len(answer) == 0 || json.Unmarshal(answer, &data) != nil {
		return false
	}
	return data.NodeIDTaken == nodeID
}

func capLog(text string) (kept string, total int) {
	if len(text) <= agentMaxLogBytes {
		return text, len(text)
	}
	return text[:agentMaxLogBytes], len(text)
}

// signedPost issues one signed request and returns the envelope's data field.
func (r *RemoteSource) signedPost(ctx context.Context, path string, body []byte) (json.RawMessage, error) {
	return signedPlanePost(ctx, r.client, r.identity, path, body)
}

// signedPlanePost is the signed request itself, shared with the leave path
// (leave.go), which must be able to sign without a running job source.
func signedPlanePost(ctx context.Context, client *http.Client, id *NodeIdentity, path string, body []byte) (json.RawMessage, error) {
	req, url, err := newSignedRequest(ctx, id, path, body)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return readCappedEnvelope(resp, url)
}

// newSignedRequest builds one signed request. Split out from signedPlanePost
// because the artifact endpoint signs identically and reads back differently:
// the signature covers the method, the path, this node's id, a timestamp, a
// nonce and the body hash, and none of that changes because the response
// happens to be bytes instead of an envelope.
func newSignedRequest(ctx context.Context, id *NodeIdentity, path string, body []byte) (*http.Request, string, error) {
	url := strings.TrimRight(id.PlaneURL, "/") + path

	sum := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(sum[:])
	timestamp := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	nonce, err := newNonce()
	if err != nil {
		return nil, url, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, url, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Joinery-Agent-Node", strconv.FormatInt(id.NodeID, 10))
	req.Header.Set("X-Joinery-Agent-Timestamp", timestamp)
	req.Header.Set("X-Joinery-Agent-Nonce", nonce)
	req.Header.Set("X-Joinery-Agent-Signature", id.Sign(http.MethodPost, path, timestamp, nonce, bodyHash))
	return req, url, nil
}

// artifactRequestBody is what the node asks the artifact endpoint for. A kind
// from the compiled-in set, and — for the binary — the architecture this build
// runs on. No file name, no path, no version: everything the plane needs to
// resolve the answer, it already knows better than the node does.
func artifactRequestBody(id *NodeIdentity, kind, platform string) []byte {
	payload := map[string]interface{}{
		"node_id": id.NodeID,
		"kind":    kind,
	}
	if platform != "" {
		payload["platform"] = platform
	}
	body, _ := json.Marshal(payload)
	return body
}

// releaseManifestRequestBody asks for the signed manifest of one artifact at one
// version.
//
// The node names an ARTIFACT and a VERSION; the plane resolves both against its
// own layout. Same discipline as asking for a binary by architecture: a request
// that cannot contain a path cannot be made to fetch one.
func releaseManifestRequestBody(id *NodeIdentity, owner, version string) []byte {
	body, _ := json.Marshal(map[string]interface{}{
		"node_id": id.NodeID,
		"kind":    artifactKindReleaseManifest,
		"owner":   owner,
		"version": version,
	})
	return body
}

// signedPlanePostCapped is signedPlanePost for the one answer that is legitimately
// larger than a job: the signed release manifest. The cap is still a cap — the
// caller names it, it is bounded, and nothing here reads an unbounded body.
func signedPlanePostCapped(ctx context.Context, client *http.Client, id *NodeIdentity,
	path string, body []byte, max int) (json.RawMessage, error) {
	req, url, err := newSignedRequest(ctx, id, path, body)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return readEnvelopeUpTo(resp, url, max)
}

// signedArtifactEnvelope asks for one of the small, JSON answers the artifact
// endpoint gives — a manifest, or the bundle's identity. These come back
// through the ordinary capped envelope reader, unchanged.
func signedArtifactEnvelope(ctx context.Context, client *http.Client, id *NodeIdentity, kind, platform string) (json.RawMessage, error) {
	return signedPlanePost(ctx, client, id, pathArtifact, artifactRequestBody(id, kind, platform))
}

// signedArtifactStream asks for BYTES, and is the one plane response this agent
// does not read through readCappedEnvelope.
//
// That reader exists to bound a job envelope at 64 KiB and is right to; an
// artifact is megabytes, so running one through it would refuse every download
// this endpoint exists to serve. What replaces the bound is not its absence: the
// stream is limited to max, one byte past which the transfer is abandoned
// unread, and the caller streams rather than buffering — so a plane that will
// not stop sending is a failed update, never an agent that ran a relay out of
// memory.
//
// A refusal still arrives as an envelope, because the plane answers a bad
// request the way it answers every other one. So a non-200 is read back
// through the capped reader and reported with the plane's own words.
func signedArtifactStream(ctx context.Context, client *http.Client, id *NodeIdentity, kind, platform string, max int64) (io.ReadCloser, error) {
	req, url, err := newSignedRequest(ctx, id, pathArtifact, artifactRequestBody(id, kind, platform))
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		if _, envErr := readCappedEnvelope(resp, url); envErr != nil {
			return nil, envErr
		}
		return nil, fmt.Errorf("plane returned HTTP %d for %s", resp.StatusCode, url)
	}
	return &cappedBody{
		body:      resp.Body,
		remaining: max + 1, // one past, so "exactly at the cap" is not ambiguous
		max:       max,
		url:       url,
	}, nil
}

// errOverArtifactLimit marks an artifact larger than this agent reads.
var errOverArtifactLimit = errors.New("over this agent's limit")

// cappedBody is a response body that refuses to hand back more than it agreed
// to read. The overflow is an error rather than a silent truncation: a
// truncated artifact would fail its sha256 and be reported as a corrupt
// release, which is a true statement about the wrong thing.
type cappedBody struct {
	body      io.ReadCloser
	remaining int64
	max       int64
	url       string
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, fmt.Errorf("the artifact at %s is %w of %d bytes — abandoned unread", c.url, errOverArtifactLimit, c.max)
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.body.Read(p)
	c.remaining -= int64(n)
	return n, err
}

func (c *cappedBody) Close() error { return c.body.Close() }

// readCappedEnvelope reads a plane response under the node's inbound cap.
//
// It reads ONE BYTE PAST the cap on purpose. Reading exactly the cap is
// ambiguous — a whole answer of that length looks identical to the front of a
// longer one — so a truncated response would be handed to the JSON parser and
// come back as "the plane sent nonsense" instead of "the plane sent too much".
func readCappedEnvelope(resp *http.Response, url string) (json.RawMessage, error) {
	return readEnvelopeUpTo(resp, url, agentMaxJobBody)
}

// readEnvelopeUpTo is readCappedEnvelope with the cap named by the caller.
//
// Every ordinary plane answer is a job or an acknowledgement and belongs under
// agentMaxJobBody. One answer legitimately is not: a signed release manifest is
// a few hundred kilobytes (0.8.370 is 186,343 bytes), and reading it is the only
// way a node that can no longer verify its own scripts gets back. Giving that
// one call its own bounded cap keeps the tight default everywhere else, which is
// the point of having a default at all.
func readEnvelopeUpTo(resp *http.Response, url string, max int) (json.RawMessage, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("reading response from %s: %w", url, err)
	}
	if len(raw) > max {
		return nil, fmt.Errorf("plane response from %s exceeds this agent's %d-byte limit — refused unread",
			url, max)
	}

	var envelope struct {
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		// Not the management node's own answer (an error page, a proxy), so
		// never a refusal for good, whatever its status: planeStatusError
		// with status 0 is "not now".
		return nil, &planeStatusError{Status: 0,
			msg: fmt.Sprintf("plane response from %s is not valid JSON (HTTP %d)", url, resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		message := envelope.Error
		if message == "" {
			message = "no reason given"
		}
		return nil, &planeStatusError{Status: resp.StatusCode,
			msg: fmt.Sprintf("plane returned HTTP %d for %s: %s", resp.StatusCode, url, message)}
	}
	return envelope.Data, nil
}

// Enrollment lives in join.go: the node-initiated join (Phase 1.5, A6). No
// token-based Pair exists — the agent generates its keypair when the local
// admin names a management node, and approval over there is the binding.
