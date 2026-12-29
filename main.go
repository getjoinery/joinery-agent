package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"joinery-agent/primitives"
	"joinery-agent/recipes"
)

// Version numbering note: agents deployed before the 2026-07 repo reset carry
// the old 1.x line (1.1.0 in the field, no self-updater). The shipped version
// must stay ABOVE 1.1.0 forever - install_agent.sh's downgrade guard sorts
// with sort -V and refuses to replace a "newer" binary, so anything below
// 1.1.0 strands those agents permanently.
var version = "1.156.13"

// How often the idle loop looks at the shipped agent_dist manifest. Update
// checks never run while a job is executing.
const updateCheckInterval = 60 * time.Second

// fatalInit stops the process on an error nothing can be done about here.
//
// It deliberately no longer rolls the binary back. Deciding "this release is
// bad" from an init error meant a database outage could condemn a good version
// and refuse it until a newer one shipped; that judgement now belongs to the
// watchdog (Updater.CheckFailedBoot), which asks whether a start ever reached
// health rather than what the error looked like.
//
// Very little should reach this: the database is lazy and the site config is
// retried, so the environment no longer ends the process. A malformed DSN does,
// because every later use of it would fail the same way.
func fatalInit(err error) {
	log.Printf("FATAL: %v", err)
	os.Exit(1)
}

// How long to wait between attempts to read the site config, and how often to
// say so. An agent that cannot read its config cannot do anything useful, but
// exiting is worse than waiting: on a machine mid-upgrade or mid-restore the
// file is briefly absent, and a supervisor restarting into that races the very
// repair it is interrupting.
const configRetryInterval = 15 * time.Second

// loadConfigWaiting blocks until the site config can be read. It never gives up
// and it never exits — the caller has nothing better to do without a config, and
// a process that is present and complaining is easier to diagnose than one that
// keeps vanishing.
func loadConfigWaiting() *Config {
	warned := false
	for {
		cfg, err := LoadConfig()
		if err == nil {
			if warned {
				log.Printf("site config readable again — continuing startup")
			}
			return cfg
		}
		if !warned {
			log.Printf("WARNING: cannot read the site config (%v)", err)
			log.Printf("  Waiting for it; retrying every %s. Nothing else runs until it is readable.", configRetryInterval)
			warned = true
		}
		time.Sleep(configRetryInterval)
	}
}

// startRemoteSource brings up node posture: poll the joined management node
// for primitive jobs. Returns nil when this agent has no node identity, which
// is the normal state of an agent that has never been connected to one.
//
// Enrollment itself is NOT here: it is the node-initiated join (join.go),
// driven by the local admin page — no env-file credential exists (A6).
//
// Every failure here is a log line and a nil return, never a fatal. An agent
// that cannot take remote work must still run: it heartbeats, it self-updates,
// it heals its own manifest, and it watches for the join that would give it a
// management node. Exiting would strand exactly the machine that needs it.
// startConnectedWatchers starts what a connected agent runs beside its remote
// source, whichever way the connection began: at boot, or mid-process when a
// join is approved (JoinWatcher.promote, StagedJoinWatcher). One place, so a
// watcher added here runs after every kind of join, not only after a restart.
//
// The leave watcher reads the settings table, so a machine with no site (no
// table) leaves through the CLI instead. The move watcher reads one file and
// asks the new plane, so it runs on both postures.
// reportConnection tells this site's Management Node page the connection
// that is actually in use: which management node, as which node, with which
// key. The page renders agent_join_state, which a join made from the page
// writes; a connection made any other way (joinery-agent join, a site copy,
// move_to_plane, or one that predates the page) left it empty, and the page
// offered Connect to a machine already connected, whose agent ignores a join
// request while it has a credential (getjoinery, 2026-10-09). A join request
// recorded while connected is moot for the same reason, and is cleared so it
// does not fire after a later disconnect.
func reportConnection(db *DB, identity *NodeIdentity) {
	body, err := json.Marshal(connectionState(identity))
	if err != nil {
		return
	}
	_ = writeAgentSetting(db, settingJoinState, string(body))
	_ = writeAgentSetting(db, settingJoinRequest, "")
}

// keepConnectionReported reports the connection at once and again whenever the
// page's view drifts from it: a Connect or Cancel pressed while connected
// rewrites agent_join_request / agent_join_state, and the page would otherwise
// read "waiting" until the next restart.
func keepConnectionReported(ctx context.Context, db *DB, identity *NodeIdentity) {
	for {
		request, _ := readAgentSetting(db, settingJoinRequest)
		current, _ := readAgentSetting(db, settingJoinState)
		if connectionReportStale(request, current, identity) {
			reportConnection(db, identity)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(joinCheckInterval):
		}
	}
}

// connectionReportStale: a join request is recorded, or the reported state is
// not this connection.
func connectionReportStale(request, current string, identity *NodeIdentity) bool {
	if strings.TrimSpace(request) != "" {
		return true
	}
	var st map[string]interface{}
	if json.Unmarshal([]byte(current), &st) != nil {
		return true
	}
	id, _ := st["node_id"].(float64)
	return st["status"] != "connected" || st["url"] != identity.PlaneURL || int64(id) != identity.NodeID
}

// connectionState is the agent_join_state a connected agent reports, in the
// shape a page-driven join writes (JoinWatcher.promote).
func connectionState(identity *NodeIdentity) map[string]interface{} {
	fingerprint := ""
	if raw, err := base64.StdEncoding.DecodeString(identity.PublicKey); err == nil {
		fingerprint = Fingerprint(raw)
	}
	state := map[string]interface{}{
		"status": "connected", "url": identity.PlaneURL, "fingerprint": fingerprint,
		"node_id": identity.NodeID, "node_slug": identity.NodeSlug, "updated_time": gmNow(),
	}
	// The management node answers that it does not know this machine
	// (disowned.go): reported with the connection, which the agent keeps.
	if since, reason := disownedNow(); since != "" {
		state["disowned_time"] = since
		state["disowned_reason"] = reason
	}
	return state
}

func startConnectedWatchers(ctx context.Context, cfg *Config, db *DB, jobLock jobLocker, agentVersion string, identity *NodeIdentity) {
	if !cfg.Siteless && db != nil {
		go keepConnectionReported(ctx, db, identity)
		leaver := &LeaveWatcher{db: db, identity: identity, jobLock: jobLock}
		go leaver.Run(ctx)
	}
	mover := &MoveWatcher{cfg: cfg, jobLock: jobLock, agentVersion: agentVersion, identity: identity}
	go mover.Run(ctx)
	go (&IdentityWatcher{identity: identity, jobLock: jobLock}).Run(ctx)
}

func startRemoteSource(cfg *Config, db *DB, jobLock jobLocker, agentVersion string) *RemoteSource {
	remoteStart.mu.Lock()
	defer remoteStart.mu.Unlock()
	if remoteStart.source != nil {
		return remoteStart.source
	}

	identity, err := LoadIdentity(IdentityPath())
	if err != nil {
		log.Printf("ERROR: node identity unusable, so this agent takes no remote work: %v", err)
		return nil
	}
	if identity == nil {
		return nil
	}

	policy, err := primitives.LoadPolicy(cfg.PolicyPath)
	if err != nil {
		log.Printf("ERROR: acceptance policy unusable: %v", err)
		return nil
	}

	env := execEnvFor(cfg, db)

	source := NewRemoteSource(identity, policy, env, jobLock, agentVersion)
	if !cfg.Siteless && db != nil {
		source.planeAnswered = func(disownedWords string) { reportDisowned(db, identity, disownedWords) }
	}
	go source.Run(context.Background())
	remoteStart.source = source
	return source
}

// startRecipes starts the check loop over every compiled recipe.
//
// It runs whether or not the machine is paired: a self-hosted box with no
// management node is exactly the machine that has nobody else to repair it.
// The words it runs go through the same env and policy a plane job would, so
// a node whose policy refuses operate words gets a ledgered refusal, not a
// repair. A policy that cannot be loaded at all stops the loop before it
// starts and says so; nothing here may act on a node whose own rules it
// cannot read.
//
// The outward ledger copy goes under the site's cache directory, where the
// site's admin can render it; a machine with no site has nowhere to render
// one and writes none.
func startRecipes(cfg *Config, db *DB, jobLock jobLocker) {
	policy, err := primitives.LoadPolicy(cfg.PolicyPath)
	if err != nil {
		log.Printf("ERROR: acceptance policy unusable, so no recipe runs: %v", err)
		return
	}
	if !cfg.Siteless {
		recipes.OutwardDir = filepath.Join(cfg.SiteRoot, "cache", "recipes")
	}
	// A site-scoped recipe needs a site tree to run its installer from; a
	// siteless machine (the Docker host, a relay) reports it not-applicable.
	recipes.HasSite = func() bool { return !cfg.Siteless && cfg.SiteRoot != "" }
	recipes.SourceCheckout = func() bool { return primitives.IsSourceCheckout(cfg.SiteRoot) }
	loop := recipes.NewLoop(recipes.All(), &recipes.Env{Exec: execEnvFor(cfg, db), Policy: policy}, recipes.Options{
		Lock:        jobLock,
		MarkRunning: markRecipeRunning,
		// The rendered case says whether a management node is polling for it
		// or the site's own notice is the only reader.
		Paired: remotePaired,
	})
	go loop.Run(context.Background())
}

// remotePaired reports whether a remote source is running: a management node
// is polling this agent, so a case it opens rides the claim.
func remotePaired() bool {
	remoteStart.mu.Lock()
	defer remoteStart.mu.Unlock()
	return remoteStart.source != nil
}

// execEnvFor is everything a primitive may reach on this machine, built from
// this machine's own config. One builder for both callers — the remote source
// for plane-dispatched jobs, and the recipe loop for the words it runs unasked
// — so a recipe runs its words under exactly the env a job would.
func execEnvFor(cfg *Config, db *DB) *primitives.ExecEnv {
	// Nil on a machine with no site, and that nil is load-bearing. ExecEnv.DB
	// is the collectors' test for "is there a database to ask about" —
	// check_status skips its database section when it is nil, and REPORTS A
	// FAULT when it is set and unreachable. A siteless machine handed a live
	// provider over an empty DSN would therefore report a database problem on
	// every status check, on a machine that has no database to have a problem
	// with. Absent and broken are different answers and must not be conflated.
	var dbForPrimitives primitives.DBProvider
	if !cfg.Siteless {
		dbForPrimitives = db.Provider()
	}

	return &primitives.ExecEnv{
		SiteRoot: cfg.SiteRoot,
		WebRoot:  cfg.WebRoot,
		// The site's own domain, which check_status reports so the plane
		// can fill a node record that has no site address. Read when asked.
		SiteDomain: func() string { return currentSiteDomain(cfg) },
		DB:         dbForPrimitives,
		// The release keys the agent and the site trust, which check_status
		// reports (specs/release_key_rotation.md R6).
		RecoveryKeyRecord: func() map[string]interface{} {
			if cfg.Siteless || db == nil {
				return nil
			}
			return reportRecoveryKeyRecord(dbSettings{db: db}, RecoveryKeyPinPath())
		},
		ReleaseTrust: func() map[string]interface{} {
			if cfg.Siteless {
				return reportReleaseTrust("")
			}
			return reportReleaseTrust(cfg.SiteRoot)
		},
		// Which database is this machine's own, from this machine's own config.
		// The plane stores no column for it and so can only guess; see
		// ExecEnv.DBName.
		DBName: cfg.DBName,
		// Component G: a script is verified against the signed manifest of the
		// artifact that ships it, using the release key compiled into this
		// binary. No network call is involved — forging this means forging
		// Ed25519, not spoofing a host.
		//
		// The boundary stays CLOSED where there is nothing to verify against: a
		// node whose installed release predates the manifests, or an artifact
		// that ships none, refuses its scripts rather than running them
		// unverified. That is the same posture as before, now with a refusal
		// that names which artifact could not be checked.
		Manifest: releaseVerifier(cfg.SiteRoot),

		// How restore_release_file asks the management node for a deployment
		// file when no kept copy verifies. Carries bytes only; the word checks
		// them against the signed manifest.
		FetchReleaseFile: releaseFileFetcher(cfg),

		// How site_install gets the release it installs a site from, verified
		// here before it is handed over (release_archive.go), and the one
		// management node the new site is told to join: this machine's own.
		FetchRelease: releaseFetcher(cfg),
		PlaneURL:     identityPlaneURL,

		// How the publisher's word puts back what a publish that stopped part
		// way left in the checkout (publish_leftovers.go). Takes nothing from
		// a job.
		PutBackPublishLeftovers: publishLeftoversPutter(cfg.SiteRoot),

		// How build_own_agent builds this agent from its own source and
		// installs it (own_build.go). Takes nothing from a job. The updater
		// is asked for when the word runs: this env is built before it is.
		BuildOwnAgent: ownBuilder(cfg.SiteRoot, func() *Updater { return activeUpdater }),

		// The support bundle, for a machine with no site tree to verify
		// against. Set unconditionally on a siteless machine, before any bundle
		// has arrived: the verifier reads the manifest at the moment of use and
		// does not cache its absence, so a machine that is handed a bundle ten
		// minutes from now starts running script primitives then, without a
		// restart. Empty where there is a site — SiteRoot wins there, and a
		// second script root would be a second answer.
		ToolRoot:     toolRoot(cfg),
		ToolManifest: bundleVerifier(cfg),

		// How this machine asks its OWN operator to authorize a destructive
		// job. Set from the same database handle the collectors use, and set
		// unconditionally: a machine with no database is a machine that cannot
		// ask, and SettingsApproval refuses in that case rather than the caller
		// having to remember to. Never nil, so "the gate was not wired" can
		// never quietly mean "there was no gate" — Execute refuses a
		// destructive job without one, but a nil here would be a deployment
		// mistake presenting as a policy.
		Approval: NewSettingsApproval(db),

		// How a HOST asks the site it would destroy for that site's own
		// consent (decommission_site). Only a machine in host posture — no
		// site of its own — gets one; everywhere else the field is nil and
		// the primitive refuses. See victim.go.
		VictimCeremony: victimCeremonyFor(cfg),

		// Whose leave a log word needs: on a machine with no site, its
		// machine words read only the host; a word that reads one container
		// site asks that site's own switch (site_log_access.go).
		Siteless:      cfg.Siteless,
		SiteLogAccess: siteLogAccess,

		// How a HOST proves a co-resident site's domain has left it, standing
		// in for that site's approval after a switch-over
		// (decommission_moved_site). Host posture only, as above; see
		// moved_site.go.
		MovedSiteProof: movedSiteProofFor(cfg),
		// How a HOST answers for a site it has held stopped long enough that
		// its hosting is over (decommission_held_site; held_site.go). Host
		// posture only.
		HeldSiteProof: heldSiteProofFor(cfg),
		// A machine with no site has no page to move from; its management
		// node asks instead (move_to_plane). Every posture: a site may move
		// this way too, and its page stays the owner's own way.
		MoveToPlane: moveToPlaneFor(cfg),

		// The encrypted data root's escrow, with this machine's management
		// node as holder (data_root_enrol; escrow.go).
		DataRootEnrol: dataRootEnrolForPlane,

		// The same proof, reported rather than enforced (moved_site_check),
		// so the management node can show where the domain goes.
		MovedSiteCheck: movedSiteCheckFor(cfg),

		// This machine's node id, read from its identity when asked, so the
		// node-id word's change is seen at once (site_quiet off over a copy).
		NodeID: currentNodeID,

		// The node-id word stages its new identity here, beside the live one;
		// the job loop promotes it once the management node confirms the swap.
		StageNodeID: stageNodeID,

		// The agent key, lent to the copy words as signing under their own
		// domain and opening what was sealed to it (specs/site_copy.md WP4).
		Key: currentNodeKey,

		// How this machine asks its own operator to approve sealing its
		// secrets to a copy (copy_export): the export scope, on its own site.
		ExportApproval: NewExportApproval(db),

		// How a copy made from backups asks its own owner, on its own page,
		// to open its chain's key with their recovery key (copy_take_key).
		CopyKeyHandoff: NewCopyKeyHandoff(db),
	}
}

// currentNodeID is the node id in this machine's identity file right now; 0
// with no error on a machine that has not joined.
func currentNodeID() (int64, error) {
	id, err := LoadIdentity(IdentityPath())
	if err != nil {
		return 0, err
	}
	if id == nil {
		return 0, nil
	}
	return id.NodeID, nil
}

// stageNodeID writes this machine's identity under another node id and slug,
// keeping its key, to the pending path (take_node_id). The live identity is
// untouched until promoteStagedIdentity.
func stageNodeID(nodeID int64, slug string) error {
	id, err := LoadIdentity(IdentityPath())
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("this machine has not joined a management node")
	}
	next := *id
	next.NodeID = nodeID
	next.NodeSlug = slug
	return next.Save(PendingIdentityPath())
}

// remoteStart is the one remote source this process runs. Two watchers can
// each finish a join — the settings-driven JoinWatcher and the CLI-driven
// StagedJoinWatcher both run on a site machine — and whichever gets there
// second must find the source already polling, not start a second one that
// claims jobs alongside the first. The lock is held across the whole start so
// two approvals landing in the same second cannot both pass the nil check.
var remoteStart struct {
	mu     sync.Mutex
	source *RemoteSource
}

// attemptUpdate runs one self-update check unless a job is running, and reports
// whether a new binary went in (in which case the caller exits so the
// supervisor restarts into it).
//
// The lock is the whole point. A binary must never be swapped out from under a
// running job, and sharing the one job lock is what extends that promise to
// remote work — the local poll loop used to get it for free by checking in the
// same goroutine that ran the job, which never covered jobs the remote source
// was running in its own.
func attemptUpdate(jobLock jobLocker, check func() bool) bool {
	if !jobLock.TryLock() {
		return false
	}
	defer jobLock.Unlock()
	return check()
}

// whenJobLockIsFree is attemptUpdate for a check that must not be skipped: it
// waits for the lock.
func whenJobLockIsFree(jobLock jobLocker, check func() bool) bool {
	jobLock.Lock()
	defer jobLock.Unlock()
	return check()
}

// toolRoot is the support bundle's tree on a machine that has no site, and
// empty everywhere else.
func toolRoot(cfg *Config) string {
	if cfg == nil || !cfg.Siteless {
		return ""
	}
	return BundleRoot()
}

// bundleVerifier verifies files under the support bundle against the manifest
// the bundle itself carries.
//
// It is the SAME verifier a site tree uses, pointed at a different root, and
// that is deliberate: the bundle is a signed tree with a RELEASE_MANIFEST and a
// .sig exactly as a release is, so there is one manifest format in this system
// and one piece of code that decides whether a file may be executed as root.
func bundleVerifier(cfg *Config) primitives.ManifestVerifier {
	root := toolRoot(cfg)
	if root == "" {
		return nil
	}
	return trustedSetVerifier(root)
}

// releaseVerifier builds the manifest verifier for this node's site tree.
//
// A build with no release key baked in cannot verify anything, and must not
// pretend otherwise: it refuses every script, saying the build is the reason.
// A hand-built agent is a legitimate thing to have and an illegitimate thing
// to trust with root-exec of files it cannot check.
func releaseVerifier(siteRoot string) primitives.ManifestVerifier {
	if siteRoot == "" {
		return primitives.UnavailableVerifier{Reason: primitives.ErrNoSiteTree}
	}
	return trustedSetVerifier(siteRoot)
}

// noKeyLogOnce keeps the "this build cannot verify scripts" line to one per
// start; the verifiers are built more than once while the agent starts.
var noKeyLogOnce sync.Once

// trustedSetVerifier checks manifests under root against this machine's
// trusted set, read at each check so a set a release changes takes effect
// without a restart (specs/release_key_rotation.md R1, R3).
func trustedSetVerifier(root string) primitives.ManifestVerifier {
	baked := bakedReleaseKeys()
	if len(baked) == 0 {
		reason := primitives.ErrNoReleaseKey
		if updatePubKeyB64 != "" {
			reason = primitives.ErrBadReleaseKey
		}
		noKeyLogOnce.Do(func() { log.Printf("script primitives unavailable: %v", reason) })
		return primitives.UnavailableVerifier{Reason: reason}
	}
	dir := agentStateDir()
	verifier := primitives.NewArtifactManifestsKeys(root, func() []ed25519.PublicKey { return heldReleaseKeys(dir, baked) })
	verifier.RetiredNote = func(body, signature []byte) string { return retiredNote(dir, body, signature) }
	return verifier
}

func main() {
	// Subcommands first: they are one-shot operator commands and must not fall
	// through into starting a service. A machine with no site enrolls here
	// rather than through an admin page it does not have (cli.go).
	if handled, exit := runCLI(os.Args); handled {
		os.Exit(exit)
	}

	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
	log.Printf("starting joinery-agent v%s", version)

	// The watchdog first, before anything else can fail: if the previous start of
	// this binary never proved healthy, put the old one back and let the
	// supervisor restart into it.
	if NewUpdater(nil, version).CheckFailedBoot() {
		os.Exit(1)
	}

	// The liveness watch, before anything that can wait: an agent still waiting
	// for its config is alive, and says so (liveness.go).
	go agentLiveness.Run(context.Background())

	cfg := loadConfigWaiting()
	updater := NewUpdater(cfg, version)
	setSelfUpdateReport(updater.UpdateReport)

	// Not connecting — preparing a pool. A malformed DSN is a config fault worth
	// stopping for; PostgreSQL being down is not, and no longer reaches here.
	db, err := NewDB(cfg)
	if err != nil {
		fatalInit(err)
	}
	defer db.Close()

	switch {
	case cfg.Siteless:
		// Not an outage and not worth a warning every start. There is no
		// database here because there is no site here.
		log.Printf("machine posture — no local site or database; serving only what this machine can answer for itself")
	default:
		if err := db.Available(); err != nil {
			log.Printf("NOTE: database not reachable yet (%v)", err)
			log.Printf("  Continuing: node work does not need it, and the pool reconnects on its own.")
		} else {
			log.Printf("connected to PostgreSQL %s/%s", cfg.DBHost, cfg.DBName)
		}
	}

	// Fully initialised. Everything past this point degrades rather than exits,
	// so a binary that got here is a binary that runs — which is exactly what
	// the update watchdog needs to be told.
	activeUpdater = updater
	updater.StartTrial()

	// One job at a time on this machine. The management node's own job source
	// is now the same one every other node uses — its dispatch arrives over the
	// signed channel and names a primitive — so there is one source here rather
	// than two. The lock stays because the self-update, bundle and manifest
	// checks take it to keep a binary or a script from being swapped out from
	// under a job the remote source is running, and install_agent.sh, which
	// replaces and restarts this agent from outside, takes its other half
	// (joblock.go).
	jobLock := newMachineJobLock(jobLockPath)

	// Node posture. An agent with an identity polls its management node; one
	// without watches for the local admin page to name one (the node-initiated
	// join, Phase 1.5) — either way the local loop below is unchanged.
	var pairedIdentity *NodeIdentity
	if remote := startRemoteSource(cfg, db, jobLock, version); remote != nil {
		log.Printf("node posture active — remote job source polling %s", remote.identity.PlaneURL)
		pairedIdentity = remote.identity
		// Both watchers below are settings-table readers, and a siteless
		// machine has no settings table. Its equivalents are the CLI:
		// `joinery-agent join` and `joinery-agent leave` act directly instead
		// of leaving a request for a watcher to notice. Running them anyway
		// would be a query that fails every few seconds for the life of the
		// process, which is how a machine ends up with a log nobody reads.
		startConnectedWatchers(context.Background(), cfg, db, jobLock, version, remote.identity)
	} else {
		if !cfg.Siteless {
			clearStaleLeaveRequest(db)
			watcher := &JoinWatcher{cfg: cfg, db: db, jobLock: jobLock, agentVersion: version}
			go watcher.Run(context.Background())
		} else {
			log.Printf("machine posture — not enrolled; run `joinery-agent join --management-node=URL` to ask a management node to adopt this machine")
		}
		// The CLI lodges the ask; this finishes it. An approval can be hours
		// away, and a machine we created has nobody at its terminal. On a site
		// machine too: `joinery-agent join` is how a management node pairs to
		// itself, and the operator who ran it at the terminal is not going to
		// restart the agent afterwards to make the credential count. This
		// watcher reads one file and asks the plane; it never touches the
		// settings table, so it is the same cost on both postures.
		stagedWatcher := &StagedJoinWatcher{cfg: cfg, db: db, jobLock: jobLock, agentVersion: version}
		go stagedWatcher.Run(context.Background())
	}

	// The escrow holder's record of this machine (D3): its addresses and its
	// break-glass box, said when they change. Nothing on a machine whose data
	// root is not encrypted and enrolled.
	go (&EscrowReportWatcher{}).Run(context.Background())

	// The owner's log-access switch, projected into the marker the log words
	// read, so they can be gated when the database cannot be read.
	go (&LogAccessWatcher{db: db}).Run(context.Background())
	// Root's own record of the site's recovery key, which every approval on
	// this machine is sealed to (recoverykeypin.go).
	if !cfg.Siteless {
		go (&RecoveryKeyWatcher{store: dbSettings{db: db}, database: cfg.DBName}).Run(context.Background())
	}

	// Signal handling
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	// Heartbeat goroutine. The one thing this agent writes to its own site's
	// database about itself: a row in server_manager's table, which that
	// machine's own dashboard reads to show the agent's version, its pending
	// update and when it was last seen. It reports; it is never asked anything.
	//
	// A machine without that table — a plain managed node, or one with no site
	// at all — writes nothing, and needs to: its management node learns its
	// liveness from the polling itself.
	//
	// The goroutine always runs and asks per tick, rather than being started or
	// not at boot — the table can arrive later, and a heartbeat that never came
	// back after an outage would read on the dashboard as an agent that died.
	go func() {
		for {
			if !cfg.Siteless && db.HasHeartbeatTable() {
				bundled, updateState := updater.HeartbeatInfo()
				if err := db.UpdateHeartbeat(cfg.AgentName, version, bundled, updateState); err != nil {
					log.Printf("WARNING: heartbeat update failed: %v", err)
				}
			}
			time.Sleep(cfg.HeartbeatInterval)
		}
	}()

	// Self-update and the support bundle, on one clock and under one lock.
	//
	// They share both because they are the same hazard seen twice: swapping the
	// binary under a running job, and swapping the scripts that job is running.
	// The bundle is checked FIRST and does not exit — a machine that has just
	// been given its scripts should be able to use them without waiting for a
	// restart it has no other reason to make.
	if cfg.SiteWaiting {
		go watchSiteConfig(joineryConfigPath(), jobLock)
	}

	bundle := NewBundleSync(cfg)
	if bundle != nil {
		setBundleReport(bundle.Report)
	}
	agentLiveness.watch("self-update", updateQuietLimit)
	go func() {
		ticker := time.NewTicker(updateCheckInterval)
		defer ticker.Stop()
		for range ticker.C {
			agentLiveness.beat("self-update")
			if attemptUpdate(jobLock, bundle.CheckAndApply) && cfg.Siteless {
				// A new signed tree arrived on a machine with no site:
				// converge to it now, the machine's twin of the site's path
				// trigger, and how the host timer first gets installed on a
				// host nobody pressed a button for (item 6b).
				_ = convergeAfterBundle(cfg, db, jobLock) // its log says why when it did not converge
			}
			if attemptUpdate(jobLock, updater.CheckAndApply) {
				os.Exit(0)
			}
			// A machine with no site has no installer that converges this
			// agent's unit (restart audit H6): the agent puts its own back,
			// from the copy built into it, within the minute it goes missing
			// or is edited. A site's installer converges it from the release.
			if cfg.Siteless {
				convergeSystemdUnit("")
			}
		}
	}()

	// The recipe loop: the agent's own judgment on its own clock, in BOTH
	// postures. An unpaired self-hosted box runs its recipes with no plane,
	// which is the point of tier 1; a paired one runs the same loop and
	// reports the list at poll. It shares jobLock with the remote source and
	// the self-updater — an attempt TryLocks it, never waits — and the job
	// marker with a job, so an installer a recipe runs defers the agent's
	// restart the same way. See recipes/doc.go for what it can and cannot do.
	startRecipes(cfg, db, jobLock)

	// Manifest recovery, on its own slower clock and under the same job lock.
	//
	// Separate from the two above because it is not the same hazard: those
	// replace things a running job might be using, while this replaces a
	// manifest that — by the time it runs at all — is refusing every job there
	// is. It still takes the lock, because writing the file a running job is
	// verifying against is precisely the race the lock exists for.
	//
	// nil on a machine with nothing to heal: no site tree, or no release key.
	if healer := newManifestHealer(cfg, releaseVerifier(cfg.SiteRoot)); healer != nil {
		go func() {
			// Once at startup: an agent that has just been restarted onto a
			// wedged node should not wait out the first interval before trying.
			//
			// The same tick settles the deployment files an upgrade replaces
			// first (primitives/release_files.go): put back from the copies kept
			// before the run if it stopped short, which also covers an agent
			// that was killed with the upgrade. It also keeps the signed bytes of
			// the publisher and the host report (primitives/signed_copy.go).
			settleEnv := execEnvFor(cfg, db)
			settle := func() bool {
				primitives.RecoverSelfUpdateFiles(settleEnv)
				primitives.KeepSignedCopies(settleEnv)
				return false
			}
			//
			// Waited for, where every later tick only tries: the installer that
			// has just started this agent holds the lock until it is done.
			whenJobLockIsFree(jobLock, settle)
			whenJobLockIsFree(jobLock, healer.CheckAndHeal)
			ticker := time.NewTicker(healCheckInterval)
			defer ticker.Stop()
			for range ticker.C {
				attemptUpdate(jobLock, settle)
				attemptUpdate(jobLock, healer.CheckAndHeal)
			}
		}()
	}

	if pairedIdentity != nil {
		log.Printf("agent ready — taking work only from the management node it joined")
	} else {
		log.Printf("agent ready — not joined to a management node, so it takes no work at all")
	}

	// Nothing to poll here any more. Every job this agent runs arrives over the
	// signed channel and is claimed by the remote source in its own goroutine;
	// the watchers, the heartbeat, the self-update and the manifest healer each
	// have their own clock. So main's whole remaining job is to stay alive until
	// it is told to stop.
	//
	// What used to be here was the plane-local queue: a loop that read rows out
	// of the site database and ran their command strings as root. Anything able
	// to write that database was therefore root on the management node, and from
	// there the fleet. Its removal is the point of this version — a row inserted
	// into mjb_management_jobs by hand now executes nothing, anywhere.
	sig := <-sigCh
	log.Printf("received signal %v — shutting down", sig)
	cleanExit()
}

// activeUpdater is the running process's updater, for cleanExit. Nil in a CLI
// invocation and in tests.
var activeUpdater *Updater

// cleanExit ends the process on purpose: an operator's switch or signal, a
// restart a job asked for, a move, a leave. A stop like that during a new
// version's trial says nothing against it, so the trial starts afresh on the
// next start instead of being read as a crash and rolled back.
func cleanExit() {
	if activeUpdater != nil {
		activeUpdater.EndTrialCleanly()
	}
	os.Exit(0)
}
