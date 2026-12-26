package primitives

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
)

// RefusalError is the node saying no. It is distinct from a primitive that ran
// and failed: a refusal means nothing was attempted, and the reason is recorded
// and reported back so a refused job reads as a decision rather than a fault.
type RefusalError struct{ Reason string }

func (e *RefusalError) Error() string { return e.Reason }

func refusedf(format string, args ...interface{}) error {
	return &RefusalError{Reason: fmt.Sprintf(format, args...)}
}

// Refused reports whether err is a node-side refusal.
func Refused(err error) bool {
	_, ok := err.(*RefusalError)
	return ok
}

// ExecEnv is what a primitive is allowed to reach. Everything a primitive can
// touch is here, by name: there is no ambient handle to the SSH pool, the job
// queue, or a shell. Adding a capability means adding a field here, which is a
// visible change to the security boundary rather than an import in one file.
type ExecEnv struct {
	// SiteRoot is the directory holding config/ and public_html/.
	SiteRoot string
	// WebRoot is the public_html directory.
	WebRoot string
	// SiteDomain reads the site's own domain from its config (webDir) at the
	// moment of asking, so a domain moved after the agent started
	// (manage_domain.sh set) is what check_status reports. Nil, or "", on a
	// machine with no site.
	SiteDomain func() string
	// ReleaseTrust reports the release keys the agent and the site trust and
	// the authority over them, as check_status carries them
	// (specs/release_key_rotation.md R6). The trusted set is the agent's own
	// state, so the agent supplies the reader. Nil reports none.
	ReleaseTrust func() map[string]interface{}
	// RecoveryKeyRecord reports root's record of the site's recovery key
	// beside the site's own (check_status's recovery_key). Nil reports none.
	RecoveryKeyRecord func() map[string]interface{}
	// DB resolves the node's own database, for collectors that read local
	// state. Nil when the node has no Joinery database at all.
	//
	// A provider rather than a handle, because the agent no longer waits for
	// PostgreSQL to be up before it runs. Resolution happens at use, so a
	// primitive that needs the database on a node where it is down reports that
	// as its own legible failure — while the primitives that need nothing from
	// it carry on, which on a sick node is most of what is worth knowing.
	DB DBProvider
	// DBName is which database on this machine is the site's own, read from
	// the node's own config (Globalvars_site.php). Empty on a machine with no
	// site.
	//
	// It exists because there is nowhere else the answer lives: the control
	// plane stores no column for it, so a plane naming a node's database would
	// be inventing the value — and an invented value aimed at the wrong node
	// names somebody else's database, in the one operation that drops a schema.
	// The node knows, so the node says. Same rule as the site name in
	// run_plugin_installers and the domain in restore_project.
	//
	// It is a fact about this machine's own identity, like SiteRoot, and grants
	// nothing: a primitive that has DB already runs SQL, and one that does not
	// cannot start doing so by learning a name.
	DBName string

	// Manifest verifies a file against the signed release manifest before a
	// script-invoking primitive is allowed to execute it. Never nil in
	// production; see manifest.go.
	Manifest ManifestVerifier

	// ToolRoot is the signed support bundle a machine with NO SITE unpacks, and
	// the tree its script primitives resolve against instead of SiteRoot. Empty
	// on every machine that has a site, which is every machine that has a
	// release manifest of its own to check against.
	//
	// It is a second root, not a fallback: a machine has one or the other, and
	// SiteRoot wins wherever it exists. Trying both in turn would mean a file
	// missing from the site's manifest could be satisfied by a bundle, which is
	// the cross-manifest fallback ArtifactManifests refuses for the same reason
	// — being listed in SOME manifest is not the same as being the file the
	// artifact that owns it shipped.
	ToolRoot string

	// ToolManifest verifies files under ToolRoot, against the signature the
	// bundle carries. Same contract as Manifest, same compiled-in key, and the
	// same posture when it is absent: no manifest means no script runs.
	ToolManifest ManifestVerifier

	// FetchReleaseFile asks the management node for one self-update file whose
	// sha256 is the one the installed signed manifest lists (restore_release_file,
	// repair_release_files). The plane finds the published release that carries
	// those bytes, starting from the version named as a hint (the site's VERSION,
	// or "" when it cannot be read); the hint is never what decides. The caller
	// checks the bytes against the manifest; this only carries them. Nil where
	// the agent cannot ask. The file is one of SelfUpdateFiles: nothing else can
	// be named.
	FetchReleaseFile func(ctx context.Context, version, rel, sha256 string) ([]byte, error)

	// FetchRelease asks the management node for the published core archive of
	// one release and hands back the folder it was unpacked into, verified
	// before anything in it can run (release_archive.go: the compiled release
	// key, both ways, and the public log where its keys are held), with the
	// cleanup that removes it. Nil where this build cannot verify a release.
	// site_install installs a site from that tree and nothing else.
	FetchRelease func(ctx context.Context, version string) (root string, verifier ManifestVerifier, cleanup func(), err error)

	// PutBackPublishLeftovers puts back, in this machine's source checkout,
	// the files a publish that stopped part way left changed, when they are
	// all that differs from the last commit (the agent's publish_leftovers.go,
	// which runs git as the checkout's owner). putBack names what was put
	// back; leftAlone says why changes that are there were left as they are;
	// err is set when a put-back was begun and the checkout still differs, and
	// the publish must not run. It takes nothing from a job. Nil on a machine
	// with no site. The publisher's word calls it and no other.
	PutBackPublishLeftovers func(ctx context.Context) (putBack []string, leftAlone string, err error)

	// BuildOwnAgent builds this agent from the agent's own source, a fresh
	// copy of origin's main, and installs it on trial (the agent's
	// own_build.go, which compiles as the checkout's owner and never as
	// root). said is the job's output, line by line; installed is true when a
	// new binary went in and this process must exit for it to start; err says
	// which step refused. It takes nothing from a job. Nil on a machine with
	// no site. The word build_own_agent calls it and no other.
	BuildOwnAgent func(ctx context.Context) (said []string, installed bool, err error)

	// PlaneURL is the address of the management node this machine is enrolled
	// with, from its own identity: what a site this machine installs is told
	// to join, so no job can name another.
	PlaneURL func() (string, error)

	// Approval is how this node asks its OWN operator to authorize a
	// destructive job. Nil means it cannot ask, and a node that cannot ask
	// refuses every destructive job — see Execute. It is a field here, rather
	// than something a primitive reaches for, for the reason the type comment
	// gives: everything a primitive can touch is named in this struct, so
	// widening the boundary is a visible change rather than an import.
	Approval ApprovalGate

	// VictimCeremony builds the approval ceremony for a destructive primitive
	// whose approving party is NOT this machine's own site: the removal of a
	// container site on this host, where the site being destroyed renders the
	// approval on ITS own admin and answers with ITS own recovery key. The
	// returned cleanup releases the victim connection and may be nil.
	//
	// Set only on a machine in host posture (siteless). Nil everywhere else,
	// and a primitive that needs it refuses when it is nil — a machine with a
	// site of its own has no business destroying a co-resident one.
	VictimCeremony func(ctx context.Context, site string) (ApprovalStatement, ApprovalGate, func(), error)

	// MovedSiteProof builds the gate for decommission_moved_site: instead of
	// the victim's approval, this host's own proof that every name its vhost
	// gives the container reaches another server (specs/site_copy.md WP14).
	// Same shape as VictimCeremony, and the same posture rule: set only on a
	// siteless machine, nil everywhere else.
	MovedSiteProof func(ctx context.Context, site string) (ApprovalStatement, ApprovalGate, func(), error)

	// HeldSiteProof builds the gate for decommission_held_site: instead of
	// the victim's approval, this host's own hold on the container, standing
	// at least HeldSiteMinAge, with the container not running
	// (specs/hosting_paid_launch.md B1). Host posture only, as MovedSiteProof.
	HeldSiteProof func(ctx context.Context, site string) (ApprovalStatement, ApprovalGate, func(), error)

	// Siteless is true on a machine with no Joinery site of its own (a
	// container host). It decides one thing here: whose leave a machine word
	// that reads a log needs (log_access.go). It grants nothing else.
	Siteless bool

	// SiteLogAccess reads one co-resident container site's own
	// agent_log_access switch from that site's own database, for a word that
	// reads that site (Primitive.LogAccessSite). Nil means it cannot ask, and
	// such a word refuses. See site_log_access.go in the agent.
	SiteLogAccess func(ctx context.Context, site string) (bool, error)

	// MovedSiteCheck runs the same proof for moved_site_check and reports
	// it instead of enforcing it. Host posture only, as MovedSiteProof.
	MovedSiteCheck func(ctx context.Context, site string) (map[string]interface{}, error)

	// MoveToPlane asks another management node to adopt this machine while
	// the current connection stays up (move_to_plane): it stages a keypair for
	// that management node, files the join there and answers the fingerprint
	// the operator compares. The running agent finishes the move once it is
	// approved. Set on every posture; nil only in tests that never move.
	MoveToPlane func(ctx context.Context, planeURL, claimedName string) (map[string]interface{}, error)

	// DataRootEnrol enrols the encrypted data root with this machine's
	// management node as escrow holder (data_root_enrol): signed with the
	// unlock identity and the node key, the secret taken in answer and added
	// as a key slot. Nil only in tests that never enrol.
	DataRootEnrol func(ctx context.Context) (map[string]interface{}, error)

	// NodeID reads this machine's node id from its identity at the moment of
	// asking: a fact about the machine, like DBName, that grants nothing. A
	// function rather than a value because the node-id word changes it while
	// the agent runs, and site_quiet off over a copy must see the change.
	NodeID func() (int64, error)

	// StageNodeID writes this machine's identity again under another node id
	// and slug, with the same key, beside the live one: the node-id word's
	// half of a switch-over (take_node_id). It never touches the live
	// identity; the job loop promotes the staged one only after the management
	// node confirms it swapped the node rows. Nil on a machine that has not
	// joined.
	StageNodeID func(nodeID int64, slug string) error

	// Key is this machine's agent key, as the three things a site copy needs
	// from it (specs/site_copy.md WP4): its public half, a signature under a
	// domain the agent's request signature never uses, and opening what was
	// sealed to it. Nil, or an error, on a machine that has not joined. A
	// function for the reason NodeID is one: it is read at the moment of use.
	//
	// The private key stays in the agent's identity. A primitive can ask it
	// to sign a message that names its own domain, or to open a seal; it can
	// never hold the key, and so never send it anywhere.
	Key func() (NodeKey, error)

	// ExportApproval asks this machine's own operator to approve handing its
	// secrets to a copy (copy_export): the export scope of the one approval
	// mechanism, on this machine's own site, answered with its own recovery
	// key. Nil means it cannot ask, and copy_export refuses.
	ExportApproval ApprovalGate

	// CopyKeyHandoff asks this machine's own owner, on this machine's own
	// page, for what opens a chain key sealed to their recovery key: a copy
	// made from backups when its source is dead (copy_take_key). Nil means it
	// cannot ask, and copy_take_key refuses.
	CopyKeyHandoff KeyHandoff
}

// NodeKey is what a primitive may ask of this machine's agent key.
type NodeKey interface {
	// PublicKey is the Ed25519 public half: what the management node holds,
	// and what the owner approved this machine's join by.
	PublicKey() ed25519.PublicKey
	// SignDomain signs message, which must begin with domain and a newline.
	// The agent's own request domain is refused, so no primitive can ever
	// produce a signature the management node would take as this machine's.
	SignDomain(domain string, message []byte) ([]byte, error)
	// OpenKEMSealed opens what was sealed to this machine's X-Wing key
	// (AgentKEMDomain): a v2 seal under scope, made with the seed it holds
	// beside its identity.
	OpenKEMSealed(blob []byte, scope string) ([]byte, error)
}

// ScriptTree is the one answer to "which tree does this machine run scripts
// from, and which manifest speaks for it". A site root wins wherever there is
// one; a machine with no site uses the signed support bundle; a machine with
// neither gets an empty root. Every caller that resolves or vouches for a
// script goes through here — the runner and the node's own trust report on
// each poll — so the two can never disagree about which tree they mean.
func (e *ExecEnv) ScriptTree() (root string, verifier ManifestVerifier) {
	if e == nil {
		return "", nil
	}
	if e.SiteRoot != "" {
		return e.SiteRoot, e.Manifest
	}
	return e.ToolRoot, e.ToolManifest
}

// DBProvider hands back a usable database connection, or says why not.
type DBProvider func() (*sql.DB, error)

// Request is one job as the agent received it, after the transport has decided
// it is addressed to this node.
type Request struct {
	JobID     int64
	Primitive string
	Params    map[string]interface{}
}

// Execute runs one primitive job under a node-side policy.
//
// Order matters and is the whole point: the name is checked against the
// compiled-in vocabulary, then the class against the node's own policy, then
// the params against the primitive's declared shape — all before any primitive
// code runs. A wire string is never executed at any point in this function or
// anything it calls.
func Execute(ctx context.Context, env *ExecEnv, policy *Policy, req Request) (map[string]interface{}, error) {
	p, ok := Lookup(req.Primitive)
	if !ok {
		return nil, refusedf("this agent has no primitive named %q — its vocabulary is compiled in and cannot be extended from the wire", req.Primitive)
	}

	if err := policy.Accepts(p.Class); err != nil {
		return nil, err
	}

	// IS THIS SITE QUIET? A question about the machine's state, not the job,
	// so it is answered beside the policy: a dormant copy or a frozen source
	// runs read-only words and the words that declare its reason, and refuses
	// the rest before their parameters are read (site_state.go).
	if err := quietAllows(env, p); err != nil {
		return nil, err
	}

	// HAS THE OWNER LEFT LOG ACCESS ON? Answered here, beside the policy check
	// and ahead of the parameters, because it is a question about this node's
	// standing instruction and not about the job: a word the owner has switched
	// off is refused whatever it was asked to read, and the refusal says so
	// rather than naming whichever parameter happened to be wrong.
	//
	// The rule itself lives in log_access.go and is not repeated here. Fail
	// closed: a switch that cannot be read at all reads OFF.
	if p.RequiresLogAccess && p.LogAccessSite == "" {
		if err := requireLogAccessFor(ctx, env, p); err != nil {
			return nil, err
		}
	}

	// CAN this node be asked at all? A question about the node and the binary,
	// not about the job, so it is answered here beside the policy check and
	// ahead of the parameters. A machine that cannot reach its own operator
	// refuses every destructive job, and says that rather than reporting
	// whichever parameter happened to be wrong.
	//
	// Nil is never "nobody objected". A build that forgot to wire the gate, or
	// a deployment that could not reach the database to ask, is a machine that
	// does not restore.
	if p.Class == ClassDestructive {
		if p.Ceremony == nil && (env == nil || env.Approval == nil) {
			return nil, refusedf("this node has no way to ask its own operator to approve a %s, "+
				"so it will not run one", p.Name)
		}
		if p.Ceremony == nil && p.Describe == nil {
			// Register refuses to build such a primitive, so reaching this is a
			// broken binary rather than a bad job. Refuse anyway: an
			// unapprovable destructive primitive must never fall through to
			// running.
			return nil, refusedf("primitive %q is destructive but cannot say what it would do, "+
				"so there is nothing an operator could approve", p.Name)
		}
	}

	params, err := ValidateUpTo(p.Params, req.Params, p.paramsLimit())
	if err != nil {
		return nil, err
	}

	// The node's own deadline on its own work. Applied after validation, so a
	// refusal is never delayed by it, and applied to embedded and script
	// primitives alike: before this, RemoteSource handed both the agent's ROOT
	// context, so a wedged transfer was bounded only by whatever the script
	// bounded itself with, and an embedded primitive by nothing at all.
	//
	// IT COVERS THE APPROVAL WAIT TOO, and that placement is load-bearing. A
	// destructive job is claimed and then HELD while a person at this machine
	// answers a challenge, and the plane's claim budget bounds the whole claim,
	// not the work inside it. With the deadline started after the approval
	// instead, a restore could spend the full approval window AND then the full
	// work budget — over the plane's ceiling — and the plane would hand the job
	// out a second time while the first copy was still restoring. Two concurrent
	// restores is the one thing in this vocabulary that destroys what it was
	// recovering. Each restore primitive's declared Timeout therefore includes
	// ApprovalWindow, and the two numbers have to stay on the same side of this
	// line.
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	// Counted as running until it returns, against this deadline, so the
	// liveness watch can tell a long word from a hung one (inflight.go).
	if deadline, ok := ctx.Deadline(); ok {
		defer trackRun(p.Name, deadline)()
	}
	// The job's id travels in the context, for a word that stages something
	// on this site's own page bound to its job (copy_take_key).
	ctx = WithJobID(ctx, req.JobID)

	// On a machine with no site a machine log word runs without a switch,
	// except for the calls it names as reading the sites' data rather than the
	// host's: there is nobody here who could allow those.
	if p.RequiresLogAccess && p.LogAccessSite == "" && p.SitelessRefuses != nil && p.Machine && env != nil && env.Siteless {
		if reason := p.SitelessRefuses(params); reason != "" {
			return nil, refusedf("%s", reason)
		}
	}

	// A word that reads one container site on this host asks THAT site's own
	// switch. After validation, because the question names the site; inside
	// the word's deadline and counted as running, because the question goes
	// to a database the container controls, which may never answer; and
	// before anything is read.
	if p.RequiresLogAccess && p.LogAccessSite != "" {
		if err := requireSiteLogAccess(ctx, env, params.String(p.LogAccessSite)); err != nil {
			return nil, err
		}
	}

	// THE APPROVAL ITSELF, for anything that destroys. After validation,
	// because the statement the operator approves is composed from validated
	// parameters — nobody should be shown an approval screen for a job the node
	// was going to reject anyway — and before any primitive code runs, because
	// the whole point is that nothing happens until a human on this machine
	// says so.
	//
	// Deliberately NOT inside Policy.Accepts. That answers a question about a
	// CLASS and has no job, no parameters and no way to reach the node's own
	// state; folding the approval into it would have meant either approving a
	// class in the abstract or giving the policy a dependency on everything.
	if p.Class == ClassDestructive {
		var statement ApprovalStatement
		var gate ApprovalGate
		if p.Ceremony != nil {
			// The victim's own ceremony: statement and gate from the same
			// connection to the party whose data this destroys. A ceremony
			// that cannot be built is a job that does not run.
			var cleanup func()
			var err error
			statement, gate, cleanup, err = p.Ceremony(ctx, env, params)
			if err != nil {
				return nil, err
			}
			if cleanup != nil {
				defer cleanup()
			}
			if gate == nil {
				return nil, refusedf("primitive %q produced no approval gate, so there is no one "+
					"to ask — it will not run", p.Name)
			}
		} else {
			var err error
			statement, err = p.Describe(ctx, env, params)
			if err != nil {
				return nil, err
			}
			gate = env.Approval
		}
		if err := gate.Require(ctx, req.JobID, statement); err != nil {
			return nil, err
		}
	}

	if p.Script != nil {
		return runScriptPrimitive(ctx, env, p, params)
	}

	if env == nil {
		return nil, refusedf("primitive %q has no execution environment", p.Name)
	}
	return p.Run(ctx, env, params)
}

// siteDomain is the site's domain now, or "" where there is none.
func (e *ExecEnv) siteDomain() string {
	if e == nil || e.SiteDomain == nil {
		return ""
	}
	return e.SiteDomain()
}
