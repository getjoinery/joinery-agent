package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"joinery-agent/primitives"
)

// Node-initiated join (spec Phase 1.5, decision A6): enrollment shares NO
// secret. The site admin enters a management node's URL on the local admin
// page; the web tier records that ask in the settings table; this watcher —
// running as root — generates the keypair, sends the join request carrying
// only the PUBLIC half, and polls until a human on the management node
// approves it after comparing fingerprints across the two screens.
//
// The division of custody is the point: the web tier only ever holds a URL,
// the wire only ever carries the public key, and the private half is born and
// dies in root-owned files on this machine.

const (
	pathJoin       = "/api/v1/agent/join"
	pathJoinStatus = "/api/v1/agent/join_status"

	// settingJoinRequest is written by the admin page: {"url", "requested_time"}.
	// settingJoinState is written back by this watcher and rendered by that page.
	settingJoinRequest = "agent_join_request"
	settingJoinState   = "agent_join_state"

	joinCheckInterval = 5 * time.Second
	joinPollInterval  = 10 * time.Second

	// stagedIdentityFileName holds the keypair between asking and approval,
	// so a restart mid-join keeps the same fingerprint the human is comparing.
	stagedIdentityFileName = "node_identity.staged.json"
)

// Fingerprint is the short fingerprint both admin panels display: the first 16
// hex characters of SHA-256 over the RAW public key bytes. The management node
// computes the identical value — the contract is pinned by tests on both sides.
func Fingerprint(rawPublicKey []byte) string {
	sum := sha256.Sum256(rawPublicKey)
	return hex.EncodeToString(sum[:])[:16]
}

// stagedIdentity is the keypair while it awaits approval. Not yet an identity —
// it names no node.
type stagedIdentity struct {
	PlaneURL      string `json:"plane_url"`
	PublicKey     string `json:"public_key"`
	PrivateKey    string `json:"private_key"`
	RequestedTime string `json:"requested_time"`
	// ClaimedName is what this machine asked to be called on the plane (the
	// CLI's --name, else the hostname at the time of the ask), kept so a
	// renewal presents the same name the operator is looking for.
	ClaimedName string `json:"claimed_name,omitempty"`
	// Moving marks an ask the CURRENT management node made for this machine
	// to move to another one (move_to_plane): the identity on disk stays in
	// use until MoveWatcher sees this one approved.
	Moving bool `json:"moving,omitempty"`
}

func stagedIdentityPath() string {
	return filepath.Join(filepath.Dir(IdentityPath()), stagedIdentityFileName)
}

func loadStagedIdentity() *stagedIdentity {
	raw, err := os.ReadFile(stagedIdentityPath())
	if err != nil {
		return nil
	}
	var s stagedIdentity
	if json.Unmarshal(raw, &s) != nil || s.PublicKey == "" || s.PrivateKey == "" {
		return nil
	}
	return &s
}

func (s *stagedIdentity) save() error {
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := stagedIdentityPath() + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, stagedIdentityPath())
}

func discardStagedIdentity() {
	_ = os.Remove(stagedIdentityPath())
}

// JoinWatcher waits for the admin page to name a management node, performs the
// join, and starts the remote source once approved.
type JoinWatcher struct {
	cfg          *Config
	db           *DB
	jobLock      jobLocker
	agentVersion string
}

// Run loops until an approval turns into a running remote source, or the
// context ends. Every failure is a state the admin page can render, never a
// fatal — an agent that cannot join must keep serving its local queue.
func (w *JoinWatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(joinCheckInterval):
		}

		// The CLI path may have finished a join in the meantime — the staged
		// watcher stores the credential and starts the source. This watcher
		// then has nothing left to do, and must not answer a later ask from
		// the admin page by joining a second plane over a live credential.
		identity, err := LoadIdentity(IdentityPath())
		if err == nil && identity != nil {
			return
		}
		if err == nil {
			clearUnbackedConnection(w.db)
		}

		request := w.readJoinRequest()
		if request == nil {
			continue
		}

		if w.attemptJoin(ctx, request) {
			return
		}
	}
}

// clearUnbackedConnection empties a "connected" join state on a machine that
// holds no credential. The Management Node page renders that state as this
// site's connection, and only a connected agent keeps it true
// (keepConnectionReported); a machine with no identity file is connected to
// nothing, so such a report arrived with a copied or restored database and
// names another machine's connection. It is cleared the way the page's own
// Cancel clears it. Called only when the identity file is absent, never when
// it exists but cannot be read, which is a fault to show, not a disconnection.
func clearUnbackedConnection(db *DB) bool {
	current, err := readAgentSetting(db, settingJoinState)
	if err != nil || !joinStateClaimsConnection(current) {
		return false
	}
	if writeAgentSetting(db, settingJoinState, "") != nil {
		return false
	}
	log.Printf("join: cleared a connected report this machine holds no credential for: %s", current)
	return true
}

// joinStateClaimsConnection: the recorded join state says connected.
func joinStateClaimsConnection(raw string) bool {
	var st map[string]interface{}
	if json.Unmarshal([]byte(raw), &st) != nil {
		return false
	}
	return st["status"] == "connected"
}

type joinRequest struct {
	URL           string `json:"url"`
	RequestedTime string `json:"requested_time"`
}

func (w *JoinWatcher) readJoinRequest() *joinRequest {
	value, err := w.readSetting(settingJoinRequest)
	if err != nil || strings.TrimSpace(value) == "" {
		return nil
	}
	var r joinRequest
	if json.Unmarshal([]byte(value), &r) != nil || strings.TrimSpace(r.URL) == "" {
		return nil
	}
	r.URL = strings.TrimRight(strings.TrimSpace(r.URL), "/")
	return &r
}

// attemptJoin drives one request to a terminal state. Returns true when the
// join was approved and the remote source is running.
func (w *JoinWatcher) attemptJoin(ctx context.Context, request *joinRequest) bool {
	staged := loadStagedIdentity()
	// A staged keypair belongs to one ask. A different URL, or a NEWER ask
	// (the admin cancelled and asked again — possibly after a rejection),
	// gets a fresh keypair, so a rejected key is never re-presented.
	if staged != nil && (staged.PlaneURL != request.URL || staged.RequestedTime != request.RequestedTime) {
		discardStagedIdentity()
		staged = nil
	}
	if staged == nil {
		pub, priv, err := GenerateIdentityKeys()
		if err != nil {
			w.writeJoinState(map[string]interface{}{
				"status": "error", "url": request.URL,
				"error": "could not generate a keypair: " + err.Error(),
			})
			return false
		}
		staged = &stagedIdentity{
			PlaneURL:      request.URL,
			PublicKey:     pub,
			PrivateKey:    priv,
			RequestedTime: request.RequestedTime,
		}
		if err := staged.save(); err != nil {
			w.writeJoinState(map[string]interface{}{
				"status": "error", "url": request.URL,
				"error": "could not store the staged keypair: " + err.Error(),
			})
			return false
		}
	}

	rawPub, err := base64.StdEncoding.DecodeString(staged.PublicKey)
	if err != nil {
		discardStagedIdentity()
		return false
	}
	fingerprint := Fingerprint(rawPub)

	hostname := w.claimedName()
	log.Printf("join: asking %s to adopt this node (key %s) as %q", request.URL, fingerprint, hostname)

	sendJoin := true
	for {
		select {
		case <-ctx.Done():
			return false
		default:
		}

		// The admin can cancel (or replace) the ask at any moment; honour it
		// between polls rather than at the next restart.
		current := w.readJoinRequest()
		if current == nil || current.URL != request.URL || current.RequestedTime != request.RequestedTime {
			log.Printf("join: the request for %s was withdrawn", request.URL)
			return false
		}

		status, err := w.callJoin(ctx, request.URL, staged, hostname, sendJoin)
		if err != nil {
			w.writeJoinState(map[string]interface{}{
				"status": "error", "url": request.URL, "fingerprint": fingerprint,
				"error": err.Error(),
			})
			select {
			case <-ctx.Done():
				return false
			case <-time.After(joinPollInterval):
			}
			continue
		}
		sendJoin = false

		switch status.Status {
		case "pending":
			w.writeJoinState(map[string]interface{}{
				"status": "pending", "url": request.URL, "fingerprint": fingerprint,
			})
		case "expired", "unknown":
			// Renew by re-sending the join itself.
			sendJoin = true
		case "rejected":
			log.Printf("join: %s rejected this node's request", request.URL)
			w.writeJoinState(map[string]interface{}{
				"status": "rejected", "url": request.URL, "fingerprint": fingerprint,
			})
			// The key was declined; it is never presented again. The recorded
			// request is cleared so a fresh ask is unmistakably fresh.
			discardStagedIdentity()
			w.writeSetting(settingJoinRequest, "")
			return false
		case "approved":
			return w.promote(ctx, request, staged, status, fingerprint)
		default:
			w.writeJoinState(map[string]interface{}{
				"status": "error", "url": request.URL, "fingerprint": fingerprint,
				"error": fmt.Sprintf("the management node answered with an unknown status %q", status.Status),
			})
		}

		select {
		case <-ctx.Done():
			return false
		case <-time.After(joinPollInterval):
		}
	}
}

// promote turns an approval into the node identity and starts the remote source.
func (w *JoinWatcher) promote(ctx context.Context, request *joinRequest, staged *stagedIdentity, status *joinStatusResponse, fingerprint string) bool {
	if status.NodeID <= 0 {
		w.writeJoinState(map[string]interface{}{
			"status": "error", "url": request.URL, "fingerprint": fingerprint,
			"error": "the management node approved without naming a node",
		})
		return false
	}

	identity, err := identityFromApproval(request.URL, staged, status, w.cfg.PlaneTLSInsecure)
	if err != nil {
		w.writeJoinState(map[string]interface{}{
			"status": "error", "url": request.URL, "fingerprint": fingerprint,
			"error": "the staged keypair is unusable: " + err.Error(),
		})
		discardStagedIdentity()
		w.writeSetting(settingJoinRequest, "")
		return false
	}
	if err := identity.Save(IdentityPath()); err != nil {
		w.writeJoinState(map[string]interface{}{
			"status": "error", "url": request.URL, "fingerprint": fingerprint,
			"error": "approved, but the identity could not be stored: " + err.Error(),
		})
		return false
	}
	discardStagedIdentity()
	w.writeSetting(settingJoinRequest, "")
	w.writeJoinState(map[string]interface{}{
		"status": "connected", "url": request.URL, "fingerprint": fingerprint,
		"node_id": status.NodeID, "node_slug": status.NodeSlug,
	})

	log.Printf("join: approved — this is node #%d (%s) of %s; credential stored at %s",
		status.NodeID, status.NodeSlug, request.URL, IdentityPath())

	source := startRemoteSource(w.cfg, w.db, w.jobLock, w.agentVersion)
	if source != nil {
		// Connected mid-process: start what main() starts for an agent that
		// boots connected.
		startConnectedWatchers(ctx, w.cfg, w.db, w.jobLock, w.agentVersion, source.identity)
	}
	return source != nil
}

// identityFromApproval turns an approved join into the node identity. The
// hydrate() call is load-bearing: an identity that cannot sign is not an
// identity, and the freshly enrolled one must be able to sign IMMEDIATELY —
// the token-era enrollment once skipped this and the first claim panicked.
func identityFromApproval(planeURL string, staged *stagedIdentity, status *joinStatusResponse, tlsInsecure bool) (*NodeIdentity, error) {
	identity := &NodeIdentity{
		PlaneURL:    planeURL,
		NodeID:      status.NodeID,
		NodeSlug:    status.NodeSlug,
		PublicKey:   staged.PublicKey,
		PrivateKey:  staged.PrivateKey,
		PairedTime:  nowRFC3339(),
		PollSeconds: status.PollInterval,
		TLSInsecure: tlsInsecure,
	}
	if err := identity.hydrate(); err != nil {
		return nil, err
	}
	return identity, nil
}

type joinStatusResponse struct {
	Status       string `json:"status"`
	Fingerprint  string `json:"fingerprint"`
	NodeID       int64  `json:"node_id"`
	NodeSlug     string `json:"node_slug"`
	PollInterval int    `json:"poll_interval"`
}

// claimedName is what a site-driven ask calls this machine on the plane.
//
// A machine carrying a site claims the SITE's name — the site root's directory
// name, which is what its operator, its installer and its plane already call
// it. A siteless machine claims its OS hostname where that names it, and
// otherwise its address (the docker installer names those explicitly through
// the CLI's --name). Found live: a bare-metal site on a fresh cloud instance
// whose hostname was "localhost" asked to join as "localhost", and the
// operator approving it had to match a fingerprint against a name that named
// nothing; a shared host joined from the CLI did the same (B54).
func (w *JoinWatcher) claimedName() string {
	return claimedNameFor(func() string {
		if w.cfg == nil {
			return ""
		}
		return w.cfg.SiteRoot
	}())
}

func claimedNameFor(siteRoot string) string {
	if siteRoot != "" {
		base := filepath.Base(filepath.Clean(siteRoot))
		if base != "" && base != "." && base != string(filepath.Separator) {
			return base
		}
	}
	hostname, _ := os.Hostname()
	if meaningfulHostname(hostname) {
		return hostname
	}
	if addrs := machineAddresses(); len(addrs) > 0 {
		return "machine at " + addrs[0]
	}
	return hostname
}

// joinAddressRefusal says why a management node may not be asked at this
// address, or "". Its answers run as root here and carry no signature of their
// own, so the connection has to say who is speaking: https does. Plain http is
// for a test network, and only where the address itself is a private one. A
// name is not enough, for whoever sits on the path also answers for the name.
func joinAddressRefusal(planeURL string) string {
	u, err := url.Parse(planeURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Sprintf("the management node must be a full address that begins with https://, not %q", planeURL)
	}
	if u.Scheme == "https" || u.Hostname() == "localhost" {
		return ""
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		ip = ip.Unmap()
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || sharedRange.Contains(ip) {
			return ""
		}
	}
	return fmt.Sprintf("the management node's address must begin with https:// (%s). "+
		"Over http anybody on the way could answer in its place and run commands on this machine; "+
		"http is accepted only for a private IP address on a test network", planeURL)
}

// sharedRange is carrier-grade NAT, where a tailnet's addresses are.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

// callJoin sends the join (first ask, or renewal) or the lighter status poll.
func (w *JoinWatcher) callJoin(ctx context.Context, planeURL string, staged *stagedIdentity, hostname string, sendJoin bool) (*joinStatusResponse, error) {
	if why := joinAddressRefusal(planeURL); why != "" {
		return nil, errors.New(why)
	}
	var path string
	var payload map[string]interface{}
	if sendJoin {
		path = pathJoin
		payload = map[string]interface{}{
			"claimed_name":     hostname,
			"agent_public_key": staged.PublicKey,
			"agent_version":    w.agentVersion,
			// Every address this machine answers on. The plane sees only
			// the one the request came from, and on a dual-stack box that
			// is the IPv6 one while the placement record everything else
			// keys on carries the IPv4; without this list the plane minted
			// a second placement for the same machine.
			"addresses": machineAddresses(),
		}
		if root := joinWebRoot(w.cfg); root != "" {
			payload["web_root"] = root
		}
		if w.cfg != nil && reportsContainer(!w.cfg.Siteless) {
			payload["container"] = true
		}
		// The site's own domain, so the person approving sees who is asking
		// and not only the site's directory name.
		if domain := currentSiteDomain(w.cfg); domain != "" {
			payload["site_domain"] = domain
		}
	} else {
		path = pathJoinStatus
		payload = map[string]interface{}{
			"agent_public_key": staged.PublicKey,
		}
	}

	url := planeURL + path
	data, err := w.postJoin(ctx, planeURL, url, payload)
	if err != nil && payload["site_domain"] != nil && strings.Contains(err.Error(), undeclaredSiteDomain) {
		// A management node older than the field refuses a join that carries
		// it; the join matters more than the domain.
		delete(payload, "site_domain")
		data, err = w.postJoin(ctx, planeURL, url, payload)
	}
	if err != nil {
		return nil, err
	}
	var status joinStatusResponse
	if err := json.Unmarshal(data, &status); err != nil {
		return nil, fmt.Errorf("the management node sent an unreadable join response: %w", err)
	}
	return &status, nil
}

// undeclaredSiteDomain is how a management node that does not know the
// site_domain field refuses a join carrying it.
const undeclaredSiteDomain = "undeclared field: site_domain"

// postJoin sends one join or status request and returns the answer's data.
func (w *JoinWatcher) postJoin(ctx context.Context, planeURL, url string, payload map[string]interface{}) (json.RawMessage, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := newPlaneClient(w.cfg.PlaneTLSInsecure).Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the management node at %s: %w", planeURL, err)
	}
	defer resp.Body.Close()

	return readCappedEnvelope(resp, url)
}

// runsInContainer answers whether this process runs inside a site's container,
// Docker's or the site container engine's (primitives.RunsInContainer). A
// variable so a test can say either.
var runsInContainer = func() bool {
	return primitives.RunsInContainer()
}

// reportsContainer is whether the join and the claim say "container": a site
// agent inside one. It is what lets the plane group the site under its
// container host the way a site it created itself is. A machine with no site says
// nothing; a host's own agent is not a container site.
func reportsContainer(hasSite bool) bool {
	return hasSite && runsInContainer()
}

// joinWebRoot is the public_html directory a join names, so the plane makes a
// node that hosts a site: a node with no web root gets no backup and no
// recovery-key report. A siteless machine names none.
func joinWebRoot(cfg *Config) string {
	if cfg == nil || cfg.Siteless {
		return ""
	}
	return cfg.WebRoot
}

// ── Settings-table plumbing ──
//
// The settings table is the handoff surface between the web tier and this
// root agent — the one storage both can already reach on every install. The
// rows are declared managed in settings.json and seeded from there; the
// UPSERT below matches Setting::put's, so a write works even in the gap
// between new code arriving and update_database seeding the rows.

func (w *JoinWatcher) readSetting(name string) (string, error) {
	return readAgentSetting(w.db, name)
}

func (w *JoinWatcher) writeSetting(name, value string) {
	_ = writeAgentSetting(w.db, name, value)
}

func readAgentSetting(db *DB, name string) (string, error) {
	var value sql.NullString
	err := db.SQL().QueryRow(
		"SELECT stg_value FROM stg_settings WHERE stg_name = $1", name).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return value.String, nil
}

func writeAgentSetting(db *DB, name, value string) error {
	_, err := db.SQL().Exec(
		`INSERT INTO stg_settings (stg_name, stg_value, stg_usr_user_id, stg_create_time, stg_update_time, stg_group_name)
		 VALUES ($1, $2, 1, NOW(), NOW(), 'general')
		 ON CONFLICT (stg_name) DO UPDATE SET stg_value = EXCLUDED.stg_value, stg_update_time = NOW()`,
		name, value)
	if err != nil {
		log.Printf("settings: could not write %s: %v", name, err)
	}
	return err
}

func (w *JoinWatcher) writeJoinState(state map[string]interface{}) {
	state["updated_time"] = gmNow()
	body, err := json.Marshal(state)
	if err != nil {
		return
	}
	w.writeSetting(settingJoinState, string(body))
}

func gmNow() string {
	return time.Now().UTC().Format("2006-01-02 15:04:05")
}
