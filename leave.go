package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Node-side disconnect (decision A7's symmetry): the machine being managed can
// end the arrangement without the plane's cooperation. The local admin page
// writes the managed setting agent_leave_request; this watcher — running only
// while the agent is connected — honours it: one best-effort signed goodbye so
// the plane forgets this node's key immediately, then the identity is deleted
// and the agent restarts into local-only service. The goodbye failing changes
// nothing: leaving is unilateral, and a plane that missed it simply sees the
// agent go silent until someone disconnects the node there too.

const (
	pathLeave = "/api/v1/agent/leave"

	// settingLeaveRequest is written by the admin page: {"requested_time"}.
	// Any non-empty value is the instruction — there is nothing to negotiate.
	settingLeaveRequest = "agent_leave_request"

	leaveCheckInterval = 5 * time.Second
)

// LeaveWatcher waits for the local admin page to ask for a disconnect.
type LeaveWatcher struct {
	db       *DB
	identity *NodeIdentity
	jobLock  *sync.Mutex
}

// Run loops until a leave request arrives or the context ends.
func (w *LeaveWatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(leaveCheckInterval):
		}

		value, err := readAgentSetting(w.db, settingLeaveRequest)
		if err != nil || strings.TrimSpace(value) == "" {
			continue
		}

		log.Printf("leave: the local admin asked to disconnect from %s", w.identity.PlaneURL)

		// Taken and never released: a job mid-run finishes first, no new one
		// starts, and the next thing this process does after leaving is exit.
		w.jobLock.Lock()

		if err := performLeave(ctx, newPlaneClient(w.identity.TLSInsecure), w.identity); err != nil {
			// The identity is still on disk, so the connection still stands;
			// the request stays recorded and the next tick tries again.
			log.Printf("ERROR: leave: %v", err)
			w.jobLock.Unlock()
			continue
		}

		// The identity is already gone, so a crash between these writes leaves
		// only stale settings — and a disconnected agent clears those on start.
		_ = writeAgentSetting(w.db, settingLeaveRequest, "")
		_ = writeAgentSetting(w.db, settingJoinState, "")

		log.Printf("leave: disconnected — restarting into local-only service")
		cleanExit()
	}
}

// sendGoodbye is the signed goodbye. It says where this machine is going:
// movedTo is the management node a finished move joined, and "" for a plain
// leave. The management node counts a goodbye as one it asked for only when
// the address named is the one it asked the machine to move to, so a leave
// that merely follows an unanswered move is not taken for that move. A
// management node from before the field refuses a body carrying it (HTTP
// 400), and only then is the goodbye said once more without it. Any other
// failure is returned: said again without the field, a new agent's plain
// leave would read as one from an agent too old to say.
func sendGoodbye(ctx context.Context, client *http.Client, id *NodeIdentity, movedTo string) error {
	body, _ := json.Marshal(map[string]interface{}{"node_id": id.NodeID, "moved_to": movedTo})
	_, err := signedPlanePost(ctx, client, id, pathLeave, body)
	var refused *planeStatusError
	if err == nil || !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
		return err
	}
	body, _ = json.Marshal(map[string]interface{}{"node_id": id.NodeID})
	_, err = signedPlanePost(ctx, client, id, pathLeave, body)
	return err
}

// performLeave is the disconnect itself: one best-effort signed goodbye, then
// the identity (and any staged keypair) is deleted. Separate from the watcher
// so the boundary is testable without a database. The only failure it can
// return is the one that matters — an identity still on disk, which would mean
// restarting into a connection the admin just ended.
func performLeave(ctx context.Context, client *http.Client, id *NodeIdentity) error {
	if err := sendGoodbye(ctx, client, id, ""); err != nil {
		log.Printf("leave: could not tell %s this node is leaving (leaving anyway — disconnect it on that side too): %v",
			id.PlaneURL, err)
	} else {
		log.Printf("leave: %s was told, and forgets this node's key", id.PlaneURL)
	}

	if err := os.Remove(IdentityPath()); err != nil {
		return err
	}
	discardStagedIdentity()
	return nil
}

// clearStaleLeaveRequest runs when the agent starts DISCONNECTED: a leave
// request that outlived its disconnect (or was written while there was nothing
// to leave) must not ambush the next join.
func clearStaleLeaveRequest(db *DB) {
	value, err := readAgentSetting(db, settingLeaveRequest)
	if err != nil || strings.TrimSpace(value) == "" {
		return
	}
	_ = writeAgentSetting(db, settingLeaveRequest, "")
}

// identityCheckInterval is how often a connected agent looks at its credential.
const identityCheckInterval = 5 * time.Second

// IdentityWatcher restarts a connected agent whose credential went away or
// was replaced behind its back: `joinery-agent leave` at a terminal runs in
// another process and deletes the file this one connected with. Kept running
// on the identity it loaded at start, the agent polls a plane that has
// forgotten it into a 401 with backoff, and a join asked for after the leave
// (staged for this process to finish) waits for a restart nobody makes. On
// restart it starts from what is on disk: disconnected, or the new credential.
type IdentityWatcher struct {
	identity *NodeIdentity
	jobLock  *sync.Mutex
	path     string
	interval time.Duration
	exit     func()
}

// Run loops until the credential is not this process's, then exits.
func (w *IdentityWatcher) Run(ctx context.Context) {
	interval := w.interval
	if interval <= 0 {
		interval = identityCheckInterval
	}
	path := w.path
	if path == "" {
		path = IdentityPath()
	}
	exit := w.exit
	if exit == nil {
		exit = cleanExit
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		if identityStillOurs(path, w.identity) {
			continue
		}
		// A job mid-run finishes first, and none starts after.
		w.jobLock.Lock()
		log.Printf("the credential at %s is gone or replaced (a leave or a join at the terminal): restarting into what is on disk", path)
		exit()
		return
	}
}

// identityStillOurs is false only when the file is gone or names another key.
// A read that fails for another reason keeps the agent as it is: a restart
// would not read it any better.
func identityStillOurs(path string, id *NodeIdentity) bool {
	cur, err := LoadIdentity(path)
	if err != nil {
		return true
	}
	return cur != nil && cur.PublicKey == id.PublicKey && cur.NodeID == id.NodeID && sameHolder(cur.PlaneURL, id.PlaneURL)
}
