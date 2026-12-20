package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Leaving is unilateral: the disconnect the local admin asked for happens on
// this machine whatever the plane does. The goodbye is a courtesy that lets the
// plane forget the key immediately instead of watching the agent go silent.

func TestLeaveSendsOneSignedGoodbyeAndDeletesTheIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_IDENTITY_PATH", filepath.Join(dir, "node_identity.json"))

	var gotPath, gotNode, gotSig, gotTimestamp, gotNonce string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotPath = req.URL.Path
		gotNode = req.Header.Get("X-Joinery-Agent-Node")
		gotSig = req.Header.Get("X-Joinery-Agent-Signature")
		gotTimestamp = req.Header.Get("X-Joinery-Agent-Timestamp")
		gotNonce = req.Header.Get("X-Joinery-Agent-Nonce")
		gotBody, _ = io.ReadAll(req.Body)
		w.Write([]byte(`{"api_version":"1.0","data":{"left":true}}`))
	}))
	defer server.Close()

	id := testIdentity(t, server.URL, 42)
	if err := id.Save(IdentityPath()); err != nil {
		t.Fatal(err)
	}

	if err := performLeave(context.Background(), server.Client(), id); err != nil {
		t.Fatalf("leave: %v", err)
	}

	if gotPath != pathLeave {
		t.Errorf("goodbye went to %q, want %q", gotPath, pathLeave)
	}
	if gotNode != "42" {
		t.Errorf("goodbye names node %q, want 42", gotNode)
	}
	// A plain leave says it is going nowhere: the field is there, and empty.
	var said map[string]interface{}
	_ = json.Unmarshal(gotBody, &said)
	if to, ok := said["moved_to"]; !ok || to != "" {
		t.Errorf("a plain leave must carry an empty moved_to, body %s", gotBody)
	}

	// The goodbye is a real signed request — the plane must be able to verify
	// only the key holder said it, or anyone could disconnect anyone.
	sum := sha256.Sum256(gotBody)
	message := SigningMessage("POST", pathLeave, 42, gotTimestamp, gotNonce, hex.EncodeToString(sum[:]))
	sig, err := base64.StdEncoding.DecodeString(gotSig)
	if err != nil {
		t.Fatal(err)
	}
	rawPub, _ := base64.StdEncoding.DecodeString(id.PublicKey)
	if !ed25519.Verify(ed25519.PublicKey(rawPub), []byte(message), sig) {
		t.Fatal("the goodbye's signature does not verify against the node's public half")
	}

	if _, err := os.Stat(IdentityPath()); !os.IsNotExist(err) {
		t.Fatal("the identity survived the leave — a restart would reconnect to a plane the admin just left")
	}
}

func TestLeaveIsUnilateralWhenThePlaneIsUnreachable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_IDENTITY_PATH", filepath.Join(dir, "node_identity.json"))

	// A server that is already gone: the goodbye cannot be delivered.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {}))
	planeURL := server.URL
	server.Close()

	id := testIdentity(t, planeURL, 7)
	if err := id.Save(IdentityPath()); err != nil {
		t.Fatal(err)
	}

	if err := performLeave(context.Background(), &http.Client{}, id); err != nil {
		t.Fatalf("leave must not depend on the plane's cooperation: %v", err)
	}
	if _, err := os.Stat(IdentityPath()); !os.IsNotExist(err) {
		t.Fatal("the identity survived a leave the plane never heard")
	}
}

func TestLeaveDiscardsAStagedKeypairToo(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_IDENTITY_PATH", filepath.Join(dir, "node_identity.json"))

	id := testIdentity(t, "http://127.0.0.1:1", 9)
	if err := id.Save(IdentityPath()); err != nil {
		t.Fatal(err)
	}
	staged := &stagedIdentity{PlaneURL: "http://127.0.0.1:1", PublicKey: "p", PrivateKey: "k"}
	if err := staged.save(); err != nil {
		t.Fatal(err)
	}

	if err := performLeave(context.Background(), &http.Client{}, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stagedIdentityPath()); !os.IsNotExist(err) {
		t.Fatal("a staged keypair survived the leave")
	}
}

// A join that was rejected or never answered leaves only a staged keypair; the
// rejection message names `leave` as the way to drop it.
func TestLeaveWithNoConnectionDiscardsAStagedKeypair(t *testing.T) {
	t.Setenv("AGENT_IDENTITY_PATH", filepath.Join(t.TempDir(), "node_identity.json"))
	staged := &stagedIdentity{PlaneURL: "http://127.0.0.1:1", PublicKey: "p", PrivateKey: "k"}
	if err := staged.save(); err != nil {
		t.Fatal(err)
	}
	if code := cliLeave(); code != 0 {
		t.Fatalf("leave exited %d", code)
	}
	if _, err := os.Stat(stagedIdentityPath()); !os.IsNotExist(err) {
		t.Fatal("the staged keypair survived the leave")
	}
}

// A leave at the terminal runs in another process: the running agent sees
// its credential gone and restarts into what is on disk, so it stops polling
// a plane that forgot it and a join asked for after the leave gets finished
// (B33). A credential replaced under it is the same. Its own stays.
func TestIdentityWatcherRestartsWhenTheCredentialGoes(t *testing.T) {
	t.Setenv("AGENT_IDENTITY_PATH", filepath.Join(t.TempDir(), "node_identity.json"))
	id := connectedTo(t, "https://plane.example", 7)

	run := func() chan struct{} {
		exited := make(chan struct{}, 1)
		w := &IdentityWatcher{identity: id, jobLock: &sync.Mutex{}, interval: 10 * time.Millisecond,
			exit: func() { exited <- struct{}{} }}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		t.Cleanup(cancel)
		go w.Run(ctx)
		return exited
	}

	exited := run()
	select {
	case <-exited:
		t.Fatal("restarted while its own credential is in place")
	case <-time.After(100 * time.Millisecond):
	}

	if err := os.Remove(IdentityPath()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("the credential is gone and the agent did not restart")
	}

	other := connectedTo(t, "https://plane.example", 8)
	if identityStillOurs(IdentityPath(), id) || !identityStillOurs(IdentityPath(), other) {
		t.Fatal("a credential for another node is not this process's; its own is")
	}
}

// A management node from before moved_to refuses a body that carries it; the
// goodbye is then said again without it, so that node still hears it.
func TestGoodbyeIsSaidAgainWithoutTheFieldAnOlderManagementNodeRefuses(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		bodies = append(bodies, string(raw))
		if strings.Contains(string(raw), "moved_to") {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"api_version":"1.0","error":"The request carries an undeclared field: moved_to"}`))
			return
		}
		w.Write([]byte(`{"api_version":"1.0","data":{"left":true}}`))
	}))
	defer server.Close()
	id := testIdentity(t, server.URL, 42)
	if err := sendGoodbye(context.Background(), server.Client(), id, "https://other.example"); err != nil {
		t.Fatalf("the goodbye must reach an older management node: %v", err)
	}
	if len(bodies) != 2 || strings.Contains(bodies[1], "moved_to") {
		t.Fatalf("want one refused goodbye and one without the field, got %v", bodies)
	}
}

// Any other failure is not said again without the field.
func TestGoodbyeIsNotRepeatedWithoutTheFieldOnAnotherFailure(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		posts++
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte(`{"api_version":"1.0","error":"not now"}`))
	}))
	defer server.Close()
	id := testIdentity(t, server.URL, 42)
	if err := sendGoodbye(context.Background(), server.Client(), id, ""); err == nil || posts != 1 {
		t.Fatalf("want one post and its error, got %d posts, err %v", posts, err)
	}
}
