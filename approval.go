package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"joinery-agent/primitives"
	"joinery-agent/xwing"
)

// The node-side approval for a destructive job.
//
// THE MANAGEMENT NODE IS NOT IN THIS FILE, and that is the design rather than a
// detail of it. A restore erases a live database, and the party that dispatches
// one is exactly the party the threat model assumes may be compromised — so no
// control the management node enforces can count for anything here. The
// challenge and the answer both live between this machine's own site and this
// machine's own agent. A compromised plane can dispatch a restore job and can do
// nothing whatsoever to get it approved: it cannot forge the answer (it does not
// hold the recovery key), it cannot relay one (the restore vocabulary declares
// no parameter an answer could arrive through), and it cannot substitute the
// public key the challenge is sealed to (that setting is writable only from this
// site's own superadmin session, and refuses to overwrite a proven key without
// an explicit rotation).
//
// WHAT AUTHORIZES IT is the machine's own backup recovery key — the one whose
// private half the operator keeps in their password manager, and whose
// possession they have already proven to this site. Nothing is enrolled and
// nothing is registered: every node in the fleet holds a proven recovery key
// already, because holding one is what lets it seal a backup at all. Whoever
// holds that key can already read every backup this machine ever made, so
// proving possession of it is at least as strong an authority over a restore as
// anything that could be invented.
//
// WHY A SEALED SECRET AND NOT A SIGNATURE. The recovery key is an X-Wing KEM
// key, which cannot produce a signature at all — so "sign this challenge" was
// never an option to decline. The construction is the one the browser already
// knows how to open, from the possession ceremony: the v2 seal (X-Wing,
// HKDF-SHA256, AES-256-GCM). What is sealed is a one-time secret bound to this job and to this
// node's own statement of what it would do, so an answer recovered for one job
// can never satisfy another.
//
// THE MANAGEMENT NODE CAN END A WAIT, NEVER APPROVE ONE. While it waits, the
// agent asks the management node every half minute whether the job is still
// wanted (remote.go, jobWithdrawn). A yes changes nothing; a "withdrawn" ends
// the wait as a refusal and takes the request off this site's page, so a job
// cancelled there (a site copy discarded mid-export) leaves no approval screen
// for work nobody wants. Any other answer, or none, keeps waiting. Ending a
// destructive job is the direction a compromised plane could always take by
// never dispatching it; nothing it says here can make one run.
//
// THE HANDOFF IS THE SETTINGS TABLE, the same surface the join and leave
// watchers already use: the one storage the web tier and this root agent can
// both reach on every install. Note what travels through it and what does not —
// the challenge and the answer do, and neither is a secret worth protecting from
// the machine's own web tier, because the machine's own web tier is the thing
// serving the approval screen. What never travels through it is a key.

const (
	// settingApprovalRequest holds the pending challenge, written by the agent
	// and rendered by the node's own admin.
	settingApprovalRequest = "restore_approval_request"
	// settingApprovalAnswer holds what the operator recovered, written by the
	// node's own admin and consumed by the agent.
	settingApprovalAnswer = "restore_approval_answer"

	// settingRecoveryPublicKey / settingRecoveryProof mirror
	// BackupRecoveryKey::PUBLIC_KEY_SETTING and ::PROOF_SETTING. Both are read;
	// neither is written from here.
	settingRecoveryPublicKey = "backup_recovery_public_key"
	settingRecoveryProof     = "backup_recovery_public_key_proven_fpr"

	// approvalInfoPrefix is the HKDF context. DIFFERENT from the possession
	// ceremony's, so an approval challenge and a possession challenge can never
	// be answers to each other even if their plaintexts were ever to converge.
	// The browser passes the matching prefix; see backup_key_verify.js.
	approvalInfoPrefix = "joinery-restore-approval:"

	// restoreApprovalPollInterval is how often the agent looks for an answer.
	// Short enough that approving feels immediate, long enough that a
	// fifteen-minute wait is a few hundred queries rather than a few hundred
	// thousand. Named apart from cli.go's join-approval poll: they wait on
	// different things, on different machines, for different people.
	restoreApprovalPollInterval = 2 * time.Second

	// withdrawCheckInterval is how often a waiting job asks the management node
	// whether it is still wanted. A withdrawn request leaves the page within
	// half a minute, at a hundred and twenty small requests over an hour's wait.
	withdrawCheckInterval = 30 * time.Second
)

// approvalStore is the slice of the settings table this gate needs. *DB
// satisfies it through dbSettings; the tests substitute an in-memory fake, so
// the challenge, the binding and the refusals can be exercised without a
// database — which matters, because the refusals are the behaviour worth
// proving and they are the hardest to reach by hand.
type approvalStore interface {
	Read(name string) (string, error)
	// Write REPORTS FAILURE, and that return is not decoration.
	//
	// This is the handoff that puts the approval screen in front of a human. A
	// write that silently does nothing produces a node that seals a challenge
	// nobody is ever shown and then waits the full window for an answer to a
	// question it never asked — indistinguishable, from every surface, from an
	// operator who chose not to approve. The first live restore attempt spent
	// fifteen minutes in exactly that state.
	Write(name, value string) error
}

// dbSettings adapts the agent's database handle to approvalStore, using the same
// two helpers the join and leave watchers use.
type dbSettings struct{ db *DB }

func (d dbSettings) Read(name string) (string, error) { return readAgentSetting(d.db, name) }
func (d dbSettings) Write(name, value string) error   { return writeAgentSetting(d.db, name, value) }

// approvalScope is what varies between destructive operations: which settings
// rows carry the handoff, which HKDF context seals the challenge, and how the
// refusals read. Everything else — the sealing, the binding, the constant-time
// compare, the polling — is one mechanism.
//
// Domain separation is the restore spec's own rule: a challenge sealed under
// one scope's infoPrefix can never be the answer to another scope's, even if
// their plaintexts were ever to converge — and the plaintextTag separates them
// a second time inside the box.
type approvalScope struct {
	requestSetting string
	answerSetting  string
	infoPrefix     string
	plaintextTag   string
	// act is the operation as the refusals name it: "restore", "decommission".
	act string
	// party is whose site and whose key answers: "this machine" for a restore,
	// "the site being removed" for a decommission staged into a victim.
	party string
	// page is where the operator answers.
	page string
}

// restoreScope is the original: this machine's own operator, through this
// machine's own site, using this machine's own recovery key.
var restoreScope = approvalScope{
	requestSetting: settingApprovalRequest,
	answerSetting:  settingApprovalAnswer,
	infoPrefix:     approvalInfoPrefix,
	plaintextTag:   "joinery-restore-approval",
	act:            "restore",
	party:          "this machine",
	page:           "this machine's own Backups page",
}

// decommissionScope is the victim's: the site being destroyed renders the
// approval on ITS admin and answers with ITS recovery key. The setting names
// and context are decommission's own — staging a decommission into the restore
// rows would render consent copy for the wrong act, and informed consent is
// the point of the ceremony. Mirrored by ApprovalChallenge::SCOPES on the PHP side.
var decommissionScope = approvalScope{
	requestSetting: "decommission_approval_request",
	answerSetting:  "decommission_approval_answer",
	infoPrefix:     "joinery-decommission-approval:",
	plaintextTag:   "joinery-decommission-approval",
	act:            "decommission",
	party:          "the site being removed",
	page:           "the site's own Backups page",
}

// exportScope is a site copy's (specs/site_copy.md WP4): this machine's own
// operator, on this machine's own site, approving that its backup keys,
// certificate and DKIM keys be sealed to a copy on another machine. Its own
// rows and context, so the screen names the act and the machine it goes to,
// and an answer for a restore can never release an export. Asked at every
// export (Q9). Mirrored by ApprovalChallenge::SCOPES on the PHP side.
var exportScope = approvalScope{
	requestSetting: "copy_export_approval_request",
	answerSetting:  "copy_export_approval_answer",
	infoPrefix:     "joinery-copy-export-approval:",
	plaintextTag:   "joinery-copy-export-approval",
	act:            "copy export",
	party:          "this machine",
	page:           "this machine's own Backups page",
}

// rekeyScope confirms a change of this site's recovery key: the
// operator opens a challenge sealed to the PREVIOUS key, the one root
// recorded, and the agent then records the new one (recoverykeypin.go).
// Mirrored by ApprovalChallenge::SCOPES on the PHP side.
var rekeyScope = approvalScope{
	requestSetting: "recovery_key_change_approval_request",
	answerSetting:  "recovery_key_change_approval_answer",
	infoPrefix:     "joinery-recovery-key-change-approval:",
	plaintextTag:   "joinery-recovery-key-change-approval",
	act:            "recovery key change",
	party:          "this machine",
	page:           "this machine's own Backups page",
}

// NewExportApproval builds the gate for this machine's own copy exports. A nil
// DB refuses at Require, as NewSettingsApproval's does.
func NewExportApproval(db *DB) *SettingsApproval {
	if db == nil {
		return &SettingsApproval{scope: exportScope}
	}
	return &SettingsApproval{store: dbSettings{db: db}, scope: exportScope, pin: &recoveryKeyPinner{database: db.Name()}}
}

// SettingsApproval asks an operator to approve a destructive job through a
// site's settings table, sealed to that site's proven recovery key. Which site
// and which operation is the scope: its own (restore) or a victim's
// (decommission).
type SettingsApproval struct {
	store approvalStore
	scope approvalScope
	// now is the clock, overridable so the expiry can be tested without waiting
	// a quarter of an hour. Nil means time.Now().UTC().
	now func() time.Time
	// withdrawn asks whether the job was withdrawn where it came from; the
	// tests substitute one. Nil means the job source's (planeJobWithdrawn),
	// which is nil itself on a machine with no management node.
	withdrawn func(ctx context.Context, jobID int64) (bool, error)
	// pin holds the approval to root's record of the site's recovery key
	// (recoverykeypin.go): set for this machine's own restores and exports,
	// nil for a victim's removal, whose key the host has no record of.
	pin *recoveryKeyPinner
	// fixedRecipient, when set, is the key the challenge is sealed to in
	// place of the site's: the recovery-key scope seals to the PREVIOUS key.
	fixedRecipient []byte
	// declined is set when the operator declined, so a caller that must
	// remember a decline (the recovery-key watcher) can tell it from an
	// expiry.
	declined bool
}

// NewSettingsApproval builds the gate for this machine's own restores. A nil
// DB is not an error here — Require refuses, naming the reason, which is the
// honest answer on a machine whose database is down: it cannot ask, so it will
// not act.
func NewSettingsApproval(db *DB) *SettingsApproval {
	if db == nil {
		return &SettingsApproval{scope: restoreScope}
	}
	return &SettingsApproval{store: dbSettings{db: db}, scope: restoreScope, pin: &recoveryKeyPinner{database: db.Name()}}
}

// newScopedApproval builds the gate over an explicit store and scope — the
// victim path hands it the victim's connection.
func newScopedApproval(store approvalStore, scope approvalScope) *SettingsApproval {
	return &SettingsApproval{store: store, scope: scope}
}

func (a *SettingsApproval) withdrawnCheck() func(ctx context.Context, jobID int64) (bool, error) {
	if a.withdrawn != nil {
		return a.withdrawn
	}
	return planeJobWithdrawn()
}

func (a *SettingsApproval) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now().UTC()
}

// scoped returns the gate's scope, defaulting a zero value to the restore
// scope so a bare &SettingsApproval{} (the tests' construction) keeps the
// original behavior.
func (a *SettingsApproval) scoped() approvalScope {
	if a.scope.requestSetting == "" {
		return restoreScope
	}
	return a.scope
}

// approvalRequest is what the node's own admin page renders. Every field is
// composed here, on the node; none of it comes from the job.
type approvalRequest struct {
	JobID        int64                     `json:"job_id"`
	Primitive    string                    `json:"primitive"`
	Summary      string                    `json:"summary"`
	Facts        []primitives.ApprovalFact `json:"facts"`
	StatementSHA string                    `json:"statement_sha256"`
	Challenge    string                    `json:"challenge"`
	PublicKey    string                    `json:"public_key"`
	Info         string                    `json:"info"`
	IssuedTime   string                    `json:"issued_time"`
	ExpiresTime  string                    `json:"expires_time"`
	// KeyBox is a backup's key the page opens with the same pasted key: its
	// box's X-Wing ciphertext and the recovery key's fingerprint.
	KeyBox *primitives.ApprovalKeyBox `json:"key_box,omitempty"`
}

// approvalAnswer is what the node's own admin page writes back. Shared and
// PublicKey, base64, are what the page worked out for a request's KeyBox:
// the box's dek-scope AES key, from decapsulating its ciphertext with the
// pasted key, and that key's public half.
type approvalAnswer struct {
	JobID     int64  `json:"job_id"`
	Answer    string `json:"answer"`
	Declined  bool   `json:"declined"`
	Shared    string `json:"shared,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
}

// Require issues a challenge, waits for this machine's operator to answer it,
// and returns nil only when the answer is the one that was sealed.
func (a *SettingsApproval) Require(ctx context.Context, jobID int64, statement primitives.ApprovalStatement) error {
	if a == nil || a.store == nil {
		act, party := "restore", "this machine"
		if a != nil {
			act, party = a.scoped().act, a.scoped().party
		}
		return &primitives.RefusalError{Reason: fmt.Sprintf("%s's database cannot be reached, so its "+
			"operator cannot be asked to approve a %s — and none runs unasked", party, act)}
	}
	scope := a.scoped()

	recipient, err := a.sealRecipient()
	if err != nil {
		return err
	}

	// The secret the operator must give back. Random, one-time, and never
	// written anywhere but inside the sealed box: the settings row carries the
	// CIPHERTEXT, so the machine's own web tier can render an approval screen
	// without being able to approve anything itself.
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("could not generate an approval challenge: %w", err)
	}

	statementJSON, err := json.Marshal(statement)
	if err != nil {
		return fmt.Errorf("could not describe this restore for approval: %w", err)
	}
	statementSHA := sha256.Sum256(statementJSON)

	// BOUND INSIDE THE BOX, not beside it. The plaintext names the job and the
	// hash of the statement, so an answer recovered against one job's challenge
	// is not the answer to another's, and an answer recovered against a
	// statement cannot be replayed after the statement changes. Everything that
	// binds the approval is under the AEAD; nothing that binds it is in a field
	// the web tier could edit.
	//
	// ONE LINE, AND THE WHOLE OF IT IS WHAT IS COMPARED. Two reasons, and the
	// first is that an earlier shape got this wrong in a way no unit test on
	// either side could catch. The browser posts back the ENTIRE recovered
	// plaintext (recovery-readiness.js attachCeremony), so an agent that
	// compared only the first line of a multi-line plaintext would refuse every
	// genuine approval — each side tested against its author's belief about the
	// other, which is the exact drift primitive_transport_parity exists for.
	// The second reason is transport: a form POST normalises line breaks to
	// CRLF, so a plaintext with newlines in it would not survive the round trip
	// byte-for-byte even once the comparison was right.
	//
	// Comparing the whole line also makes the binding part of the CHECK rather
	// than only part of the ciphertext: an answer for another job differs in the
	// bytes being compared, not merely in a field alongside them.
	plaintext := scopedApprovalPlaintext(scope.plaintextTag, secret, jobID, hex.EncodeToString(statementSHA[:]))

	challenge, err := sealToRecoveryKey(scope.infoPrefix, recipient, plaintext)
	if err != nil {
		return fmt.Errorf("could not seal the approval challenge: %w", err)
	}

	issued := a.clock()
	request := approvalRequest{
		JobID:        jobID,
		Primitive:    statement.Primitive,
		Summary:      statement.Summary,
		Facts:        statement.Facts,
		StatementSHA: hex.EncodeToString(statementSHA[:]),
		Challenge:    challenge,
		PublicKey:    base64.StdEncoding.EncodeToString(recipient),
		Info:         scope.infoPrefix,
		IssuedTime:   issued.Format("2006-01-02 15:04:05"),
		ExpiresTime:  issued.Add(primitives.ApprovalWindow).Format("2006-01-02 15:04:05"),
		KeyBox:       statement.KeyBox,
	}
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("could not stage the approval challenge: %w", err)
	}

	// A stale answer from an earlier job must not satisfy this one. Cleared
	// before the request is published rather than after, so there is no instant
	// in which a fresh challenge sits beside somebody else's answer.
	if err := a.store.Write(scope.answerSetting, ""); err != nil {
		return &primitives.RefusalError{Reason: "the previous approval answer could not be cleared from " +
			scope.party + "'s settings, so a new one will not be asked for: " + err.Error()}
	}
	if err := a.store.Write(scope.requestSetting, string(body)); err != nil {
		return &primitives.RefusalError{Reason: "the approval request could not be staged on " +
			scope.party + "'s site, so nobody would ever have been shown it: " + err.Error()}
	}

	// READ IT BACK. The write reported success; this asks the row whether it
	// agrees. A staging step that cannot be observed to have worked is the one
	// place in this mechanism where failure is invisible by construction — every
	// other refusal names itself, and this one would present as "no one
	// approved", fifteen minutes later, on a node whose operator was watching an
	// empty page the whole time.
	if back, err := a.store.Read(scope.requestSetting); err != nil || strings.TrimSpace(back) == "" {
		return &primitives.RefusalError{Reason: "the approval request was written and could not be read " +
			"back, so " + scope.party + "'s site would not have shown it. The " + scope.act + " was not run"}
	}

	// Whatever happens next, the challenge does not outlive this job. An
	// unanswered one left on the admin page is an approval screen for a job
	// that is no longer running, which is the shape of an operator approving
	// something that then happens later for reasons they cannot see.
	defer func() {
		_ = a.store.Write(scope.requestSetting, "")
		_ = a.store.Write(scope.answerSetting, "")
	}()

	log.Printf("  job #%d is destructive and is waiting for approval on %s (%s)",
		jobID, scope.page, primitives.ApprovalWindow)

	return a.await(ctx, jobID, plaintext, issued, statement.KeyBox)
}

// await polls the handoff row until the operator answers, declines, or the
// window closes. With a key box, a right answer must also carry what opens
// it, and the box must open: the job runs only then.
func (a *SettingsApproval) await(ctx context.Context, jobID int64, expected string, issued time.Time, keyBox *primitives.ApprovalKeyBox) error {
	scope := a.scoped()
	deadline := issued.Add(primitives.ApprovalWindow)
	ticker := time.NewTicker(restoreApprovalPollInterval)
	defer ticker.Stop()
	withdrawn := a.withdrawnCheck()
	lastAsked := issued

	for {
		raw, err := a.store.Read(scope.answerSetting)
		if err == nil && raw != "" {
			var answer approvalAnswer
			if json.Unmarshal([]byte(raw), &answer) == nil && answer.JobID == jobID {
				if answer.Declined {
					a.declined = true
					return &primitives.RefusalError{
						Reason: "the operator of " + scope.party + " declined this " + scope.act +
							" on its own admin page"}
				}
				// Constant time, because the comparison is against a secret and
				// the loser of a timing race here is the machine's own data.
				// Trimmed, because the value came through a browser form and a
				// paste box: leading or trailing whitespace is the operator's,
				// not the attacker's, and refusing an otherwise-correct answer
				// over a stray newline would read as "my recovery key does not
				// work" at the worst possible moment.
				if hmac.Equal([]byte(trimSpace(answer.Answer)), []byte(expected)) {
					if keyBox != nil {
						if err := openApprovalKeyBox(keyBox, answer); err != nil {
							return &primitives.RefusalError{Reason: "the " + scope.act + " was approved on " + scope.party +
								"'s admin page, but the backup's key did not open: " + err.Error() + ". Nothing was run"}
						}
					}
					log.Printf("  job #%d approved on %s with its own recovery key", jobID, scope.page)
					return nil
				}
				// A wrong answer is not a retry. It is either the wrong key or
				// the wrong challenge, and both mean whoever is at the keyboard
				// should look at what they are approving rather than paste
				// again into a window that is still counting down.
				return &primitives.RefusalError{
					Reason: "the answer given on " + scope.party + "'s admin page is not what the " +
						"approval challenge opens to, so the " + scope.act + " was not run"}
			}
			// An answer for a different job: somebody else's, or a leftover.
			// Cleared rather than treated as an error, so a stale row cannot
			// wedge every future approval.
			if err == nil {
				_ = a.store.Write(scope.answerSetting, "")
			}
		}

		if withdrawn != nil && !a.clock().Before(lastAsked.Add(withdrawCheckInterval)) {
			lastAsked = a.clock()
			if gone, err := withdrawn(ctx, jobID); err == nil && gone {
				log.Printf("  job #%d was withdrawn by the management node; its approval request is taken down", jobID)
				return &primitives.RefusalError{
					Reason: "the management node withdrew this " + scope.act + " while it waited for approval, " +
						"so the request was taken off " + scope.page + " and nothing was run"}
			}
		}

		if !a.clock().Before(deadline) {
			return &primitives.RefusalError{
				Reason: fmt.Sprintf("no one approved this %s on %s within %s, so it was not run. "+
					"Dispatch it again when someone is at the keyboard with the recovery key",
					scope.act, scope.page, primitives.ApprovalWindow)}
		}

		select {
		case <-ctx.Done():
			return &primitives.RefusalError{
				Reason: "the wait for approval ended before anyone answered, so this " + scope.act +
					" was not run"}
		case <-ticker.C:
		}
	}
}

// openApprovalKeyBox hands the box what the operator's page worked out.
func openApprovalKeyBox(keyBox *primitives.ApprovalKeyBox, answer approvalAnswer) error {
	shared, err1 := base64.StdEncoding.DecodeString(strings.TrimSpace(answer.Shared))
	public, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(answer.PublicKey))
	if err1 != nil || err2 != nil || len(shared) != 32 || len(public) != xwing.PublicKeyBytes {
		return fmt.Errorf("the approval did not carry what opens it (the page that answered may be older than " +
			"this agent: reload it and approve again)")
	}
	if keyBox.Open == nil {
		return fmt.Errorf("this agent cannot open it")
	}
	return keyBox.Open(shared, public)
}

// sealRecipient is the key this approval's challenge is sealed to: the fixed
// one when the scope names it, else the site's proven key, held to root's
// record of it when the gate has one.
func (a *SettingsApproval) sealRecipient() ([]byte, error) {
	if a.fixedRecipient != nil {
		return a.fixedRecipient, nil
	}
	raw, err := a.provenRecoveryKey()
	if err != nil {
		return nil, err
	}
	if a.pin == nil {
		return raw, nil
	}
	recorded, err := a.pin.recipient(raw)
	if err != nil {
		return nil, &primitives.RefusalError{Reason: err.Error() + ". The " + a.scoped().act + " was not run"}
	}
	return recorded, nil
}

// provenRecoveryKey reads this machine's recovery public key and refuses unless
// its possession has been proven here.
//
// THE PROOF IS THE POINT. An unproven key is a value somebody typed: sealing to
// it always appears to succeed, so a challenge sealed to a mistyped key would be
// unopenable by anyone, and the restore would fail as "nobody approved" rather
// than "this machine's recovery key is wrong". Worse, a key that arrived from
// somewhere else and was never proven here would let its sender approve
// restores. Proven means an operator opened a challenge with the private half,
// on this site, and that is the only state this accepts.
func (a *SettingsApproval) provenRecoveryKey() ([]byte, error) {
	scope := a.scoped()
	b64, err := a.store.Read(settingRecoveryPublicKey)
	if err != nil && err != sql.ErrNoRows {
		return nil, &primitives.RefusalError{
			Reason: scope.party + "'s recovery key setting could not be read, so approval cannot be asked for"}
	}
	raw, decodeErr := base64.StdEncoding.DecodeString(trimSpace(b64))
	if trimSpace(b64) == "" || decodeErr != nil {
		return nil, &primitives.RefusalError{
			Reason: scope.party + " has no usable backup recovery key, so there is no one to ask to " +
				"approve a " + scope.act + ". Set one up on its own Backups page first — it is the same " +
				"key that opens its backups"}
	}
	if len(raw) != xwing.PublicKeyBytes {
		return nil, &primitives.RefusalError{
			Reason: scope.party + "'s recovery key setting is not an X-Wing public key, so a challenge " +
				"sealed to it could never be answered. Set the key up again on its own Backups page first"}
	}

	proof, _ := a.store.Read(settingRecoveryProof)
	sum := sha256.Sum256(raw)
	if !hmac.Equal([]byte(trimSpace(proof)), []byte(hex.EncodeToString(sum[:]))) {
		return nil, &primitives.RefusalError{
			Reason: scope.party + "'s recovery key has never been proven on its own site, so a challenge " +
				"sealed to it might be one nobody can open. Prove it on its own Backups page first"}
	}
	return raw, nil
}

// approvalPlaintext is the exact string that is sealed, that the browser
// recovers, and that the agent compares an answer against — all three, from one
// place.
//
// One function rather than a format string at each site, because the three uses
// have to agree byte-for-byte and they live in different languages and different
// files. The browser-parity gate seals through this and then asks the shipped
// JavaScript to reproduce it, so a change here that broke the round trip fails
// the gate rather than the next real restore.
func approvalPlaintext(secret []byte, jobID int64, statementSHA string) string {
	return scopedApprovalPlaintext(restoreScope.plaintextTag, secret, jobID, statementSHA)
}

// scopedApprovalPlaintext is approvalPlaintext with the scope's own leading
// tag, so a decommission answer differs from a restore answer in the compared
// bytes themselves, on top of the HKDF domain separation.
func scopedApprovalPlaintext(tag string, secret []byte, jobID int64, statementSHA string) string {
	return fmt.Sprintf("%s %s job:%d statement:%s",
		tag, base64.StdEncoding.EncodeToString(secret), jobID, statementSHA)
}

// sealToRecoveryKey produces the blob the browser opens: a v2 X-Wing seal to
// the 1216-byte recovery key under the scope's own label,
// base64( ct[1120] || iv[12] || ciphertext || tag[16] ), with the AES key
// HKDF-SHA256(shared, ”, 'joinery-seal:v2:' || infoPrefix).
//
// Byte-for-byte the construction BackupRecoveryKey::browser_challenge() uses
// (SealedBox::sealV2), because the browser code that opens it is the same code
// (VaultCrypto.openChallenge) — only the scope differs, which is what keeps an
// approval challenge, a possession challenge, each scope's approval challenges
// and every key seal (scope dek) from ever being answers to one another.
func sealToRecoveryKey(infoPrefix string, recipient []byte, plaintext string) (string, error) {
	blob, err := xwing.Seal([]byte(plaintext), recipient, infoPrefix)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(blob), nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// trimSpace without pulling in strings for one call in this file's hot path of
// two. Settings values arrive with whatever whitespace a paste box left behind.
func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && isSpace(s[start]) {
		start++
	}
	for end > start && isSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}
