package primitives

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// pinnedVocabulary is the complete vocabulary this agent ships with, written
// out by hand.
//
// It is a pin in the same sense as the server_initiated_write caller list: the
// point is not that the list is correct, it is that the list cannot CHANGE
// without a human editing this file. A primitive that arrives without a line
// here fails the build's tests, so "the fleet quietly gained a capability" is
// not a thing that can happen between releases.
// Pins are written BEFORE the primitive they name, deliberately, while several
// primitives are being built at once. This file is the one file every new
// primitive has to touch, so five authors editing it is five chances to lose an
// edit; writing the intended vocabulary once, up front, makes it single-writer.
//
// The cost is that this test is red between the pin and the primitive, failing
// with "pinned but not registered". That is the honest reading — the vocabulary
// this release intends to ship, minus what has landed — and it is a checklist
// rather than a defect. It goes green when the last primitive lands, and a pin
// still red at release time is a primitive that was abandoned, which is exactly
// the thing worth being told about.
var pinnedVocabulary = map[string]Class{
	"check_status":        ClassObserve,
	"list_backups":        ClassObserve,
	"recovery_key_report": ClassObserve,
	// A count of this site's rows, files and sealed secrets, for checking a
	// copy against its source (specs/site_copy.md WP3). Reads only.
	"site_census": ClassObserve,
	// This site's settings checks, a status and a reason word each
	// (specs/site_validations_report.md WP3). Reads only.
	"site_validations": ClassObserve,
	// What the site's signature check says of its core and each plugin and
	// theme folder, a verdict word each
	// (specs/agent_recipes_and_vocabulary.md, 2026-12-10). Reads only.
	"package_signatures": ClassObserve,
	// How the first-boot install went, read off the logs it left. Observe: it
	// reads a compiled-in list of files and takes no parameter — a path
	// parameter would make it "read this file for me", whatever its name.
	"install_report": ClassObserve,
	// The machine, as one bounded JSON object: units, jails, an SSH
	// auth-failure COUNT, sshd posture, disk, memory, reboot-required,
	// unattended-upgrades (specs/agent_tier1_recipes.md). Observe, and a
	// script word with NO parameters: the shipped host_report.sh is the whole
	// of what runs, verified against the manifest first. The owner accepted
	// what it discloses to a hostile plane on 2026-09-13; what it never
	// discloses is who failed to log in or from where.
	"host_report": ClassObserve,
	"backup_run":  ClassOperate,

	"restart_agent":         ClassOperate,
	"upload_backup":         ClassOperate,
	"delete_backup":         ClassOperate,
	"run_plugin_installers": ClassOperate,
	// The first operate word of specs/agent_tier1_recipes.md: run
	// host_housekeeping.sh (fail2ban and the host's daily housekeeping)
	// through the same runner as run_plugin_installers, in its
	// single-installer mode. The one argv element is a compiled constant —
	// no parameter, no slot, no builder — and the runner refuses any name
	// outside its CORE_INSTALLERS anyway. Operate: it rewrites configuration
	// the release owns, as the host timer already does daily unattended.
	"host_converge": ClassOperate,
	// Recipe agent_supervision's two words (specs/agent_tier1_recipes.md,
	// recipe 2). Observe: four files stat'd and read, no process, no
	// parameters — the supervision facts restart_agent already proves.
	// Operate: install_agent.sh through the runner's single-installer mode,
	// one compiled constant, refused on a machine with no site; under a
	// job marker the installer writes supervision and restarts nothing.
	"agent_report":   ClassObserve,
	"agent_converge": ClassOperate,

	// The two log words of specs/agent_log_access.md. Observe: one bounded
	// read each, no process, both refused first by the owner's switch
	// (agent_log_access) and redacted on the node before anything returns.
	// site_log's file and log_table_tail's table are ENUMS compiled in their
	// files — no path, no table name, no column and no SQL arrives from the
	// wire — and the column lists leave members' addresses, webhook payloads
	// and submitted forms unselected rather than merely masked.
	"site_log":       ClassObserve,
	"site_log_count": ClassObserve,
	"log_table_tail": ClassObserve,

	// Why a unit is in the state it is in, from a compiled list of twelve
	// units (specs/disk_headroom_and_unit_diagnosis.md § 8). Observe, gated by
	// the same owner switch as the two above and redacted by the same redactor
	// — the one script word in this vocabulary that prints text it did not
	// compose. sshd is deliberately NOT in its list: that journal is a record
	// of who connected from where, which host_report already refuses to carry.
	"unit_journal": ClassObserve,

	// Whether one site container's host converger is running, read from its
	// host (specs/agent_recipes_and_vocabulary.md, running list, 2026-10-31).
	// Observe, gated by the owner switch and redacted: its log lines are text
	// the node did not compose.
	"site_converger": ClassObserve,

	// This site's twenty-five biggest files by name (the running list,
	// 2026-11-01). Observe, NO PARAMETERS, gated by the owner switch and
	// redacted: a file name can say what somebody stored. config/ is never
	// walked and no file is opened.
	"largest_files": ClassObserve,

	// The never-do list (specs/node_unexplained_root.md § 5.1). Observe, NO
	// PARAMETERS: fingerprints, paths, hashes, ports and sizes, never content.
	// The management node keeps the baseline; the machine keeps none.
	"never_do_check": ClassObserve,

	// Where the disk went (§ 11 of the same spec). Observe, NO PARAMETERS, and
	// sizes only: a directory name and a byte count, never a file name, a
	// count, a time or an owner. It carries no owner switch because it reads
	// no log, no message and no content.
	"disk_usage": ClassObserve,

	// What every site state directory holds (site_copy.md WP5): names, sizes
	// and times, and the values of the plain records only, never the look
	// secret or the run spec. Observe, NO PARAMETERS.
	"site_state_report": ClassObserve,

	// Host configuration files from a compiled list, behind the owner's
	// switch, redacted by the config shape (specs/agent_recipes_and_vocabulary.md,
	// Host files).
	"file_head": ClassObserve,

	// Which addresses and ports the machine listens on, and the program and
	// unit holding each (the running list, 2026-10-12). Observe, NO
	// PARAMETERS, listeners only: never a connection or a remote address.
	"listening_sockets": ClassObserve,

	// Every container on the machine, whether install.sh made it, its image,
	// state, mounts and run spec (the running list, 2026-10-06). Observe, NO
	// PARAMETERS: never a container's environment or a bind's source.
	"container_inventory": ClassObserve,

	// The site's mailbox (the running list, 2026-10-03 and 2026-11-14):
	// spam-learning counts, or one hosted domain's Setup rows, flags and DNS.
	// Observe, one optional domain of the site's own: never a subject, a
	// sender, a row or a key.
	"mailbox_status": ClassObserve,

	// What this machine's Postfix did with the site's mail
	// (specs/mailbox_diagnosis_words.md WP3). Observe, one bounded hours:
	// compiled counts and pattern-checked domains, never an address, IP or
	// remote text; behind the owner's log switch.
	"mail_log_summary": ClassObserve,

	// Whether one named kernel module is loaded and what holds it
	// (specs/agent_recipes_and_vocabulary.md, 2026-12-17). Observe, one name
	// held to a module name's pattern: never a list, a size or an address;
	// it asks no leave of the owner's log switch.
	"kernel_module": ClassObserve,

	// What is using the machine's processor and memory, and what the kernel
	// killed for memory (specs/agent_recipes_and_vocabulary.md, 2026-12-18).
	// Observe, no parameters: a program's short name, never a command line
	// or a process number; it asks no leave of the owner's log switch.
	"top_processes": ClassObserve,

	// The PHP service's fence (specs/php_service_sandbox.md WP6). A look
	// that takes nothing: states, reasons, names of site folders and
	// counts, never a log line.
	"php_sandbox_status": ClassObserve,

	// One fixed test message from one of the site's ordinary mail domains
	// to the one probe mailbox (the running list, 2026-11-14). Operate: it
	// sends mail. One domain; everything else compiled into the script.
	"mail_test_send": ClassOperate,

	// This site's view of its mail relay (the running list, 2026-11-01).
	// Observe, NO PARAMETERS: versions, times, counts and the transport key's
	// kind, never an address or a key. The relay itself is not asked.
	"relay_status": ClassObserve,

	// Whether the machine is dropping packets or connections
	// (specs/slow_request_diagnosis_words.md WP2). Observe, NO PARAMETERS,
	// counts only, never a remote address; refused inside a site container.
	"net_health": ClassObserve,

	// Whether the web tier is out of workers (same spec, WP3). Observe, NO
	// PARAMETERS: its one argument is the site's own domain from its config,
	// and it reads two loopback status pages as counts, never ?full.
	"web_workers": ClassObserve,

	// Whether anyone is busy on the machine, before a reboot when it is quiet
	// (specs/automatic_reboot_when_quiet.md WP1). Observe, NO PARAMETERS: its
	// one argument is the site root from the node's own config; counts only.
	"quiet_check": ClassObserve,

	// Reboot the machine twenty seconds out (the running list, 2026-10-10).
	// Operate, NO PARAMETERS: it loses no data, and it refuses where the boot
	// would wait for a person to type a recovery key.
	"reboot_machine": ClassOperate,

	// One table of the site's own database, described by the database: no
	// SQL from the plane, no row read.
	"schema_probe": ClassObserve,

	// Counts of the site's vaults and unlock rows by kind: three fixed
	// statements of count() aggregates, no row, user or scope name.
	"vault_unlocker_counts": ClassObserve,

	// One of the site's own pages rendered as a throwaway viewer; facts
	// about the render, never the render.
	"page_probe": ClassObserve,

	// unit_journal's counterpart (§ 9): clears systemd's failed record for one
	// unit from the SAME compiled list, via a shipped script that can never
	// run reset-failed without a unit. Operate: it changes what the machine
	// reports about itself, though it starts, stops and restarts nothing.
	"reset_failed_unit": ClassOperate,

	// The nightly security updates, now: the machine's own unattended-upgrades
	// policy, no parameters, never a reboot. Operate: it changes what is
	// installed.
	"install_security_updates": ClassOperate,

	// The two repairs of service_health (specs/agent_recipes_and_vocabulary.md,
	// Settled 2026-09-23): a unit from host_report's expected list, never the
	// agent; a container whose name is its SITENAME.
	"restart_unit":      ClassOperate,
	"restart_container": ClassOperate,

	// One fail2ban ban lifted: a jail of the machine's own and one address.
	// Operate: it changes who fail2ban holds off, and loses nothing.
	"unban_address": ClassOperate,

	// A removed site's certificate (its Let's Encrypt lineage and placeholder),
	// refused while any enabled site names it. Operate: nothing serves with
	// it, and it is issued again by asking.
	"remove_site_certificate": ClassOperate,

	// A switch-over's old container, stopped and kept stopped until it is
	// removed, or started again. Operate: the container and its volumes stay.
	"hold_container": ClassOperate,

	// The sentinel's drop and hold (specs/unseal_daemon.md): every vault window
	// on the node zeroed and every Private unlock refused until root lifts it.
	// Operate; no parameters, and no lift word.
	"unseal_hold": ClassOperate,

	// A site's container replaced on a fresh image of its host's base, the
	// previous image put back when the new one does not come up. Operate:
	// the site's volumes, run spec and code stay.
	"recreate_site": ClassOperate,

	// The host's nightly replacement of its site containers, started now.
	// Operate: each due site's container is replaced, its volumes kept.
	"refresh_site_containers": ClassOperate,

	// A site's suspended page on its host's proxy, shown or taken down.
	// Operate: the site and its container are untouched.
	"suspended_page": ClassOperate,
	"site_limits":    ClassOperate,

	// A dormant copy removed from its host: only one the host records as a
	// copy, which holds nothing its source does not (D9). Operate: nothing of
	// the site is lost.
	"discard_copy": ClassOperate,

	// One dormant copy of a site installed as a container on this host, from
	// its source's verified release (specs/site_container_engine.md D9).
	// Operate: it adds a quiet site, and refuses a name the host already has.
	"site_install": ClassOperate,

	// One new live site installed as a container on this host, from a verified
	// release, its admin password on stdin (specs/starter_tier.md step 3).
	// Operate: it adds a site, and refuses a name the host already has.
	"site_create": ClassOperate,

	// The host's half of a site container's quiet state, held from outside
	// (specs/site_container_engine.md D9). Operate: off puts the network back,
	// and is refused while the site says it is quiet.
	"site_quiet_host":        ClassOperate,
	"site_certificate_stage": ClassOperate,
	// A site's old server forwarding while its DNS moves: believe X-Forwarded-For from it, for at most a week.
	"trust_forwarder": ClassOperate,
	// A copy's walls proven by acting as its site (site_copy_final_test.md, the rig). Operate: it acts as the site's web user.
	"copy_probes": ClassOperate,

	// This host's data moved onto its data root (specs/one_data_root.md D5).
	// Operate: the services stop for one copy, and a move that does not
	// finish puts everything back; the originals stay until a reboot proves it.
	"data_root_migrate": ClassOperate,
	// The two words of specs/release_file_repair.md. restore_release_file puts
	// one of the five deployment files an upgrade replaces first back to the
	// bytes the installed release signed; its one parameter is an enum of those
	// five. upgrade_preflight reads whether an upgrade would stop before it
	// started: no parameters, six facts, no content.
	"restore_release_file": ClassOperate,
	"upgrade_preflight":    ClassObserve,
	// specs/release_file_repair_by_hash.md: every differing deployment file
	// put back at once, with no parameter, so recipe release_files can run
	// it on the node's own clock. Operate: writes only bytes the manifest lists.
	"repair_release_files": ClassOperate,

	// The machine's outbound limits turned on or off, or their figures set,
	// the machine's or one container site's. Operate: nothing is removed.
	"outbound_limits": ClassOperate,

	// One installer by name through the host runner: a core installer, or an
	// active plugin's host_installer.
	"run_installer": ClassOperate,

	// The quiet state's one word (specs/site_copy.md WP5): freeze this site for
	// a switch-over, or let it run again. Operate: it takes the site down to a
	// maintenance page until off, and loses nothing.
	"site_quiet": ClassOperate,

	// A dormant copy's restore (specs/site_copy.md WP2): restore_chain.sh with
	// the source's secret key, only under `quiet copy`, of runs the source
	// vouched for. Operate: a dormant copy holds nothing of its own, so there
	// is no one here to approve, and the owner approved at the source.
	"copy_restore": ClassOperate,

	// A dormant copy's import and staging (specs/site_copy.md WP4): open the
	// source's signed export and write its chain keys, vouch and certificates;
	// download the chain, taking only the manifest the source vouched for.
	// Operate, only under `quiet copy`: the owner approved at the source.
	"copy_import": ClassOperate,
	"copy_stage":  ClassOperate,

	// The switch-over's final copy (specs/site_copy.md B44): the frozen
	// source signs its newest manifest for its copy, and the copy makes that
	// its vouch. Operate: a vouch is a hash, and carries no secret; the
	// secrets arrived earlier in an export the owner approved.
	"copy_vouch":      ClassOperate,
	"copy_take_vouch": ClassOperate,
	// A copy from backups (specs/site_copy.md WP10): its look path, and its
	// chain key opened by its owner on its own page.
	"copy_look":     ClassObserve,
	"copy_take_key": ClassOperate,

	// The node-id word (specs/site_copy.md D4, step 10): a dormant copy stages
	// its source's node id under its own key, and the job loop makes it the
	// live identity only when the management node confirms the row swap.
	// Operate, only under `quiet copy`, and only the id the install recorded.
	"take_node_id": ClassOperate,

	// One host file from the resettable list, moved aside to a dated copy and
	// rewritten by the installer that owns it.
	"reclaim_managed_file": ClassOperate,

	"ssl_probe_place": ClassOperate,
	"ssl_probe_clear": ClassOperate,

	// decommission_moved_site's proof, reported instead of enforced: a
	// one-time token into a container's web root by docker cp, emptied after.
	// Host posture only.
	"moved_site_check": ClassOperate,

	// Asks another management node to adopt this machine; the current one
	// stays until that is approved (the host has no page to move from).
	"move_to_plane":       ClassOperate,
	"data_root_enrol":     ClassOperate,
	"data_root_encrypt":   ClassOperate,
	"data_root_decrypt":   ClassOperate,
	"data_root_recipient": ClassOperate,
	"data_root_rekey":     ClassOperate,
	// The provider's own disk encryption under the machine, as its management
	// node knows it (B114): one recorded fact, enabled or disabled.
	"data_root_provider_layer": ClassOperate,

	"provision_certificate": ClassOperate,

	"apply_update": ClassOperate,
	// The schema pass an apply runs after its swap, alone: the site's own
	// update_database.php as the web user, no parameters, masked whole.
	"update_database": ClassOperate,

	// The managed-domain pair. Both operate, and for the same reason the SSH
	// they replace was never observe: preparing a domain mints a DKIM key, and
	// the notice writes four settings. A node whose policy accepts only observe
	// has to be able to trust that an observe primitive writes nothing.
	//
	// managed_domain_notice is the one to read carefully if this list is being
	// reviewed: it writes SETTINGS, and what makes that bounded rather than
	// total is that the four setting NAMES are compiled into the node-side
	// script and are not parameters. See its own file.
	"managed_domain_prepare": ClassOperate,
	"managed_domain_notice":  ClassOperate,

	// One more compiled-names settings writer, the same shape as the notice
	// and pinned for the same reason: it writes SETTINGS, and what bounds it
	// is that the names live in the node-side script. fleet_enroll seeds a new
	// site's fleet-service credentials, retiring an SSH session
	// (specs/ssh_single_bootstrap.md).
	"fleet_enroll": ClassOperate,
	// Points the site at the management node it is enrolled with; no parameters.
	"follow_plane_upgrade_source": ClassOperate,

	// The hosted tier's two, and they are the same shape as the three above for
	// the same reason: each writes SETTINGS, and what bounds it is that the
	// names live in the node-side script. hosted_mail_settings is the one to
	// read carefully — its nine names are the mail credentials, so a primitive
	// that let a name arrive from the wire would let a plane redirect any
	// managed site's password-reset email.
	"hosted_mail_settings": ClassOperate,
	"hosted_plan_notice":   ClassOperate,

	// The hosted AI credit key (specs/hosted_ai_credit.md §3.4). Same shape:
	// one compiled setting name in the node-side script, one bounded value on
	// stdin. A word of its own so a mail push cannot reach AI settings.
	"hosted_ai_settings": ClassOperate,

	// Bringing a backup back off the shelf, so there is something to restore
	// FROM. Both are operate, and that classification is the load-bearing part
	// of the pin: writing a file into a backup directory destroys nothing, so
	// these ship and work on nodes that cannot yet be asked to approve
	// anything. A future change that made either destructive would be trading a
	// working recovery path for a refusal, and should be argued for here.
	"download_backup": ClassOperate,
	"stage_chain":     ClassOperate,

	// Proving a backup is recoverable without restoring it: the set is read to
	// the end, or replayed into scratch and a throwaway database. Nothing on
	// the live site is touched at any level, which is what lets a schedule
	// dispatch it with no approval. A level that touched the live tree would
	// belong in the restore family below.
	"verify_backup": ClassOperate,

	// Bringing a backup's offloaded files home, one page of signed links at a
	// time (specs/implemented/backup_offloaded_files.md § Restore). Operate, and the pin
	// is the point: the script overwrites nothing and deletes nothing in any
	// bucket, the shape of the drain flow that already runs unattended, so
	// the plane's paged loop needs no approval per page. A change that made
	// it overwrite or delete would belong in the restore family below.
	"restore_objects": ClassOperate,

	// The management node's own release build, dispatched to the plane's own
	// agent once the plane has paired to itself
	// (specs/agent_local_queue_retirement.md, G1). Operate, not destructive:
	// it writes archives and manifests into a tree the operator asked to
	// publish, and the publisher's own guards refuse a duplicate or lower
	// number. The signing key it reads is root-only, and this is root's one
	// reason to read it.
	"publish_upgrade": ClassOperate,
	// This machine builds the agent from the agent's own source and restarts
	// into it: the road a fix in the agent takes to the publishing box when a
	// publish is what is broken. No parameter; it does something only where
	// the site's code folder is a git checkout (the agent's own_build.go).
	"build_own_agent": ClassOperate,
	// A management node, in its manager's rollout, republishes the release it
	// runs and rolls it out to its own nodes; and says how that went as a
	// status word, four counts and a reason word
	// (specs/release_from_one_page.md WP4).
	"request_publish": ClassOperate,
	"rollout_status":  ClassObserve,

	// The restore family. The destructive primitives, and the pin is doing more
	// work here than anywhere else in this list: it is the line a reviewer
	// reads to see that this release taught nine nodes to replace their own
	// database and their own project tree. They are DISPATCHABLE in this build,
	// and what stands between one of them and a replaced project tree is an
	// operator on that machine's own site opening a challenge sealed to that
	// machine's own backup recovery key. See Execute, which requires it, and
	// SettingsApproval, which is the only implementation of it.
	"restore_database": ClassDestructive,
	"restore_project":  ClassDestructive,
	"restore_chain":    ClassDestructive,

	// The first destructive primitive whose approving party is NOT the machine
	// running it: a host-posture agent removes a container site, and the
	// VICTIM approves on its own admin with its own recovery key
	// (specs/docker_host_agent.md). The Ceremony field is what carries that;
	// Execute still runs no destructive job without a gate answering.
	"decommission_site":       ClassDestructive,
	"decommission_moved_site": ClassDestructive,
	"decommission_held_site":  ClassDestructive,

	// The source's export (specs/site_copy.md WP4): seal the chain key,
	// certificate and DKIM keys to the copy's agent key. Destructive for what
	// the class means here, never unattended: it hands every secret the site
	// has to another machine, so this machine's own operator approves each one,
	// through a Ceremony that answers with the export scope's gate.
	"copy_export": ClassDestructive,
}

// The owner's log-access switch is a DECLARATION now, not a line inside each
// word's body (Primitive.RequiresLogAccess, checked by Execute). Pinned here
// so the set of words that need the owner's leave is one visible list: a new
// log-reading word that forgets the flag reads without asking, and a word that
// declares it by accident asks for permission it does not need.
var pinnedLogAccessWords = map[string]bool{
	"site_log":         true,
	"site_log_count":   true,
	"log_table_tail":   true,
	"unit_journal":     true,
	"mail_log_summary": true,
	"site_converger":   true,
	"largest_files":    true,
	"file_head":        true,
}

func TestLogAccessIsDeclaredNotAssumed(t *testing.T) {
	for _, name := range Names() {
		p, _ := Lookup(name)
		if p.RequiresLogAccess != pinnedLogAccessWords[name] {
			t.Errorf("primitive %q declares RequiresLogAccess=%v but is pinned as %v — "+
				"the owner's switch is what decides which words read a log",
				name, p.RequiresLogAccess, pinnedLogAccessWords[name])
		}
	}
}

// Every script word's output is masked (mask.go). A word leaves a value
// unmasked only by declaring the line or the field, and each declaration is
// pinned here: a new one is a decision about what leaves a node, not a detail
// of a registration. A word not listed keeps nothing.
func TestScriptOutputKeepIsDeliberate(t *testing.T) {
	keeps := map[string]string{
		"site_create":              "lines: ^SITE_AGENT_KEY=[0-9a-f]{16}$",
		"site_install":             "lines: ^SITE_AGENT_KEY=[0-9a-f]{16}$",
		"upload_backup":            "lines: ^(?:UPLOAD|ENVELOPE)_KEY=[A-Za-z0-9._/-]{1,512}$",
		"restore_objects":          "lines: ^RESTORE_OBJECTS_WANT=[A-Za-z0-9][A-Za-z0-9._,-]*$",
		"recovery_key_report":      "lines: ^RECOVERY_KEY=(?:already|none|invalid)(?: fpr=[0-9a-f]{64})?(?: proven=[01])?(?: pub=(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]+==))?$ | ^RECOVERY_KEY_KIND=(?:xwing|x25519|none|invalid)$ | ^BACKUP_SITE_KEY=(?:xwing|x25519|none|unreadable|invalid)(?: retired=\\d{1,6})?$",
		"host_report":              "answer: generated_at,os,disk keeps: addresses,root_ssh.keys.fingerprint,root_ssh.keys.key,root_ssh.keys.comment,data_root_encryption.identity,data_root_encryption.holder,data_root_encryption.recipient_fingerprint,data_root_encryption.box_fingerprint,data_root_encryption.box_sealed,site_security.filter,sshd.allow_users,sshd.deny_users,sshd.password_authentication,site_refresh.base_id,site_refresh.holds.base",
		"container_inventory":      "answer: containers,engine,generated_at keeps: containers.image,containers.security.filter,containers.mounts,containers.packages,containers.base_fixes",
		"recreate_site":            "answer: site,outcome,down_seconds keeps: image_id,base_id",
		"listening_sockets":        "answer: sockets,generated_at,truncated keeps: sockets.address",
		"net_health":               "answer: listen_queues,counters,conntrack keeps: listen_queues.address",
		"never_do_check":           "answer: findings,inventory,format keeps: inventory",
		"page_probe":               "answer: page,status,structure_hash keeps: structure_hash",
		"site_census":              "answer: files,tables,secrets keeps: files.*.digest,tables,secrets",
		"site_validations":         "answer: version,checks keeps: checks",
		"request_publish":          "answer: ok,published keeps: version,published,deploy,reason",
		"rollout_status":           "answer: status,passed,failed keeps: status,passed,failed,skipped,left_out,reason",
		"package_signatures":       "answer: version,core,packages keeps: core,packages,unnamed",
		"install_security_updates": "answer: outcome,upgraded,upgrade_exit keeps: upgraded.from,upgraded.to",
		"mailbox_status":           "answer: mailbox,domain,dns or: mailbox,corpus,policy keeps: dns.node.answer,dns.authoritative.answer,dns.authoritative.nameserver,corpus",
		"mail_test_send":           "answer: domain,sent,transport keeps: from,to,token",
		"managed_domain_prepare":   "answer: ok,dkim_ready,records keeps: records",
		"unban_address":            "answer: jail,address,unbanned keeps: address",
	}
	seen := map[string]bool{}
	for _, name := range Names() {
		p, _ := Lookup(name)
		if p.Script == nil {
			continue
		}
		got := ""
		if k := p.Script.Keep; k != nil {
			var parts []string
			if len(k.Lines) > 0 {
				var ps []string
				for _, re := range k.Lines {
					s := re.String()
					if !strings.HasPrefix(s, "^") || !strings.HasSuffix(s, "$") {
						t.Errorf("%s keeps the line pattern %q, which does not fix the whole line", name, s)
					}
					ps = append(ps, s)
				}
				parts = append(parts, "lines: "+strings.Join(ps, " | "))
			}
			if k.Answer != nil {
				// One common word must not make a line the answer.
				if len(k.Answer.Keys) < 2 || (k.Answer.OrKeys != nil && len(k.Answer.OrKeys) < 2) {
					t.Errorf("%s names its answer by fewer than two keys: a line holding one common word would be taken for it", name)
				}
				if len(k.Answer.Paths) == 0 {
					t.Errorf("%s declares an answer and keeps nothing in it", name)
				}
				part := "answer: " + strings.Join(k.Answer.Keys, ",")
				if len(k.Answer.OrKeys) > 0 {
					part += " or: " + strings.Join(k.Answer.OrKeys, ",")
				}
				parts = append(parts, part+" keeps: "+strings.Join(k.Answer.Paths, ","))
			}
			got = strings.Join(parts, " ; ")
		}
		if got != keeps[name] {
			t.Errorf("script primitive %q keeps\n  %s\npinned as\n  %s", name, got, keeps[name])
		}
		seen[name] = true
	}
	for name := range keeps {
		if !seen[name] {
			t.Errorf("the pin names %q, which is not a script word", name)
		}
	}
}

func TestVocabularyIsPinned(t *testing.T) {
	for _, name := range Names() {
		if _, pinned := pinnedVocabulary[name]; !pinned {
			t.Errorf("primitive %q is registered but not pinned in gate_test.go — "+
				"add it here deliberately, or it does not ship", name)
			continue
		}
		p, _ := Lookup(name)
		if want := pinnedVocabulary[name]; p.Class != want {
			t.Errorf("primitive %q is registered as class %q but pinned as %q — "+
				"a class change moves what nodes accept unattended", name, p.Class, want)
		}
	}
	for name := range pinnedVocabulary {
		if _, ok := Lookup(name); !ok {
			t.Errorf("primitive %q is pinned but not registered — it was removed without updating the pin", name)
		}
	}
}

// TestThereIsNoExecClass is the spec's central claim (A1) as an assertion: the
// class set is exactly three, and none of them is an escape hatch.
func TestThereIsNoExecClass(t *testing.T) {
	got := Classes()
	want := []Class{ClassDestructive, ClassObserve, ClassOperate} // sorted
	if len(got) != len(want) {
		t.Fatalf("class set is %v, want exactly %v — a fourth class is a change to the security model", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("class set is %v, want %v", got, want)
		}
	}
	for _, c := range got {
		lower := strings.ToLower(string(c))
		for _, banned := range []string{"exec", "command", "shell", "run"} {
			if strings.Contains(lower, banned) {
				t.Errorf("class %q reads like arbitrary execution — no such class may exist (A1)", c)
			}
		}
	}
}

// packageSourceFiles returns the non-test .go files of this package.
func packageSourceFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("reading package directory: %v", err)
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, name)
	}
	if len(files) < 3 {
		t.Fatalf("found only %d source files — the scanner is looking in the wrong place", len(files))
	}
	return files
}

// TestOnlyScriptFileStartsProcesses is the structural half of "no exec class".
// Absence is not enough: the vocabulary has to live somewhere a new escape
// hatch cannot be added quietly. Exactly one file here may start a process —
// the one that refuses to run anything it has not verified against the signed
// release manifest.
//
// os/exec is the obvious way and not the only one. A primitive could shell out
// through syscall.ForkExec or os.StartProcess without importing os/exec at all,
// so those are caught at the CALL site rather than the import site: syscall
// itself is legitimately imported here for statfs and for the policy file's
// ownership check, and banning the package would ban those too.
//
// AN EXCEPTION, outside this package: the agent's publish_leftovers.go starts
// git, which no manifest lists, to put back what a publish that stopped part
// way left in the checkout. It cannot be a script behind a ScriptSpec, because
// it exists for the box whose tree cannot be repaired: nothing there that
// could do it is signed, and the publisher that runs is the last release's.
// It reaches this package as ExecEnv.PutBackPublishLeftovers, which takes a
// context and nothing from a job; git runs as the checkout's owner, never as
// root; and its own test pins every subcommand it may start.
func TestOnlyScriptFileStartsProcesses(t *testing.T) {
	const allowed = "script.go"

	bannedImports := map[string]bool{
		"os/exec": true,
	}
	// package → member. Every way the standard library hands you a new process.
	bannedCalls := map[string]map[string]bool{
		"syscall": {"Exec": true, "ForkExec": true, "StartProcess": true, "CreateProcess": true},
		"os":      {"StartProcess": true},
		"exec":    {"Command": true, "CommandContext": true, "LookPath": true},
	}

	fset := token.NewFileSet()
	for _, file := range packageSourceFiles(t) {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", file, err)
		}

		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if bannedImports[path] && file != allowed {
				t.Errorf("%s imports %q — only %s may start a process, and only after manifest "+
					"verification. If this file genuinely needs to run something, it belongs behind a ScriptSpec.",
					file, path, allowed)
			}
		}

		if file == allowed {
			continue
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if members, watched := bannedCalls[pkg.Name]; watched && members[sel.Sel.Name] {
				t.Errorf("%s:%d calls %s.%s — that starts a process. Only %s may do that, "+
					"and only after the target verifies against the signed release manifest.",
					file, fset.Position(sel.Pos()).Line, pkg.Name, sel.Sel.Name, allowed)
			}
			return true
		})
	}
}

// TestNoShellInvocation bans the one construction that turns a validated
// parameter back into a command: handing a string to a shell. Argv is passed to
// the kernel as a list, so a parameter containing a semicolon stays a
// parameter; "-c" is what would undo that.
//
// String literals only — a comment cannot execute anything, and scanning raw
// text would make the package's own documentation unwritable.
func TestNoShellInvocation(t *testing.T) {
	fset := token.NewFileSet()
	for _, file := range packageSourceFiles(t) {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", file, err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			trimmed := strings.TrimSpace(value)
			if trimmed == "-c" || strings.Contains(value, "sh -c") {
				t.Errorf("%s:%d contains the string literal %q — a shell would re-parse validated "+
					"parameters as syntax. Use a fixed argv template instead.",
					file, fset.Position(lit.Pos()).Line, value)
			}
			if trimmed == "system" || strings.Contains(value, "eval ") {
				t.Errorf("%s:%d contains %q", file, fset.Position(lit.Pos()).Line, value)
			}
			return true
		})
	}
}

// TestStdinIsDataNotACommandChannel guards the widening that came with
// backup_run.
//
// Adding stdin to the script framework is the kind of change that quietly
// reintroduces an exec class: a process fed arbitrary bytes on stdin is an
// arbitrary program IF the thing reading them is an interpreter reading a
// program. Two properties keep it data, and both are asserted rather than
// assumed, because the next person to add a script primitive will not have read
// this comment.
func TestStdinIsDataNotACommandChannel(t *testing.T) {
	// 1. Every script primitive names a ScriptPath, and it is the program. The
	//    interpreter always receives a manifest-verified file as its argument,
	//    so whatever arrives on stdin is INPUT TO that verified script and can
	//    never be the thing executed. An interpreter with no script path would
	//    read its program from stdin — that is the shape being excluded.
	for _, name := range Names() {
		p, _ := Lookup(name)
		if p.Script == nil {
			continue
		}
		if p.Script.ScriptPath == "" {
			t.Errorf("primitive %q supplies stdin with no script path — the interpreter would "+
				"take its program from stdin, which is an exec class by another name", name)
		}
		if p.Script.Interpreter == "" {
			t.Errorf("primitive %q has no interpreter", name)
		}
		// 2. The interpreter is compiled in and absolute. A relative one would
		//    resolve through PATH on the node.
		if !strings.HasPrefix(p.Script.Interpreter, "/") {
			t.Errorf("primitive %q interpreter %q is not an absolute path", name, p.Script.Interpreter)
		}
	}
}

// TestStdinIsNeverLogged pins the reason stdin exists at all.
//
// run_backup.php takes its config on stdin because that config carries a storage
// credential and "anything in argv is visible to every process on the box". A
// log line is exactly as visible as ps, so a stdin value that reaches the log,
// the result, or an error message gives back precisely what the change bought.
func TestStdinIsNeverLogged(t *testing.T) {
	raw, err := os.ReadFile("script.go")
	if err != nil {
		t.Fatalf("reading script.go: %v", err)
	}
	source := string(raw)

	// The resolved value must not be placed anywhere that travels: the result
	// map, an error, or a log call. Asserted structurally — the only thing done
	// with it is handing it to the process.
	// Scope to the stdin block itself: from where it is resolved to where the
	// command's own output handling begins. A wider window catches the result
	// map that legitimately follows and says nothing about stdin.
	start := strings.Index(source, "if p.Script.StdinFrom != nil {")
	if start < 0 {
		t.Fatal("could not find where stdin is resolved")
	}
	end := strings.Index(source[start:], "var out bytes.Buffer")
	if end < 0 {
		t.Fatal("could not find the end of the stdin block")
	}
	window := source[start : start+end]
	for _, forbidden := range []string{"log.", "result[", "fmt.Errorf(\"%s\", stdin", "refusedf"} {
		if strings.Contains(window, forbidden) {
			t.Errorf("the resolved stdin value appears near %q — it must go to the process and "+
				"nowhere else, or the credential it carries is back in plain sight", forbidden)
		}
	}
}

// TestPrimitiveExecutionEnvIsExplicit pins the fields a primitive can reach.
// Widening it is how a collector would grow the ability to read arbitrary files
// or run arbitrary SQL, both of which §3.5.3 refuses outright.
func TestPrimitiveExecutionEnvIsExplicit(t *testing.T) {
	// ToolRoot and ToolManifest are pinned DELIBERATELY, and they widen nothing:
	// they are the same two capabilities SiteRoot and Manifest already are — a
	// tree to resolve a script path in, and the signed manifest that says
	// whether that file may be executed as root — for a machine whose tree is
	// the support bundle rather than a site. No primitive reads a file through
	// them that it could not read through their site-tree equivalents, and the
	// verification is the same code against the same compiled-in key.
	// DBName is pinned deliberately and widens nothing. It is a fact about this
	// machine's own identity read from this machine's own config, in the same
	// class as SiteRoot — not a new thing a primitive may touch. A primitive
	// holding DB can already run SQL against that database; one that does not
	// hold DB gains no ability by learning its name. It is here because the
	// control plane stores no column for it, so the alternative was letting the
	// plane name a node's database, which in the operation that drops a schema
	// is the plane naming somebody else's.
	want := map[string]bool{
		"SiteRoot": true, "WebRoot": true, "DB": true, "DBName": true,
		"Manifest": true, "ToolRoot": true, "ToolManifest": true,
		// How a destructive primitive gets authorized. This is the largest
		// single addition to the boundary the package has taken: it lets
		// Execute BLOCK, holding a claimed job open while a human at this
		// machine's own site decides. Pinned deliberately, and worth reading
		// the approval.go type comment before changing.
		"Approval": true,

		// The victim's ceremony for decommission_site: a host-posture agent
		// staging an approval on the site it would destroy, answered with the
		// VICTIM's recovery key. Set only on a siteless machine; the widening
		// is deliberate and documented in specs/docker_host_agent.md.
		"VictimCeremony": true,

		// decommission_moved_site's gate: the host's proof that a container
		// site's domain reaches another server, standing in for the victim's
		// approval after a switch-over (specs/site_copy.md WP14). Host posture
		// only, like VictimCeremony.
		"MovedSiteProof": true,

		// publish_upgrade's put-back: the agent runs git, as the checkout's
		// owner and never as root, to put back the files a publish that
		// stopped part way left changed, when they are all that differs from
		// the last commit (the agent's publish_leftovers.go). It takes a
		// context and nothing from a job, and hands back names and a reason.
		// The widening is deliberate: git is a program of the machine, which
		// no signed manifest lists (TestOnlyScriptFileStartsProcesses says
		// why it is not a script behind a ScriptSpec).
		"PutBackPublishLeftovers": true,

		// build_own_agent's builder: the agent compiles its own source, as
		// the checkout's owner and never as root, and installs the result on
		// trial (the agent's own_build.go). It takes a context and nothing
		// from a job, and hands back lines and whether a binary went in. The
		// widening is deliberate and is the largest a word has: what it
		// builds is run as root. Who decides what that is does not change
		// (whoever can push to the agent's repository, and the account that
		// owns the checkouts, who decide what a publish compiles), and a
		// person's click is still needed.
		"BuildOwnAgent": true,

		// decommission_held_site's gate: the host's own hold on a container,
		// standing at least HeldSiteMinAge, with the container stopped
		// (specs/hosting_paid_launch.md B1). Host posture only.
		"HeldSiteProof": true,

		// The same proof, reported instead of enforced, for
		// moved_site_check. Host posture only.
		"MovedSiteCheck": true,

		// Whose leave a log word needs (log_access.go): Siteless lets a
		// machine word on a machine with no site run without a switch, which
		// reads only the host; SiteLogAccess reads one container site's own
		// agent_log_access, so the site's owner decides about that site.
		"Siteless":      true,
		"SiteLogAccess": true,

		// move_to_plane: stage a keypair for another management node and file
		// the join there. It changes which plane this machine answers to only
		// once a person approves the ask on that plane; the plane managing it
		// now already holds every power this one grants.
		"MoveToPlane":   true,
		"DataRootEnrol": true,

		// This machine's own node id, read from its identity when asked: a
		// fact like DBName that grants nothing. site_quiet off reads it to
		// refuse clearing a dormant copy that has not taken its source's node
		// (specs/site_copy.md WP5).
		"NodeID": true,

		// The site's own domain, read from its own config when asked. A fact
		// about this machine's identity, like SiteRoot; it grants nothing.
		"SiteDomain": true,

		// take_node_id's one write: this machine's identity again under its
		// source's node id, same key, to the pending path beside the live one.
		// It cannot name another key or another path, and the live identity
		// changes only in the job loop after the management node confirms.
		"StageNodeID": true,

		// The agent key, lent to the copy words (specs/site_copy.md WP4): its
		// public half, a signature under a domain that is never the request
		// signature's, and opening a seal. The key itself stays in the
		// identity; nothing here can hold it or send it.
		"Key": true,

		// copy_export's gate: the export scope of the one approval mechanism,
		// this machine's own operator on this machine's own site.
		"ExportApproval": true,

		// copy_take_key's handoff (specs/site_copy.md WP10): a copy from
		// backups asks its own owner, on its own page, for the value that
		// opens its chain key; the recovery key never reaches the agent.
		"CopyKeyHandoff": true,

		// restore_release_file's source of bytes (specs/release_file_repair.md):
		// asks the management node for one of five named deployment files out
		// of the installed release's archive. It carries bytes and decides
		// nothing; the word checks them against the signed manifest before
		// writing, so a hostile plane's answer restores nothing.
		"FetchReleaseFile": true,

		// site_install's tree (specs/site_container_engine.md D9): the
		// published core archive of one release, fetched through the
		// management node and verified, both ways and against the public log
		// where its keys are held, before anything in it runs. The plane's
		// bytes earn a refusal unless they are the publisher's.
		"FetchRelease": true,

		// The management node this machine is enrolled with, from its own
		// identity: the one site_install tells a new site to join, so no job
		// names another.
		"PlaneURL": true,

		// The release keys the agent and the site trust, by fingerprint, for
		// check_status to report (specs/release_key_rotation.md R6). Names of
		// public keys, read only: nothing secret, and nothing it can change.
		"ReleaseTrust": true,
		// Root's record of the recovery key, reported: a fact, it grants
		// nothing (recoverykeypin.go).
		"RecoveryKeyRecord": true,
	}

	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "dispatch.go", nil, 0)
	if err != nil {
		t.Fatalf("parsing dispatch.go: %v", err)
	}
	found := map[string]bool{}
	ast.Inspect(parsed, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != "ExecEnv" {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok {
			return true
		}
		for _, field := range st.Fields.List {
			for _, name := range field.Names {
				found[name.Name] = true
			}
		}
		return false
	})
	for name := range found {
		if !want[name] {
			t.Errorf("ExecEnv gained field %q — a primitive can now reach something it could not before. "+
				"That is a change to the read side of the promise boundary (§3.5); pin it here deliberately.", name)
		}
	}
	for name := range want {
		if !found[name] {
			t.Errorf("ExecEnv lost field %q", name)
		}
	}
}

func TestPackageLayoutIsFlat(t *testing.T) {
	// A subdirectory would be a second place primitives could live, and the
	// scanners above only read this one.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("primitives/%s exists — the gate scanners only read the package's own directory, "+
				"so a primitive hidden in a subdirectory would be unpinned", filepath.Base(e.Name()))
		}
	}
}
