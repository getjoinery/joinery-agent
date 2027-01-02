package primitives

import "time"

// data_root_decrypt: this machine's encrypted data root back to plain, online
// (specs/hosted_data_promise_disk_encryption.md D5, WP3). data_root_rekey:
// re-encrypt it under a new volume key, after a recovery key that may have
// leaked (D8, WP7).
//
// NO WORD ENCRYPTS ONE. A data root is encrypted when it is made, with the
// install (install.sh --encrypted-data-root), and never later: encryption for
// a server in use is a copy of its site onto a new one made with it. So nobody
// who takes over a management node can lock the data of a server that is not
// encrypted, and joinery_data_root.sh refuses the order whoever gives it.
//
// SCRIPT WORDS: maintenance_scripts/install_tools/joinery_data_root.sh,
// verified against the signed release manifest, run as `decrypt` or `rekey`.
// The rewriting itself then runs for hours in joinery-data-encrypt.service, at
// idle I/O priority, and outlives this word.
// It is not a detached unit in DetachedUnits' sense: the machine serves and
// takes other work while it runs.
//
// The keys never cross: the script makes the new volume key and the driving
// slot's secret on the machine, seals both to the recovery recipient already
// on the machine, and keeps them in /run.
//
// HOSTILE-CALLER REVIEW (rule 5).
//
// What is the worst a compromised management node can do with these words?
// Decrypt an encrypted data root: the data stays readable to its owner, a copy
// of the disk made from then on is readable to whoever takes it, and it is not
// encrypted again on that machine. Re-encrypt it under a new volume key, sealed
// to the recovery key the machine holds: hours of disk work at idle priority,
// and its escrow slot made again with a new secret. Neither names a key, a path
// or a recipient, but the same caller can have set the recovery key a moment
// before (data_root_recipient), and together the two leave an encrypted machine
// openable by that key alone. Accepted while no server is encrypted by us; the
// owner's yes to a new recovery key comes before encryption is offered.
func init() {
	Register(Primitive{
		Name:        "data_root_decrypt",
		Class:       ClassOperate,
		Machine:     true,
		Description: "Take the data root's encryption off: back to plain, online. It is not encrypted again on this machine.",
		Params:      []ParamSpec{},
		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  dataRootMigrateScript,
			Args:        []string{"decrypt"},
		},
		Timeout: 15 * time.Minute,
	})
	Register(Primitive{
		Name:        "data_root_rekey",
		Class:       ClassOperate,
		Machine:     true,
		Description: "Re-encrypt the data root under a new volume key, online, at idle priority, for hours: a recovery key that may have been seen no longer opens a copy of its disk made from then on.",
		Params:      []ParamSpec{},
		Script: &ScriptSpec{
			Interpreter: "/bin/bash",
			ScriptPath:  dataRootMigrateScript,
			Args:        []string{"rekey"},
		},
		Timeout: 15 * time.Minute,
	})
}
