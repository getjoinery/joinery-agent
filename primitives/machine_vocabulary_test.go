package primitives

import (
	"reflect"
	"testing"
)

// pinnedMachineWords is every word a machine with no site of its own reports,
// written out by hand for the same reason pinnedVocabulary is: the set the
// plane may dispatch to the Docker host cannot change without a human editing
// this file. A word joins only when it asks or changes the machine and its
// script, if any, is one the support bundle carries
// (SupportBundlePublisher::$contents on the plane).
var pinnedMachineWords = []string{
	"agent_report",
	"check_status",
	"container_inventory",
	"copy_probes",
	"data_root_decrypt",
	"data_root_encrypt",
	"data_root_enrol",
	"data_root_migrate",
	"data_root_provider_layer",
	"data_root_recipient",
	"data_root_rekey",
	"decommission_held_site",
	"decommission_moved_site",
	"decommission_site",
	"discard_copy",
	"disk_usage",
	"file_head",
	"hold_container",
	"host_converge",
	"host_report",
	"install_report",
	"install_security_updates",
	"kernel_module",
	"listening_sockets",
	"move_to_plane",
	"moved_site_check",
	"net_health",
	"never_do_check",
	"outbound_limits",
	"php_sandbox",
	"php_sandbox_status",
	"provision_certificate",
	"quiet_check",
	"reboot_machine",
	"reclaim_managed_file",
	"recreate_site",
	"refresh_site_containers",
	"remove_site_certificate",
	"reset_failed_unit",
	"restart_agent",
	"restart_container",
	"restart_unit",
	"run_installer",
	"site_certificate_stage",
	"site_converger",
	"site_create",
	"site_install",
	"site_limits",
	"site_quiet_host",
	"site_state_report",
	"suspended_page",
	"top_processes",
	"trust_forwarder",
	"unban_address",
	"unit_journal",
	"web_workers",
}

func TestASitelessMachineReportsOnlyMachineWords(t *testing.T) {
	for _, env := range []*ExecEnv{nil, {}, {ToolRoot: "/opt/joinery-agent/tree"}} {
		if got := RunnableNames(env); !reflect.DeepEqual(got, pinnedMachineWords) {
			t.Fatalf("siteless vocabulary drifted from the pin:\n got  %v\n want %v", got, pinnedMachineWords)
		}
	}
}

func TestAMachineWithASiteReportsEveryWord(t *testing.T) {
	if got, want := RunnableNames(&ExecEnv{SiteRoot: "/var/www/html/site"}), Names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("a site's reported vocabulary must be the whole compiled list:\n got  %v\n want %v", got, want)
	}
}

// The words the Docker host refused in the fleet are the regression.
func TestTheWordsTheHostRefusedAreNotReportedThere(t *testing.T) {
	reported := map[string]bool{}
	for _, n := range RunnableNames(&ExecEnv{}) {
		reported[n] = true
	}
	for _, n := range []string{"agent_converge", "apply_update", "recovery_key_report"} {
		if reported[n] {
			t.Errorf("%s is reported by a machine with no site, which refuses it", n)
		}
	}
}
