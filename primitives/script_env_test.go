package primitives

import (
	"sort"
	"strings"
	"testing"
)

var agentEnvFixture = []string{
	"PATH=/opt/odd:/usr/bin", "HOME=/root", "DB_PASSWORD=hunter2", "DB_USER=postgres",
	"JOINERY_CONFIG=/var/www/html/site/config/Globalvars_site.php", "AGENT_STATE_DIR=/var/lib/joinery-agent",
	"NOTIFY_SOCKET=/run/systemd/notify", "all_proxy=socks5://elsewhere:1", "no_proxy=*",
}

// A script run as the site's web user is handed nothing of the agent's
// environment: it runs the site's code, plugins included, and the agent's
// environment holds the database password (reviewer2 R1, update_database).
func TestScriptEnvForTheSiteUserStartsFromNothing(t *testing.T) {
	env := scriptEnv(agentEnvFixture, "/var/www", "")
	sort.Strings(env)
	want := "HOME=/var/www LANG=C.UTF-8 PATH=" + siteUserPath
	if strings.Join(env, " ") != want {
		t.Errorf("the site user's script gets a PATH, its own HOME and a locale, and nothing else:\n got %v\nwant %s", env, want)
	}
	for _, entry := range env {
		for _, name := range []string{"DB_PASSWORD", "DB_USER", "JOINERY_CONFIG", "AGENT_", "NOTIFY_SOCKET", "hunter2", "/root"} {
			if strings.Contains(entry, name) {
				t.Errorf("%q reached a script run as the site user: %s", name, entry)
			}
		}
	}
}

func TestScriptEnvForTheSiteUserCarriesOnlyTheLoopbackProxy(t *testing.T) {
	env := scriptEnv(agentEnvFixture, "/var/www", "http://127.0.0.1:40123")
	joined := " " + strings.Join(env, " ") + " "
	for _, want := range []string{" https_proxy=http://127.0.0.1:40123 ", " HTTPS_PROXY=http://127.0.0.1:40123 "} {
		if !strings.Contains(joined, want) {
			t.Errorf("a storage word on a quiet site is handed the agent's proxy: missing %q in %v", want, env)
		}
	}
	if len(env) != 5 || strings.Contains(joined, "all_proxy") || strings.Contains(joined, "no_proxy") || strings.Contains(joined, "DB_PASSWORD") {
		t.Errorf("the proxy and the three basics, nothing else: %v", env)
	}
}

// A script run as root keeps the agent's environment, with a HOME guaranteed.
func TestScriptEnvForRootKeepsTheAgentsEnvironment(t *testing.T) {
	env := scriptEnv(agentEnvFixture, "", "")
	joined := " " + strings.Join(env, " ") + " "
	for _, want := range []string{" DB_PASSWORD=hunter2 ", " PATH=/opt/odd:/usr/bin ", " HOME=/root "} {
		if !strings.Contains(joined, want) {
			t.Errorf("root's script keeps %q: %v", want, env)
		}
	}
	noHome := scriptEnv([]string{"PATH=/usr/bin"}, "", "")
	if !strings.Contains(strings.Join(noHome, " "), "HOME=/") {
		t.Errorf("root's script is always given a HOME: %v", noHome)
	}
	proxied := " " + strings.Join(scriptEnv(agentEnvFixture, "", "http://127.0.0.1:40123"), " ") + " "
	if !strings.Contains(proxied, " https_proxy=http://127.0.0.1:40123 ") || strings.Contains(proxied, "all_proxy") || strings.Contains(proxied, "no_proxy=") {
		t.Errorf("root's script on a quiet site sends through the agent's proxy alone: %s", proxied)
	}
	if len(agentEnvFixture) != 9 {
		t.Error("scriptEnv must not change the slice it was handed")
	}
}
