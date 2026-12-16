package primitives

import (
	"strings"
	"testing"
)

// The two words a manager drives a management node's own rollout with
// (specs/release_from_one_page.md WP4). What matters is how little they
// carry: three words in, and words and counts out.

func TestRequestPublishCarriesThreeWordsAndNothingElse(t *testing.T) {
	p := mustLookup(t, "request_publish")
	if p.Class != ClassOperate {
		t.Fatalf("request_publish is %v, want operate", p.Class)
	}
	if len(p.Params) != 1 || p.Params[0].Name != "deploy" || p.Params[0].Type != ParamEnum || !p.Params[0].Required {
		t.Fatalf("request_publish takes one required enum, deploy; has %+v", p.Params)
	}
	if got := strings.Join(p.Params[0].Values, ","); got != "none,first,all" {
		t.Fatalf("deploy is none, first or all; has %q", got)
	}
	if p.Script == nil || !p.Script.AsSiteUser || p.Script.ScriptPath != requestPublishScript {
		t.Fatalf("request_publish runs the plugin's script as the site's web user, never root: %+v", p.Script)
	}
	// The publisher's argv is never reachable from here: the only slot is the enum.
	if got := strings.Join(p.Script.Args, " "); got != "{deploy}" {
		t.Fatalf("argv is the one enum and nothing else; has %q", got)
	}
	for _, bad := range []string{"", "ALL", "all ", "second", "0.8.1", "--notes=x"} {
		if _, err := Validate(p.Params, map[string]interface{}{"deploy": bad}); err == nil {
			t.Errorf("deploy %q was accepted", bad)
		}
	}
	if _, err := Validate(p.Params, map[string]interface{}{"deploy": "first", "notes": "x"}); err == nil {
		t.Errorf("a parameter the word does not declare was accepted")
	}
}

func TestRolloutStatusTakesAReleaseNumberAndKeepsOnlyWordsAndCounts(t *testing.T) {
	p := mustLookup(t, "rollout_status")
	if p.Class != ClassObserve {
		t.Fatalf("rollout_status is %v, want observe", p.Class)
	}
	if len(p.Params) != 1 || p.Params[0].Name != "version" || !p.Params[0].Required {
		t.Fatalf("rollout_status takes one required parameter, version; has %+v", p.Params)
	}
	for _, bad := range []string{"", "0.8", "v0.8.1", "0.8.1 ", "0.8.1; id"} {
		if _, err := Validate(p.Params, map[string]interface{}{"version": bad}); err == nil {
			t.Errorf("version %q was accepted", bad)
		}
	}
	if p.Script == nil || !p.Script.AsSiteUser || p.Script.ScriptPath != rolloutStatusScript {
		t.Fatalf("rollout_status runs the plugin's script as the site's web user: %+v", p.Script)
	}
	keep := keepOf(t, "rollout_status")
	for _, path := range keep.Answer.Paths {
		switch path {
		case "status", "passed", "failed", "skipped", "left_out", "reason":
		default:
			t.Errorf("rollout_status keeps %q, which is not one of its words or counts", path)
		}
	}
}
