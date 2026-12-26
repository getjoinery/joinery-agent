package primitives

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// builderThat is an ExecEnv whose builder answers as told and counts its
// calls.
func builderThat(said []string, installed bool, err error) (*ExecEnv, *int) {
	calls := 0
	return &ExecEnv{BuildOwnAgent: func(context.Context) ([]string, bool, error) {
		calls++
		return said, installed, err
	}}, &calls
}

func TestBuildOwnAgentTakesNoParametersAndRunsNoScript(t *testing.T) {
	p, ok := Lookup("build_own_agent")
	if !ok {
		t.Fatal("build_own_agent should be registered")
	}
	if len(p.Params) != 0 {
		t.Errorf("a job names no folder, no commit and no address, got %v", p.Params)
	}
	for _, name := range []string{"source", "commit", "address", "version"} {
		if _, err := Validate(p.Params, map[string]interface{}{name: "x"}); err == nil {
			t.Errorf("an undeclared parameter (%s) must be refused; there is no pass-through", name)
		}
	}
	if p.Class != ClassOperate {
		t.Errorf("build_own_agent is operate, not %q", p.Class)
	}
	if p.Script != nil {
		t.Error("build_own_agent reads no file of the site's tree: it must work on the day the tree's code is at fault")
	}
	if p.Machine {
		t.Error("build_own_agent builds from a site's checkout: it is not a word for a machine with no site")
	}
}

// An agent that replaces itself under no supervisor does not come back, so
// that is asked before anything is fetched or compiled.
func TestBuildOwnAgentRefusesWhereNothingWouldStartItAgain(t *testing.T) {
	ConsumeRestartRequest()
	env, calls := builderThat([]string{"built"}, true, nil)
	_, err := buildOwnAgentUnder(context.Background(), env, supervisionIn(t))
	if err == nil || !Refused(err) || !strings.Contains(err.Error(), "nothing on this node would start it again") {
		t.Fatalf("an unsupervised agent must refuse; got %v", err)
	}
	if *calls != 0 {
		t.Fatal("the build ran on a machine where nothing would start the agent again")
	}
	if asked, _ := ConsumeRestartRequest(); asked {
		t.Fatal("a restart was asked for by a refusal")
	}
}

func TestBuildOwnAgentRefusesWhereThereIsNoBuilder(t *testing.T) {
	ConsumeRestartRequest()
	_, err := buildOwnAgentUnder(context.Background(), &ExecEnv{}, withSystemd(t, supervisionIn(t), "always"))
	if err == nil || !Refused(err) || !strings.Contains(err.Error(), "does not build its own agent") {
		t.Fatalf("a machine with no site must refuse; got %v", err)
	}
}

// The restart is asked for when a binary went in, and only then.
func TestBuildOwnAgentRestartsOnlyAfterAnInstall(t *testing.T) {
	s := withSystemd(t, supervisionIn(t), "always")

	// Installed: the answer says so and the restart is recorded for the job
	// loop, which acts on it after the result is posted.
	ConsumeRestartRequest()
	env, calls := builderThat([]string{"Agent source: a fresh copy", "Installed v2 in place of v1."}, true, nil)
	result, err := buildOwnAgentUnder(context.Background(), env, s)
	if err != nil || *calls != 1 {
		t.Fatalf("err=%v calls=%d", err, *calls)
	}
	if result["output"] != "Agent source: a fresh copy\nInstalled v2 in place of v1." || result["installed"] != true || result["restarting"] != true {
		t.Fatalf("result %v", result)
	}
	if asked, by := ConsumeRestartRequest(); !asked || !strings.Contains(by, "systemd") {
		t.Fatalf("no restart was asked for after an install (asked=%v by=%q)", asked, by)
	}

	// Nothing new: an answer, no restart.
	env, _ = builderThat([]string{"This agent is already v2."}, false, nil)
	result, err = buildOwnAgentUnder(context.Background(), env, s)
	if err != nil || result["installed"] != false || result["output"] != "This agent is already v2." {
		t.Fatalf("result %v err %v", result, err)
	}
	if _, has := result["restarting"]; has {
		t.Fatal("the answer says restarting when nothing was installed")
	}
	if asked, _ := ConsumeRestartRequest(); asked {
		t.Fatal("a restart was asked for with nothing installed")
	}

	// A step refused: the job fails with the step's reason and what was said
	// before it, no restart.
	env, _ = builderThat([]string{"Agent source: a fresh copy"}, false, errors.New("the agent source does not compile"))
	result, err = buildOwnAgentUnder(context.Background(), env, s)
	if err == nil || Refused(err) || result["output"] != "Agent source: a fresh copy" {
		t.Fatalf("result %v err %v", result, err)
	}
	if asked, _ := ConsumeRestartRequest(); asked {
		t.Fatal("a restart was asked for by a build that failed")
	}

	// A binary went in and the builder still reports an error: the binary on
	// disk is the new one, so this process must not go on as the old one.
	env, _ = builderThat([]string{"Installed v2."}, true, errors.New("could not tidy up"))
	result, err = buildOwnAgentUnder(context.Background(), env, s)
	if err != nil || result["restarting"] != true {
		t.Fatalf("result %v err %v", result, err)
	}
	if asked, _ := ConsumeRestartRequest(); !asked {
		t.Fatal("a new binary was left beside a process that goes on running the old one")
	}
}
