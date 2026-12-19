package primitives

import (
	"context"
	"strings"
	"testing"
)

// top_processes's review rests on these: no parameter at all; the one script
// it names, as root, with no argument and no stdin; no leave asked of the
// owner's log switch; a machine word.
func TestTopProcessesShape(t *testing.T) {
	p, ok := Lookup("top_processes")
	if !ok {
		t.Fatal("top_processes should be registered")
	}
	if p.Class != ClassObserve {
		t.Errorf("top_processes is %q, want observe", p.Class)
	}
	if p.RequiresLogAccess {
		t.Error("a program's short name holds no personal information; top_processes must not sit behind the owner's log switch")
	}
	if !p.Machine {
		t.Error("top_processes is about the machine: a host with no site must offer it")
	}
	if p.Script == nil || p.Run != nil {
		t.Fatal("top_processes is a script word and nothing else")
	}
	if p.Script.ScriptPath != topProcessesScript || p.Script.Interpreter != "/bin/bash" {
		t.Errorf("runs %s %s", p.Script.Interpreter, p.Script.ScriptPath)
	}
	if !strings.HasPrefix(p.Script.ScriptPath, "maintenance_scripts/sysadmin_tools/") {
		t.Error("a word's script lives in the signed sysadmin_tools")
	}
	if p.Script.AsSiteUser {
		t.Error("every process and the kernel's journal are read as root")
	}
	if len(p.Script.Args) != 0 || p.Script.ArgsFrom != nil || p.Script.StdinFrom != nil {
		t.Errorf("argv and stdin must be empty: %v", p.Script.Args)
	}
	if p.Script.Keep != nil {
		t.Error("every value is yes or no, a number or a name cut to a safe set: it keeps nothing")
	}
	if len(p.Params) != 0 {
		t.Errorf("top_processes takes no parameter: %+v", p.Params)
	}
}

func TestTopProcessesParams(t *testing.T) {
	p, _ := Lookup("top_processes")
	for _, bad := range []map[string]interface{}{
		{"pid": 1}, {"name": "php"}, {"user": "root"}, {"count": 500}, {"window": 60},
		{"cmdline": true}, {"args": true}, {"all": true}, {"path": "/proc/1/environ"},
	} {
		if _, err := Validate(p.Params, bad); err == nil {
			t.Errorf("a job carrying %v must be refused", bad)
		}
	}
	for _, good := range []map[string]interface{}{nil, {}} {
		if _, err := Validate(p.Params, good); err != nil {
			t.Errorf("a job carrying %v should be accepted: %v", good, err)
		}
	}
}

// The owner's log switch being off is no reason to refuse this word.
func TestTopProcessesAsksNoLeaveOfTheLogSwitch(t *testing.T) {
	env := logTableEnv(t, "", nil)
	_, err := Execute(context.Background(), env, ShippedPolicy(),
		Request{Primitive: "top_processes"})
	if err != nil && err.Error() == LogAccessRefusal {
		t.Fatalf("top_processes was refused for the log switch: %v", err)
	}
}
