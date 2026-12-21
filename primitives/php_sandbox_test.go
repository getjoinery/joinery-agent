package primitives

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// The review of the two words rests on these: the look takes nothing and is
// observe; the switch takes one word of two and is operate; both run the one
// signed script as root with no stdin and keep nothing.
func TestPhpSandboxStatusShape(t *testing.T) {
	p, ok := Lookup("php_sandbox_status")
	if !ok {
		t.Fatal("php_sandbox_status should be registered")
	}
	if p.Class != ClassObserve || !p.Machine || p.RequiresLogAccess {
		t.Errorf("php_sandbox_status is an observe machine word that asks no leave of the log switch: %+v", p.Class)
	}
	if p.Script == nil || p.Run != nil || p.Script.ScriptPath != phpSandboxScript || p.Script.Interpreter != "/bin/bash" {
		t.Fatal("php_sandbox_status is a script word and nothing else")
	}
	if !strings.HasPrefix(p.Script.ScriptPath, "maintenance_scripts/sysadmin_tools/") {
		t.Error("a word's script lives in the signed sysadmin_tools")
	}
	if !reflect.DeepEqual(p.Script.Args, []string{"status"}) || p.Script.ArgsFrom != nil || p.Script.StdinFrom != nil || p.Script.AsSiteUser || p.Script.Keep != nil {
		t.Errorf("it runs the script with the one fixed word, as root, with no stdin: %v", p.Script.Args)
	}
	if len(p.Params) != 0 {
		t.Errorf("php_sandbox_status takes no parameter: %+v", p.Params)
	}
	for _, bad := range []map[string]interface{}{
		{"action": "off"}, {"site": "alpha"}, {"path": "/etc/shadow"}, {"lines": true}, {"since": 0},
	} {
		if _, err := Validate(p.Params, bad); err == nil {
			t.Errorf("a job carrying %v must be refused", bad)
		}
	}
}

func TestPhpSandboxSwitchShape(t *testing.T) {
	p, ok := Lookup("php_sandbox")
	if !ok {
		t.Fatal("php_sandbox should be registered")
	}
	if p.Class != ClassOperate || !p.Machine {
		t.Errorf("php_sandbox changes the machine: operate, and a machine word (got %q)", p.Class)
	}
	if p.Script == nil || p.Run != nil || p.Script.ScriptPath != phpSandboxScript || p.Script.Interpreter != "/bin/bash" ||
		p.Script.Args != nil || p.Script.ArgsFrom == nil || p.Script.StdinFrom != nil || p.Script.AsSiteUser {
		t.Fatal("php_sandbox is a script word whose one argument comes from its one parameter")
	}
	for _, good := range []map[string]interface{}{{"action": "on"}, {"action": "off"}} {
		params, err := Validate(p.Params, good)
		if err != nil {
			t.Fatalf("params %v must validate: %v", good, err)
		}
		argv, err := phpSandboxArgv(context.Background(), nil, params)
		if err != nil || !reflect.DeepEqual(argv, []string{good["action"].(string)}) {
			t.Errorf("%v gives argv %v (%v)", good, argv, err)
		}
	}
	for _, bad := range []map[string]interface{}{
		nil, {}, {"action": "status"}, {"action": "toggle"}, {"action": "on --machine"}, {"action": "off", "site": "alpha"},
		{"action": "on", "version": "8.5"}, {"action": "off", "file": "/etc/joinery/x"},
	} {
		if _, err := Validate(p.Params, bad); err == nil {
			t.Errorf("params %v must be refused", bad)
		}
	}
}
