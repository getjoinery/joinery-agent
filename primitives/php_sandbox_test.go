package primitives

import (
	"reflect"
	"strings"
	"testing"
)

// The review of the word rests on this: it takes nothing, is observe, and runs
// the one signed script as root with no stdin, keeping nothing.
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

// A machine's fence is housekeeping's to put on and take off. No word does it:
// a management node must not be able to lower a machine's protection.
func TestNoWordSwitchesThePhpFence(t *testing.T) {
	if _, ok := Lookup("php_sandbox"); ok {
		t.Error("php_sandbox switched the fence and is gone; nothing should register it")
	}
}
