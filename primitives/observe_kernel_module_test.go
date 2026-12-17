package primitives

import (
	"context"
	"strings"
	"testing"
)

// kernel_module's review rests on these: one name, held to a module name's
// pattern; the one script it names, as root, with that name as its only
// argument; no leave asked of the owner's log switch; a machine word.
func TestKernelModuleShape(t *testing.T) {
	p, ok := Lookup("kernel_module")
	if !ok {
		t.Fatal("kernel_module should be registered")
	}
	if p.Class != ClassObserve {
		t.Errorf("kernel_module is %q, want observe", p.Class)
	}
	if p.RequiresLogAccess {
		t.Error("a module's name holds no personal information; kernel_module must not sit behind the owner's log switch")
	}
	if !p.Machine {
		t.Error("kernel_module is about the machine: a host with no site must offer it")
	}
	if p.Script == nil || p.Run != nil {
		t.Fatal("kernel_module is a script word and nothing else")
	}
	if p.Script.ScriptPath != kernelModuleScript || p.Script.Interpreter != "/bin/bash" {
		t.Errorf("runs %s %s", p.Script.Interpreter, p.Script.ScriptPath)
	}
	if !strings.HasPrefix(p.Script.ScriptPath, "maintenance_scripts/sysadmin_tools/") {
		t.Error("a word's script lives in the signed sysadmin_tools")
	}
	if p.Script.AsSiteUser {
		t.Error("/proc/modules and the never-load file are read as root")
	}
	if len(p.Script.Args) != 1 || p.Script.Args[0] != "{module}" || p.Script.ArgsFrom != nil || p.Script.StdinFrom != nil {
		t.Errorf("argv must be the one {module} slot and stdin empty: %v", p.Script.Args)
	}
	if p.Script.Keep != nil {
		t.Error("every value is yes or no, a number or a pattern-checked name: it keeps nothing")
	}
	if len(p.Params) != 1 || p.Params[0].Name != "module" || !p.Params[0].Required {
		t.Errorf("one required parameter, module: %+v", p.Params)
	}
}

func TestKernelModuleParams(t *testing.T) {
	p, _ := Lookup("kernel_module")
	for _, bad := range []map[string]interface{}{
		nil, {}, {"module": ""}, {"module": "a b"}, {"module": "tls;id"}, {"module": "../modules"},
		{"module": "tls.ko"}, {"module": "*"}, {"module": "tls\n"}, {"module": "tls\nsctp"},
		{"module": strings.Repeat("m", 65)}, {"module": 7}, {"module": []interface{}{"tls", "sctp"}},
		{"module": "tls", "all": true}, {"module": "tls", "path": "/proc/modules"}, {"modules": "tls"},
	} {
		if _, err := Validate(p.Params, bad); err == nil {
			t.Errorf("a job carrying %v must be refused", bad)
		}
	}
	for _, good := range []string{"tls", "xfrm_user", "usb-storage", "nf_conntrack", "mlx5_core", strings.Repeat("m", 64)} {
		params, err := Validate(p.Params, map[string]interface{}{"module": good})
		if err != nil {
			t.Errorf("%q should be accepted: %v", good, err)
			continue
		}
		argv, err := resolveArgs(p.Script.Args, params)
		if err != nil || len(argv) != 1 || argv[0] != good {
			t.Errorf("argv = %v, %v; want [%s]", argv, err, good)
		}
	}
}

// The owner's log switch being off is no reason to refuse this word.
func TestKernelModuleAsksNoLeaveOfTheLogSwitch(t *testing.T) {
	env := logTableEnv(t, "", nil)
	_, err := Execute(context.Background(), env, ShippedPolicy(),
		Request{Primitive: "kernel_module", Params: map[string]interface{}{"module": "tls"}})
	if err != nil && err.Error() == LogAccessRefusal {
		t.Fatalf("kernel_module was refused for the log switch: %v", err)
	}
}
