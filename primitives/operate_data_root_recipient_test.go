package primitives

import (
	"strings"
	"testing"
)

// The word takes the key the script it runs takes: an X-Wing public key. A
// check for any other length makes a word the management node can never use.
func TestDataRootRecipientTakesAnXWingKey(t *testing.T) {
	p, ok := Lookup("data_root_recipient")
	if !ok {
		t.Fatal("data_root_recipient is not registered")
	}
	key := strings.Repeat("Ab1+", 405) + "Ab=="
	if len(key) != 1624 {
		t.Fatalf("the fixture is %d characters, not 1624", len(key))
	}
	if _, err := Validate(p.Params, map[string]interface{}{"public_key": key}); err != nil {
		t.Errorf("an X-Wing public key is refused: %v", err)
	}
	for name, bad := range map[string]string{
		"a 32-byte key":      strings.Repeat("A", 43) + "=",
		"one character more": "A" + key,
		"one less":           key[1:],
		"no padding":         key[:1622] + "AA",
		"a flag":             "--set-by=site",
	} {
		if _, err := Validate(p.Params, map[string]interface{}{"public_key": bad}); err == nil {
			t.Errorf("%s is taken as a recovery public key", name)
		}
	}
}
