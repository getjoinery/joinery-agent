package main

import (
	"strconv"
	"strings"
)

// versionOlder says whether release version a is lower than b, both dotted
// numbers ("1.136.0", "0.8.674"). Neither the self-update nor a support
// bundle ever goes back to an older release: a signed, logged old release
// is still the publisher's, and it may carry a hole a later one fixed
// (specs/security_fixes_on_relay_and_dns.md WP2). A version that is not
// dotted numbers on either side orders nothing, and the caller decides as it
// did before versions were ordered.
func versionOlder(a, b string) bool {
	pa, oka := versionParts(a)
	pb, okb := versionParts(b)
	if !oka || !okb {
		return false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func versionParts(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, false
	}
	fields := strings.Split(v, ".")
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || f == "" || (len(f) > 1 && f[0] == '+') {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}
