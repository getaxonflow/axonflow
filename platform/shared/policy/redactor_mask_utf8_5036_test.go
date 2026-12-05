// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// #5036 R3: a match that ends on a multi-byte character is masked to valid
// UTF-8. The RBI pack's UPI pattern (v2) ends its match on the one character
// after the handle, which can be an em dash, a danda, a curly quote or a
// no-break space. StrategyMask and StrategyPartial kept the last BYTE of the
// match, half of that character. They now keep the last character, star every
// byte between, and keep the match's byte length, which mergedReplacement's
// byte-wise merge of overlapping masks relies on.
func TestMaskKeepsWholeCharactersAtTheEnds5036(t *testing.T) {
	r := NewFieldRedactor()
	// The UPI tail of ee/policy-packs/rbi/pack.json v2.
	upi := regexp.MustCompile(`\b[a-zA-Z0-9._-]+@[a-zA-Z0-9]+(?:$|[^a-zA-Z0-9._@-]|\.(?:$|[^a-zA-Z0-9]))`)
	for _, kind := range []RedactionStrategy{StrategyMask, StrategyPartial} {
		pats := []compiledRedactPattern{{re: upi, strategy: r.strategies[kind], kind: kind, piiType: "upi", policyID: "rbi_upi_id_detection"}}
		for _, after := range []string{"—", "।", "’", " ", ",", " "} {
			in := "pay rahul@okicici" + after + "then"
			out, applied := maskOnce(in, pats)
			if len(applied) != 1 {
				t.Fatalf("%s %q: %d occurrences masked, want 1", kind, in, len(applied))
			}
			if !utf8.ValidString(out) {
				t.Errorf("%s %q: masked to invalid UTF-8 %q", kind, in, out)
			}
			if len(out) != len(in) {
				t.Errorf("%s %q: masked to %d bytes, want %d", kind, in, len(out), len(in))
			}
			if !strings.Contains(out, after+"then") || strings.Contains(out, "rahul") || strings.Contains(out, "okicici") {
				t.Errorf("%s %q: masked to %q; want the value hidden and %q kept", kind, in, out, after)
			}
		}
	}

	// ASCII is masked exactly as before.
	for kind, want := range map[RedactionStrategy]string{
		StrategyMask:    "r***********i",
		StrategyPartial: "ra*********ci",
	} {
		if got := r.strategies[kind]("rahul@okicici", "upi"); got != want {
			t.Errorf("%s(rahul@okicici) = %q, want %q", kind, got, want)
		}
	}
	// A value whose ends are multi-byte keeps them whole.
	if got := r.strategies[StrategyMask]("é12345ü", "x"); got != "é*****ü" {
		t.Errorf("mask(é12345ü) = %q", got)
	}
}
