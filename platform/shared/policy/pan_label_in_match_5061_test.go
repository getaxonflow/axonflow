// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"os"
	"regexp"
	"testing"
)

// #5061: sys_pii_pan's seed pattern has a label alternative,
// `(?i)PAN[:\s]+\b[A-Z0-9]{10}\b`, which is LEFTMOST on "PAN: ABCPE1234F". The
// regex therefore hands the validator the whole "PAN: ABCPE1234F" and never
// the bare value its first alternative would match four characters later. The
// validator's 10-character check refused that span, so the most common written
// form of a PAN was never detected on any plane.
//
// This runs the pattern exactly as the seed migration writes it (read from the
// file, so the test cannot drift from what ships) through the evaluator with
// the validator the loader resolves for the row.
func TestAPANWrittenAfterItsLabelIsDetected5061(t *testing.T) {
	sql, err := os.ReadFile("../../../migrations/core/031_seed_system_policies.sql")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`\('sys_pii_pan',[^\n]*\n\s*'([^']*)'`).FindSubmatch(sql)
	if m == nil {
		t.Fatal("031_seed_system_policies.sql no longer seeds sys_pii_pan the way this test reads it")
	}
	pattern := string(m[1])
	// The premise: the label alternative is there and wins leftmost.
	re := regexp.MustCompile(pattern)
	if got := re.FindString("PAN: ABCPE1234F"); got != "PAN: ABCPE1234F" {
		t.Fatalf("premise: the seed pattern's leftmost match on a labelled PAN is %q, not the labelled span", got)
	}
	pol := &CompiledPolicy{PolicyID: "sys_pii_pan", Name: "Indian PAN Detection", Category: "pii-india", Tier: "system",
		TenantID: "global", PatternStr: pattern, Pattern: re, Enabled: true}
	ev := NewPatternEvaluator(true)
	for _, c := range []struct {
		text string
		want bool
	}{
		{"PAN: ABCPE1234F", true},
		{"PAN ABCPE1234F", true},
		{"my pan: abcpe1234f", true},
		{"ABCPE1234F", true},
		{"my PAN is ABCPE1234F", true},
		// A labelled value that is not a PAN is still refused.
		{"PAN: ABCXE1234F", false},
		{"PAN: 1234567890", false},
		{"PAN ABCPE12345", false},
	} {
		if got := ev.Evaluate(c.text, pol) != nil; got != c.want {
			t.Errorf("%q: detected = %v, want %v", c.text, got, c.want)
		}
	}
}
