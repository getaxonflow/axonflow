// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"os"
	"regexp"
	"testing"

	"axonflow/platform/shared/transcribe"
)

// The transcript scan's digit-run reading (ADR-077 T6)
// regroups a number a speech model punctuated its own way. It is believed only
// through the shipped detectors and their validators: these run the seeded
// card and SSN patterns, read from the migrations that ship them, with the
// validators the loader resolves for those rows.

// seededPattern reads a policy's pattern from a migration, as it ships.
func seededPattern(t *testing.T, file, re string) string {
	t.Helper()
	sql, err := os.ReadFile("../../../migrations/core/" + file)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(re).FindSubmatch(sql)
	if m == nil {
		t.Fatalf("%s no longer carries the pattern this test reads", file)
	}
	return string(m[1])
}

func digitRunPolicies(t *testing.T) []*CompiledPolicy {
	card := seededPattern(t, "031_seed_system_policies.sql", `\('sys_pii_credit_card',[^\n]*\n\s*'([^']*)'`)
	ssn := seededPattern(t, "063_fix_ssn_regex_false_positive.sql", `UPDATE static_policies SET pattern = '([^']*)'\s*WHERE policy_id = 'sys_pii_ssn'`)
	return []*CompiledPolicy{
		{PolicyID: "sys_pii_credit_card", Category: CategoryPIIGlobal, Tier: "system", TenantID: "global", PatternStr: card, Pattern: regexp.MustCompile(card), Enabled: true},
		{PolicyID: "sys_pii_ssn", Category: CategoryPIIUS, Tier: "system", TenantID: "global", PatternStr: ssn, Pattern: regexp.MustCompile(ssn), Enabled: true},
	}
}

func digitRunDetector(ev *PatternEvaluator, policies []*CompiledPolicy) transcribe.Detector {
	return func(_ context.Context, text string) ([]transcribe.Finding, error) {
		var out []transcribe.Finding
		for _, p := range policies {
			if m := ev.Evaluate(text, p); m != nil {
				out = append(out, transcribe.Finding{Type: m.PolicyID, Confidence: m.Confidence, StartIndex: m.StartIndex, EndIndex: m.EndIndex})
			}
		}
		return out, nil
	}
}

func TestADigitRunReadingIsBelievedOnlyThroughTheValidators(t *testing.T) {
	policies := digitRunPolicies(t)
	detect := digitRunDetector(NewPatternEvaluator(true), policies)
	for _, c := range []struct {
		text string
		want string // the type found, or "" for none
	}{
		// Luhn-valid card, punctuated the model's way.
		{"my card number is 4111-111-11111-1111.", "sys_pii_credit_card"},
		{"it's 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1", "sys_pii_credit_card"},
		// The same digits with the last one wrong: Luhn refuses it.
		{"my card number is 4111-111-11111-1112.", ""},
		// SSNs the model wrote as one run, 5-4 and 3-3-3.
		{"my social security number is 774430336.", "sys_pii_ssn"},
		{"SSN 30747-8317", "sys_pii_ssn"},
		{"my social security number is 774-430-336.", "sys_pii_ssn"},
		// The SSA rules refuse these whatever the grouping: area 666, area
		// 9xx, group 00, serial 0000.
		{"ssn 666430336", ""},
		{"ssn 912-430-336", ""},
		{"ssn 774-003-336", ""},
		{"ssn 77443-0000", ""},
		// Lists, quantities, a ZIP+4 and a count (R3 on #5070): none is an
		// SSN or a card. A bare nine-digit run needs the validator's strong
		// context; a marker of something else ("zip") takes it away.
		{"Ages were 35, 42, 18, 67, 3.", ""},
		{"Totals 4111, 1111, 1111, 1111.", ""},
		{"Ship it to 10001-1234", ""},
		{"I counted 774 430 336 boxes", ""},
		{"not my SSN, my zip is 10001-1234", ""},
	} {
		got, err := transcribe.Scan(context.Background(), transcribe.Speech{Text: c.text, Language: "en"}, detect)
		if err != nil {
			t.Fatalf("%q: %v", c.text, err)
		}
		ty := got.Types()
		switch {
		case c.want == "" && len(ty) != 0:
			t.Errorf("%q: found %v; the validator should have refused it", c.text, ty)
		case c.want != "" && (len(ty) != 1 || ty[0] != c.want):
			t.Errorf("%q: found %v, want %s", c.text, ty, c.want)
		}
	}
}

// Every type the digit-run reading may report has a validator that the
// loader resolves for its seeded row: no validator, no finding from a
// regrouped number.
func TestEveryDigitRunTypeIsValidatorGated(t *testing.T) {
	categories := map[string]PolicyCategory{}
	for _, p := range digitRunPolicies(t) {
		categories[p.PolicyID] = p.Category
	}
	if len(transcribe.DigitRunTypes) == 0 {
		t.Fatal("premise: no digit-run types")
	}
	for id := range transcribe.DigitRunTypes {
		cat, ok := categories[id]
		if !ok {
			t.Errorf("%s may be reported by the digit-run reading, but this test does not know its seeded row; add it", id)
			continue
		}
		if ValidatorForRow(id, cat, "system", "global") == nil {
			t.Errorf("%s may be reported by the digit-run reading but no validator gates it", id)
		}
	}
	// The SSN floor is the validator's strong-context confidence: reached
	// with "ssn" near the number, not without it, not with "zip" near it.
	floor := transcribe.DigitRunTypes["sys_pii_ssn"]
	for _, c := range []struct {
		context string
		taken   bool
	}{{"my ssn is 774-43-0336", true}, {"I counted 774-43-0336 boxes", false}, {"ssn? no, zip 774-43-0336", false}} {
		ok, conf := ValidateSSN("774-43-0336", c.context)
		if (ok && conf >= floor) != c.taken {
			t.Errorf("%q: valid %v at %.2f against the floor %.2f; want taken=%v", c.context, ok, conf, floor, c.taken)
		}
	}
}
