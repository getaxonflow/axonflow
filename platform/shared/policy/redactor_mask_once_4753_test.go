// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// #4753 round 3: a value is masked ONCE, from every detector's occurrences on
// the value as given, overlapping occurrences merged (maskOnce). Nothing it
// returns depends on the order the patterns are handed in.

func maskOncePlan(id, pattern string, category PolicyCategory, strategy RedactionStrategy) RedactionPlan {
	re := regexp.MustCompile(pattern)
	return RedactionPlan{
		Policy:   CompiledPolicy{PolicyID: id, Category: category, Pattern: re, PatternStr: re.String(), Enabled: true},
		Strategy: strategy,
	}
}

func TestOverlappingDetectionsAreMaskedOnceWhateverTheOrder(t *testing.T) {
	r := NewFieldRedactor()
	card := maskOncePlan("t_card", `\b\d{4}-\d{4}-\d{4}-\d{4}\b`, "pii-global", StrategyMask)
	quad := maskOncePlan("t_quad", `\b\d{4}-\d{4}\b`, "pii-global", StrategyMask)
	label := maskOncePlan("t_label", `api_key=[^\n]*`, "sensitive-data", StrategyRemove)
	wrap := maskOncePlan("t_wrap", `compass\s*:[^\n]*`, "sensitive-data", StrategyRemove)

	for _, c := range []struct {
		name, in, want string
		plans          []RedactionPlan
	}{
		{"a sub-span and the whole value: the whole value, masked once", "5500-0000-0000-0004", "5*****************4", []RedactionPlan{card, quad}},
		{"two spans that overlap in part: their union", "api_key=abc compass\n: north token-value-XYZ123", "[REDACTED:sensitive-data]", []RedactionPlan{label, wrap}},
		{"spans that only touch are two spans", "xAAAAABBBBBx", "xA***AB***Bx", []RedactionPlan{
			maskOncePlan("t_as", `A{5}`, "pii-global", StrategyMask), maskOncePlan("t_bs", `B{5}`, "pii-global", StrategyMask)}},
		{"one pattern, two occurrences: as the per-pattern loop masked them", "a 1111-2222 b 3333-4444 c", "a 1*******2 b 3*******4 c", []RedactionPlan{quad}},
		// Master R3 round 3: a four-digit detector hides each of the card's end
		// groups whole; the card's mask alone keeps its first and last digit.
		// Merged, a character either occurrence hides is hidden.
		{"a character any occurrence hides stays hidden at the merged span's ends", "1623-9588-2521-3167", "*******************", []RedactionPlan{
			card, maskOncePlan("t_four", `\b\d{4}\b`, "pii-global", StrategyMask)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Every order of the plans, and many map iterations of each.
			for rot := 0; rot < len(c.plans); rot++ {
				plans := append(append([]RedactionPlan(nil), c.plans[rot:]...), c.plans[:rot]...)
				for i := 0; i < 200; i++ {
					got, fields := r.Apply(c.in, "string", plans)
					if got != c.want {
						t.Fatalf("rotation %d run %d: %q; want %q", rot, i, got, c.want)
					}
					if len(fields) == 0 {
						t.Fatal("no redacted field reported")
					}
				}
			}
		})
	}

	t.Run("every occurrence is reported, with its own policy and the span's replacement, end to start", func(t *testing.T) {
		_, fields := r.Apply("5500-0000-0000-0004", "string", []RedactionPlan{quad, card})
		var got []string
		for _, f := range fields {
			got = append(got, f.PolicyID+" "+f.Path+" "+f.RedactedTo)
		}
		want := "t_quad string[10:19] 5*****************4|t_quad string[0:9] 5*****************4|t_card string[0:19] 5*****************4"
		if strings.Join(got, "|") != want {
			t.Fatalf("fields %q; want %q", strings.Join(got, "|"), want)
		}
	})

	t.Run("a merged span takes the strategy that keeps least", func(t *testing.T) {
		// A partial mask keeps two characters at each end; a remove inside the
		// same span keeps none. Merged, nothing of the value is kept.
		outer := maskOncePlan("t_outer", `ACCT-[0-9]{8}`, "pii-global", StrategyPartial)
		inner := maskOncePlan("t_inner", `[0-9]{8}X?`, "sensitive-data", StrategyRemove)
		for i := 0; i < 100; i++ {
			got, _ := r.Apply("pay ACCT-12345678X now", "string", []RedactionPlan{outer, inner})
			if got != "pay [REDACTED:pii] now" && !strings.HasPrefix(got.(string), "pay [REDACTED:") {
				t.Fatalf("run %d: %q; want the whole span removed", i, got)
			}
			if strings.ContainsAny(strings.TrimSuffix(strings.TrimPrefix(got.(string), "pay "), " now"), "0123456789") {
				t.Fatalf("run %d: %q keeps a digit a remove strategy would have hidden", i, got)
			}
		}
		// Mask over mask: only the union's two end characters stay.
		a := maskOncePlan("t_a", `AAAA1111`, "pii-global", StrategyMask)
		b := maskOncePlan("t_b", `1111BBBB`, "pii-global", StrategyMask)
		if got, _ := r.Apply("AAAA1111BBBB", "string", []RedactionPlan{b, a}); got != "A**********B" {
			t.Fatalf("%q; want the union masked once", got)
		}
	})

	t.Run("rows and JSON leaves are masked the same way", func(t *testing.T) {
		for i := 0; i < 100; i++ {
			rows, _ := r.Apply([]map[string]interface{}{{"c": "5500-0000-0000-0004"}}, "rows", []RedactionPlan{quad, card})
			if got := rows.([]map[string]interface{})[0]["c"]; got != "5*****************4" {
				t.Fatalf("row value %q", got)
			}
			m, _ := r.Apply(map[string]interface{}{"c": "5500-0000-0000-0004"}, "json", []RedactionPlan{quad, card})
			if got := m.(map[string]interface{})["c"]; got != "5*****************4" {
				t.Fatalf("map value %q", got)
			}
			doc, _ := r.Apply(`{"card":"5500-0000-0000-0004","n":1}`, "string", []RedactionPlan{quad, card})
			if got := doc.(string); strings.Contains(got, "0000") || !strings.Contains(got, `"n":1`) {
				t.Fatalf("JSON document %q", got)
			}
		}
	})
}

// TestNoMergedSpanShowsACharacterOneOfItsOccurrencesHides (master R3 round 3):
// over random prompts and postures, wherever occurrences overlap, every
// character a single occurrence's own strategy hides is hidden in the merged
// output; and a strategy that replaces its whole occurrence leaves none of
// that occurrence's text in the output.
func TestNoMergedSpanShowsACharacterOneOfItsOccurrencesHides(t *testing.T) {
	r := NewFieldRedactor()
	rng := rand.New(rand.NewSource(4753))
	detectors := []struct{ id, pat string }{
		{"card", `\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`}, {"quad", `\b\d{4}\b`}, {"ssn", `\b\d{3}-\d{2}-\d{4}\b`},
		{"digits", `\d{6,}`}, {"email", `[a-z0-9._]+@[a-z0-9.]+\.[a-z]{2,}`}, {"acct", `ACCT-\d{8}`}, {"tail8", `\d{8}X?`},
		{"label", `api_key=[^\n]*`}, {"wrap", `compass\s*:[^\n]*`}, {"demat", `IN\d{14}`},
	}
	vocab := []func() string{
		func() string {
			return fmt.Sprintf("%04d-%04d-%04d-%04d", rng.Intn(1e4), rng.Intn(1e4), rng.Intn(1e4), rng.Intn(1e4))
		},
		func() string {
			return fmt.Sprintf("%04d %04d %04d %04d", rng.Intn(1e4), rng.Intn(1e4), rng.Intn(1e4), rng.Intn(1e4))
		},
		func() string { return fmt.Sprintf("%03d-%02d-%04d", rng.Intn(1e3), rng.Intn(100), rng.Intn(1e4)) },
		func() string { return fmt.Sprintf("ACCT-%08dX", rng.Intn(1e8)) },
		func() string { return fmt.Sprintf("IN%014d", rng.Int63n(1e14)) },
		func() string { return fmt.Sprintf("user%d@mail%d.com", rng.Intn(99), rng.Intn(9)) },
		func() string { return "api_key=abc compass" },
		func() string { return "\n: north" },
		func() string { return fmt.Sprintf("%d", rng.Intn(1e7)) },
		func() string { return []string{"please", "the", "account", "for", "client", "pay", "now"}[rng.Intn(7)] },
	}
	strategies := []RedactionStrategy{StrategyMask, StrategyPartial, StrategyRemove, StrategyHash}
	overlapping := 0
	for n := 0; n < 3000; n++ {
		var sb strings.Builder
		for k := 0; k < 3+rng.Intn(6); k++ {
			if k > 0 {
				sb.WriteString(" ")
			}
			sb.WriteString(vocab[rng.Intn(len(vocab))]())
		}
		in := sb.String()
		lengthPreserving := rng.Intn(2) == 0
		var plans []RedactionPlan
		for _, d := range detectors {
			if rng.Intn(3) == 0 {
				continue
			}
			st := strategies[rng.Intn(len(strategies))]
			if lengthPreserving {
				st = strategies[rng.Intn(2)]
			}
			plans = append(plans, maskOncePlan(d.id, d.pat, "pii-global", st))
		}
		if len(plans) == 0 {
			continue
		}
		pats := r.compilePatterns(r.buildPatternMap(plans))
		out, found := maskOnce(in, pats)
		overlap := false
		for i := range found {
			for j := range found {
				if i != j && found[i].start < found[j].end && found[j].start < found[i].end {
					overlap = true
				}
			}
		}
		if !overlap {
			continue
		}
		overlapping++
		if lengthPreserving {
			if len(out) != len(in) {
				t.Fatalf("a mask/partial posture changed the length: %q -> %q", in, out)
			}
			for _, f := range found {
				p := pats[f.pattern]
				alone := p.strategy(in[f.start:f.end], p.piiType)
				for k := 0; k < len(alone); k++ {
					if alone[k] != in[f.start+k] && out[f.start+k] == in[f.start+k] {
						t.Fatalf("%q -> %q shows byte %d (%q), which %s alone hides (%q)", in, out, f.start+k, in[f.start+k], f.policyID, alone)
					}
				}
			}
			continue
		}
		// What is left of the output once every replacement is cut out of it
		// (a hash's hex can contain digits of the value by chance).
		rest := out
		for _, f := range found {
			rest = strings.ReplaceAll(rest, f.redactedTo, "\x00")
		}
		for _, f := range found {
			if occ := in[f.start:f.end]; len(occ) >= 4 && strings.Contains(rest, occ) {
				t.Fatalf("%q -> %q keeps the occurrence %q outside every replacement", in, out, occ)
			}
			if p := pats[f.pattern]; redactionStrength(p.kind) >= 2 && strings.Contains(f.redactedTo, "*") && !strings.Contains(p.strategy(in[f.start:f.end], p.piiType), "*") {
				t.Fatalf("%q -> %q: the %s replacement %q was altered byte by byte", in, out, f.policyID, f.redactedTo)
			}
		}
	}
	if overlapping < 500 {
		t.Fatalf("only %d prompts had overlapping occurrences; the generator no longer exercises the merge", overlapping)
	}
	t.Logf("%d prompts with overlapping occurrences checked", overlapping)
}
