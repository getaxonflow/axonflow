// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"bytes"
	"context"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/shared/policy/policytest"
)

// #4726, master R3 round 1 finding 1: the record mask compiles nothing per
// call, does not repeat the decision's detector pass, and a prompt the pass
// found nothing in needs no record text from this process.

const (
	decidedSSN    = `\d{3}-\d{2}-\d{4}`
	decidedSecret = `(?i)\b(?:client|app)[_-]?secret\s*[=:]`
	decidedPack   = `\bIN[0-9]{14}\b`
	decidedOther  = `\bZZTOP-[0-9]{4}\b`
	// The shipped password row's shape: a label AND a value it requires, so the
	// decision can find nothing where the label is present (`password="" x`).
	decidedPassword = `(?i)\bpass(?:word|wd)?\s*[=:]\s*['"]?[^\s'"]+['"]?`
)

// decidedEngine is an engine over four table rows (an SSN detector in a
// category the route admits, two assignment detectors, and a value detector in
// a category the "route" below does not admit) and, when withPack, one
// installed pack detector.
func decidedEngine(t *testing.T, withPack bool, packCategory string) *UnifiedPolicyEngine {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mock.MatchExpectationsInOrder(false)
	for i := 0; i < 8; i++ {
		rows := sqlmock.NewRows(policytest.LoaderCols())
		rows = policytest.SystemPolicyRow(rows, "1", "t_ssn", "pii-us", decidedSSN, "high", "both", "warn", 90)
		rows = policytest.SystemPolicyRow(rows, "2", "t_secret", "sensitive-data", decidedSecret, "high", "both", "warn", 80)
		rows = policytest.SystemPolicyRow(rows, "3", "t_other", "tenant-custom", decidedOther, "high", "both", "warn", 70)
		rows = policytest.SystemPolicyRow(rows, "4", "t_password", "sensitive-data", decidedPassword, "high", "both", "warn", 60)
		mock.ExpectQuery("SELECT").WillReturnRows(rows)
	}
	policytest.ScopedTxPlumbing(mock, 8)
	cfg := EngineConfig{CacheTTL: time.Hour}
	if withPack {
		re := regexp.MustCompile(decidedPack)
		cfg.InstalledDetectors = []CompiledPolicy{{
			ID: "pack:demat", PolicyID: "pack_demat", Name: "demat", Category: PolicyCategory(packCategory),
			Tier: InstalledPackTier, Pattern: re, PatternStr: re.String(), Severity: SeverityHigh,
			Phase: PhaseBoth, ActionRequest: ActionWarn, Enabled: true, TenantID: globalTenantSentinel,
			Validator: matchesAsWritten, record: recordExpressionsFor(re),
		}}
	}
	e := NewUnifiedPolicyEngine(db, cfg, nil)
	prev := GetGlobalEngine()
	SetGlobalEngine(e)
	t.Cleanup(func() { SetGlobalEngine(prev) })
	return e
}

// routeOpts are a route's options: it admits the PII and sensitive-data
// categories, not tenant-custom.
func routeOpts() EvalOptions {
	return EvalOptions{TenantID: "org-d", OrgID: "org-d", OrgScope: OrgScopePtr("org-d"),
		Categories: []PolicyCategory{"pii-us", "pii-india", "sensitive-data"}}
}

// The loader compiles an assignment detector's record expressions once, with
// the policy, and a second load of the same pattern reuses them.
func TestTheLoaderCompilesARecordExpressionOncePerPattern(t *testing.T) {
	e := decidedEngine(t, false, "")
	load := func() map[string]*CompiledPolicy {
		ps, _, _, err := e.redactablePolicies(context.Background(), PhaseRequest, EvalOptions{TenantID: "org-d", OrgScope: OrgScopePtr("org-d")})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*CompiledPolicy{}
		for i := range ps {
			out[ps[i].PolicyID] = &ps[i]
		}
		return out
	}
	first := load()
	secret, ssn := first["t_secret"], first["t_ssn"]
	if secret == nil || ssn == nil {
		t.Fatalf("loaded %v", first)
	}
	if secret.record == nil || secret.record.label == nil || secret.record.span == nil {
		t.Fatalf("the loader left the assignment detector's record expressions uncompiled: %+v", secret.record)
	}
	if ssn.record == nil || ssn.record.label != nil {
		t.Fatalf("a value detector has record expressions %+v; want the not-an-assignment answer", ssn.record)
	}
	span1, label1 := recordSpan(secret)
	span2, label2 := recordSpan(secret)
	if span1.Pattern != span2.Pattern || label1 != label2 || label1 != secret.record.label {
		t.Fatal("recordSpan compiled a new expression on a second call")
	}
	// A policy the loader did not build resolves through the same table, once.
	lit := &CompiledPolicy{PolicyID: "lit", Pattern: regexp.MustCompile(decidedSecret)}
	_, a := recordSpan(lit)
	_, b := recordSpan(&CompiledPolicy{PolicyID: "lit2", Pattern: regexp.MustCompile(decidedSecret)})
	if a == nil || a != b || a != label1 {
		t.Fatal("two policies with one pattern source did not share one compiled record expression")
	}
}

// The redactor masks with the policy's compiled pattern.
func TestTheRedactorMasksWithThePolicysCompiledPattern(t *testing.T) {
	re := regexp.MustCompile(decidedSSN)
	if got, err := planPattern(&CompiledPolicy{Pattern: re, PatternStr: re.String()}); err != nil || got != re {
		t.Fatalf("planPattern compiled a pattern the policy already carries (%p vs %p, %v)", got, re, err)
	}
	// A literal whose PatternStr is not what Pattern compiled is masked by PatternStr, as before.
	got, err := planPattern(&CompiledPolicy{Pattern: re, PatternStr: `abc`})
	if err != nil || got == re || got.String() != "abc" {
		t.Fatalf("planPattern = %v, %v; want a compile of PatternStr", got, err)
	}
	if got, err := planPattern(&CompiledPolicy{PatternStr: decidedSSN}); err != nil || got.String() != decidedSSN {
		t.Fatalf("planPattern without a compiled pattern = %v, %v", got, err)
	}
}

// A record mask handed the evaluation of the same text returns the full
// pass's record, byte for byte, and does not run again a detector the
// evaluation ran without a match.
func TestARecordMaskAfterADecisionEqualsTheFullPass(t *testing.T) {
	e := decidedEngine(t, true, "pii-india")
	ctx := context.Background()
	for _, prompt := range []string{
		"what is the weather today",
		"case for 123-45-6789 please",
		"demat IN30012345678901 holding",
		"set client_secret=\"correct horse\" and SSN 123-45-6789",
		"client_secret: |\n  s3cr3t",
		"ticket ZZTOP-1234 for 123-45-6789",
		"ticket ZZTOP-1234 only",
	} {
		ev := e.EvaluateRequest(ctx, prompt, routeOpts())
		var must []string
		for _, m := range ev.MatchedPolicies {
			must = append(must, m.PolicyID)
		}
		full := PromptForRecord(ctx, prompt, routeOpts(), must...)
		if got := PromptForRecordDecided(ctx, prompt, routeOpts(), ev, must...); got != full {
			t.Fatalf("%q: decided %q, full pass %q", prompt, got, full)
		}
		// The evaluation of ANOTHER text changes nothing.
		other := e.EvaluateRequest(ctx, prompt+" x", routeOpts())
		if got := PromptForRecordDecided(ctx, prompt, routeOpts(), other, must...); got != full {
			t.Fatalf("%q with another text's evaluation: %q, full pass %q", prompt, got, full)
		}
	}

	t.Run("a detector the evaluation cleared is not run again; one it did not run is", func(t *testing.T) {
		prompt := "ticket ZZTOP-1234 only"
		ev := e.EvaluateRequest(ctx, prompt, routeOpts())
		cleared := ev.scan.foundNothingIn(prompt)
		if cleared["t_ssn"] == nil || cleared["pack_demat"] == nil {
			t.Fatalf("the evaluation cleared %v; want the SSN and the pack detector", cleared)
		}
		if _, ok := cleared["t_other"]; ok {
			t.Fatal("a detector the category filter left out is reported as having run")
		}
		if ev.scan.foundNothingIn(prompt+" ") != nil {
			t.Fatal("a scan answers for a text it did not read")
		}
		// The category the route does not admit is still masked for the record.
		if got := PromptForRecordDecided(ctx, prompt, routeOpts(), ev); strings.Contains(got, "ZZTOP-1234") {
			t.Fatalf("the record keeps a value the decision's pass never looked for: %q", got)
		}
	})

	t.Run("an assignment detector the decision did not match is still masked where its label is present", func(t *testing.T) {
		// The decision's pattern needs a value after the label and finds none
		// (`""`); the record masks from the label to the end of the line.
		const prompt = `set password="" realS3cret now`
		ev := e.EvaluateRequest(ctx, prompt, routeOpts())
		for _, m := range ev.MatchedPolicies {
			if m.PolicyID == "t_password" {
				t.Fatalf("the plant needs the decision NOT to match the password row: %+v", m)
			}
		}
		got := PromptForRecordDecided(ctx, prompt, routeOpts(), ev)
		if strings.Contains(got, "realS3cret") || got != PromptForRecord(ctx, prompt, routeOpts()) {
			t.Fatalf("the decided record is %q; the full pass's is %q", got, PromptForRecord(ctx, prompt, routeOpts()))
		}
	})

	t.Run("a detector rebuilt since the evaluation is run again", func(t *testing.T) {
		prompt := "case for 123-45-6789 please"
		ev := e.EvaluateRequest(ctx, "nothing here", routeOpts())
		// Forge a scan that claims the SSN detector found nothing in prompt, by
		// a pattern that is NOT the one the loaded policy carries.
		ev.scan = &detectorScan{text: prompt, unmatched: []scannedDetector{{policyID: "t_ssn", pattern: regexp.MustCompile(decidedSSN)}}}
		if got := PromptForRecordDecided(ctx, prompt, routeOpts(), ev); strings.Contains(got, "123-45-6789") {
			t.Fatalf("a stale fact, keyed on the policy id alone, hid a value from the record: %q", got)
		}
	})
}

// DetectorPassFoundNothing holds only when the evaluation of exactly this text
// matched nothing AND every installed pack detector ran over it.
func TestAPromptThePassFoundNothingInNeedsNoRecordTextOnlyWhenEveryPackDetectorRan(t *testing.T) {
	ctx := context.Background()
	const clean = "what is the weather today"

	t.Run("no packs: a clean evaluation suffices", func(t *testing.T) {
		e := decidedEngine(t, false, "")
		if !DetectorPassFoundNothing(ctx, clean, routeOpts(), e.EvaluateRequest(ctx, clean, routeOpts())) {
			t.Fatal("false for a clean prompt with no pack installed")
		}
	})
	t.Run("a pack whose category the route admits", func(t *testing.T) {
		e := decidedEngine(t, true, "pii-india")
		ev := e.EvaluateRequest(ctx, clean, routeOpts())
		if !DetectorPassFoundNothing(ctx, clean, routeOpts(), ev) {
			t.Fatal("false although the pack detector ran and found nothing")
		}
		for name, c := range map[string]struct {
			text string
			ev   *RequestResult
		}{
			"no evaluation":            {clean, nil},
			"another text":             {clean + " ", ev},
			"a match":                  {"demat IN30012345678901", e.EvaluateRequest(ctx, "demat IN30012345678901", routeOpts())},
			"a match in another row":   {"case 123-45-6789", e.EvaluateRequest(ctx, "case 123-45-6789", routeOpts())},
			"an evaluation that erred": {clean, &RequestResult{EvaluationError: true, scan: ev.scan}},
		} {
			if DetectorPassFoundNothing(ctx, c.text, routeOpts(), c.ev) {
				t.Fatalf("%s: true; the record text must be computed", name)
			}
		}
	})
	t.Run("a pack whose category the route does NOT admit: the pack detector did not run", func(t *testing.T) {
		e := decidedEngine(t, true, "fincrime")
		// The pass matched nothing, and the prompt holds a value the pack detects.
		const prompt = "demat IN30012345678901 holding"
		ev := e.EvaluateRequest(ctx, prompt, routeOpts())
		if len(ev.MatchedPolicies) != 0 {
			t.Fatalf("the route's pass matched %v; the plant needs it to match nothing", ev.MatchedPolicies)
		}
		if DetectorPassFoundNothing(ctx, prompt, routeOpts(), ev) {
			t.Fatal("true although the installed pack detector never ran over the prompt")
		}
		if DetectorPassFoundNothing(ctx, clean, routeOpts(), e.EvaluateRequest(ctx, clean, routeOpts())) {
			t.Fatal("true for a clean prompt although the pack detector did not run: it is not proven")
		}
	})
	t.Run("a posture that skips the pack's category", func(t *testing.T) {
		e := decidedEngine(t, true, "pii-india")
		opts := routeOpts()
		opts.SkipCategories = []PolicyCategory{"pii-india"}
		if DetectorPassFoundNothing(ctx, clean, opts, e.EvaluateRequest(ctx, clean, opts)) {
			t.Fatal("true although the posture kept the pack detector out of the pass")
		}
	})
	t.Run("no engine", func(t *testing.T) {
		e := decidedEngine(t, false, "")
		ev := e.EvaluateRequest(ctx, clean, routeOpts())
		SetGlobalEngine(nil)
		if DetectorPassFoundNothing(ctx, clean, routeOpts(), ev) {
			t.Fatal("true with no engine installed")
		}
	})
}

// Master R3 round 1 finding 7: the withheld log line does not call the request
// refused (the transform also runs for an allowed forward), and it carries the
// policy id, never the prompt.
func TestTheWithheldLogLineNamesThePolicyAndNeverThePromptOrARefusal(t *testing.T) {
	decidedEngine(t, false, "")
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	const prompt = "client_secret: |\n  hunter2-s3cr3t-value"
	if got := PromptForRecord(context.Background(), prompt, routeOpts()); got != PromptWithheldForRecord {
		t.Fatalf("the record is %q; the plant needs a prompt that cannot be masked", got)
	}
	line := buf.String()
	if !strings.Contains(line, "t_secret") {
		t.Fatalf("the log line does not name the policy: %q", line)
	}
	if strings.Contains(line, "refused") {
		t.Fatalf("the log line calls the request refused: %q", line)
	}
	for _, part := range []string{"hunter2", "s3cr3t", "client_secret"} {
		if strings.Contains(line, part) {
			t.Fatalf("the log line carries prompt text (%q): %q", part, line)
		}
	}
}
