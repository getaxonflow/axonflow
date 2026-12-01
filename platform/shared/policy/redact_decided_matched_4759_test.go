// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
)

// #4759: RedactDecidedBatchWithMatched masks with the required detectors and
// with every matched detector in a value category, in one mask; a matched
// detector in a category a refusal is about (the statement's own text) is not
// used, and a matched id the phase does not load is ignored, while a required
// one still fails the call.
func TestARedactionWithTheMatchedDetectorsMasksEveryValueCategory(t *testing.T) {
	mk := func(id, pattern string, cat PolicyCategory) CompiledPolicy {
		re := regexp.MustCompile(pattern)
		return CompiledPolicy{PolicyID: id, Name: id, Category: cat, Pattern: re, PatternStr: pattern, Enabled: true,
			Phase: PhaseRequest, ActionRequest: ActionWarn, Tier: "system"}
	}
	e := createTestEngine([]CompiledPolicy{
		mk("t_card", `4111-1111-1111-1111`, CategoryPIIGlobal),
		mk("t_key", `api_key=[a-z0-9-]+`, CategorySensitiveData),
		mk("t_drop", `(?i)DROP TABLE`, CategorySecuritySQLi),
	})
	ctx := context.Background()
	in := "DROP TABLE x; card 4111-1111-1111-1111 api_key=sk-live-1234"
	out, err := e.RedactDecidedBatchWithMatched(ctx, []interface{}{in}, PhaseRequest, EvalOptions{TenantID: "test-tenant"}, []string{"t_card"}, []string{"t_card", "t_key", "t_drop", "t_unloaded"})
	if err != nil {
		t.Fatal(err)
	}
	got := out[0].Content.(string)
	if strings.Contains(got, "4111") || strings.Contains(got, "sk-live") || !strings.Contains(got, "DROP TABLE x") {
		t.Fatalf("%q: want the card and the key masked and the statement's own text kept", got)
	}
	if _, err := e.RedactDecidedBatchWithMatched(ctx, []interface{}{in}, PhaseRequest, EvalOptions{TenantID: "test-tenant"}, []string{"t_unloaded"}, nil); err == nil {
		t.Fatal("a required detector the phase does not load must fail the call")
	}
	if plain, _ := e.RedactDecidedBatch(ctx, []interface{}{in}, PhaseRequest, EvalOptions{TenantID: "test-tenant"}, []string{"t_card"}); !strings.Contains(plain[0].Content.(string), "sk-live") {
		t.Fatal("CONTROL: RedactDecidedBatch masks only what it is required to")
	}
}

// An assignment detector is recognised by its operator class in either order:
// a tenant-authored `api_key\s*[:=]` finds a label as `[=:]` does, so the value
// after it is masked, not just the label.
func TestAnAssignmentLabelIsRecognisedWhicheverOrderItsOperatorClassIsWritten(t *testing.T) {
	for _, src := range []string{`api_key\s*[=:]`, `api_key\s*[:=]`, `(?i)(token|secret)\s*[:=]`} {
		if label, ok := recordLabelSource(src); !ok || label == "" {
			t.Errorf("%q: not recognised as an assignment label", src)
		}
	}
	if _, ok := recordLabelSource(`api_key=[a-z]+`); ok {
		t.Error("a pattern that matches its value is not a label")
	}
}

// The extent of an assigned value is judged in each content on its own: a
// content that ends in a label (`api_key=`, nothing assigned) beside another
// content is not refused as an unmaskable multi-line value, which joining the
// contents made it (#4775 review).
func TestTheAssignedValueExtentIsJudgedInEachContentAlone(t *testing.T) {
	mk := func(id, pattern string, cat PolicyCategory) CompiledPolicy {
		re := regexp.MustCompile(pattern)
		return CompiledPolicy{PolicyID: id, Name: id, Category: cat, Pattern: re, PatternStr: pattern, Enabled: true,
			Phase: PhaseRequest, ActionRequest: ActionWarn, Tier: "system"}
	}
	e := createTestEngine([]CompiledPolicy{
		mk("t_card", `4111-1111-1111-1111`, CategoryPIIGlobal),
		mk("t_label", `(?i)api_key\s*[=:]`, CategorySensitiveData),
	})
	ctx := context.Background()
	contents := []interface{}{"card 4111-1111-1111-1111 api_key=", "  indented second content"}
	out, err := e.RedactDecidedBatchWithMatched(ctx, contents, PhaseRequest, EvalOptions{TenantID: "test-tenant"}, []string{"t_card"}, []string{"t_card", "t_label"})
	if err != nil {
		t.Fatalf("a label ending one content beside another content is refused: %v", err)
	}
	if got := out[0].Content.(string); strings.Contains(got, "4111") {
		t.Fatalf("%q keeps the card", got)
	}
	if got := out[1].Content.(string); got != "  indented second content" {
		t.Fatalf("the second content changed: %q", got)
	}
	// CONTROL: within one content, a block value is still refused.
	if _, err := e.RedactDecidedBatchWithMatched(ctx, []interface{}{"card 4111-1111-1111-1111 api_key: |\n  sk-live-xyz"}, PhaseRequest, EvalOptions{TenantID: "test-tenant"}, []string{"t_card"}, []string{"t_label"}); !errors.Is(err, ErrValueCannotBeMasked) {
		t.Fatalf("a block value inside one content: err %v; want ErrValueCannotBeMasked", err)
	}
}
