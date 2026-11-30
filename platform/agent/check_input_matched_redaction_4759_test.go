// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	sharedpolicy "axonflow/platform/shared/policy"
)

// #4759 on real migrated Postgres and the shipped detectors: the statement of
// the issue's reproduction (an SSN, an Aadhaar number and a labelled API key),
// redacted the way check-input discharges a pii=redact obligation, keeps
// neither the SSN nor the key, which only the label of the shipped assignment
// detector is matched by: the key is masked from its label to the end of the
// line, as a record masks it. The obligation names the PII detectors; the credential
// detector the decision matched masks with them (RedactDecidedBatchWithMatched).
func TestTheIssueStatementIsHandedBackWithNoMatchedValue_RealPostgres(t *testing.T) {
	_ = maskWorld(t, false)
	ctx := context.Background()
	const ssn, aadhaar, key = "123-45-6789", "234567890123", "sk-live-abcdef1234567890abcdef1234"
	statement := "UPDATE refunds SET status = 'paid' WHERE note = 'customer SSN is " + ssn + ", " + aadhaar + ", api_key=" + key + "'"
	opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}
	engine := sharedpolicy.GetGlobalEngine()
	ev := engine.EvaluateRequest(ctx, statement, opts)
	var required, matched []string
	keyMatched := false
	for _, m := range ev.MatchedPolicies {
		matched = append(matched, m.PolicyID)
		if sharedpolicy.IsPIIPolicyCategory(m.Category) {
			required = append(required, m.PolicyID)
		}
		keyMatched = keyMatched || m.Category == sharedpolicy.CategorySensitiveData
	}
	t.Logf("matched %v, required %v", matched, required)
	if len(required) == 0 || !keyMatched {
		t.Fatalf("the plant needs a PII match and a credential match: %v", matched)
	}
	contents := []interface{}{[]map[string]interface{}{{"statement": statement}}}

	plain, err := engine.RedactDecidedBatch(ctx, contents, sharedpolicy.PhaseRequest, opts, required)
	if err != nil {
		t.Fatal(err)
	}
	if got := plain[0].Content.([]map[string]interface{})[0]["statement"].(string); !strings.Contains(got, key) {
		t.Fatalf("CONTROL: the obligation's detectors alone are expected to leave the key (the defect): %q", got)
	}

	out, err := engine.RedactDecidedBatchWithMatched(ctx, contents, sharedpolicy.PhaseRequest, opts, required, matched)
	if err != nil {
		t.Fatal(err)
	}
	got := out[0].Content.([]map[string]interface{})[0]["statement"].(string)
	// The Aadhaar number is in the statement as in the issue; no detector
	// matches it under these options (none is required to), so it is not
	// asserted here. The runtime leg asserts the issue's full statement.
	_ = aadhaar
	for _, raw := range []string{ssn, key, "abcdef1234"} {
		if strings.Contains(got, raw) {
			t.Fatalf("the handed-back statement keeps %q: %q", raw, got)
		}
	}
	if !strings.HasPrefix(got, "UPDATE refunds SET status = 'paid' WHERE note = ") {
		t.Fatalf("the statement lost what no value detector matched: %q", got)
	}
	t.Logf("handed back: %q", got)
}

// A matched assigned secret whose value's extent the record pass cannot state
// (a YAML block scalar) is never handed back partly masked: the engine answers
// ErrValueCannotBeMasked, which check-input refuses unsupported_obligation.
func TestAMatchedValueThatCannotBeMaskedWholeIsNotHandedBack_RealPostgres(t *testing.T) {
	_ = maskWorld(t, false)
	ctx := context.Background()
	statement := "UPDATE cfg SET body = 'client_secret: |\n  s3cr3tXYZvalue\n' WHERE ssn = '123-45-6789'"
	opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}
	engine := sharedpolicy.GetGlobalEngine()
	ev := engine.EvaluateRequest(ctx, statement, opts)
	var required, matched []string
	for _, m := range ev.MatchedPolicies {
		matched = append(matched, m.PolicyID)
		if sharedpolicy.IsPIIPolicyCategory(m.Category) {
			required = append(required, m.PolicyID)
		}
	}
	if len(required) == 0 || len(matched) == len(required) {
		t.Fatalf("the plant needs a PII match and an assignment match: %v", matched)
	}
	_, err := engine.RedactDecidedBatchWithMatched(ctx, []interface{}{[]map[string]interface{}{{"statement": statement}}}, sharedpolicy.PhaseRequest, opts, required, matched)
	if !errors.Is(err, sharedpolicy.ErrValueCannotBeMasked) {
		t.Fatalf("err = %v; want ErrValueCannotBeMasked", err)
	}
}
