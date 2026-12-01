// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// RedactForRecord is the transform a RECORD of a refused model request is
// masked by (#4710): every enabled policy of the named categories, whatever
// action it stores, through RedactDecidedBatch's load and redactor. Each
// assertion about the raw value is an ABSENCE assertion on the value itself.

func redactCategoriesPolicies() []CompiledPolicy {
	return []CompiledPolicy{
		{
			ID: "1", PolicyID: "rc_ssn", Name: "rc_ssn",
			Category: CategoryPIIUS, Tier: "system", Severity: SeverityHigh,
			Pattern: regexp.MustCompile(`\d{3}-\d{2}-\d{4}`), PatternStr: `\d{3}-\d{2}-\d{4}`,
			// WARN, not redact: what the record masks does not depend on what
			// the organization chose to do about a match.
			Phase: PhaseBoth, ActionRequest: ActionWarn, ActionResponse: ActionWarn,
			Enabled: true, Priority: 90, TenantID: "test-tenant",
		},
		{
			ID: "2", PolicyID: "rc_email", Name: "rc_email",
			Category: CategoryPIIGlobal, Tier: "system", Severity: SeverityHigh,
			Pattern: regexp.MustCompile(`[a-z]+@example\.com`), PatternStr: `[a-z]+@example\.com`,
			Phase: PhaseBoth, ActionRequest: ActionBlock, ActionResponse: ActionBlock,
			Enabled: true, Priority: 80, TenantID: "test-tenant",
		},
		{
			ID: "3", PolicyID: "rc_sqli", Name: "rc_sqli",
			Category: CategorySecuritySQLi, Tier: "system", Severity: SeverityHigh,
			Pattern: regexp.MustCompile(`DROP\s+TABLE`), PatternStr: `DROP\s+TABLE`,
			Phase: PhaseBoth, ActionRequest: ActionBlock, ActionResponse: ActionBlock,
			Enabled: true, Priority: 100, TenantID: "test-tenant",
		},
		{
			ID: "4", PolicyID: "rc_disabled", Name: "rc_disabled",
			Category: CategoryPIIUS, Tier: "system", Severity: SeverityHigh,
			Pattern: regexp.MustCompile(`secret-token-[0-9]+`), PatternStr: `secret-token-[0-9]+`,
			Phase: PhaseBoth, ActionRequest: ActionRedact, ActionResponse: ActionRedact,
			Enabled: false, Priority: 70, TenantID: "test-tenant",
		},
	}
}

func TestRedactForRecordMasksEveryEnabledPolicyOfTheCategoriesWhateverItsAction(t *testing.T) {
	e := createTestEngine(redactCategoriesPolicies())
	ctx := context.Background()
	opts := EvalOptions{TenantID: "test-tenant", OrgID: "test-tenant"}
	inPII := func(c PolicyCategory) bool { return c == CategoryPIIUS || c == CategoryPIIGlobal }

	cases := []struct {
		name, content string
		raws, kept    []string
	}{
		{"an identifier mid-text, stored action warn", "case for 123-45-6789 please", []string{"123-45-6789"}, []string{"case for", "please"}},
		{"an identifier at the very start", "123-45-6789 is the customer", []string{"123-45-6789"}, []string{"is the customer"}},
		{"an identifier at the very end", "the customer is 123-45-6789", []string{"123-45-6789"}, []string{"the customer is"}},
		{"two different identifiers, two categories, one stored block", "123-45-6789 wrote from bob@example.com", []string{"123-45-6789", "bob@example.com"}, []string{"wrote from"}},
		// What the record keeps: the part of the prompt the refusal was about.
		{"a category outside the set is left as it is", "DROP TABLE users for 123-45-6789", []string{"123-45-6789"}, []string{"DROP TABLE users"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := e.RedactForRecord(ctx, c.content, PhaseRequest, opts, inPII, nil)
			if err != nil {
				t.Fatal(err)
			}
			out, _ := r.Content.(string)
			for _, raw := range c.raws {
				if strings.Contains(out, raw) {
					t.Fatalf("the masked text %q still holds %q", out, raw)
				}
			}
			for _, k := range c.kept {
				if !strings.Contains(out, k) {
					t.Fatalf("the masked text %q lost %q, which no category in the set matched", out, k)
				}
			}
			if !r.Redacted {
				t.Fatalf("Redacted=false for %q -> %q", c.content, out)
			}
		})
	}

	// The evaluator skips a disabled policy (PatternEvaluator.EvaluateAll);
	// this pins that RedactForRecord inherits it rather than restating it.
	t.Run("a DISABLED policy of the set masks nothing", func(t *testing.T) {
		r, err := e.RedactForRecord(ctx, "the value secret-token-42 stays", PhaseRequest, opts, inPII, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := r.Content.(string); out != "the value secret-token-42 stays" || r.Redacted {
			t.Fatalf("a disabled row masked the content: %q redacted=%v", out, r.Redacted)
		}
	})

	t.Run("a selection admitting no category masks nothing", func(t *testing.T) {
		r, err := e.RedactForRecord(ctx, "case for 123-45-6789", PhaseRequest, opts, func(PolicyCategory) bool { return false }, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := r.Content.(string); out != "case for 123-45-6789" || r.Redacted {
			t.Fatalf("an empty set masked the content: %q", out)
		}
	})

	t.Run("empty content is handed back empty", func(t *testing.T) {
		r, err := e.RedactForRecord(ctx, "", PhaseRequest, opts, inPII, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := r.Content.(string); out != "" {
			t.Fatalf("empty content came back %q", out)
		}
	})

	t.Run("a phase that is neither request nor response is refused", func(t *testing.T) {
		if _, err := e.RedactForRecord(ctx, "x", Phase("both"), opts, inPII, nil); err == nil {
			t.Fatal("RedactForRecord accepted a phase it cannot mask for")
		}
	})

	t.Run("an engine that cannot load its policies FAILS rather than handing the content back", func(t *testing.T) {
		broken := createTestEngine(nil)
		broken.loader = NewPolicyLoader(nil, NewPolicyCache(0, 1))
		r, err := broken.RedactForRecord(ctx, "case for 123-45-6789", PhaseRequest, EvalOptions{TenantID: "no-such-tenant"}, inPII, nil)
		if err == nil {
			t.Fatalf("the load failure was not reported; got %+v", r)
		}
	})
}

// RedactDecidedBatch shares the load with RedactForRecord (redactablePolicies);
// its contract is unchanged: a named policy the phase does not load fails the
// batch.
func TestRedactDecidedStillRefusesAPolicyThePhaseDoesNotLoad(t *testing.T) {
	e := createTestEngine(redactCategoriesPolicies())
	_, err := e.RedactDecidedBatch(context.Background(), []interface{}{"x"}, PhaseRequest,
		EvalOptions{TenantID: "test-tenant", Categories: []PolicyCategory{CategorySecuritySQLi}}, []string{"rc_ssn"})
	if err == nil || !strings.Contains(err.Error(), "rc_ssn") {
		t.Fatalf("got %v; want the batch refused naming rc_ssn", err)
	}
}
