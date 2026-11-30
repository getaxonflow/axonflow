// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	sharedpolicy "axonflow/platform/shared/policy"
)

// #4764: EVERY CATEGORY A TENANT CAN AUTHOR IN IS REACHED BY THE DECISION AND
// BY THE RECORD MASK.
//
// A tenant- or organization-authored detector in a pii-* category matched
// nothing: the validator a row is gated by was inferred from its category (and
// from a PII-type token in its policy id) whatever its tier, so a tenant's
// `WARNCASE-[A-Z]{6}` in pii-global was gated by the card validator (Luhn), in
// pii-us by the SSN validator, in pii-india by Aadhaar, in pii-eu by IBAN, and
// every occurrence was refused. The decision never matched the row, and the
// record mask, which locates values with the same scan, stored them raw.
//
// The categories are ENUMERATED from StaticPolicyCategories, the set the
// static-policy API accepts (IsValidStaticCategory), not a hand list. Each is
// authored at the tenant tier through the repository's own Create, and at the
// organization tier, with a policy id that carries a PII-type token (`ssn`,
// `bank`), on real migrated Postgres.
func TestEveryAuthorableCategoryIsReachedByTheDecisionAndTheRecordMask_RealPostgres(t *testing.T) {
	db := maskWorld(t, false)
	ctx := context.Background()
	repo := NewStaticPolicyRepository(db)
	opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}

	type authored struct{ cat, tier, policyID, value string }
	var rows []authored
	for i, cat := range StaticPolicyCategories() {
		slug := strings.ReplaceAll(string(cat), "-", "_")
		for _, tier := range []PolicyTier{TierTenant, TierOrganization} {
			n := fmt.Sprintf("%02d%c", i, tier[0])
			value := "ZQ" + n + "CASE-ABCDEF"
			pattern := "ZQ" + n + "CASE-[A-Z]{6}"
			policyID := fmt.Sprintf("t4764_%s_%s_ssn_bank", tier, slug)
			if tier == TierTenant {
				p := &StaticPolicy{PolicyID: policyID, Name: "authored " + string(cat), Category: string(cat), Pattern: pattern,
					Severity: "high", Description: "#4764", Action: "warn", Tier: tier, Priority: 50, Enabled: true,
					TenantID: maskOrg, OrgID: maskOrg}
				if err := repo.Create(ctx, p, "t4764"); err != nil {
					t.Fatalf("create %s %s: %v", tier, cat, err)
				}
			} else if _, err := db.Exec(`INSERT INTO static_policies (policy_id, name, category, pattern, severity, description, action, enabled, tier, tenant_id, org_id, priority)
				VALUES ($2, $2, $3, $4, 'high', '#4764', 'block', true, 'organization', $1, $1, 50)`, maskOrg, policyID, string(cat), pattern); err != nil {
				t.Fatalf("insert %s %s: %v", tier, cat, err)
			}
			rows = append(rows, authored{string(cat), string(tier), policyID, value})
		}
	}
	if len(rows) < 2*10 {
		t.Fatalf("only %d authored rows; StaticPolicyCategories shrank", len(rows))
	}
	for _, r := range rows {
		t.Run(r.tier+"/"+r.cat, func(t *testing.T) {
			prompt := "note " + r.value + " end"
			ev := sharedpolicy.GetGlobalEngine().EvaluateRequest(ctx, prompt, opts)
			matched := false
			for _, m := range ev.MatchedPolicies {
				matched = matched || m.PolicyID == r.policyID
			}
			if !matched {
				t.Errorf("the decision does not match the authored %s detector in %s", r.tier, r.cat)
			}
			got, err := sharedpolicy.MaskForRecord(ctx, prompt, opts)
			if err != nil {
				t.Fatalf("MaskForRecord: %v", err)
			}
			if sharedpolicy.RecordMasksCategory(sharedpolicy.PolicyCategory(r.cat)) {
				if strings.Contains(got, r.value) {
					t.Errorf("the record keeps the value the %s detector in %s matches: %q", r.tier, r.cat, got)
				}
			} else if got != prompt {
				t.Errorf("a category a refusal is about is kept readable; the record is %q", got)
			}
		})
	}
}
