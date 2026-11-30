// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"reflect"
	"testing"

	sharedpolicy "axonflow/platform/shared/policy"
)

// #4775 review: A SHIPPED ROW KEEPS THE VALIDATOR IT HAD, WHATEVER ITS TIER
// COLUMN SAYS. migrations/core/030 adds `tier DEFAULT 'tenant'`, so the rows
// core 010, 014, 059, 060 and 064 insert with no tier are shipped rows with
// tenant_id='global' and tier='tenant'. Whether a row was AUTHORED is
// tenant_id, not tier: every tenant_id='global' row is shipped, and keeps the
// inference (ValidatorFor) it had before #4764.
func TestEveryShippedRowKeepsTheValidatorItHad_RealPostgres(t *testing.T) {
	db := maskWorld(t, false)
	rows, err := db.Query(`SELECT policy_id, category, COALESCE(tier, ''), tenant_id FROM static_policies WHERE tenant_id = 'global'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	fn := func(v sharedpolicy.ValidatorFunc) uintptr {
		if v == nil {
			return 0
		}
		return reflect.ValueOf(v).Pointer()
	}
	n, nonSystem := 0, 0
	for rows.Next() {
		var id, cat, tier, tenant string
		if err := rows.Scan(&id, &cat, &tier, &tenant); err != nil {
			t.Fatal(err)
		}
		n++
		if tier != "system" {
			nonSystem++
		}
		before := sharedpolicy.ValidatorFor(id, sharedpolicy.PolicyCategory(cat))
		if got := sharedpolicy.ValidatorForRow(id, sharedpolicy.PolicyCategory(cat), tier, tenant); fn(got) != fn(before) {
			t.Errorf("shipped row %s (category %s, tier %q) resolves another validator than before #4764", id, cat, tier)
		}
	}
	if n < 90 || nonSystem < 20 {
		t.Fatalf("the migrated database holds %d shipped rows, %d of them not tier=system; the plant needs the tier-'tenant' shipped rows", n, nonSystem)
	}
	t.Logf("%d shipped rows, %d with a tier other than system, each with the validator it had", n, nonSystem)

	t.Run("the reviewer's prompts match no shipped detector", func(t *testing.T) {
		ctx := context.Background()
		opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}
		for _, p := range []string{
			"please look up order 1234567890123 for me",
			"my booking reference is AB1234567 thanks",
			"flight UA1234567 departs at 9",
			"the part number is 900-12-3456",
		} {
			ev := sharedpolicy.GetGlobalEngine().EvaluateRequest(ctx, p, opts)
			for _, m := range ev.MatchedPolicies {
				t.Errorf("%q matches %s (%s)", p, m.PolicyID, m.Category)
			}
		}
	})
}
