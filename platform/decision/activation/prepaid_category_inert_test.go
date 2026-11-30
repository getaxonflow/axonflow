// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package activation_test

import (
	"reflect"
	"testing"

	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/legacycompile"
	"axonflow/platform/decision/registry"
)

// THE PREPAID RISK CATEGORY GIVES A COMMUNITY TENANT NOTHING (#4708; the
// kr-ai-governance precedent). compliance-prepaid-risk is the one piece of the prepaid-payment-risk pack
// that reaches shared, untagged code: the category vocabulary and the call
// sites' admission lists. The pack itself is Enterprise-only. On any build the
// only lever a tenant has over a category is a recorded detection override, and
// an override re-actions shipped corpus controls of that category. No shipped
// control carries this one, so on every scope the override displaces nothing:
// the category is inert. This test has no build tag, so it runs on the
// Community build as well. Static rows cannot carry the category either
// (core/172 revokes writes to static_policies; no shipped migration seeds it,
// TestNoShippedMigrationSeedsThePrepaidRiskCategory).
func TestThePrepaidRiskCategoryDisplacesNothingOnAnyScope(t *testing.T) {
	rows, err := registry.ShippedCensus()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("the shipped census is empty; a scan over nothing is not evidence")
	}
	for _, r := range rows {
		if r.Category == "compliance-prepaid-risk" {
			t.Fatalf("shipped control %s carries category compliance-prepaid-risk; an override could re-action it", r.PolicyID)
		}
	}
	w := overrideWorld(t)
	scopes := legacycompile.AllScopes()
	if len(scopes) == 0 {
		t.Fatal("no scopes")
	}
	activated := 0
	for _, scope := range scopes {
		base, err := w.activateScope(t, scope, nil)
		if err != nil {
			continue // a scope this world cannot activate is not one to judge
		}
		act := w.mustActivateScope(t, scope, withOverrides(compositionFrom(t, nil),
			legacycompile.CategoryActions{"compliance-prepaid-risk": legacycompile.ActionBlock}))
		activated++
		want := []activation.OverrideDisplacement{{Category: "compliance-prepaid-risk", Action: legacycompile.ActionBlock}}
		if !reflect.DeepEqual(act.Overrides, want) || act.SystemPolicies != base.SystemPolicies {
			t.Fatalf("%s: overrides %+v, system policies %d (base %d); want the category to displace nothing", scope, act.Overrides, act.SystemPolicies, base.SystemPolicies)
		}
	}
	if activated == 0 {
		t.Fatal("no scope activated; a check over nothing is not evidence")
	}
}
