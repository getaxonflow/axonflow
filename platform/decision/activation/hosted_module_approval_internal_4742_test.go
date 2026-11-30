// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package activation

import (
	"slices"
	"testing"

	"axonflow/platform/decision/contract"
	"axonflow/platform/decision/registry"
)

// The scope applies on decide, on a Community edition, for a non-empty source
// set, and nowhere else (#4742).
func TestHostedModuleApprovalProfileAppliesOnlyOnCommunityDecide(t *testing.T) {
	base := &contract.PEPProfile{ID: "legacy.plane:decide", Capabilities: []contract.Capability{{Type: contract.ObImmutableAudit, Version: 1}}}
	src := []string{"pack:payment-exception:x"}
	got, err := hostedModuleApprovalProfile(base, registry.EditionCommunity, "decide", src)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.ScopedApprovalSources(), src) {
		t.Fatalf("POSITIVE CONTROL: community decide carries %v, want %v", got.ScopedApprovalSources(), src)
	}
	if base.ScopedApprovalSources() != nil {
		t.Fatal("the registered profile itself was modified")
	}
	for _, c := range []struct {
		name    string
		edition registry.Edition
		plane   string
		sources []string
	}{
		{"mcp plane (its Enterprise row declares approval too)", registry.EditionCommunity, "mcp", src},
		{"gateway_request plane", registry.EditionCommunity, "gateway_request", src},
		{"proxy_request plane", registry.EditionCommunity, "proxy_request", src},
		{"wcp plane", registry.EditionCommunity, "wcp", src},
		{"enterprise edition", registry.EditionEnterprise, "decide", src},
		{"no sources", registry.EditionCommunity, "decide", nil},
	} {
		got, err := hostedModuleApprovalProfile(base, c.edition, c.plane, c.sources)
		if err != nil {
			t.Fatal(err)
		}
		if got.ScopedApprovalSources() != nil {
			t.Errorf("%s: carries a scoped approval set %v", c.name, got.ScopedApprovalSources())
		}
	}
}

// decide's Enterprise row is the discharge path the scope borrows; if it ever
// stopped declaring approval_challenge@1 the scope must stop too.
func TestDecidesEnterpriseRowDeclaresTheScopedCapability(t *testing.T) {
	ok, err := enterprisePlaneDeclaresApproval("decide")
	if err != nil || !ok {
		t.Fatalf("decide's Enterprise row declares approval_challenge@1 = %v (%v)", ok, err)
	}
	if ok, _ := enterprisePlaneDeclaresApproval("openai_compatible"); ok {
		t.Fatal("openai_compatible's Enterprise row declares no approval, yet the lookup says it does")
	}
}
