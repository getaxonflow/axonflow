// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"testing"
	"time"
)

// The guard-rail case allowances are compiled per tier, and only for tiers.
func TestModuleCaseCeilingsArePinned(t *testing.T) {
	want := map[string]int64{EntitlementStarter: 1_200_000, EntitlementProfessional: 3_000_000, EntitlementEnterprise: 15_000_000}
	for tier, n := range want {
		if got, ok := ModuleCaseCeiling(tier); !ok || got != n {
			t.Fatalf("%s: %d, %v; want %d", tier, got, ok, n)
		}
	}
	if _, ok := ModuleCaseCeiling("support_refund_module"); ok {
		t.Fatal("a module dimension must not carry a case ceiling")
	}
	if len(moduleCaseCeilings) != len(tierNodeCeilings) {
		t.Fatalf("every tier needs a case ceiling: %d ceilings, %d tiers", len(moduleCaseCeilings), len(tierNodeCeilings))
	}
	for tier := range tierNodeCeilings {
		if _, ok := extraModuleEntitlements[tier]; !ok {
			t.Fatalf("tier %s has no extra-module dimension", tier)
		}
	}
}

func ents(tier string, extras int, named ...string) *ModuleEntitlements {
	ceiling, _ := ModuleCaseCeiling(tier)
	m := &ModuleEntitlements{Tier: tier, Named: map[string]bool{}, Extras: extras, CaseCeiling: ceiling}
	for _, id := range named {
		m.Named[id] = true
	}
	return m
}

func TestEligibleRule(t *testing.T) {
	cases := []struct {
		name   string
		m      *ModuleEntitlements
		module string
		reason string // "" = eligible
	}{
		{"named, tier includes one", ents(EntitlementStarter, 0, "support_refund"), "support_refund", ""},
		{"not named", ents(EntitlementStarter, 0, "support_refund"), "payment_exception", "module_not_on_contract"},
		{"core only", ents(EntitlementStarter, 0), "support_refund", "module_not_on_contract"},
		{"two named, no extra", ents(EntitlementStarter, 0, "support_refund", "payment_exception"), "support_refund", "modules_over_selected"},
		{"two named, no extra, the other", ents(EntitlementStarter, 0, "support_refund", "payment_exception"), "payment_exception", "modules_over_selected"},
		{"fincrime named counts toward the selection", ents(EntitlementStarter, 0, "support_refund", "fincrime"), "support_refund", "modules_over_selected"},
		{"two named, one extra", ents(EntitlementProfessional, 1, "support_refund", "payment_exception"), "payment_exception", ""},
		{"three named, two extras", ents(EntitlementEnterprise, 2, "support_refund", "payment_exception", "fincrime"), "support_refund", ""},
		{"fincrime is phase 2", ents(EntitlementEnterprise, 2, "fincrime"), "fincrime", "module_not_licensable"},
		{"unknown module", ents(EntitlementEnterprise, 2), "onboarding", "module_not_licensable"},
		{"no tier", &ModuleEntitlements{Named: map[string]bool{"support_refund": true}}, "support_refund", "no_tier_entitlement"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.m.Eligible(tc.module)
			switch {
			case tc.reason == "" && got != nil:
				t.Fatalf("refused: %v", got)
			case tc.reason != "" && (got == nil || got.Reason != tc.reason):
				t.Fatalf("got %v; want reason %s", got, tc.reason)
			}
		})
	}
}

// The tracker counts a refusal as real only on a second one at least
// ContentionTolerance after the first; a good read resets it; a lapsed core
// stops at once; no answer holds.
func TestModuleTracker(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	good := ents(EntitlementStarter, 0, "support_refund")
	gone := ents(EntitlementStarter, 0)

	var tr ModuleTracker
	if v, _ := tr.Observe(t0, "support_refund", good, false); v != ModuleRenew {
		t.Fatalf("good read: %s", v)
	}
	if v, r := tr.Observe(t0.Add(time.Minute), "support_refund", gone, false); v != ModuleHold || r == nil {
		t.Fatalf("first refusal: %s %v; want hold with the refusal", v, r)
	}
	if v, _ := tr.Observe(t0.Add(30*time.Minute), "support_refund", gone, false); v != ModuleHold {
		t.Fatalf("second refusal inside the tolerance: %s; want hold", v)
	}
	if v, _ := tr.Observe(t0.Add(time.Minute+ContentionTolerance), "support_refund", gone, false); v != ModuleStop {
		t.Fatalf("second refusal past the tolerance: %s; want stop", v)
	}
	// A good read clears the run.
	if v, _ := tr.Observe(t0.Add(2*time.Hour), "support_refund", good, false); v != ModuleRenew || !tr.RefusedSince().IsZero() {
		t.Fatalf("good read after refusals: %s since %v", v, tr.RefusedSince())
	}
	if v, _ := tr.Observe(t0.Add(3*time.Hour), "support_refund", gone, false); v != ModuleHold {
		t.Fatalf("a fresh run starts at hold: %s", v)
	}
	// No answer neither renews nor stops, and does not count as a refusal.
	var tr2 ModuleTracker
	for i := 0; i < 5; i++ {
		if v, _ := tr2.Observe(t0.Add(time.Duration(i)*ContentionTolerance), "support_refund", nil, false); v != ModuleHold {
			t.Fatalf("no answer %d: %s", i, v)
		}
	}
	if !tr2.RefusedSince().IsZero() {
		t.Fatal("no answer must not start a refusal run")
	}
	// A lapsed core stops at once, even with a good read.
	var tr3 ModuleTracker
	if v, r := tr3.Observe(t0, "support_refund", good, true); v != ModuleStop || r.Reason != "core_lapsed" {
		t.Fatalf("lapsed: %s %v", v, r)
	}
}

// R3 #5126-1: a peer holding a module dimension through every retry makes
// the read report it "not named". Named is sticky for the over-selection
// rule: on a one-module contract that names two, a later read that sees only
// one (the other held) still refuses, and the refusal is confirmed. A module
// seen named stops counting only after ModuleNamedWindow, and a persisted
// union seeded after a restart counts like a read.
func TestModuleTrackerNamedIsStickyForOverSelection(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	both := ents(EntitlementStarter, 0, "support_refund", "payment_exception")
	heldByPeer := ents(EntitlementStarter, 0, "support_refund") // payment_exception held throughout

	var tr ModuleTracker
	if v, r := tr.Observe(t0, "support_refund", both, false); v != ModuleHold || r == nil || r.Reason != "modules_over_selected" {
		t.Fatalf("both named: %s %v; want a held over-selection", v, r)
	}
	v, r := tr.Observe(t0.Add(ContentionTolerance), "support_refund", heldByPeer, false)
	if v != ModuleStop || r == nil || r.Reason != "modules_over_selected" {
		t.Fatalf("the other module held by a peer: %s %v; want the over-selection confirmed", v, r)
	}
	if got := tr.NamedUnion(t0.Add(ContentionTolerance)); len(got) != 2 {
		t.Fatalf("union %v; want both modules", got)
	}
	// Past the window, a module no read has seen named stops counting.
	if v, _ := tr.Observe(t0.Add(ModuleNamedWindow+time.Hour), "support_refund", heldByPeer, false); v != ModuleRenew {
		t.Fatalf("after the window: %s; want renew", v)
	}

	// After a restart: the union persisted with the last renewal is seeded
	// back, and the first read that sees one module does not renew.
	var restarted ModuleTracker
	restarted.SeenNamed("payment_exception", t0)
	restarted.SeenNamed("crm", t0) // unknown ids are ignored
	if v, r := restarted.Observe(t0.Add(time.Hour), "support_refund", heldByPeer, false); v == ModuleRenew || r == nil || r.Reason != "modules_over_selected" {
		t.Fatalf("seeded union: %s %v; want no renewal", v, r)
	}
	if got := restarted.NamedUnion(t0.Add(time.Hour)); len(got) != 2 {
		t.Fatalf("seeded union %v", got)
	}

	// The module's OWN presence is still the current read's: a contract that
	// drops it stops it on the usual confirmation, not 72 hours later.
	var own ModuleTracker
	own.Observe(t0, "support_refund", ents(EntitlementProfessional, 1, "support_refund"), false)
	gone := ents(EntitlementProfessional, 1)
	own.Observe(t0.Add(time.Minute), "support_refund", gone, false)
	if v, r := own.Observe(t0.Add(time.Minute+ContentionTolerance), "support_refund", gone, false); v != ModuleStop || r.Reason != "module_not_on_contract" {
		t.Fatalf("own module dropped: %s %v", v, r)
	}
}
