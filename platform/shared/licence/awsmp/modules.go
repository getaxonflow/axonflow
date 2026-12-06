// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Module entitlements (ADR-076 revision 7, §9a). A workflow module on an AWS
// Marketplace deployment is licensed by AWS License Manager, never by a
// licence file: the contract names the module as its own dimension, and the
// tier's price includes one named module. A dimension name is the key, not a
// held unit, so the module set is a fact about the CONTRACT and never counts
// stacks (ADR-076 §5's semantics, unchanged).
//
// Nothing here runs unless a stack configures a module. A process with no
// module configured never asks for these names, so its checkouts are exactly
// the tier and Usage checkouts of revision 6.
const (
	EntitlementSupportRefundModule    = "support_refund_module"
	EntitlementPaymentExceptionModule = "payment_exception_module"
	// EntitlementFinCrimeModule is read only so a named FinCrime module counts
	// toward the contract's module selection. FinCrime itself is phase 2: no
	// code acts on it here.
	EntitlementFinCrimeModule = "fincrime_module"
)

// moduleEntitlements maps a module id to its contract dimension. The ids are
// capabilityresolution's; they are spelled out because this package is
// imported by every service and must not pull the resolution vocabulary in.
var moduleEntitlements = map[string]string{
	"support_refund":    EntitlementSupportRefundModule,
	"payment_exception": EntitlementPaymentExceptionModule,
	"fincrime":          EntitlementFinCrimeModule,
}

// extraModuleEntitlements: each tier's "extra module" dimension. Its quantity
// is how many named modules the contract may run beyond the one the tier
// includes. The price differs per tier, so each tier has its own dimension.
var extraModuleEntitlements = map[string]string{
	EntitlementStarter:      "starter_extra_module",
	EntitlementProfessional: "professional_extra_module",
	EntitlementEnterprise:   "enterprise_extra_module",
}

// moduleCaseCeilings is the monthly case allowance a Marketplace module is
// granted, per tier. Cases are not sold; the module-authority schema needs a
// finite positive allowance (ADR-070), so this is a compiled guard-rail equal
// to the tier's governed-request capacity. Every case takes at least one
// governed request, so it cannot bind before the tier's own capacity does.
// Never configurable, like the node ceiling.
var moduleCaseCeilings = map[string]int64{
	EntitlementStarter:      1_200_000,
	EntitlementProfessional: 3_000_000,
	EntitlementEnterprise:   15_000_000,
}

// ModuleEntitlementName is the contract dimension for a module id, and false
// for a module Marketplace does not license.
func ModuleEntitlementName(moduleID string) (string, bool) {
	name, ok := moduleEntitlements[moduleID]
	return name, ok
}

// TierEntitlement is the highest tier among the allowed entitlement names
// ("" when none): several tiers on one contract resolve to the highest, as
// NodeCeiling does.
func TierEntitlement(allowed []string) string {
	best, bestNodes := "", 0
	for _, name := range allowed {
		if n, ok := tierNodeCeilings[name]; ok && n > bestNodes {
			best, bestNodes = name, n
		}
	}
	return best
}

// ModuleCaseCeiling is the compiled monthly case allowance for a tier
// entitlement name, and false for a name that is not a tier.
func ModuleCaseCeiling(tier string) (int64, bool) {
	n, ok := moduleCaseCeilings[tier]
	return n, ok
}

// ModuleEntitlements is one read of a contract's module dimensions.
type ModuleEntitlements struct {
	// LicenseArn is the licence the reads answered from.
	LicenseArn string
	// Tier is the tier entitlement name the contract holds.
	Tier string
	// Named holds the module ids whose dimension the contract carries.
	Named map[string]bool
	// Extras is the tier's extra-module quantity, capped at maxExtraModules.
	Extras int
	// CaseCeiling is ModuleCaseCeiling(Tier).
	CaseCeiling int64
	// At is when the read finished.
	At time.Time
}

// NamedList is Named as a sorted list (stable for logs and proofs).
func (m ModuleEntitlements) NamedList() []string {
	out := make([]string, 0, len(m.Named))
	for id, ok := range m.Named {
		if ok {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// ModuleRefusal says why a module is not eligible. Reason is a stable token.
type ModuleRefusal struct {
	Reason  string
	Message string
}

func (r *ModuleRefusal) Error() string {
	return "aws-marketplace module (" + r.Reason + "): " + r.Message
}

// Eligible decides whether this contract licenses moduleID: the module's own
// dimension is on the contract, and the contract names no more modules than
// the tier includes (one) plus the extras bought. Over-selection refuses
// EVERY module rather than picking which ones to honour: the contract must be
// corrected, and guessing would let the buyer's choice of stack parameter pick
// between modules the contract never paid for.
func (m ModuleEntitlements) Eligible(moduleID string) *ModuleRefusal {
	return m.eligibleCounting(moduleID, m.NamedList())
}

// eligibleCounting is Eligible with the over-selection rule counted over
// counted (a superset of this read's named modules): the module's own
// presence is always this read's.
func (m ModuleEntitlements) eligibleCounting(moduleID string, counted []string) *ModuleRefusal {
	name, ok := moduleEntitlements[moduleID]
	if !ok || moduleID == "fincrime" {
		return &ModuleRefusal{Reason: "module_not_licensable",
			Message: fmt.Sprintf("module %q is not licensed through AWS Marketplace by this version", moduleID)}
	}
	if m.Tier == "" || m.CaseCeiling <= 0 {
		return &ModuleRefusal{Reason: "no_tier_entitlement",
			Message: "the licence carries no AxonFlow tier entitlement; " + notEntitledHint}
	}
	if !m.Named[moduleID] {
		return &ModuleRefusal{Reason: "module_not_on_contract",
			Message: fmt.Sprintf("the AWS Marketplace contract does not name the %s module (dimension %s); add it to the contract on AWS Marketplace, or set OutcomeModules to a module the contract names (named: %v)",
				moduleID, name, m.NamedList())}
	}
	if named, allowed := len(counted), 1+m.Extras; named > allowed {
		return &ModuleRefusal{Reason: "modules_over_selected",
			Message: fmt.Sprintf("the AWS Marketplace contract names %d modules (%v, counting every module seen named in the last %s) but its tier includes one and it holds %d extra-module unit(s) (%s); buy %d more extra-module unit(s) or remove a module from the contract. No module runs until the contract is consistent",
				named, counted, ModuleNamedWindow, m.Extras, extraModuleEntitlements[m.Tier], named-allowed)}
	}
	return nil
}

// ModuleVerdict is what renewal does after one read.
type ModuleVerdict string

const (
	// ModuleRenew: the module is eligible; extend its eligibility.
	ModuleRenew ModuleVerdict = "renew"
	// ModuleHold: nothing is known yet (no answer, or a first refusal that a
	// peer's sub-second hold could explain). Neither extend nor revoke: the
	// current eligibility runs out on its own expiry if this persists.
	ModuleHold ModuleVerdict = "hold"
	// ModuleStop: the refusal is confirmed, or the core licence is lapsed.
	// Stop renewing, so the module stops when its eligibility expires.
	ModuleStop ModuleVerdict = "stop"
)

// ModuleTracker turns successive reads into a verdict, with the tier's rule
// (ADR-076 §8): a refusal counts as real only when a second one comes at least
// ContentionTolerance after the first, because a dimension is a Count
// entitlement with MaxCount 1 and a peer's verify-and-release, or a crashed
// holder's unit (returned by AWS after 60 minutes), refuses a read meanwhile.
//
// Named is STICKY for the over-selection rule. A read reports a dimension a
// peer held through every retry as "not named", so a buyer who holds one
// module's dimension while another stack reads would make each stack count
// one module and run a different module per stack on a one-module contract.
// The tracker therefore counts every module seen named within
// ModuleNamedWindow (the receipt TTL), and a "not named" read never shrinks
// that union. The renewal loop persists the union with each renewal and seeds
// it back with SeenNamed after a restart.
// It is not safe for concurrent use; one renewal loop owns it.
type ModuleTracker struct {
	refusedSince time.Time
	refusals     int
	named        map[string]time.Time
}

// ModuleNamedWindow is how long a module seen named keeps counting toward
// the over-selection rule: the eligibility receipt's TTL, so a module whose
// receipt may still be live on another stack is always counted.
const ModuleNamedWindow = 72 * time.Hour

// SeenNamed records that the contract named moduleID at at (a read, or a
// persisted union after a restart). Unknown ids are ignored.
func (t *ModuleTracker) SeenNamed(moduleID string, at time.Time) {
	if _, ok := moduleEntitlements[moduleID]; !ok {
		return
	}
	if t.named == nil {
		t.named = map[string]time.Time{}
	}
	if at.After(t.named[moduleID]) {
		t.named[moduleID] = at
	}
}

// NamedUnion is every module seen named within ModuleNamedWindow before at,
// sorted.
func (t *ModuleTracker) NamedUnion(at time.Time) []string {
	out := []string{}
	for id, seen := range t.named {
		if at.Sub(seen) < ModuleNamedWindow {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Observe records one read for moduleID. ents is nil when the read gave no
// answer (unreachable, configuration). lapsed is the core licence's state:
// a lapsed core stops every module at once, whatever the read says.
func (t *ModuleTracker) Observe(at time.Time, moduleID string, ents *ModuleEntitlements, lapsed bool) (ModuleVerdict, *ModuleRefusal) {
	if lapsed {
		return ModuleStop, &ModuleRefusal{Reason: "core_lapsed",
			Message: "the AxonFlow licence is lapsed, so no module is renewed; renew the contract on AWS Marketplace"}
	}
	if ents == nil {
		return ModuleHold, nil
	}
	for id, named := range ents.Named {
		if named {
			t.SeenNamed(id, at)
		}
	}
	refusal := ents.eligibleCounting(moduleID, t.NamedUnion(at))
	if refusal == nil {
		t.refusals, t.refusedSince = 0, time.Time{}
		return ModuleRenew, nil
	}
	if refusal.Reason == "module_not_licensable" {
		return ModuleStop, refusal
	}
	if t.refusals == 0 {
		t.refusedSince = at
	}
	t.refusals++
	if t.refusals >= 2 && at.Sub(t.refusedSince) >= ContentionTolerance {
		return ModuleStop, refusal
	}
	return ModuleHold, refusal
}

// RefusedSince is the first refusal of the current run, zero when none.
func (t *ModuleTracker) RefusedSince() time.Time { return t.refusedSince }

// ModuleEligibilityTTL is how long one Marketplace module eligibility receipt
// lasts: ADR-076's 72-hour unreachable tolerance. The agent renews it on its
// daily read, so a module stops at most this long after the contract stops
// naming it, or at once when the agent confirms that. Migration 215 refuses a
// receipt reaching past verified_at + 73 hours (one hour of clock skew).
const ModuleEligibilityTTL = 72 * time.Hour

// ModuleProofDigest is the receipt digest of one Marketplace module read. It
// covers the licence ARN, the named modules, the module and the expiry, so
// every renewal appends a new receipt rather than matching the previous one.
// The agent's renewal and the module-authority verifier both use it.
func ModuleProofDigest(licenseArn string, named []string, moduleID string, expires time.Time) string {
	if named == nil {
		named = []string{}
	}
	raw, _ := json.Marshal(struct {
		Version    string   `json:"version"`
		Source     string   `json:"source"`
		LicenseArn string   `json:"license_arn"`
		Named      []string `json:"named"`
		ModuleID   string   `json:"module_id"`
		ExpiresAt  string   `json:"expires_at"`
	}{"1", "aws_marketplace", licenseArn, named, moduleID, expires.UTC().Format(time.RFC3339Nano)})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
