// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package admission

import (
	"context"
	"testing"

	"axonflow/platform/agent/license"
	"axonflow/platform/shared/licence/processlicence"
)

// Condition 2 of the seam (master, E1c-1): with no process licence set - every
// key-source process - the readers are exactly the key path.
func TestKeySourceWithTheSeamUnsetIsUnchanged(t *testing.T) {
	if _, ok := processlicence.Get(); ok {
		t.Fatal("a process licence is set in a key-source test process")
	}
	t.Setenv("AXONFLOW_LICENSE_KEY", "")
	if got := license.ReadCurrentTier(context.Background()); got.Tier != license.TierCommunity || got.KeyPresent {
		t.Fatalf("no key, seam unset: %+v; want Community, no key", got)
	}
	for _, tier := range []license.Tier{license.TierCommunity, license.TierEvaluation, license.TierEnterprise} {
		if got, want := limitsWithProcessLicence(tier), license.GetTierLimits(tier); got != want {
			t.Fatalf("tier %s: limits %+v differ from GetTierLimits %+v with the seam unset", tier, got, want)
		}
	}
}

// The Marketplace path: TierEnterprise with the purchased ceiling, and the
// ceiling does not leak onto any other tier.
func TestProcessLicenceCarriesTheCeiling(t *testing.T) {
	processlicence.SetForTest(t, processlicence.Licence{Tier: string(license.TierEnterprise), MaxNodes: 4,
		OrgID: "mp-a", Source: "aws-marketplace", Fingerprint: "awsmp:t"})
	if got := license.ReadCurrentTier(context.Background()); got.Tier != license.TierEnterprise {
		t.Fatalf("ReadCurrentTier = %+v; want Enterprise", got)
	}
	if got := limitsWithProcessLicence(license.TierEnterprise).MaxNodes; got != 4 {
		t.Fatalf("Enterprise MaxNodes = %d; want the per-licence 4", got)
	}
	if got := limitsWithProcessLicence(license.TierCommunity).MaxNodes; got != license.GetTierLimits(license.TierCommunity).MaxNodes {
		t.Fatalf("the ceiling leaked onto Community: %d", got)
	}
}

// R3 #4992 B2: a Marketplace process licence stamps LicenceValid on
// admission records, not "absent".
func TestProcessLicenceIsAValidLicenceState(t *testing.T) {
	if got := licenceState(license.TierRead{Tier: license.TierEnterprise, Resolved: true}); got != LicenceValid {
		t.Fatalf("resolved: %s; want %s", got, LicenceValid)
	}
	if got := licenceState(license.TierRead{Tier: license.TierCommunity}); got != LicenceAbsent {
		t.Fatalf("no key: %s; want %s", got, LicenceAbsent)
	}
}
