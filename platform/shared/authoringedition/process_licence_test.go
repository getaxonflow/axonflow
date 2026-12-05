// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package authoringedition

import (
	"context"
	"testing"

	"axonflow/platform/agent/license"
	"axonflow/platform/decision/authoring"
	"axonflow/platform/shared/licence/processlicence"
)

// R3 #4992 B2: an AWS Marketplace Enterprise deployment (no key, an
// in-vpc-enterprise mode, the process licence set) authors as Enterprise -
// not unestablished_key_absent with the Community construct set and a second
// approver.
func TestMarketplaceLicenceEstablishesTheEnterpriseEdition(t *testing.T) {
	t.Setenv("AXONFLOW_LICENSE_KEY", "")
	t.Setenv("DEPLOYMENT_MODE", "in-vpc-enterprise")
	processlicence.SetForTest(t, processlicence.Licence{Tier: string(license.TierEnterprise), MaxNodes: 4,
		OrgID: "mp-a", Source: "aws-marketplace", Fingerprint: "awsmp:t"})

	got := Resolve(context.Background())
	if got.Establishment != EstablishedByProcessLicence || !got.Establishment.Established() || !got.EnforcesConstructBoundary() {
		t.Fatalf("Resolve() = %+v; want established by the process licence", got)
	}
	if got.Profile.Edition() != authoring.EditionEnterprise || !got.Profile.TierEstablished() {
		t.Fatalf("profile edition %v established=%v; want Enterprise, established", got.Profile.Edition(), got.Profile.TierEstablished())
	}
	unestablished := authoring.ProfileForUnestablishedTier()
	if got.Profile.RequiresSeparationOfDuties() && !unestablished.RequiresSeparationOfDuties() {
		t.Fatal("the process licence added a duty rule the unestablished profile does not have")
	}
}

// The key path is unchanged: with no process licence and no key, an
// Enterprise-entitled mode is still the portal defect it always was.
func TestNoKeyNoProcessLicenceIsStillUnestablished(t *testing.T) {
	if _, ok := processlicence.Get(); ok {
		t.Fatal("process licence set")
	}
	got := resolve(license.TierRead{Tier: license.TierCommunity}, true, false)
	if got.Establishment != UnestablishedKeyAbsent {
		t.Fatalf("got %s", got.Establishment)
	}
}
