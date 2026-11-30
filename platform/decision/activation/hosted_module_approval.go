// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package activation

import (
	"fmt"

	"axonflow/platform/decision/contract"
	"axonflow/platform/decision/registry"
)

// hostedModuleApprovalProfile is the Hosted module approval scope (#4742).
//
// On a Community plane edition (DEPLOYMENT_MODE=community-saas, as the Hosted
// production stack runs), the plane's registered profile discharges no
// approval_challenge, so a Hosted outcome-module pack's step-up was refused
// unsupported_obligation before the approval hold could queue it. The operator
// ruled (2026-11-28) that Hosted has human review for the payment-exception
// and support-refund packs ONLY.
//
// So when the request resolved such a pack from its signed grant
// (InstalledPack.HostedModuleApproval), the profile also discharges
// approval_challenge@1 for exactly the policy ids that pack composed into this
// activation: after notCarried, so an organization's own policy under a pack
// id is not the pack's and is not in the set. Nothing else changes:
//   - every other obligation type from those policies is answered by the
//     registered Capabilities, as before;
//   - every other source of approval_challenge (the organization's document,
//     the shipped corpus, any other pack) is still refused;
//   - the plane edition, the registry table and what /health reports do not
//     move.
//
// It applies on the decide plane ONLY (hostedModuleApprovalPlane): that is
// the one plane whose requests resolve a module pack from a grant, and the
// Hosted outcome service's route. And only while decide's Enterprise row
// declares approval_challenge@1, so it never invents a discharge path the
// plane does not have on any edition. On an Enterprise edition the registered profile
// already carries the capability and the profile is returned unchanged.
func hostedModuleApprovalProfile(pep *contract.PEPProfile, edition registry.Edition, plane string, sources []string) (*contract.PEPProfile, error) {
	if len(sources) == 0 || edition != registry.EditionCommunity || plane != hostedModuleApprovalPlane {
		return pep, nil
	}
	declares, err := enterprisePlaneDeclaresApproval(plane)
	if err != nil {
		return nil, err
	}
	if !declares {
		return pep, nil
	}
	return pep.WithSourceScopedApproval(sources), nil
}

// hostedModuleApprovalPlane is the one plane the scope applies on.
const hostedModuleApprovalPlane = "decide"

// enterprisePlaneDeclaresApproval reports whether the plane's Enterprise row of
// registry/legacy_plane_peps.tsv declares approval_challenge@1.
func enterprisePlaneDeclaresApproval(plane string) (bool, error) {
	rows, err := registry.ParseLegacyPlanes(registry.LegacyPlaneFile)
	if err != nil {
		return false, fmt.Errorf("activation: the legacy plane registry: %w", err)
	}
	for _, r := range rows {
		if r.Edition != registry.EditionEnterprise || r.Plane != plane {
			continue
		}
		for _, c := range r.Capabilities {
			if c == contract.ScopedApprovalCapability {
				return true, nil
			}
		}
	}
	return false, nil
}
