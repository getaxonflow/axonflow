//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"

	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/policypack"
	sharedpolicy "axonflow/platform/shared/policy"
)

// The kr-ai-governance pack is an Enterprise add-on (#4706). A Community build
// carries no pack and refuses AXONFLOW_POLICY_PACKS before this is reached
// (loadInstalledPolicyPacks), so there is nothing to install and no request is
// ever routed to it.

func installKRAIGovernance([]*policypack.Pack) error { return nil }

func instantiateKRAIGovernanceAtBoot() error { return nil }

func resolveKRAIGovernancePolicy(_ context.Context, _, _, _ string, _ DecisionTarget, _ map[string]interface{}, observation *sharedpolicy.Observation, _ *decisionPackRecord) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, error) {
	return nil, false, observation, nil
}
