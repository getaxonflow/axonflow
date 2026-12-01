//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"

	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/policypack"
	sharedpolicy "axonflow/platform/shared/policy"
)

// The prepaid-payment-risk pack is an Enterprise add-on (#4708). A Community
// build carries no pack and refuses AXONFLOW_POLICY_PACKS before this is
// reached (loadInstalledPolicyPacks), so there is nothing to install, nothing
// is stored and no request is ever routed to it.

func installPrepaidPaymentRisk([]*policypack.Pack) error { return nil }

func instantiatePrepaidPaymentRiskAtBoot() error { return nil }

func resolvePrepaidPaymentRiskPolicy(_ context.Context, _ *sql.DB, _, _, _ string, _ DecisionTarget, _ map[string]interface{}, observation *sharedpolicy.Observation) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, error) {
	return nil, false, observation, nil
}
