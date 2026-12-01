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

// The voice-risk-signal pack is an Enterprise add-on (#4707). A Community build
// carries no pack and refuses AXONFLOW_POLICY_PACKS before this is reached
// (loadInstalledPolicyPacks), so there is nothing to install, nothing is stored
// and every decision passes through the overlay exactly as it came.

func installVoiceRiskSignal([]*policypack.Pack) error { return nil }

func instantiateVoiceRiskSignalAtBoot() error { return nil }

func applyVoiceRiskSignalOverlay(_ context.Context, _ *sql.DB, _, _, _ string, _ DecisionTarget, _ map[string]interface{},
	packs []activation.InstalledPack, resolved bool, observation *sharedpolicy.Observation, _ moduleDecideCall) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, error) {
	return packs, resolved, observation, nil
}

func claimVoiceRiskSignalReplay(context.Context, *sql.DB, string, string, *voiceRiskReplayClaim, string) voiceRiskClaimOutcome {
	return voiceRiskClaimNone
}

func linkVoiceRiskSignalApproval(context.Context, *sql.DB, string, string, string, DecisionTarget, map[string]interface{}, moduleDecideCall, string) {
}

// voiceRiskReplayClaim is empty on Community: the voice risk signal pack is
// Enterprise-only, so no request here relies on a replay claim.
type voiceRiskReplayClaim struct{}
