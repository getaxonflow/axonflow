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

// installVoiceRiskSignal installs nothing on Community: the pack is
// Enterprise-only. A voice mode A key set here would sit unused, so it
// refuses startup.
func installVoiceRiskSignal([]*policypack.Pack) error {
	return refuseUnusedVoiceKeys("this edition has no voice risk signal pack")
}

func instantiateVoiceRiskSignalAtBoot() error { return nil }

// voiceRiskDetectorHealth is nil on Community: no detector exists.
func voiceRiskDetectorHealth() interface{} { return nil }

func voiceRiskKeyHealth() interface{} { return nil }

func checkVoiceRiskClaimKeys(context.Context, *sql.DB) error { return nil }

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

// The voice gate on other planes (#4786) is Enterprise-only: Community
// installs no voice pack, so no target is gated and nothing is published.
func publishVoiceGate(context.Context, *sql.DB) error { return nil }

func startVoiceGatePublisher(context.Context, *sql.DB) {}

// Transcription on the voice route (ADR-077 T4) is Enterprise-only.
func checkVoiceTranscriptTable(context.Context, *sql.DB) error { return nil }

func voiceGatePublicationHealth() interface{} { return nil }

func voiceGateMCPRequest(*requestPassInput, *approvalHoldCall) (bool, error) { return false, nil }

func voiceGatePreCheck(_, _ string, _ []string, observation *sharedpolicy.Observation) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, bool, error) {
	return nil, false, observation, false, nil
}
