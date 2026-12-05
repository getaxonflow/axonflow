// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// voiceIntakePath is the mode A voice intake route (ADR-075 section 2). It is
// registered only on a self-hosted Enterprise deployment whose profile has a
// mode A organization (RegisterVoiceIntakeHandlers); everywhere else it does
// not exist, and the 404 comes from its absence.
//
// Only the Enterprise build registers it, so the Community build does not use
// the constant; it stays here for the hosted route census, which checks the
// census value against this declaration.
const voiceIntakePath = "/api/v1/decide/voice" //nolint:unused // registered only by voice_intake_route_enterprise.go

// VoiceIntakeAnswer is what a decide response on the voice route adds: the
// voice decision it stands on and, on a step-up, the challenge reference the
// verifier must name (the caller cannot compute it: the nonce covers a keyed
// reference only the deployment holds). It never carries audio, a digest of
// it, a score or a detector field.
type VoiceIntakeAnswer struct {
	VoiceDecisionID string `json:"voice_decision_id,omitempty"`
	Disposition     string `json:"disposition"`
	Replayed        bool   `json:"replayed,omitempty"`
	ChallengeRef    string `json:"challenge_ref,omitempty"`
}
