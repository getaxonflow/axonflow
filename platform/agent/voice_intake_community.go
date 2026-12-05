//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"

	"github.com/gorilla/mux"
)

// Voice audio intake (ADR-075, mode A) is Enterprise only: Community
// registers no route and its decide path carries no intake.

// RegisterVoiceIntakeHandlers registers nothing in Community.
func RegisterVoiceIntakeHandlers(*mux.Router) bool { return false }

func voiceIntakeHealth() interface{} { return nil }

func voiceIntakeFailure(context.Context) string { return "" }

func voiceIntakeAnswerFor(context.Context) *VoiceIntakeAnswer { return nil }

func mergeVoiceIntakeAudit(_ context.Context, details map[string]interface{}) map[string]interface{} {
	return details
}
