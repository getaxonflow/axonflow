//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"database/sql"
)

// The voice gate (#4786) is Enterprise-only: Community has no voice pack, so
// no step is voice-gated and there is nothing to read.
func wireVoiceGate(*sql.DB) {}

func voiceGateDenial(context.Context, string, string, string, string) string { return "" }

func voiceGateHealth() interface{} { return nil }
