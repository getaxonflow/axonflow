//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import "database/sql"

// wireStepGateChainForward is a no-op on the Community build: the signed
// decision chain's approval records (#4714, #4771) are an Enterprise surface,
// and the agent's route that writes them is not registered there.
func wireStepGateChainForward(_, _ *sql.DB) {}
