//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import "github.com/gorilla/mux"

// registerStepGateChainHandler registers nothing on the Community build: the
// signed chain's approval records (#4714, #4771) are an Enterprise surface.
func registerStepGateChainHandler(*mux.Router) {}
