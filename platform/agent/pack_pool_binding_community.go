// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

//go:build !enterprise

package agent

import "github.com/gorilla/mux"

// RegisterPackPoolBindingRoutes registers nothing on the Community build:
// policy packs, their approver pools and the binding table are Enterprise
// (#4722, pack_pool_binding_enterprise.go).
func RegisterPackPoolBindingRoutes(*mux.Router) {}

// RegisterPackPoolApproverRoutes registers nothing on the Community build
// (#4728, pack_pool_approvers_enterprise.go).
func RegisterPackPoolApproverRoutes(*mux.Router) {}
