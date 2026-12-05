// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

//go:build !enterprise

// Package krai is the Korean AI governance evidence module (lane K3). The
// kr-ai-governance pack is Enterprise only (#4706), so a Community build
// registers no route here and the portal reads the Korea view as not
// supported on this deployment.
package krai

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/mux"
)

// ModuleConfig mirrors the enterprise build's.
type ModuleConfig struct {
	DB *sql.DB
}

// Module is the Community no-op.
type Module struct{}

// NewModule returns the no-op module.
func NewModule(ModuleConfig) (*Module, error) { return &Module{}, nil }

// RegisterRoutesWithMux registers nothing.
func (m *Module) RegisterRoutesWithMux(*mux.Router) {}

// RegisterRoutes registers nothing.
func (m *Module) RegisterRoutes(*http.ServeMux) {}

// IsHealthy is false: the module is not part of this edition.
func (m *Module) IsHealthy() bool { return false }

// HealthCheck reports the module absent.
func (m *Module) HealthCheck() map[string]string {
	return map[string]string{"krai_evidence": "disabled"}
}
