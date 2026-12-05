// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package moduleprovision answers one question for a compliance module: are
// the tables it reads applied in this deployment? (#5035)
//
// A deployment mode applies only some migration sets
// (platform/shared/deploymode canonicalModes). The RBI FREE-AI and MAS FEAT
// tables come from migrations/industry/banking, which only in-vpc-banking and
// saas apply, yet the orchestrator wires both modules in every enterprise
// mode. Without this gate a request on another mode reached the repository,
// failed with `pq: relation "..." does not exist`, and that text went back to
// the browser as a 500 the portal captioned "temporary".
//
// The gate answers 409 MODULE_NOT_PROVISIONED instead: a fixed sentence, no
// database text, the same code /api/v1/krai/* answers (#4706), which the
// portal renders as its own state with no retry.
package moduleprovision

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
)

// Error codes on the wire. ErrCodeNotProvisioned is the krai module's code
// (platform/orchestrator/krai/handlers.go), shared on purpose so the portal
// keys on one code for every module.
const (
	ErrCodeNotProvisioned = "MODULE_NOT_PROVISIONED"
	ErrCodeInternal       = "INTERNAL_ERROR"
)

// Gate probes for a module's tables. The zero value is not usable; build one
// with New.
type Gate struct {
	db       *sql.DB
	module   string
	tables   []string
	sentence string

	// present caches a POSITIVE answer only. Migrations are applied by the
	// agent, which may finish after the orchestrator boots, and an absent
	// table can appear later; a present one is never dropped by a running
	// deployment. So "absent" is probed again on every request (one catalog
	// lookup per table), and "present" costs nothing after the first.
	present atomic.Bool
}

// New builds a gate for a module. module names it in the log; sentence is the
// fixed text a refused request carries; tables are the relations the module
// reads, every one of which must exist.
func New(db *sql.DB, module, sentence string, tables ...string) *Gate {
	return &Gate{db: db, module: module, tables: tables, sentence: sentence}
}

// Provisioned reports whether every table the module reads exists. A failed
// probe is an error, never "absent": a role that cannot read the catalog, or
// a database that is down, must not read as a deployment without the module.
func (g *Gate) Provisioned(ctx context.Context) (bool, error) {
	if g == nil || g.db == nil {
		return false, fmt.Errorf("moduleprovision: no database for the probe")
	}
	if g.present.Load() {
		return true, nil
	}
	for _, t := range g.tables {
		var ok bool
		if err := g.db.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, t).Scan(&ok); err != nil {
			return false, fmt.Errorf("probing %s: %w", t, err)
		}
		if !ok {
			return false, nil
		}
	}
	g.present.Store(true)
	return true, nil
}

// Wrap returns h behind the gate. OPTIONS passes untouched (CORS preflight
// carries no read). A gate with no database also passes: the module's own
// handlers already answer their "not initialized" state, and that is the more
// accurate refusal.
func (g *Gate) Wrap(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if g == nil || g.db == nil || r.Method == http.MethodOptions {
			h(w, r)
			return
		}
		ok, err := g.Provisioned(r.Context())
		switch {
		case err != nil:
			log.Printf("[%s] provisioning probe FAILED on %s: %v", g.module, r.URL.Path, err)
			writeError(w, http.StatusInternalServerError, ErrCodeInternal,
				"the module's data could not be read. Retrying is reasonable; if it persists, an operator should check the orchestrator log.")
		case !ok:
			writeError(w, http.StatusConflict, ErrCodeNotProvisioned, g.sentence)
		default:
			h(w, r)
		}
	}
}

type errorResponse struct {
	Error     string `json:"error"`
	ErrorCode string `json:"error_code"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(errorResponse{Error: message, ErrorCode: code}); err != nil {
		log.Printf("[moduleprovision] failed to encode response: %v", err)
	}
}
