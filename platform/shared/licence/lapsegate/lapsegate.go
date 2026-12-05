// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package lapsegate is the one place a lapsed AWS Marketplace licence refuses
// governed work, and the one writer of that refusal (ADR-076 §7, §7a; PR E1c-2).
//
// WHY A ROUTER MIDDLEWARE AND NOT A RENDERER. The agent writes errors in at
// least eight body shapes, several with a STRING "error", which is exactly the
// shape the self-hosted Claude Code and Cursor plugins fall through to
// "allow" on (#4988). Routing a lapse through those renderers would need all
// eight fixed and kept fixed. Instead the gate runs before any handler -
// before authentication too - so a lapse never reaches a renderer at all, and
// every governed answer of a lapsed deployment is this package's object-shaped
// 402. It is never a 401: the self-hosted plugin treats a 401 as a
// five-minute pause, which is fail-open.
//
// DEFAULT-DENY. Every route of the wrapped router is gated except an explicit
// exemption list (health - which carries the licence state -, metrics, audit,
// compliance, evidence and decision READS). route_test.go proves every named
// exemption is a route the agent or orchestrator registers.
// A route added later is gated without anyone remembering to gate it.
//
// Disclosure: an unauthenticated caller of a lapsed deployment learns that it
// is lapsed. The deployment is the buyer's own, in their VPC; that is the
// accepted cost of answering before authentication.
package lapsegate

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// JSONRPCCode is the MCP JSON-RPC error code for a lapsed licence. It is
// deliberately not -32603 or -32700, the two codes the self-hosted plugins
// let through (#4988), nor any code they special-case.
const JSONRPCCode = -32045

// Code is the machine code in every lapse refusal.
const Code = "licence_lapsed"

// Message names both remedies (ADR-076 §7).
const Message = "licence_lapsed: this deployment's AWS Marketplace licence has lapsed, so governed requests are refused. " +
	"Renew the AxonFlow subscription on AWS Marketplace, or switch the stack to Community with the stack parameter " +
	"LicenceTransitionMode=community. Health (which reports the licence state), metrics and audit reads keep working."

// HeaderLicence carries the licence state on governed responses.
const HeaderLicence = "X-AxonFlow-Licence"

// MCPPath is the agent's MCP server route; its refusals are JSON-RPC shaped.
const MCPPath = "/api/v1/mcp-server"

// State reports whether governed work is refused now, and the state name for
// the response header. It is called per request and must be cheap.
type State func() (lapsed bool, state string)

// Middleware gates every request to next except the exempt ones.
func Middleware(state State) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lapsed, name := state()
			if name != "" {
				w.Header().Set(HeaderLicence, name)
			}
			if !lapsed || Exempt(r) {
				next.ServeHTTP(w, r)
				return
			}
			Write(w, r)
		})
	}
}

// Exempt reports the requests a lapsed deployment still serves: health and
// metrics, licence status, and READS of audit and compliance data (the buyer's
// own records must stay reachable while they renew). Everything else is
// governed work and is refused.
func Exempt(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case exemptPaths[p]:
		return true
	case r.Method == http.MethodOptions:
		return true // CORS preflight carries no work
	}
	// Audit and evidence reads that are POSTs because they take a query body.
	// They read the buyer's records and write none (audit/tool-call, the
	// audit WRITE, is not here).
	if r.Method == http.MethodPost && readOnlyPOSTs[p] {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	for _, prefix := range exemptReadPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// exemptPaths are served whatever the method: health (which carries the
// licence state) and the two metrics endpoints.
var exemptPaths = map[string]bool{"/health": true, "/metrics": true, "/prometheus": true}

// exemptReadPrefixes are served for GET and HEAD.
var exemptReadPrefixes = []string{"/api/v1/audit/", "/api/v1/compliance/", "/api/v1/evidence/", "/api/v1/decisions"}

// readOnlyPOSTs are the audit and evidence reads registered as POST.
var readOnlyPOSTs = map[string]bool{
	"/api/v1/audit/export":    true,
	"/api/v1/audit/report":    true,
	"/api/v1/audit/search":    true,
	"/api/v1/audit/summary":   true,
	"/api/v1/evidence/export": true,
}

// Write is THE lapse refusal: HTTP 402 with an object-valued error. On the MCP
// path the body is a JSON-RPC error (code JSONRPCCode, a message beginning
// licence_lapsed:) carrying the request's id.
func Write(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(HeaderLicence, "lapsed")
	if r.URL.Path == MCPPath && r.Method == http.MethodPost {
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		if r.Body != nil {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			_ = json.NewDecoder(bytes.NewReader(b)).Decode(&req)
		}
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		w.WriteHeader(http.StatusPaymentRequired)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"error":   map[string]any{"code": JSONRPCCode, "message": Message, "data": map[string]any{"error": Code}},
		})
		return
	}
	w.WriteHeader(http.StatusPaymentRequired)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   map[string]any{"code": Code, "message": Message},
		"blocked": true,
		"success": false,
	})
}
