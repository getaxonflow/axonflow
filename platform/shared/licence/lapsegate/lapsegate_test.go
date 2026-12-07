// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package lapsegate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(lapsed bool, method, path, body string) *httptest.ResponseRecorder {
	h := Middleware(func() (bool, string) {
		if lapsed {
			return true, "lapsed"
		}
		return false, "active"
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot) // "reached the handler"
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rr
}

func TestActiveReachesEveryHandler(t *testing.T) {
	for _, p := range []string{"/api/request", "/api/v1/decide", MCPPath} {
		if rr := serve(false, http.MethodPost, p, `{}`); rr.Code != http.StatusTeapot || rr.Header().Get(HeaderLicence) != "active" {
			t.Errorf("%s active: %d %q", p, rr.Code, rr.Header().Get(HeaderLicence))
		}
	}
}

// Default-deny: every non-exempt route is refused, including ones nobody
// listed, and the refusal is 402 with an object-valued error, never 401.
func TestLapsedRefusesGovernedWorkWithTheObjectShape(t *testing.T) {
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/request"},
		{http.MethodPost, "/api/v1/decide"},
		{http.MethodPost, "/api/policy/pre-check"},
		{http.MethodPost, "/v1/chat/completions"},
		{http.MethodPost, "/api/v1/some/route/added/later"},
		{http.MethodGet, "/api/v1/connectors"},       // a read outside the exempt prefixes
		{http.MethodPost, "/api/v1/audit/tool-call"}, // an audit WRITE is governed work
	} {
		rr := serve(true, c.method, c.path, `{}`)
		if rr.Code != http.StatusPaymentRequired {
			t.Errorf("%s %s: %d; want 402", c.method, c.path, rr.Code)
			continue
		}
		var body struct {
			Error   map[string]string `json:"error"`
			Blocked bool              `json:"blocked"`
			Success *bool             `json:"success"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body.Error["code"] != Code ||
			!strings.HasPrefix(body.Error["message"], "licence_lapsed:") || !body.Blocked || body.Success == nil || *body.Success {
			t.Errorf("%s %s: body %s", c.method, c.path, rr.Body.String())
		}
	}
}

// The self-hosted Claude Code / Cursor plugins read .error.message and
// .error.code from the MCP answer; -32603/-32700 and a missing message are
// their allow paths. The lapse answer has neither.
func TestLapsedMCPIsAJSONRPCErrorThePluginsDeny(t *testing.T) {
	rr := serve(true, http.MethodPost, MCPPath, `{"jsonrpc":"2.0","id":"hook-pre","method":"tools/call"}`)
	if rr.Code != http.StatusPaymentRequired {
		t.Fatalf("status %d", rr.Code)
	}
	var body struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.JSONRPC != "2.0" || string(body.ID) != `"hook-pre"` || body.Error.Code != JSONRPCCode ||
		body.Error.Code == -32603 || body.Error.Code == -32700 || !strings.HasPrefix(body.Error.Message, "licence_lapsed:") {
		t.Fatalf("MCP lapse body %s", rr.Body.String())
	}
}

func TestLapsedStillServesHealthStatusAndAuditReads(t *testing.T) {
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/health"},
		{http.MethodGet, "/metrics"},
		{http.MethodGet, "/prometheus"},
		{http.MethodGet, "/api/v1/audit/chains/abc/verify"},
		{http.MethodGet, "/api/v1/compliance/evidence"},
		{http.MethodPost, "/api/v1/audit/search"},
		{http.MethodPost, "/api/v1/audit/export"},
		{http.MethodPost, "/api/v1/evidence/export"},
		{http.MethodGet, "/api/v1/decisions"},
		{http.MethodOptions, "/api/request"},
	} {
		if rr := serve(true, c.method, c.path, ""); rr.Code != http.StatusTeapot {
			t.Errorf("%s %s lapsed: %d; want it served", c.method, c.path, rr.Code)
		}
	}
}
