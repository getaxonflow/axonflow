//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// The Community build gains nothing from the public MCP connector (#4766,
// operator rule 2026-11-27): with every connector variable set, no /mcp route
// exists, a bearer token is never read, the Basic advisory still answers
// discovery, the connector catalog is empty, and 2025-11-25 is not accepted.
func TestConnectorHooksDeclineInTheCommunityBuild(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_CONNECTOR_RESOURCE_URL", "https://mcp.connector.test/mcp")
	t.Setenv("AXONFLOW_CONNECTOR_AUTHORIZATION_SERVER", "https://portal.connector.test")

	router := mux.NewRouter()
	RegisterMCPServerHandler(router)
	srv := httptest.NewServer(router)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("/mcp answered %d in the Community build", resp.StatusCode)
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req = req.WithContext(withConnectorRoute(req.Context()))
	req.Header.Set("Authorization", "Bearer afat_x")
	if cred, handled, err := resolveConnectorBearer(req); handled || cred != nil || err != nil {
		t.Fatalf("resolveConnectorBearer handled a request: %v %v %v", cred, handled, err)
	}

	disc := httptest.NewRecorder()
	dreq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil)
	dreq.Host = "mcp.connector.test"
	mcpOAuthDiscoveryHandler(disc, dreq)
	if disc.Code != http.StatusNotFound || !strings.Contains(disc.Body.String(), "oauth_not_supported") {
		t.Fatalf("discovery on the connector host: %d %s", disc.Code, disc.Body.String())
	}

	if len(connectorMCPTools()) != 0 || connectorToolAllowed("check_policy") || connectorProtocolVersionSupported(req, "2025-11-25") {
		t.Fatal("a connector hook answered in the Community build")
	}
}
