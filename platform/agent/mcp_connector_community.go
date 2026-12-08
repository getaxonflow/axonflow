//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/gorilla/mux"
)

// Community build: the public MCP connector does not exist. Every hook below
// declines, so no request is handled differently from before #4766.

func resolveConnectorBearer(*http.Request) (*connectorCredential, bool, *CommunitySaasAuthError) {
	return nil, false, nil
}

func registerConnectorMCPRoutes(*mux.Router) {}

func serveConnectorDiscovery(http.ResponseWriter, *http.Request) bool { return false }

func connectorMCPTools() []mcpTool { return nil }

func connectorMCPToolsFor(context.Context, *mcpSession) []mcpTool { return nil }

func connectorToolAllowed(string) bool { return false }

// connectorCallMetered: no connector route in this build, so nothing on it counts.
func connectorCallMetered(string, map[string]interface{}) bool { return false }

func connectorProtocolVersionSupported(*http.Request, string) bool { return false }

// serveConnectorPublicDiscovery never answers in the Community build: there is
// no connector route.
func serveConnectorPublicDiscovery(http.ResponseWriter, *http.Request, *jsonRPCRequest) bool {
	return false
}

// connectorTrialAllowance: the Community build has no connector, so no trial.
func connectorTrialAllowance(context.Context, *sql.DB, string) (int64, bool, error) {
	return 0, false, nil
}

// meterConnectorCall is never reached in the Community build.
func meterConnectorCall(context.Context, string, *http.Request, string, map[string]interface{}, bool, int64, *hostedPlan) (*mcpToolCallResult, *hostedLimitEnvelope) {
	return nil, nil
}

// callConnectorTool is never reached in the Community build: the connector
// route is never registered, so isConnectorRoute is always false.
func callConnectorTool(context.Context, *mcpSession, string, map[string]interface{}, time.Time) mcpToolCallResult {
	return mcpToolCallResult{Content: []mcpContent{{Type: "text", Text: "The connector is not available in this build."}}, IsError: true}
}

// connectorCredential is the members auth.go reads. The Community build never
// resolves a connector token, so no value of it is ever built here.
type connectorCredential struct {
	tenantID     string
	grantID      string
	clientFamily string
	memberEmail  string
}

// writeConnectorMinuteLimit is never reached in the Community build: no
// session carries a connector grant there.
func writeConnectorMinuteLimit(w http.ResponseWriter, reqID interface{}, limit int) {
	writeJSONRPCError(w, reqID, jsonRPCInternalError, "The connector is not available in this build.")
}
