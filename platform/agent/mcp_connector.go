// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
)

// The public MCP connector (#4766, ADR-074). Its behaviour lives behind
// Enterprise hooks (mcp_connector_enterprise.go); the Community build carries
// the stubs in mcp_connector_community.go, which never handle a request, so
// the Community build gains no route, credential, tool or protocol version.

// connectorCredential (what a connector bearer access token resolved to) is
// defined per edition: mcp_connector_enterprise.go carries the resolver's
// full row; mcp_connector_community.go carries only what auth.go reads,
// because the Community build resolves no connector token.

type connectorRouteContextKey struct{}

// withConnectorRoute marks a request as arriving on the connector's MCP route.
func withConnectorRoute(ctx context.Context) context.Context {
	return context.WithValue(ctx, connectorRouteContextKey{}, true)
}

// isConnectorRoute reports whether the request arrived on the connector's MCP
// route. Only the Enterprise route handler sets it.
func isConnectorRoute(ctx context.Context) bool {
	v, _ := ctx.Value(connectorRouteContextKey{}).(bool)
	return v
}

// connectorGrantOf is the connector grant a session's credential belongs to,
// or "" for every other credential.
func connectorGrantOf(s *mcpSession) string {
	if s == nil || s.client == nil {
		return ""
	}
	return s.client.ConnectorGrantID
}

// connectorTenantMinuteKey is the limiter key of a connector tenant's
// per-minute tool-call budget. It is not the tenant key the Basic path counts
// before bcrypt, so a failed Basic attempt never spends it.
func connectorTenantMinuteKey(tenantID string) string { return "connector-tenant:" + tenantID }
