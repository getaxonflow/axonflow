// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"log"
	"sync"

	logutil "axonflow/platform/shared/logger"
)

// mcpDeprecatedToolLogCap bounds the set of (session, tool) pairs already
// logged. When it is full the set is cleared, so a session may log again
// after many others; the cost is one repeated line, never unbounded memory.
const mcpDeprecatedToolLogCap = 4096

var (
	mcpDeprecatedToolLogMu sync.Mutex
	mcpDeprecatedToolSeen  = map[string]struct{}{}
)

// logDeprecatedMCPToolOnce logs, once per MCP session, that a deprecated tool
// name was called (#4821 PR-2, master's ruling C). The key is the MCP session
// id; a request with none (a stateless call) keys on the tenant, so a
// tenant's stateless calls log once between resets.
func logDeprecatedMCPToolOnce(session *mcpSession, deprecated, replacement string) {
	key := session.id
	if key == "" {
		key = "tenant:" + session.tenantID
	}
	key += "\x00" + deprecated
	mcpDeprecatedToolLogMu.Lock()
	_, seen := mcpDeprecatedToolSeen[key]
	if !seen {
		if len(mcpDeprecatedToolSeen) >= mcpDeprecatedToolLogCap {
			mcpDeprecatedToolSeen = map[string]struct{}{}
		}
		mcpDeprecatedToolSeen[key] = struct{}{}
	}
	mcpDeprecatedToolLogMu.Unlock()
	if seen {
		return
	}
	log.Printf("[MCP] deprecated tool %s called by tenant %s; use %s (it is removed in a later minor)",
		deprecated, logutil.Sanitize(session.tenantID), replacement)
}
