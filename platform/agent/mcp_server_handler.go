// Copyright 2025-2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"axonflow/platform/agent/fincrime"
	"axonflow/platform/agent/license"
	"axonflow/platform/common/usage"
	"axonflow/platform/shared/anchoredenforcer"
	sharedaudit "axonflow/platform/shared/audit"
	sharedidentity "axonflow/platform/shared/identity"
	"axonflow/platform/shared/legacyfreeze"
	logutil "axonflow/platform/shared/logger"

	"axonflow/platform/shared/serviceauth"
	"github.com/google/uuid"

	"github.com/gorilla/mux"
)

// =============================================================================
// MCP Server Protocol Handler
//
// Exposes AxonFlow as a standards-compliant MCP server (JSON-RPC 2.0 over HTTP).
// Follows the Streamable HTTP transport spec (2025-06-18).
//
// Tools:
//   check_policy    → evaluateInputPolicies() (Agent-internal, ~3-10ms)
//   check_output    → evaluateOutputPolicies() (Agent-internal, ~3-10ms)
//   audit_tool_call → POST /api/v1/audit/tool-call (Orchestrator, ~50-100ms)
//   list_policies   → GET /api/v1/static-policies (Orchestrator, ~50-100ms)
//   get_policy_stats→ GET /api/v1/audit/summary (Orchestrator, ~50-100ms)
//
// Reference: https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
// =============================================================================

const (
	mcpProtocolVersion  = "2025-06-18"
	mcpProtocolLegacy   = "2024-11-05"
	mcpServerName       = "axonflow"
	mcpServerVersion    = "1.0.0"
	mcpSessionHeaderKey = "Mcp-Session-Id"
	mcpProtocolHeader   = "MCP-Protocol-Version"
	mcpSessionTTL       = 24 * time.Hour
	mcpMaxSessions      = 1000
	mcpMaxRequestBody   = 1 << 20  // 1 MB
	mcpMaxResponseBody  = 10 << 20 // 10 MB from orchestrator
)

// orchestratorHTTPClient is reused across all Orchestrator proxy calls.
var orchestratorHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
	},
}

// Custom JSON-RPC error code for authentication failures.
const jsonRPCAuthError = -32001

// --- JSON-RPC 2.0 Types ---

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      interface{}   `json:"id,omitempty"`
	Result  interface{}   `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

const (
	jsonRPCParseError     = -32700
	jsonRPCInvalidRequest = -32600
	jsonRPCMethodNotFound = -32601
	jsonRPCInvalidParams  = -32602
	jsonRPCInternalError  = -32603
)

// --- MCP Protocol Types ---

type mcpInitializeResult struct {
	ProtocolVersion string `json:"protocolVersion"`
	Capabilities    struct {
		Tools *struct {
			ListChanged bool `json:"listChanged,omitempty"`
		} `json:"tools,omitempty"`
	} `json:"capabilities"`
	ServerInfo struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"serverInfo"`
}

type mcpTool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`

	// Title and Annotations (MCP 2025-06-18 tool metadata) are set only on the
	// public connector's tools (#4766); omitempty keeps every existing tool's
	// wire form unchanged.
	Title       string              `json:"title,omitempty"`
	Annotations *mcpToolAnnotations `json:"annotations,omitempty"`

	// V1 Plugin Pro tier-gating fields (umbrella #1958). Both default
	// zero/nil so existing tools are unchanged — backward compat. PR2 of
	// the umbrella opts each new Pro-only / graduated-limit tool in.
	//
	// json:"-" keeps these out of the tools/list wire response — they are
	// internal dispatch config, not part of the MCP protocol surface.
	RequiredTier   string          `json:"-"` // "" (all tiers) | "HostedStarter" (the paid Hosted plan)
	FreeUsageLimit *FreeUsageLimit `json:"-"` // nil = no graduated Free-tier cap
}

// FreeUsageLimit defines a graduated cap that Free-tier callers must obey on
// a given MCP tool. Used by tools/call dispatch (PR2 of umbrella #1958) to
// enforce rolling-window action limits (hitl_approvals_window: HITL approvals
// per 7 days); enforceMCPToolGate refuses a LimitType it does not enforce.
//
// Zero-valued fields are ignored: WindowSeconds=0 means no time-window cap.
//
// LimitType drives the response envelope rendering — must match one of the
// LimitType* constants in community_saas_ratelimit_response.go so plugin-side
// parsers see a consistent shape.
type FreeUsageLimit struct {
	MaxCount      int    // unused: no gate reads it
	WindowSeconds int    // for time-windowed action limits (e.g. 604800 = 7d)
	MaxInWindow   int    // count threshold within window
	LimitType     string // one of LimitType* constants — passed to writeFreeLimitError on enforcement
}

// mcpToolAnnotations are the MCP tool annotation hints. Pointers, so a hint
// that is false is sent as false rather than omitted.
type mcpToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

type mcpToolCallParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments,omitempty"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolCallResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
	// StructuredContent is set only by the connector's tools (#4766), beside a
	// text block carrying the same JSON.
	StructuredContent interface{} `json:"structuredContent,omitempty"`
}

// --- Session Management ---

type mcpSession struct {
	id        string
	createdAt time.Time
	lastUsed  time.Time
	tenantID  string
	// orgID is the v9 customer/account identity (ADR-052) captured at
	// session-create time. Audit writers (writeExplainableAuditLog,
	// writeMCPDecisionAudit) read this so audit_logs rows carry a
	// non-empty org_id; passing "" here was the bug that produced empty
	// org_id rows on the MCP path (see Epic #2230 Phase 0 callout).
	orgID     string
	userID    string
	userEmail string // per-user identity from X-User-Email header; distinct from userID so Plugin Batch 1 endpoints scope by real email, not synthetic "0".
	userRole  string
	clientID  string

	// clientSessionID is the AI-tool session id the caller forwards via the
	// X-Session-Id header (Claude Code / Desktop session_id) — issue #2753.
	// Distinct from `id` above (the MCP-protocol session). Captured per request
	// so audit rows (writeMCPDecisionAudit, via context) and the orchestrator
	// proxy (mcpProxyToOrchestrator) carry it into audit_logs.session_id. Empty
	// when the caller doesn't send it → NULL column.
	clientSessionID string

	// Hosted tier (umbrella #1958; renamed in #4821). Captured from
	// auth.Client.EffectiveTier at session-create time. "Free" or
	// "HostedStarter" for Hosted callers; empty for self-hosted enterprise (gating framework
	// only applies to SaaS Plugin — empty tier means tools/list returns
	// everything and tools/call enforces no gates).
	tier string

	// freeGovernedCall marks a tools/call that is a governed event for the
	// Hosted Free daily allowance (#5215): check_policy or check_output. Set
	// per call before the session limits run.
	freeGovernedCall bool
	// hostedFree is this call's Hosted Free decision (#5215), made with the
	// paid gate in handleMCPToolsCall: false outside the gate's rollout.
	hostedFree bool

	// v9 Brief 11.5 (#2305 Item 4): captured at session-create so cache-hit
	// replays + cache-miss fallback can both stamp r.Context() via
	// stampAuthContext(ctx, client, authKind) without re-authenticating.
	// Closes the latent bug from PR #2342 R3-MEDIUM-1 where the cache-miss
	// path was identified as not stamping.
	client   *Client
	authKind AuthKind

	// authenticatedThisRequest marks a session value that this request's own
	// authentication produced (#4261): one built for a request without an
	// Mcp-Session-Id, and, since #4770, the per-request view of a cached
	// session, which every request re-authenticates. Authenticate's
	// pre-credential limiter has then counted the request on
	// ratelimit:<tenant>. Since #5183 the tier's per-minute limit counts on
	// its own key either way, so no limiter branches on this mark; it records
	// the session's provenance. The session stored in the cache by initialize
	// is never marked; it is never returned to a handler as such.
	authenticatedThisRequest bool

	// connectorMetered marks a tools/call on the connector route that the
	// connector's own meter governs this request: the Hosted gate applies to
	// the tenant, so the trial or plan allowance runs (#4874, master R3 on
	// #4879). Set per request before enforceMCPSessionLimits; only then is
	// the generic daily quota skipped.
	connectorMetered bool

	// identityInputs records WHY userEmail resolved the way it did, captured
	// from the SAME request that resolved it (#3077). Diagnostic only — read
	// exclusively by the shared-identity refusal, never by anything that
	// decides a verdict, an authz outcome, or attribution. Immutable after
	// create, exactly like userEmail itself.
	identityInputs mcpIdentityInputs
}

var (
	mcpSessions   = make(map[string]*mcpSession)
	mcpSessionsMu sync.RWMutex
)

// generateSecureSessionID produces a cryptographically secure session ID.
// Format: axonflow-{24 hex chars} (96 bits of entropy).
// Panics if the system CSPRNG is broken — this is intentional; a degraded
// fallback would silently produce guessable IDs.
func generateSecureSessionID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		// CSPRNG failure is a fatal condition — do not silently degrade.
		log.Fatalf("[MCP-Server] FATAL: crypto/rand.Read failed: %v", err)
	}
	return "axonflow-" + hex.EncodeToString(b)
}

// evictStaleSessions removes sessions older than mcpSessionTTL and enforces
// mcpMaxSessions. Called under write lock.
func evictStaleSessions() {
	cutoff := time.Now().Add(-mcpSessionTTL)
	for id, s := range mcpSessions {
		if s.lastUsed.Before(cutoff) {
			delete(mcpSessions, id)
		}
	}
	// If still over limit, remove oldest by lastUsed
	for len(mcpSessions) > mcpMaxSessions {
		var oldestID string
		var oldestTime time.Time
		for id, s := range mcpSessions {
			if oldestID == "" || s.lastUsed.Before(oldestTime) {
				oldestID = id
				oldestTime = s.lastUsed
			}
		}
		if oldestID != "" {
			delete(mcpSessions, oldestID)
		}
	}
}

// --- Tool Definitions ---

func getMCPTools() []mcpTool {
	return []mcpTool{
		{
			Name:        "check_policy",
			Description: "Evaluate tool inputs against AxonFlow governance policies before execution. Returns whether the operation is allowed or blocked, with policy details.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"connector_type": map[string]interface{}{
						"type":        "string",
						"description": "Server/connector identifier (e.g., claude_code)",
					},
					"tool": map[string]interface{}{
						"type":        "string",
						"description": "Tool identifier being invoked (e.g., Bash, Write) — distinct from connector_type/server (#2904)",
					},
					"statement": map[string]interface{}{
						"type":        "string",
						"description": "The tool input to evaluate (command, query, file content)",
					},
					"operation": map[string]interface{}{
						"type":    "string",
						"enum":    []string{"execute", "query"},
						"default": "execute",
					},
					"parameters": map[string]interface{}{
						"type": "object",
					},
				},
				"required": []string{"connector_type", "statement"},
			},
		},
		{
			Name:        "check_output",
			Description: "Scan tool output for PII, secrets, and policy violations. Returns whether output is allowed, with redacted data if PII was found.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"connector_type": map[string]interface{}{
						"type":        "string",
						"description": "Server/connector identifier that produced this output (e.g., claude_code)",
					},
					"tool": map[string]interface{}{
						"type":        "string",
						"description": "Tool identifier that produced this output (e.g., Bash, query) — distinct from connector_type/server (#2955)",
					},
					"response_data": map[string]interface{}{
						"type":  "array",
						"items": map[string]interface{}{"type": "object"},
					},
					"message": map[string]interface{}{
						"type":        "string",
						"description": "Text content to scan for PII and secrets",
					},
				},
				"required": []string{"connector_type"},
			},
		},
		{
			Name:        "audit_tool_call",
			Description: "Record a tool execution in AxonFlow's audit trail for compliance evidence.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"tool_name": map[string]interface{}{
						"type": "string",
					},
					"caller_name": map[string]interface{}{
						"type":        "string",
						"description": "Which client/integration made this call (e.g. claude_code, codex, cursor, openclaw). Replaces tool_type (#2912), which was misnamed for this purpose.",
					},
					// tool_type is DEPRECATED (#2912) — kept as a legacy input
					// fallback for callers that haven't upgraded to caller_name
					// yet. No declared default here; the orchestrator resolves
					// the caller_name/tool_type/"unknown" (#2903) fallback chain
					// centrally (see auditToolCallHandler).
					"tool_type": map[string]interface{}{
						"type":        "string",
						"description": "Deprecated — use caller_name instead.",
					},
					"input": map[string]interface{}{
						"type": "object",
					},
					"output": map[string]interface{}{
						"type": "object",
					},
					"success": map[string]interface{}{
						"type": "boolean",
					},
					"error_message": map[string]interface{}{
						"type": "string",
					},
					"duration_ms": map[string]interface{}{
						"type": "number",
					},
				},
				"required": []string{"tool_name", "input", "success"},
			},
		},
		{
			Name:        "list_policies",
			Description: "List active governance policies. Returns policy names, categories, patterns, and severity levels.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"category": map[string]interface{}{
						"type": "string",
					},
					"severity": map[string]interface{}{
						"type": "string",
						"enum": []string{"critical", "high", "medium", "low"},
					},
				},
			},
		},
		{
			Name:        "get_policy_stats",
			Description: "Get governance activity summary: total checks, blocks, allows, and top triggered policies.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"from": map[string]interface{}{
						"type":        "string",
						"description": "Start date (ISO 8601)",
					},
					"to": map[string]interface{}{
						"type":        "string",
						"description": "End date (ISO 8601)",
					},
					"connector_type": map[string]interface{}{
						"type": "string",
					},
				},
			},
		},
		{
			Name:        "search_audit_events",
			Description: "Search individual audit event records. Returns tool call details, policy evaluations, and timestamps for compliance evidence and debugging.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"from": map[string]interface{}{
						"type":        "string",
						"description": "Start time (ISO 8601). Defaults to last 15 minutes.",
					},
					"to": map[string]interface{}{
						"type":        "string",
						"description": "End time (ISO 8601). Defaults to now.",
					},
					"request_type": map[string]interface{}{
						"type":        "string",
						"description": "Filter by request type (e.g., tool_call_audit, llm_call)",
					},
					"limit": map[string]interface{}{
						"type":        "number",
						"description": "Max events to return (default: 20, max: 100)",
						"default":     20,
					},
					"user_email": map[string]interface{}{
						"type":        "string",
						"description": "Filter by user email (admin/owner only). Non-admin callers are always scoped to their own events; this filter is ignored for them (#2922).",
					},
				},
			},
		},
		// --- Plugin Batch 1 (ADR-044 + ADR-043) ---
		// explain_decision and list_overrides proxy to the platform HTTP
		// endpoints; create_override and delete_override answer the v11
		// freeze locally (#4252).
		{
			Name:        "explain_decision",
			Description: "Explain a previously-made policy decision (ADR-043). Returns matched policies, risk level, reason, and a rolling 24h hit count (override availability is always false from v11.0.0). Use this to answer 'why was this blocked?' when a user sees a deny.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"decision_id": map[string]interface{}{
						"type":        "string",
						"description": "Global decision identifier returned in the original step gate or policy evaluation response.",
					},
				},
				"required": []string{"decision_id"},
			},
		},
		{
			Name:        "create_override",
			Description: "Retired in v11 (PRD v11 §1.5): answers LEGACY_POLICY_WRITE_FROZEN and writes nothing. A policy is enabled, disabled or re-actioned in the organization's typed document through the typed authoring route (/api/v1/typed-policies). A session attributed to the client-shared identity is refused for its identity first.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"policy_id": map[string]interface{}{
						"type":        "string",
						"description": "Policy to override.",
					},
					"policy_type": map[string]interface{}{
						"type":        "string",
						"enum":        []string{"static", "dynamic"},
						"description": "Policy type.",
					},
					"override_reason": map[string]interface{}{
						"type":        "string",
						"description": "Mandatory free-text justification (1-500 chars).",
					},
					"tool_signature": map[string]interface{}{
						"type":        "string",
						"description": "Optional: restrict override to a specific tool name.",
					},
					"ttl_seconds": map[string]interface{}{
						"type":        "number",
						"description": "Requested TTL in seconds. Clamped server-side (default 3600, min 60, max 86400).",
					},
				},
				"required": []string{"policy_id", "policy_type", "override_reason"},
			},
		},
		{
			Name:        "delete_override",
			Description: "Retired in v11 (PRD v11 §1.5): answers LEGACY_POLICY_WRITE_FROZEN and revokes nothing.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"override_id": map[string]interface{}{
						"type":        "string",
						"description": "Override ID returned by create_override.",
					},
				},
				"required": []string{"override_id"},
			},
		},
		{
			Name:        "list_overrides",
			Description: "List session overrides recorded before v11.0.0, scoped to the caller's tenant (ADR-044). A read-only record: session overrides are retired in v11 (PRD v11 §1.5), and create_override and delete_override answer LEGACY_POLICY_WRITE_FROZEN.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"policy_id": map[string]interface{}{
						"type":        "string",
						"description": "Filter to overrides for a specific policy.",
					},
					"include_revoked": map[string]interface{}{
						"type":        "boolean",
						"description": "Include already-revoked overrides in results. Default false.",
					},
				},
			},
		},
		// V1.1 decision-list (issue #1982). Companion to explain_decision —
		// surfaces the caller's recent decisions for "what just got blocked"
		// UX, "appeal a block" flows, and forensic decision-history tracing.
		// Tier-gated server-side: the platform's GET /api/v1/decisions
		// returns 429 with the V1 upgrade envelope when the caller's tier
		// page-cap is exceeded; this MCP tool preserves that envelope in
		// the result so the host LLM / UI can render the upgrade prompt
		// rather than swallowing it as a generic error.
		{
			Name:        "list_recent_decisions",
			Description: "List recent governance decisions made by AxonFlow for the current user/tenant. Useful for surfacing 'what just got blocked' UX, appealing a block, or tracing a workflow's decision history. Tier-throttled per the platform's Free/Pro window+limit.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"since": map[string]interface{}{
						"type":        "string",
						"format":      "date-time",
						"description": "Optional RFC3339 lower bound (e.g. 2026-05-01T00:00:00Z). Silently clamped to the tier's lookback window when reaching further back.",
					},
					"decision": map[string]interface{}{
						"type": "string",
						// Forwarded verbatim to GET /api/v1/decisions, whose
						// ?decision= filter accepts ONLY the canonical audit
						// verdicts (decisions_list_handler.go: !audit.IsCanonical
						// → 400). Advertising the legacy allow/deny/require_approval
						// spellings here made every host-supplied filter 400 after
						// the #2638/#2653 canonical-vocab cutover. Build the enum
						// from the single source of truth so it can never drift.
						"enum":        sharedaudit.All(),
						"description": "Filter to decisions of this canonical audit verdict: allowed, blocked, redacted, needs_approval, or error.",
					},
					"policy_id": map[string]interface{}{
						"type":        "string",
						"description": "Filter to decisions matching this policy_id.",
					},
					"tool_signature": map[string]interface{}{
						"type":        "string",
						"description": "Filter to decisions scoped to this tool signature.",
					},
					"limit": map[string]interface{}{
						"type":        "integer",
						"minimum":     1,
						"maximum":     1000,
						"description": "Max rows to return. Caller-supplied limits exceeding the tier's max page emit the V1 upgrade envelope at 429 instead of capping silently.",
					},
				},
			},
		},
	}
}

// getMCPToolsForCaller returns the MCP tool list filtered by the caller's
// effective tier (V1 Plugin Pro umbrella #1958). Free callers don't see
// Pro-only tools (they'd be useless); empty tier (self-hosted enterprise
// or internal-service) sees everything because the gating framework only
// applies to SaaS Plugin tiers.
func getMCPToolsForCaller(callerTier string) []mcpTool {
	all := append(getMCPTools(), v1ProMCPTools()...)
	return filterMCPToolsByTier(all, callerTier)
}

// --- Registration ---

// RegisterMCPServerHandler registers the MCP server protocol endpoint.
func RegisterMCPServerHandler(r *mux.Router) {
	r.HandleFunc("/api/v1/mcp-server", mcpServerHandler).Methods("POST", "GET", "DELETE", "OPTIONS")
	log.Println("[MCP-Server] Registered MCP server protocol endpoint at /api/v1/mcp-server")

	// OAuth-discovery well-known endpoints. The MCP server authenticates with
	// HTTP Basic (base64(org_id:license_key)) — see writeJSONRPCAuthError's
	// WWW-Authenticate: Basic challenge — NOT OAuth. But some MCP clients
	// (e.g. Claude Code) respond to a 401 by probing RFC 9728 / RFC 8414
	// discovery endpoints regardless of the WWW-Authenticate scheme. Without
	// these routes those probes hit the router's default handler, which
	// returns Go's plaintext "404 page not found"; the client then tries to
	// parse that as an OAuth error JSON and surfaces the inscrutable
	// "HTTP 404: Invalid OAuth error response ... Raw body: 404 page not
	// found" (and marks the server failed). We instead return a PARSEABLE
	// OAuth-error-shaped JSON (404) that names the real auth mechanism, and we
	// deliberately advertise no authorization server, so the client surfaces a
	// clear "use Basic auth" message instead of crashing — and never starts an
	// OAuth flow this server can't complete.
	// PathPrefix (not exact): RFC 9728 clients request BOTH the bare
	// `/.well-known/oauth-protected-resource` AND the resource-path-suffixed
	// `/.well-known/oauth-protected-resource/api/v1/mcp-server`. Claude Code
	// uses the suffixed form, so an exact route would still leak the plaintext
	// 404. PathPrefix covers every variant under both well-known roots.
	r.PathPrefix("/.well-known/oauth-protected-resource").HandlerFunc(mcpOAuthDiscoveryHandler).Methods("GET")
	r.PathPrefix("/.well-known/oauth-authorization-server").HandlerFunc(mcpOAuthDiscoveryHandler).Methods("GET")
	log.Println("[MCP-Server] Registered OAuth-discovery well-known endpoints (Basic-auth advisory)")

	// #4766: the public MCP connector's route (Enterprise build, only when
	// configured). Same handler, bearer access tokens only.
	registerConnectorMCPRoutes(r)
}

// mcpOAuthDiscoveryHandler answers OAuth-discovery probes with a parseable,
// machine-readable advisory instead of a plaintext 404. The MCP server is
// Basic-auth, not OAuth.
func mcpOAuthDiscoveryHandler(w http.ResponseWriter, r *http.Request) {
	// #4766: on the connector's host the resource IS OAuth-protected, and the
	// probe gets RFC 9728 metadata naming its authorization server. Every
	// other host keeps the Basic-auth advisory below.
	if serveConnectorDiscovery(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// 404: the resource genuinely has no OAuth metadata. The body is JSON so a
	// client that parses 401/404 bodies as OAuth errors does not choke; the
	// shape (error/error_description) matches RFC 6749 §5.2 so it renders
	// cleanly. No authorization_servers are advertised → no OAuth flow.
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "oauth_not_supported",
		"error_description": "AxonFlow's MCP server uses HTTP Basic authentication " +
			"(base64(org_id:license_key)), not OAuth. Set AXONFLOW_ENDPOINT and " +
			"AXONFLOW_AUTH in the environment that launches your MCP client. See " +
			"https://docs.getaxonflow.com/docs/integration/claude-code#self-hosted--enterprise-authentication",
	})
}

// --- Main Handler ---

func mcpServerHandler(w http.ResponseWriter, r *http.Request) {
	// CORS preflight.
	//
	// #3117 M4: this used to reflect r.Header.Get("Origin") into
	// Access-Control-Allow-Origin UNCONDITIONALLY — a second origin policy that
	// bypassed resolveCORSOptions() entirely and kept echoing attacker origins
	// after #3096 made the default deny-all. It answers through the shared
	// policy now (cors.go), so the origin allowlist has one definition.
	//
	// This handler still answers OPTIONS itself rather than delegating: rs/cors
	// only handles a preflight that carries Access-Control-Request-Method, so a
	// plain OPTIONS reaches here, and terminating it here is what keeps it from
	// falling through to dispatch.
	if r.Method == http.MethodOptions {
		applyCORSPreflightHeaders(w, r.Header.Get("Origin"),
			"POST, GET, DELETE, OPTIONS",
			"Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	switch r.Method {
	case http.MethodPost:
		handleMCPPost(w, r)
	case http.MethodGet:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	case http.MethodDelete:
		handleMCPSessionDelete(w, r)
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func handleMCPPost(w http.ResponseWriter, r *http.Request) {
	// Validate Content-Type (MCP spec: MUST be application/json)
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnsupportedMediaType)
		_ = json.NewEncoder(w).Encode(jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: jsonRPCInvalidRequest, Message: "Content-Type must be application/json"},
		})
		return
	}

	// Validate protocol version header if present.
	// Accept both current (2025-06-18) and legacy (2024-11-05) MCP versions
	// so that clients on either spec revision can connect.
	if pv := r.Header.Get(mcpProtocolHeader); pv != "" && pv != mcpProtocolVersion && pv != mcpProtocolLegacy &&
		!connectorProtocolVersionSupported(r, pv) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: jsonRPCInvalidRequest, Message: fmt.Sprintf("Unsupported protocol version: %s (supported: %s, %s)", pv, mcpProtocolVersion, mcpProtocolLegacy)},
		})
		return
	}

	// Limit request body size
	r.Body = http.MaxBytesReader(w, r.Body, mcpMaxRequestBody)

	var req jsonRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONRPCError(w, nil, jsonRPCParseError, "Parse error: invalid JSON")
		return
	}

	if req.JSONRPC != "2.0" {
		writeJSONRPCError(w, req.ID, jsonRPCInvalidRequest, "Invalid JSON-RPC version")
		return
	}

	// Notifications (no ID) — accept silently per spec
	if req.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	log.Printf("[MCP-Server] → %s (id=%v, session=%s)", logutil.Sanitize(req.Method), req.ID, logutil.MaskSecret(logutil.Sanitize(r.Header.Get(mcpSessionHeaderKey)), 8))

	// On the public connector route a request with no Authorization header
	// is decided here (#5076): tools/list and ping are answered, every other
	// method gets the 401 whose challenge starts sign-in. Every other route,
	// and any request carrying a credential, goes on to the dispatch below
	// exactly as before.
	if serveConnectorPublicDiscovery(w, r, &req) {
		return
	}

	switch req.Method {
	case "initialize":
		handleMCPInitialize(w, r, &req)
	case "tools/list":
		handleMCPToolsList(w, r, &req)
	case "tools/call":
		handleMCPToolsCall(w, r, &req)
	case "ping":
		handleMCPPing(w, r, &req)
	default:
		writeJSONRPCError(w, req.ID, jsonRPCMethodNotFound, fmt.Sprintf("Method not found: %s", req.Method))
	}
}

func handleMCPSessionDelete(w http.ResponseWriter, r *http.Request) {
	// #3424: the authz refusals below are governed denies that land in the
	// portal decisions feed, so they carry the same measured duration as every
	// other MCP-plane row rather than an unexplained blank.
	startTime := time.Now()

	sessionID := r.Header.Get(mcpSessionHeaderKey)
	if sessionID == "" {
		http.Error(w, "Bad Request: missing session ID", http.StatusBadRequest)
		return
	}

	// Authenticate the delete request — only the session owner can delete
	session := getSessionByID(sessionID)
	if session == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	// Verify the caller has valid credentials for this session's tenant
	tenantID, orgID, userID, userEmail, _, clientID, _, auth, err := authenticateMCPServerRequest(r)
	// #4249 row 5682255301: a tier admission refusal keeps its own status and
	// headers here too, not the 401 an unauthenticated delete gets. It is read
	// BEFORE the community branch below, because Community authenticates no
	// caller but still ADMITS every principal against its ceiling
	// (Authenticate's admitPrincipal runs on its default client), and that
	// ceiling is the one that binds - initialize and tools/call both refuse a
	// past-ceiling Community client, and this route answered it 200.
	if _, refused := admissionRefusalOf(err); refused {
		auditMCPServerDeny(r.Context(), session, "mcp_session_delete", "delete_session",
			mcpVerdictBlocked, "tier admission refused", []string{"tier_limit_refused"},
			time.Since(startTime).Milliseconds())
		writeMCPAdmissionRefusedNoBody(w, err)
		return
	}
	if err != nil && !isCommunityMode() {
		// #4261: the pre-credential limiter's refusal keeps its 429 and
		// Retry-After here too. A DELETE carries no JSON-RPC body.
		var authErr *AuthError
		if errors.As(err, &authErr) && authErr.HTTPStatus == http.StatusTooManyRequests {
			auditMCPServerDeny(r.Context(), session, "mcp_session_delete", "delete_session",
				mcpVerdictBlocked, "per-minute rate limit exceeded", []string{LimitTypePerMinute},
				time.Since(startTime).Milliseconds())
			retryAfter := authErr.RetryAfter
			if retryAfter == "" {
				retryAfter = "60"
			}
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		// #2641 (MCPSRV-SESSIONDELETE-AUTHZ, unauth arm): an unauthenticated DELETE
		// against an existing session is a denied attempt. Record it against the
		// TARGET session's tenant (the resource being protected) for security audit.
		auditMCPServerDeny(r.Context(), session, "mcp_session_delete", "delete_session",
			mcpVerdictBlocked, "unauthenticated session delete attempt", []string{"unauthenticated"},
			time.Since(startTime).Milliseconds())
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	// #4781 review: the caller must be the session's identity, grant included,
	// not merely the same client. Another member's connector token, or the
	// tenant's Basic credential on a connector session, is refused.
	caller := &mcpSession{tenantID: tenantID, orgID: orgID, userID: userID, userEmail: userEmail, clientID: clientID}
	if auth != nil {
		caller.client = auth.Client
	}
	if !isCommunityMode() && !caller.sameIdentityAs(session) {
		// #2641 (MCPSRV-SESSIONDELETE-AUTHZ): a cross-client session-delete attempt is
		// an authz refusal that previously left no audit trail. Record the "blocked"
		// decision against the target session's tenant.
		auditMCPServerDeny(r.Context(), session, "mcp_session_delete", "delete_session",
			mcpVerdictBlocked, "cross-client session delete denied", []string{"session_authz"},
			time.Since(startTime).Milliseconds())
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// Stamp auth context for downstream telemetry/audit consistency (#2328 +
	// AST audit at authenticate_caller_stamp_audit_test.go).
	if auth != nil && auth.Client != nil {
		r = r.WithContext(stampAuthContext(r.Context(), auth.Client, auth.Kind))
	}
	_ = r // r reassignment kept for future handlers in this scope; intentional

	mcpSessionsMu.Lock()
	delete(mcpSessions, sessionID)
	mcpSessionsMu.Unlock()

	w.WriteHeader(http.StatusOK)
}

// --- Method Handlers ---

func handleMCPInitialize(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest) {
	tenantID, orgID, userID, userEmail, userRole, clientID, tier, auth, idInputs, err := authenticateMCPSession(r)
	if err != nil {
		if writeMCPAuthRateLimited(w, req.ID, err) {
			return
		}
		if writeMCPPaymentRequired(w, req.ID, err) {
			return
		}
		if writeMCPAuthUnavailable(w, req.ID, err) {
			return
		}
		// #4249 row 5682255301: a valid credential past its organization's
		// ceiling is refused as the tier limit it is, not as a 401.
		if writeMCPAdmissionRefused(w, req.ID, err) {
			return
		}
		writeJSONRPCAuthError(w, req.ID, err.Error())
		return
	}
	// Stamp auth context (#2328 + AST audit). r is reassigned so any
	// downstream code in this handler observes stamped context.
	if auth != nil && auth.Client != nil {
		r = r.WithContext(stampAuthContext(r.Context(), auth.Client, auth.Kind))
	}
	_ = r

	now := time.Now()
	sessionID := generateSecureSessionID()
	// v9 Brief 11.5 (#2305 Item 4): capture *Client + AuthKind so cache-hit
	// replays in resolveMCPSession can stamp r.Context() without
	// re-authenticating. auth.Client may be nil for legacy internal-service
	// auth — keep nil and let stampAuthContext's caller-side nil-guard
	// handle.
	var sessClient *Client
	var sessAuthKind AuthKind
	if auth != nil {
		sessClient = auth.Client
		sessAuthKind = auth.Kind
	}
	session := &mcpSession{
		id:              sessionID,
		createdAt:       now,
		lastUsed:        now,
		tenantID:        tenantID,
		orgID:           orgID,
		userID:          userID,
		userEmail:       userEmail,
		userRole:        userRole,
		clientID:        clientID,
		tier:            tier, // V1 Plugin Pro tier for tools/list filtering + tools/call gating
		client:          sessClient,
		authKind:        sessAuthKind,
		clientSessionID: attributedSessionID(r), // #2753; trust-gated per #2896
		// #3077: the identity-resolution inputs are captured INSIDE
		// authenticateMCPSession, beside the resolution itself, because the
		// refusal that reads them fires on a later request against an immutable
		// session — and because only the resolver can see whether a validated
		// per-user token, rather than a header, supplied the identity.
		identityInputs: idInputs,
	}

	mcpSessionsMu.Lock()
	evictStaleSessions()
	mcpSessions[sessionID] = session
	mcpSessionsMu.Unlock()

	// sessionID is a bearer-style session handle: log only a short prefix so a
	// leaked log line cannot be replayed as a session token (go/clear-text-logging).
	log.Printf("[MCP-Server] Session created: %s (tenant=%s, client=%s)", logutil.MaskSecret(sessionID, 8), logutil.Sanitize(tenantID), logutil.Sanitize(clientID))

	// Parse initialize params for clientInfo and protocolVersion
	var clientProtocolVersion string
	if req.Params != nil {
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		if err := json.Unmarshal(req.Params, &initParams); err == nil {
			clientProtocolVersion = initParams.ProtocolVersion
			if initParams.ClientInfo.Name != "" {
				AutoDetectFromClientInfo(usageDB, initParams.ClientInfo.Name)
				log.Printf("[MCP-Server] Client: %s %s", logutil.Sanitize(initParams.ClientInfo.Name), logutil.Sanitize(initParams.ClientInfo.Version))
			}
		}
	}

	// Negotiate protocol version: echo back the client's version if supported.
	// Check both the header and the initialize params (MCP spec sends it in params).
	negotiatedVersion := mcpProtocolVersion
	if pv := r.Header.Get(mcpProtocolHeader); pv == mcpProtocolLegacy {
		negotiatedVersion = mcpProtocolLegacy
	} else if clientProtocolVersion == mcpProtocolLegacy {
		negotiatedVersion = mcpProtocolLegacy
	} else if connectorProtocolVersionSupported(r, clientProtocolVersion) {
		// #4766: 2025-11-25 (Enterprise build), echoed when the client asks.
		negotiatedVersion = clientProtocolVersion
	}

	result := mcpInitializeResult{}
	result.ProtocolVersion = negotiatedVersion
	result.Capabilities.Tools = &struct {
		ListChanged bool `json:"listChanged,omitempty"`
	}{ListChanged: false}
	result.ServerInfo.Name = mcpServerName
	result.ServerInfo.Version = mcpServerVersion

	w.Header().Set(mcpSessionHeaderKey, sessionID)
	writeJSONRPCResult(w, req.ID, result)
}

// handleMCPToolsList requires authentication (prevents information disclosure in enterprise mode).
//
// V1 Plugin Pro umbrella #1958: tools list is filtered by the caller's
// effective tier — Free callers don't see Pro-only tools, since they
// can't call them anyway. Empty tier (self-hosted / internal) sees the
// full list. The filter is honest visibility, not security: a determined
// Free caller could still attempt tools/call by-name, and the dispatch
// re-enforces the gate there.
func handleMCPToolsList(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest) {
	session, r := requireMCPAuth(w, r, req)
	if session == nil {
		return
	}
	_ = r // r stamped by requireMCPAuth; tools/list doesn't consume r below
	writeJSONRPCResult(w, req.ID, map[string]interface{}{
		"tools": mcpCatalogForRequest(r, session),
	})
}

// handleMCPPing requires authentication to prevent endpoint discovery. The
// public connector route answers it before dispatch (handleMCPPost, #5076).
func handleMCPPing(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest) {
	session, _ := requireMCPAuth(w, r, req)
	if session == nil {
		return
	}
	writeJSONRPCResult(w, req.ID, map[string]interface{}{})
}

// auditMCPServerDeny records a canonical audit_logs row for a JSON-RPC MCP-server
// tools/call deny that never reaches (or completes) policy evaluation (#2641:
// MCPSRV-DAILYCAP-DENY, MCPSRV-TIERGATE-DENY, MCPSRV-TOOLERR-FAILCLOSED,
// MCPSRV-SESSIONDELETE-AUTHZ). Identity comes from the authenticated session, so
// the row lands in that tenant's portal decisions feed. Best-effort; mints its own
// decision_id. query is a non-PII descriptor — no tool arguments are recorded.
// latencyMs (#3424) is the calling handler's elapsed time at the moment of the
// refusal. Every call site is a JSON-RPC deny reached by agent-local work only
// (auth, daily-cap, tier gate, or a governance tool that evaluates in-process),
// so the span is enforcement duration with no proxy hop inside it.
func auditMCPServerDeny(ctx context.Context, session *mcpSession, requestType, toolName, verdict, reason string, policyIDs []string, latencyMs int64) {
	if session == nil {
		return
	}
	writeMCPDecisionAudit(ctx, usageDB,
		uuid.New().String(), "",
		session.tenantID, session.orgID, session.clientID, session.userEmail,
		session.userID, session.userRole,
		requestType, fmt.Sprintf("mcp tools/call: %s", toolName), "",
		verdict, policyIDs, []string{reason}, nil, "", nil, latencyMs)
}

func handleMCPToolsCall(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest) {
	// Captured up front so the usage_events row (#2758) records the true
	// end-to-end handler latency for this governed call.
	startTime := time.Now()
	session, r, refusal := requireMCPAuthOrRateLimit(w, r, req)
	if session == nil {
		// #2641 (MCPSRV-UNAUTH-JSONRPC): an unauthenticated tools/call is a denied
		// governance attempt that previously left no audit trail. Record it under the
		// `mcpUnauthenticatedTenant` sentinel (NOT a caller-claimed tenant → no
		// spoofing) with the credential the caller presented, for security audit.
		// Scoped to tools/call (the governance-bearing method) to bound volume.
		// #4261: a credential the pre-credential limiter refused was answered
		// 429 per_minute, so its row says so; the tenant stays the sentinel,
		// since the credential was never checked.
		// #4249 row 5682255301: a tier admission refusal was a VALID
		// credential, answered as the tier limit, so its row says that, under
		// the marker the decide plane files the same refusal under.
		policyID, reason, query := "unauthenticated", "authentication required for tools/call", "mcp tools/call: unauthenticated"
		switch refusal {
		case mcpRefusedRateLimited:
			policyID, reason, query = LimitTypePerMinute, "per-minute rate limit exceeded", "mcp tools/call: rate limited before authentication"
		case mcpRefusedTierLimit:
			policyID, reason, query = "tier_limit_refused", "tier admission refused", "mcp tools/call: tier admission refused"
		}
		writeMCPDecisionAudit(r.Context(), usageDB,
			uuid.New().String(), "",
			mcpUnauthenticatedTenant, "", extractClientID(r), "",
			"", "service",
			"mcp_tools_call", query, "",
			mcpVerdictBlocked,
			[]string{policyID},
			[]string{reason},
			nil,
			"",
			nil,
			time.Since(startTime).Milliseconds())
		return
	}

	// Cached MCP sessions must not outlive a paid entitlement. Recheck before
	// every governance tool call, including sessions created before rollout.
	hostedGateApplies := false
	var hostedPlanInForce *hostedPlan
	connectorTrial, connectorTrialLimit := false, int64(0)
	// hostedFree: a session with no paid plan admitted as Hosted Free (#5215),
	// on the plain MCP route and on the connector route alike (one pricing
	// decision on every surface); the Free per-minute limit and daily
	// allowance meter it (enforceMCPSessionLimits), not the monthly ledger or
	// the connector trial.
	hostedFree := false
	if isCommunitySaasMode() {
		var hostedGateErr error
		hostedGateApplies, hostedGateErr = hostedPaidGateAppliesToTenant(r.Context(), authDB, session.tenantID)
		if hostedGateErr != nil {
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted entitlement verification is temporarily unavailable")
			return
		}
	}
	if hostedGateApplies {
		if !hostedPaidLaunchReady() {
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, hostedLaunchUnavailableError().Message)
			return
		}
		// #5177: the plan in force (a grant's allowance, or the fleet-wide
		// Hosted Starter values for a subscription) meters this call.
		plan, paidErr := resolveHostedPlan(r.Context(), authDB, session.tenantID)
		paid := plan != nil
		hostedPlanInForce = plan
		if paidErr != nil {
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted entitlement verification is temporarily unavailable")
			return
		}
		// #4766: on the connector route an active connector trial admits the
		// connector catalog (the only tools this route calls); it is metered
		// below against its own allowance. Only with Hosted Free off: with Free
		// on, an unpaid connector tenant is on Free, and a trial row gates
		// nothing.
		if !paid && isConnectorRoute(r.Context()) && !hostedFreeEnabled() {
			allowance, active, trialErr := connectorTrialAllowance(r.Context(), authDB, session.tenantID)
			if trialErr != nil {
				writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted entitlement verification is temporarily unavailable")
				return
			}
			connectorTrial, connectorTrialLimit = active, allowance
		}
		if !paid && !connectorTrial && hostedFreeEnabled() {
			hostedFree = true
		}
		if !paid && !connectorTrial && !hostedFree {
			paymentErr := hostedPaymentRequiredError(session.tenantID)
			_ = writeMCPPaymentRequired(w, req.ID, &AuthError{
				Code: "hosted_payment_required", Message: paymentErr.Message,
				HTTPStatus: http.StatusPaymentRequired, CheckoutURL: paymentErr.CheckoutURL, TenantID: session.tenantID,
			})
			return
		}
	}
	session.hostedFree = hostedFree
	if session.client != nil {
		session.client.HostedPaid = hostedGateApplies && !connectorTrial && !hostedFree
		session.client.HostedPlan = nil
		if session.client.HostedPaid {
			session.client.HostedPlan = hostedPlanInForce
		}
	}
	// A Free connector call is metered by the Free path (enforceMCPSessionLimits),
	// not by the connector meter, so it is counted once, on the shared counter.
	session.connectorMetered = isConnectorRoute(r.Context()) && hostedGateApplies && !hostedFree

	// #3766: the ADR-065 capability handshake on the MCP server plane.
	//
	// Resolved once per tools/call, immediately after the session is
	// authenticated and BEFORE the tool parameters are decoded - the closest
	// this plane can come to #3704 §4.5's "before the body decode", since the
	// session credential is carried in headers here and needs nothing from
	// req.Params.
	//
	// Bound to session.clientID, the identity requireMCPAuth resolved from the
	// credential, never to anything the caller supplies in the tool arguments.
	//
	// The resolution is threaded EXPLICITLY into the two governance tools that
	// can raise an obligation, rather than smuggled through the context. A
	// value in a context is invisible at the call site, and the one property
	// that matters here - that check_policy and check_output are asked the
	// capability question and the other eleven tools are not - should be
	// readable in the dispatch rather than discoverable by grep.
	pepCtx, pepHandshake := resolveMCPPEPHandshake(r.Context(), r, session.clientID)
	r = r.WithContext(pepCtx)
	if pepHandshake.refused {
		// Never evaluated → a JSON-RPC error, which is this plane's rendering
		// of "the request was not a decision", not a policy deny.
		writeMCPDecisionAudit(r.Context(), usageDB,
			uuid.New().String(), "",
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			// The tool name is deliberately NOT named here: the refusal is
			// raised before req.Params is decoded, so no tool name has been
			// established, and writing one would put a value onto an audit row
			// that this code path never actually read.
			"mcp_tools_call", "mcp tools/call: handshake refused before dispatch", "",
			mcpVerdictBlocked,
			[]string{pepHandshake.reason},
			[]string{pepHandshake.reason + ": " + pepHandshake.detail},
			nil,
			"",
			nil,
			time.Since(startTime).Milliseconds())
		writeJSONRPCError(w, req.ID, jsonRPCInvalidRequest,
			pepHandshake.reason+": "+pepHandshake.detail)
		return
	}

	var params mcpToolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeJSONRPCError(w, req.ID, jsonRPCInvalidParams, "Invalid tool call parameters")
		return
	}

	if params.Name == "" {
		writeJSONRPCError(w, req.ID, jsonRPCInvalidParams, "Missing tool name in tools/call")
		return
	}
	// #4766: the connector route lists and calls only connector tools. The
	// existing tools (unannotated, two of them state-changing) stay on
	// /api/v1/mcp-server; naming one here is answered as an unknown tool.
	if isConnectorRoute(r.Context()) && !connectorToolAllowed(params.Name) {
		writeJSONRPCError(w, req.ID, jsonRPCMethodNotFound, "Tool not available on this connector: "+params.Name)
		return
	}

	if hostedGateApplies && !hostedFree &&
		(params.Name == "check_policy" || params.Name == "check_output") {
		meteringPayload, marshalErr := json.Marshal(params)
		if marshalErr != nil {
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted request could not be safely metered")
			return
		}
		fingerprint, fingerprintErr := hostedRequestFingerprint(r, meteringPayload)
		if fingerprintErr != nil {
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted request could not be safely metered")
			return
		}
		eventID, eventIDErr := hostedEventID(r)
		if eventIDErr != nil {
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted usage metering is temporarily unavailable")
			return
		}
		allowed, meterErr := reserveHostedGovernanceEvent(r.Context(), authDB, session.tenantID, eventID, fingerprint, monthlyAllowanceForPlan(hostedPlanInForce), hostedReplayIdempotent)
		if meterErr != nil {
			if errors.Is(meterErr, errHostedEventIDConflict) {
				writeMCPEventIDConflict(w, req.ID)
				return
			}
			if errors.Is(meterErr, errHostedEventIDUnverifiable) {
				writeMCPEventIDUnverifiable(w, req.ID)
				return
			}
			writeJSONRPCError(w, req.ID, jsonRPCInternalError, "Hosted usage metering is temporarily unavailable")
			return
		}
		if !allowed {
			refusal := hostedMonthlyLimitRefusal(r.Context(), session.tenantID, hostedPlanInForce)
			writeMCPMonthlyLimitReached(w, req.ID, refusal.LimitEnvelope)
			return
		}
	}

	var result interface{}
	var toolErr error

	// Populate telemetry identity container BEFORE the daily-cap
	// check so the outer telemetry middleware records 429 events
	// alongside successful tool calls. Same fix as the auth.go path
	// (#2011 phase B0); the MCP tools/call site was missed in that PR
	// and surfaced via runtime test on community-saas staging
	// 2026-05-08. The (auth, proxy, mcp) trio of cap-check call sites
	// must each hoist this populate step ahead of the cap-enforcement
	// helper.
	if session != nil && session.tenantID != "" {
		SetTelemetryTenantID(r.Context(), session.tenantID)
	}

	// V1 Plugin Pro daily-cap enforcement (umbrella #1958 + #1976):
	// /api/v1/mcp-server registers directly on globalRouter with no
	// daily-cap middleware (apiAuthMiddleware / proxyAuthMiddleware
	// don't wrap MCP), so we run the cap check here at tools/call
	// before the per-tool gate. Affects every governance call —
	// plugins' pre/post-tool hooks all flow through tools/call.
	if session != nil {
		session.freeGovernedCall = params.Name == "check_policy" || params.Name == "check_output"
		// On the connector route a Free call counts exactly when the
		// connector meter would count it: describe_policy_sets, a pack
		// policy_set refusal and an argument-refused call evaluate nothing.
		if isConnectorRoute(r.Context()) {
			session.freeGovernedCall = connectorCallMetered(params.Name, params.Arguments)
		}
	}
	if refusedBy := enforceMCPSessionLimits(w, req, session); refusedBy != "" {
		// #2641 (MCPSRV-DAILYCAP-DENY): the daily-cap 429 was portal-invisible.
		// #4261: the row names the limit that refused the call.
		reason, limitID := "daily usage cap exceeded", "daily_cap"
		switch refusedBy {
		case LimitTypePerMinute:
			reason, limitID = "per-minute rate limit exceeded", LimitTypePerMinute
		case dailyLimitBackendUnavailable:
			reason, limitID = "daily quota service unavailable", dailyLimitBackendUnavailable
		}
		auditMCPServerDeny(r.Context(), session, "mcp_tools_call", params.Name,
			mcpVerdictBlocked, reason, []string{limitID},
			time.Since(startTime).Milliseconds())
		return
	}

	// V1 Plugin Pro tier-gating (umbrella #1958): look up the tool's
	// RequiredTier + FreeUsageLimit and enforce the gate before running
	// the body. enforceMCPToolGate writes the structured envelope on
	// rejection and returns true; we return early. Skipping gate check
	// for non-V1 (legacy) tools by checking only the V1 tool list — the
	// existing tools (check_policy, check_output, audit_tool_call,
	// list_policies, get_policy_stats, search_audit_events,
	// explain_decision, create_override, delete_override, list_overrides)
	// have RequiredTier="" + FreeUsageLimit=nil so the gate is a no-op
	// for them anyway, but we explicitly run it via the V1 tool lookup
	// so future additions to legacy tools that opt into gating Just Work.
	for _, t := range append(getMCPTools(), v1ProMCPTools()...) {
		if t.Name == params.Name {
			if enforceMCPToolGate(r.Context(), w, req, session, t, authDB) {
				// #2641 (MCPSRV-TIERGATE-DENY): the tier/usage-limit rejection was
				// portal-invisible.
				auditMCPServerDeny(r.Context(), session, "mcp_tools_call", params.Name,
					mcpVerdictBlocked, "tier/usage gate denied tool access", []string{"tier_gate"},
					time.Since(startTime).Milliseconds())
				return
			}
			break
		}
	}

	// #4766: a connector tool answers here and returns. It reads the session
	// for its audit row only; nothing below (the legacy tools and their usage
	// metrics) applies to it.
	if isConnectorRoute(r.Context()) {
		// Metered under the Hosted gate: a trial against its own allowance, a
		// paid tenant against the plan's. Refusals are tool errors naming
		// the limit, and leave a row; a paid tenant at its plan's allowance
		// gets the standard at-limit envelope (the real plan), as on every
		// other route.
		if hostedGateApplies && !hostedFree {
			limit := monthlyAllowanceForPlan(hostedPlanInForce)
			if connectorTrial {
				limit = connectorTrialLimit
			}
			refusal, atLimit := meterConnectorCall(r.Context(), session.tenantID, r, params.Name, params.Arguments, connectorTrial, limit, hostedPlanInForce)
			if atLimit != nil {
				auditMCPServerDeny(r.Context(), session, "mcp_connector_tool", params.Name, mcpVerdictBlocked,
					"connector call refused: "+atLimit.LimitType, []string{atLimit.LimitType}, time.Since(startTime).Milliseconds())
				writeMCPMonthlyLimitReached(w, req.ID, atLimit)
				return
			}
			if refusal != nil {
				code, _ := refusal.StructuredContent.(map[string]interface{})["limit_type"].(string)
				auditMCPServerDeny(r.Context(), session, "mcp_connector_tool", params.Name, mcpVerdictBlocked,
					"connector call refused: "+code, []string{code}, time.Since(startTime).Milliseconds())
				writeJSONRPCResult(w, req.ID, *refusal)
				return
			}
		}
		writeJSONRPCResult(w, req.ID, callConnectorTool(r.Context(), session, params.Name, params.Arguments, startTime))
		recordMCPToolCallUsage(r, session, params.Name, nil, nil, startTime)
		return
	}

	switch params.Name {
	case "check_policy":
		// The retry's approval id may ride the header (#4370); the tool body
		// sees no request, so the header travels on the context.
		result, toolErr = mcpToolCheckPolicy(withApprovalIDHeader(r.Context(), r), session, params.Arguments, pepHandshake)
	case "check_output":
		result, toolErr = mcpToolCheckOutput(r.Context(), session, params.Arguments, pepHandshake)
	case "audit_tool_call":
		result, toolErr = mcpToolAuditCall(session, params.Arguments)
	case "list_policies":
		result, toolErr = mcpToolListPolicies(session, params.Arguments)
	case "get_policy_stats":
		result, toolErr = mcpToolGetPolicyStats(session, params.Arguments)
	case "search_audit_events":
		result, toolErr = mcpToolSearchAuditEvents(session, params.Arguments)
	// Plugin Batch 1: ADR-044 + ADR-043 governance tools.
	case "explain_decision":
		result, toolErr = mcpToolExplainDecision(session, params.Arguments)
	case "create_override":
		result, toolErr = mcpToolCreateOverride(session, params.Arguments)
	case "delete_override":
		result, toolErr = mcpToolDeleteOverride(session, params.Arguments)
	case "list_overrides":
		result, toolErr = mcpToolListOverrides(session, params.Arguments)
	case "list_recent_decisions":
		result, toolErr = mcpToolListRecentDecisions(session, params.Arguments)
	// V1 Plugin Pro tools (umbrella #1958, PR2).
	case mcpToolNameGetTenantID:
		result, toolErr = mcpToolGetTenantID(session)
	case mcpToolNameRequestApproval:
		result, toolErr = mcpToolRequestApproval(r.Context(), authDB, session, params.Arguments)
	case mcpToolNameCreateTenantPolicy:
		result, toolErr = mcpToolCreateTenantPolicy(session, params.Arguments)
	case mcpToolNameGetCostEstimate:
		result, toolErr = mcpToolGetCostEstimate(session, params.Arguments)
	case mcpToolNameListHostedStarterFeatures:
		result, toolErr = mcpToolListHostedStarterFeatures(session)
	case mcpToolNameListProFeatures:
		// Deprecated alias (#4821 PR-2): answered like the new tool, logged
		// once per MCP session, and absent from tools/list.
		logDeprecatedMCPToolOnce(session, mcpToolNameListProFeatures, mcpToolNameListHostedStarterFeatures)
		result, toolErr = mcpToolListHostedStarterFeatures(session)
	default:
		writeJSONRPCError(w, req.ID, jsonRPCInvalidParams, fmt.Sprintf("Unknown tool: %s", params.Name))
		return
	}

	// Meter this governed API call in usage_events (#2758). Every authenticated
	// Claude Code governance request (check_policy / check_output / ... issued
	// via tools/call) is one `api_call`, scoped to the session's license org so
	// the portal Usage & Billing page reflects real plugin traffic instead of
	// showing zero. audit_logs records the governance VERDICT; usage_events
	// records request VOLUME — two tables, two purposes (do NOT conflate them).
	// Reached only after auth + daily-cap + tier-gate pass and the tool is
	// dispatched, so capped/gated/unknown-tool/unauthenticated calls are not
	// metered (they return earlier). Runs for both the success and the
	// governance fail-closed (toolErr) branches below.
	recordMCPToolCallUsage(r, session, params.Name, result, toolErr, startTime)

	if toolErr != nil {
		// #2641 (MCPSRV-TOOLERR-FAILCLOSED): when a GOVERNANCE tool (check_policy /
		// check_output) errors, the caller gets IsError and must not proceed — a
		// fail-closed deny. It previously left no audit trail. Record an "error" row so
		// the unrendered governance decision is portal-visible. Scoped to the two
		// governance tools: a benign proxy/validation error on a non-governance tool
		// (e.g. list_policies) is not a fail-closed governance verdict.
		if params.Name == "check_policy" || params.Name == "check_output" {
			auditMCPServerDeny(r.Context(), session, "mcp_tools_call", params.Name,
				mcpVerdictError, "governance tool error (fail-closed): "+toolErr.Error(),
				[]string{"tool_error"},
				// Scoped to check_policy / check_output, both of which evaluate
				// in-process (mcpToolCheckPolicy / mcpToolCheckOutput), so this
				// elapsed time contains no proxy hop.
				time.Since(startTime).Milliseconds())
		}
		writeJSONRPCResult(w, req.ID, mcpToolCallResult{
			Content: []mcpContent{{Type: "text", Text: toolErr.Error()}},
			IsError: true,
		})
		return
	}

	resultJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		writeJSONRPCResult(w, req.ID, mcpToolCallResult{
			Content: []mcpContent{{Type: "text", Text: fmt.Sprintf("Failed to serialize result: %v", err)}},
			IsError: true,
		})
		return
	}
	writeJSONRPCResult(w, req.ID, mcpToolCallResult{
		Content: []mcpContent{{Type: "text", Text: string(resultJSON)}},
	})
}

// recordMCPToolCallUsage writes one `api_call` usage_events row for a served,
// authenticated MCP-server tools/call (#2758). This is what makes the portal
// Usage & Billing page reflect Claude Code (and other MCP-plugin) governance
// traffic — previously the check_policy path wrote audit_logs but never a
// usage_events row, so usage_daily (rolled up from usage_events) stayed empty
// and "Total API calls" read 0 despite live traffic.
//
// The row carries session.orgID as the RLS pivot / scope key — the SAME org
// the portal's HandleGetUsageSummary filters on (both derive from the signed
// license), so no scoping mismatch — and session.clientID as the credential
// identity, matching the audit rows this handler already writes.
//
// Best-effort and non-blocking (mirrors HandleRun): a metering failure never
// affects the governance verdict the caller already holds. Request primitives
// are captured before the goroutine so we never touch r after the handler
// returns. Empty org (never expected for an authenticated session) is dropped
// loudly by the recorder rather than written to a NULL bucket.
func recordMCPToolCallUsage(r *http.Request, session *mcpSession, toolName string, result interface{}, toolErr error, startTime time.Time) {
	if session == nil || session.orgID == "" || usageDB == nil {
		return
	}

	instanceID := os.Getenv("HOSTNAME") // Docker container ID
	if instanceID == "" {
		instanceID = "agent-unknown"
	}

	event := buildMCPToolCallUsageEvent(session, result, toolErr,
		r.Method, r.URL.Path, instanceID, time.Since(startTime).Milliseconds())

	go func() {
		recorder := usage.NewUsageRecorder(usageDB)
		if err := recorder.RecordAPICall(event); err != nil {
			log.Printf("[USAGE] MCP tools/call %q usage record failed (org=%s): %v", toolName, event.OrgID, err)
		}
	}()
}

// buildMCPToolCallUsageEvent maps a served MCP-server tools/call into the
// api_call usage_events row (#2758). Pulled out as a pure function so the
// identity mapping, status derivation, and governance-metric extraction are
// unit-testable without a DB or HTTP server.
//
// Status derivation: a governance tool ERROR is a fail-closed deny (5xx-class);
// a normal allow/block decision transports successfully (200). This feeds the
// success_rate the Usage summary derives from status codes. A block is a
// SUCCESSFUL decision, not an error — it must NOT map to an error status.
func buildMCPToolCallUsageEvent(session *mcpSession, result interface{}, toolErr error, method, path, instanceID string, latencyMs int64) usage.APICallEvent {
	httpStatus := http.StatusOK
	if toolErr != nil {
		httpStatus = http.StatusInternalServerError
	}

	policiesEvaluated, policyViolations := mcpUsageMetrics(result)

	return usage.APICallEvent{
		OrgID:             session.orgID,
		ClientID:          session.clientID,
		InstanceID:        instanceID,
		InstanceType:      "agent",
		HTTPMethod:        method,
		HTTPPath:          path,
		HTTPStatusCode:    httpStatus,
		LatencyMs:         latencyMs,
		PoliciesEvaluated: policiesEvaluated,
		PolicyViolations:  policyViolations,
	}
}

// mcpUsageMetrics extracts the governance metrics from a check_policy /
// check_output tool result so the usage_events row reflects policy activity.
// The result maps are built in this same file, so the keys are stable:
//   - "policies_evaluated" (int) — number of static policies evaluated
//   - "allowed" (bool)           — false ⇒ the decision blocked ⇒ one violation
//
// Returns (0, 0) for tool results that carry neither key (e.g. list_policies),
// so a non-governance tools/call still counts as an api_call with no spurious
// violations.
func mcpUsageMetrics(result interface{}) (policiesEvaluated, policyViolations int) {
	m, ok := result.(map[string]interface{})
	if !ok {
		return 0, 0
	}
	if pe, ok := m["policies_evaluated"].(int); ok {
		policiesEvaluated = pe
	}
	if allowed, ok := m["allowed"].(bool); ok && !allowed {
		policyViolations = 1
	}
	return policiesEvaluated, policyViolations
}

// --- Auth Helpers ---

// requireMCPAuth resolves a session or authenticates the request. Returns
// (nil, r) and writes an error response if authentication fails.
//
// v9 Brief 11.5 (#2305 Item 4): returns the (potentially stamped) request
// alongside the session. The cache-miss fallback path now stamps the four
// auth context keys (TenantID/OrgID/ClientID/AuthKind) via
// stampAuthContext so downstream readers of AuthKindFromContext etc. see
// the authenticated identity. Cache-hit path stamps from the cached
// session's *Client + authKind fields (populated at session-create).
//
// Callers MUST use the returned *http.Request for downstream calls so the
// stamped context propagates.
func requireMCPAuth(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest) (*mcpSession, *http.Request) {
	session, r, _ := requireMCPAuthOrRateLimit(w, r, req)
	return session, r
}

// mcpAuthRefusal is which answer requireMCPAuthOrRateLimit wrote when it
// returned no session, so tools/call audits the refusal as what it was.
type mcpAuthRefusal int

const (
	// mcpRefusedUnauthenticated: the 401 "Authentication required".
	mcpRefusedUnauthenticated mcpAuthRefusal = iota
	// mcpRefusedRateLimited: the pre-credential limiter's per-minute 429 (#4261).
	mcpRefusedRateLimited
	// mcpRefusedTierLimit: a tier admission refusal (#4249 row 5682255301).
	mcpRefusedTierLimit
)

// requireMCPAuthOrRateLimit is requireMCPAuth that also reports which refusal
// it wrote: the pre-credential limiter's per-minute answer (#4261), a tier
// admission refusal (#4249 row 5682255301), or the 401. The last value is
// meaningful only when the session is nil.
func requireMCPAuthOrRateLimit(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest) (*mcpSession, *http.Request, mcpAuthRefusal) {
	session, err := resolveMCPSessionWithErr(r)
	if session == nil {
		if writeMCPAuthRateLimited(w, req.ID, err) {
			return nil, r, mcpRefusedRateLimited
		}
		if writeMCPPaymentRequired(w, req.ID, err) {
			return nil, r, mcpRefusedUnauthenticated
		}
		if writeMCPAuthUnavailable(w, req.ID, err) {
			return nil, r, mcpRefusedUnauthenticated
		}
		if writeMCPAdmissionRefused(w, req.ID, err) {
			return nil, r, mcpRefusedTierLimit
		}
		if errors.Is(err, errMCPSessionCredentialMismatch) {
			writeJSONRPCAuthError(w, req.ID, errMCPSessionCredentialMismatch.Error())
			return nil, r, mcpRefusedUnauthenticated
		}
		writeJSONRPCAuthError(w, req.ID, "Authentication required")
		return nil, r, mcpRefusedUnauthenticated
	}
	// Stamp auth context for downstream telemetry/audit consistency.
	// session.client may be nil for legacy sessions (created pre-#2305-finish);
	// in that case we skip stamping rather than panic.
	if session.client != nil {
		r = r.WithContext(stampAuthContext(r.Context(), session.client, session.authKind))
	}
	// #2753: carry the AI-tool session id down the request context so the audit
	// writers (writeMCPDecisionAudit) persist it into audit_logs.session_id
	// without threading it through their ~28 call sites. No-op when unset.
	if session.clientSessionID != "" {
		r = r.WithContext(withClientSessionID(r.Context(), session.clientSessionID))
	}
	return session, r, mcpRefusedUnauthenticated
}

// authenticateMCPServerRequest is the 9-return convenience form of
// authenticateMCPSession, for callers that do not build an mcpSession and so do
// not need the identity-resolution inputs. Every semantic below is
// authenticateMCPSession's; this wrapper only drops one return value.
func authenticateMCPServerRequest(r *http.Request) (tenantID, orgID, userID, userEmail, userRole, clientID, tier string, auth *AuthResult, err error) {
	tenantID, orgID, userID, userEmail, userRole, clientID, tier, auth, _, err = authenticateMCPSession(r)
	return
}

// authenticateMCPSession validates request credentials using the unified
// Authenticate() function. Supports all 4 deployment modes.
// Note: previously only called validateClientCredentials (whitelist) — now uses
// Authenticate() which also checks authDB (DB-backed), fixing a latent bug
// where DB-registered enterprise clients couldn't use the MCP server protocol.
//
// Plugin Batch 1 (explainability + session overrides) requires per-user
// identity: the override owner and explain caller must be a real person, not
// a synthetic user ID. Clients supply the end-user's email via X-User-Email
// (and optionally X-User-ID). When present, the session carries them forward
// to the orchestrator so access control and scoping work per-user. Absent —
// legacy clients — we fall back to a client-scoped pseudo-identity rather
// than a shared synthetic "0" to avoid cross-user aliasing on the MCP path.
// v9 issue #2328: returns *AuthResult alongside the scalar fields so callers
// can stamp the request context via stampAuthContext(ctx, auth.Client, auth.Kind).
// The 7 scalar returns are kept for backwards-compat with the existing 3
// production callers + 4 test callers — the new *AuthResult is APPENDED at
// position 8 (before err) so signature changes are additive. Callers that
// don't need to stamp ignore via `_`.
//
// #3077 R3: the identity-resolution INPUTS (mcpIdentityInputs) are captured
// HERE, inside the function that decides the identity, and returned at position
// 9. Only this function can see WHICH channel supplied the identity — a
// validated per-user token short-circuits below and returns before the header
// reads ever happen — and a caller that re-derived that fact from the request
// afterwards would be recomputing an answer from inputs the resolver never
// consulted, which is the defect shape #3077 exists to remove. Callers that
// build an mcpSession must therefore use this function, not the wrapper above.
func authenticateMCPSession(r *http.Request) (tenantID, orgID, userID, userEmail, userRole, clientID, tier string, auth *AuthResult, idInputs mcpIdentityInputs, err error) {
	// Snapshot what the caller presented BEFORE any resolution: these fields
	// describe the request, not the outcome, and every branch below returns
	// them unchanged except tokenResolvedIdentity, which only the token branch
	// can set.
	idInputs = captureMCPIdentityInputs(r)

	authResult, authErr := Authenticate(r, nil)
	if authErr != nil {
		// The *AuthError itself, not a copy of its message: its status is
		// what lets a rate-limited credential be answered 429 (#4261).
		return "", "", "", "", "", "", "", nil, idInputs, authErr
	}
	auth = authResult
	// Populate telemetry identity for community-saas tracking
	SetTelemetryTenantID(r.Context(), auth.TenantID)

	// V1 Plugin Pro tier capture (umbrella #1958). For community-saas auth
	// the validateCommunitySaasAuth flow has already resolved the tier (Free,
	// or the paid rung an active Hosted Starter subscription earns; the
	// Plugin Pro licence token is retired, #4821). For non-SaaS auth
	// (enterprise self-hosted, internal-service) auth.Client may be nil and
	// tier stays empty — that's fine, downstream tier-gating treats empty
	// tier as "ungated" so self-hosted enterprise sees every tool.
	resolvedTier := ""
	if auth.Client != nil {
		resolvedTier = auth.Client.EffectiveTier
	}

	// Per-user identity resolution (epic #2919, issues #2920 + #2924). The
	// fleet plane authenticates the TENANT with a shared Basic credential; a
	// per-user token (X-User-Token / Bearer) yields a VALIDATED, non-forgeable
	// {identity, role} via the shared validator suite (HS256 Path A + OIDC
	// Path B), replacing the old forgeable-header + hardcoded "unknown" role.
	// Token resolution runs ONLY in enterprise mode; community /
	// community-saas / internal-service keep their existing bypass (no
	// per-user token, least-privilege attribution) unchanged. auth.OrgID (the
	// authenticated credential org) is the resolution scope — never a
	// client-asserted header — so a token minted/configured for another org
	// cannot validate.
	if auth.Kind == AuthKindEnterprise {
		ensureFleetValidatorsRegistered()
		perUserToken := extractPerUserToken(r)
		// #2932: a token presented with no validator registered is a misconfig
		// (fail-safe: the token is ignored → least-privilege). Surface it.
		warnIfTokenWithoutValidator(perUserToken)
		vid, resolveErr := resolveTokenAdmitted(r.Context(), auth.OrgID, perUserToken)
		if resolveErr != nil {
			// A tier-limit refusal (#3593) is returned AS IS: its message
			// begins with its own code (ERR_TIER_LIMIT_HUMAN_PRINCIPAL), and
			// wrapping it as "invalid user token" would file a refused
			// principal under an authentication failure.
			if _, ok := asTierLimitRefusal(resolveErr); ok {
				return "", "", "", "", "", "", "", nil, idInputs, resolveErr
			}
			// A per-user token WAS presented but no registered validator
			// accepted it (tampered / expired / revoked / wrong org /
			// unrecognized). Fail closed: reject rather than silently
			// downgrade to least-privilege — presenting a bad token is an
			// access attempt, not a legacy caller. Mirrors /decide's
			// user_token_rejected posture (decision_handler.go).
			return "", "", "", "", "", "", "", nil, idInputs, fmt.Errorf("invalid user token: %v", resolveErr)
		}
		if vid != nil {
			// Validated per-user identity. vid.Email is already the canonical
			// key (CanonicalEmail) the audit write path stamps, and vid.Role
			// is the normalized effective role (Path A: admin-gated mint
			// claim; Path B: SCIM directory) — "" means least-privilege.
			// ValidatedIdentity carries no separate user id, so userID mirrors
			// the canonical email for stable per-user attribution.
			//
			// #3077 R3: record that the TOKEN supplied this identity. This is
			// the only place the fact is observable — the function returns
			// here, before the X-User-Email / X-User-ID reads below, so from
			// this point on the header state says nothing about how the
			// identity was decided. Nothing validates a minted or OIDC subject
			// against the shared-synthetic census (mint() checks only for an
			// "@"; ResolveToken checks nothing), so vid.Email CAN be a reserved
			// spelling and CAN reach the shared-identity refusal.
			idInputs.tokenResolvedIdentity = true
			idInputs.validatedToken = vid
			// #2989 (ADR-060 P2) / #3473: resolve governance segments now
			// that identity is VALIDATED (never before — see
			// resolveUserSegments's Real-World-Path doc), covering both
			// Path A (HS256) and Path B (OIDC) uniformly since both reach
			// this one success branch. Nothing on this plane consumes the
			// return value anymore (mcpSession.userSegments and
			// AuthResult.Segments were deleted as write-only fields, #3473)
			// — this call exists purely so the resolution outcome stays
			// OBSERVABLE (segmentResolutionTotal{phase="session_auth"},
			// segment_resolution_metrics.go), never so a caller reads a
			// session-scoped segment set back. Neither tool consults segments:
			// check_policy and check_output are decided by the anchored
			// engine, which reads none.
			_, _ = resolveUserSegmentsForObservability(r.Context(), auth.OrgID, vid.Email)
			return auth.TenantID, auth.OrgID, vid.Email, vid.Email, vid.Role, auth.ClientID, resolvedTier, auth, idInputs, nil
		}
		// #3476: reaching here with vid == nil means NO VALIDATED per-user
		// identity was produced, and the caller is about to fall through to
		// the pseudo-identity/header path below. When the org's posture
		// requires a user token, reject at authentication instead — that
		// fallback path IS the identity-suppression route this flag exists to
		// close.
		//
		// The condition is `vid == nil`, deliberately NOT `perUserToken == ""`.
		// ResolveToken returns (nil, nil) for TWO distinct inputs: no token
		// presented at all, and a token presented in a deployment where no
		// validator is registered (the #2932 misconfig, fail-safe: the token
		// is ignored → least-privilege). Gating only on the empty-token case
		// would leave the second one open, so an org that opted in could still
		// be suppressed by sending any junk string on a deployment whose
		// validators failed to register — a plane that LOOKS like it enforces
		// while it does not. Rejecting both is what makes "suppression is
		// impossible" true by construction rather than by configuration.
		//
		// A presented-but-REJECTED token never reaches here; it already
		// returned above via resolveErr, keeping that cause distinct.
		if vid == nil && ResolveRequireUserToken(r.Context(), auth.OrgID) {
			return "", "", "", "", "", "", "", nil, idInputs, fmt.Errorf("user token is required for this organization")
		}
	}

	// No validated per-user token: least-privilege attribution-only path (the
	// legacy shared-credential fleet, and every non-enterprise mode). Identity
	// comes from the trust-gated X-User-Email/X-User-ID header (Plugin Batch 1)
	// or a client-scoped pseudo-identity; the authz role is ALWAYS
	// least-privilege (own-rows) — a shared credential or forgeable header
	// must NEVER yield an elevated role (#2919 broken-access-control fix).
	//
	// #2896: the header reads are trust-gated. These values become the
	// session's userEmail/userID, which (a) attribute every tools/call audit
	// row, (b) scope the ADR-044 session-override apply (a deny→allow flip),
	// and (c) are re-asserted upstream to the orchestrator by
	// mcpProxyToOrchestrator — so an unconditionally-honored header let any
	// governed caller forge all three. Under the default (gate off) both
	// resolve to "" here and the client-scoped pseudo-identity below applies;
	// per-developer attribution requires AXONFLOW_TRUST_IDENTITY_HEADERS=true
	// (the JumpCloud-managed plugin fleet is exactly the trusted case).
	// #4766 / #4781 review: a connector token resolves to one verified Hosted
	// member. That member is the session's user identity, never a header, so
	// two members of one tenant are distinct in audit and in sameIdentityAs.
	// The role stays least-privilege, as on every shared-credential path.
	if auth.Client != nil && auth.Client.ConnectorMemberEmail != "" {
		member := sharedidentity.CanonicalEmail(auth.Client.ConnectorMemberEmail)
		return auth.TenantID, auth.OrgID, member, member, "", auth.ClientID, resolvedTier, auth, idInputs, nil
	}

	headerEmail := trustedIdentityHeader(r, identityHeaderUserEmail, maxAttributedEmailLen)
	headerUserID := trustedIdentityHeader(r, identityHeaderUserID, maxAttributedUserIDLen)

	resolvedEmail := headerEmail
	if resolvedEmail == "" {
		resolvedEmail = headerUserID
	}
	if resolvedEmail == "" {
		resolvedEmail = mcpClientPseudoIdentityPrefix + auth.ClientID
	}

	// Canonicalize the attribution identity (lowercase+trim) so the value
	// stamped into audit_logs.user_email is byte-identical to the canonical
	// key a token-authenticated read scopes on for the same user (#2920
	// silent-failure trap). The userID falls back to the same canonical email
	// when no X-User-ID is present. An empty role ("") is the least-privilege
	// authz signal — never elevated on this path.
	resolvedEmail = sharedidentity.CanonicalEmail(resolvedEmail)
	resolvedUserID := headerUserID
	if resolvedUserID == "" {
		resolvedUserID = resolvedEmail
	}

	return auth.TenantID, auth.OrgID, resolvedUserID, resolvedEmail, "", auth.ClientID, resolvedTier, auth, idInputs, nil
}

// clientSessionIDCtxKey carries the AI-tool session id (X-Session-Id) down the
// request context so the audit writers (writeMCPDecisionAudit) can persist it
// into audit_logs.session_id without threading it through every one of their
// ~28 call sites. Stamped once in requireMCPAuth from the resolved session
// (#2753). A private type prevents collisions with other packages' context keys.
type clientSessionIDCtxKeyType struct{}

var clientSessionIDCtxKey = clientSessionIDCtxKeyType{}

// withClientSessionID returns ctx carrying the given AI-tool session id. A blank
// id is a no-op (leaves ctx unchanged) so audit rows for callers that don't send
// X-Session-Id get NULL, not an empty-string sentinel.
func withClientSessionID(ctx context.Context, sessionID string) context.Context {
	if sessionID == "" {
		return ctx
	}
	return context.WithValue(ctx, clientSessionIDCtxKey, sessionID)
}

// clientSessionIDFromContext returns the AI-tool session id stamped on ctx, or
// "" when none was set.
func clientSessionIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(clientSessionIDCtxKey).(string); ok {
		return v
	}
	return ""
}

// resolveMCPSession resolves auth from session header or credentials.
// Session ID is verified to belong to the same client (prevents session hijacking)
// and checked against the TTL (24h).
func resolveMCPSession(r *http.Request) *mcpSession {
	session, _ := resolveMCPSessionWithErr(r)
	return session
}

// resolveMCPSessionWithErr is resolveMCPSession with the authentication
// error kept, so requireMCPAuth can answer a rate-limited credential with a
// 429 instead of the 401 every other refusal gets (#4261), and a valid
// credential for another identity than a session's with its own message
// (errMCPSessionCredentialMismatch, #4770).
func resolveMCPSessionWithErr(r *http.Request) (*mcpSession, error) {
	sessionID := r.Header.Get(mcpSessionHeaderKey)
	if sessionID != "" {
		session := getSessionByID(sessionID)
		if session != nil {
			// Enforce TTL on lookup
			if time.Since(session.lastUsed) > mcpSessionTTL {
				log.Printf("[MCP-Server] Session %s expired (last used %v ago)", logutil.MaskSecret(sessionID, 8), time.Since(session.lastUsed))
				mcpSessionsMu.Lock()
				delete(mcpSessions, sessionID)
				mcpSessionsMu.Unlock()
				// Fall through to re-auth
			} else {
				// #4770: EVERY request on a session re-presents and re-validates
				// its credential, through the same authentication the opening
				// request used (authenticateMCPSession: the shared
				// authenticator, the paid gate, revocation). A request that
				// carries only the session id is refused 401; a credential that
				// resolves to another tenant, organization, client or user than
				// the session's is refused; a revoked credential or an ended
				// entitlement fails authentication here, so it ends every
				// session it opened at the next request. The session id is a
				// handle to the session's state, never a credential.
				//
				// Community mode (self-hosted, no credentials) has no credential
				// to re-check and no identity a session could be taken from: it
				// keeps the session as before.
				if isCommunityMode() {
					mcpSessionsMu.Lock()
					session.lastUsed = time.Now()
					mcpSessionsMu.Unlock()
					SetTelemetryTenantID(r.Context(), session.tenantID)
					return session, nil
				}
				fresh, err := buildMCPSession(r)
				if err != nil {
					return nil, err
				}
				if !fresh.sameIdentityAs(session) {
					log.Printf("[MCP-Server] Session %s: refused, the credential resolves to another identity (session tenant=%s client=%s, request tenant=%s client=%s)",
						logutil.MaskSecret(sessionID, 8), logutil.Sanitize(session.tenantID), logutil.Sanitize(session.clientID),
						logutil.Sanitize(fresh.tenantID), logutil.Sanitize(fresh.clientID))
					return nil, errMCPSessionCredentialMismatch
				}
				// Refresh lastUsed
				mcpSessionsMu.Lock()
				session.lastUsed = time.Now()
				mcpSessionsMu.Unlock()
				// #2753: do NOT mutate the shared cached session. The answer is
				// a per-request view: the session's own handle and history (id,
				// createdAt, clientSessionID) with what THIS request's
				// authentication resolved (tier, client, auth kind, role,
				// identity inputs), so a tier or role that changed since the
				// session opened applies now. authenticatedThisRequest is true
				// because Authenticate counted this request (#4261).
				view := *fresh
				view.id, view.createdAt, view.clientSessionID = session.id, session.createdAt, session.clientSessionID
				view.lastUsed = time.Now()
				SetTelemetryTenantID(r.Context(), view.tenantID)
				return &view, nil
			}
		}
	}

	// Fall back to direct auth. resolveMCPSession returns *mcpSession to
	// its caller; the *http.Request stays in the caller's scope and is
	// what carries context to downstream code.
	//
	// v9 Brief 11.5 (#2305 Item 4): closes the gap PR D R3-MEDIUM-1
	// surfaced. The cache-miss session now stashes *Client + AuthKind so
	// requireMCPAuth's caller can stamp r.Context() via stampAuthContext
	// before invoking downstream handlers.
	return buildMCPSession(r)
}

// errMCPSessionCredentialMismatch refuses a request on a session whose
// credential is VALID but resolves to another identity than the session's
// (another tenant, client or user, or a per-user token the session was not
// opened with). Still 401; the message tells the client the session, not its
// credential, is the problem, and how to proceed (#4770).
var errMCPSessionCredentialMismatch = errors.New("credential does not match this session; re-initialize")

// buildMCPSession authenticates r (authenticateMCPSession) and returns the
// session that authentication resolves, for this request. It is the one check
// both a request without a session and a request on one run (#4770), so a
// credential path added later (a bearer token) is checked on both by adding it
// to the authenticator once.
func buildMCPSession(r *http.Request) (*mcpSession, error) {
	tenantID, orgID, userID, userEmail, userRole, clientID, tier, auth, idInputs, err := authenticateMCPSession(r)
	if err != nil {
		return nil, err
	}
	var sessClient *Client
	var sessAuthKind AuthKind
	if auth != nil {
		sessClient = auth.Client
		sessAuthKind = auth.Kind
	}
	return &mcpSession{
		tenantID:        tenantID,
		orgID:           orgID,
		userID:          userID,
		userEmail:       userEmail,
		userRole:        userRole,
		clientID:        clientID,
		tier:            tier,
		client:          sessClient,
		authKind:        sessAuthKind,
		clientSessionID: attributedSessionID(r), // #2753; trust-gated per #2896
		// #3077: the identity-resolution inputs are captured INSIDE
		// authenticateMCPSession, beside the resolution itself, because the
		// refusal that reads them fires on a later request against an immutable
		// session — and because only the resolver can see whether a validated
		// per-user token, rather than a header, supplied the identity.
		identityInputs: idInputs,

		authenticatedThisRequest: true, // #4261: Authenticate counted this request
	}, nil
}

// sameIdentityAs reports whether a request's freshly authenticated identity is
// the session's: the same tenant, organization, client, user id and user email
// (#4770). The role, tier and client record may differ (they are read fresh);
// who the session belongs to may not.
func (s *mcpSession) sameIdentityAs(session *mcpSession) bool {
	return s.tenantID == session.tenantID && s.orgID == session.orgID && s.clientID == session.clientID &&
		s.userID == session.userID && s.userEmail == session.userEmail &&
		// #4766: a session opened with a connector grant's token accepts only
		// that grant's tokens, and one opened with any other credential accepts
		// no connector token: the grant is part of who the session belongs to.
		connectorGrantOf(s) == connectorGrantOf(session)
}

// mcpCatalogForRequest is the tool list a request may see: the connector's own
// tools on the connector route, the tier-filtered catalog everywhere else.
func mcpCatalogForRequest(r *http.Request, session *mcpSession) []mcpTool {
	tier := session.tier
	if isConnectorRoute(r.Context()) {
		return connectorMCPToolsFor(r.Context(), session)
	}
	return getMCPToolsForCaller(tier)
}

func getSessionByID(id string) *mcpSession {
	mcpSessionsMu.RLock()
	defer mcpSessionsMu.RUnlock()
	return mcpSessions[id]
}

// --- Tool Implementations ---

// check_policy: uses Agent-internal evaluateInputPolicies() directly.
//
// Plugin Batch 1 parity: the response includes decision_id + risk_level +
// policy_matches on blocks (override_available/override_existing_id are no
// longer set, and no session override flips a deny, #4252). Claude Code /
// Cursor / Codex plugins all read these fields from the MCP tool response
// to render a useful block message; without them every plugin block comes
// back as a terse 'blocked' string.
func mcpToolCheckPolicy(ctx context.Context, session *mcpSession, args map[string]interface{}, pepHandshake pepHandshakeResolution) (interface{}, error) {
	// #3424: this tool evaluates policy inside the Agent (evaluateInputPolicies,
	// no orchestrator proxy hop), so wall clock from here to each terminal
	// verdict IS this decision's enforcement duration -- the same quantity
	// /api/v1/decide records. Before this, its ALLOW rows were measured (they
	// route through recordDecideDecision) while the blocks and redactions
	// beside them, which do MORE work, recorded nothing.
	startTime := time.Now()
	// An absent session is unreachable from a served request (requireMCPAuth
	// refuses before dispatch) but every line below reads session fields.
	// Refuse explicitly rather than panic if that invariant ever changes.
	if session == nil {
		return nil, fmt.Errorf("unauthenticated MCP session")
	}
	connectorType, _ := args["connector_type"].(string)
	tool, _ := args["tool"].(string) // #2904: caller-sent tool identity, distinct from connector_type/server
	statement, _ := args["statement"].(string)
	operation, _ := args["operation"].(string)
	if operation == "" {
		operation = "execute"
	}
	if connectorType == "" || statement == "" {
		return nil, fmt.Errorf("connector_type and statement are required")
	}

	// Governance-plane metadata exemption (#2803): when the governed tool is
	// one of AxonFlow's own governance tools (create_override), its free-text
	// metadata fields (the override justification) are stripped from the
	// statement before evaluation — a justification explaining a `.env` block
	// must be allowed to contain `.env`. The override's TARGET scope fields
	// remain in the statement and are still evaluated. The sanitized statement
	// is used consistently below (evaluation, redaction, audit hash) so every
	// surface reflects what was actually governed. See governance_metadata.go.
	if sanitized, exempt := stripGovernanceMetadata(connectorType, statement); len(exempt) > 0 {
		log.Printf("[MCP] check_policy: exempted governance metadata fields %v for %s", exempt, stripLogCRLF(connectorType))
		statement = sanitized
	}

	// Read-only enforcement posture (#2720, epic #2716). When MCP_READ_ONLY is
	// on, every write-path tool call is blocked at the gate before any other
	// policy evaluation or session-override flow runs: a deployment-wide
	// read-only boundary that is intentionally NOT overridable (ADR-044).
	// Read-path calls fall through to normal governance. See
	// mcp_readonly_posture.go for the classification rule.
	if readOnlyPostureEnabled() && classifyMCPCall(connectorType, tool, operation) == mcpAccessWrite {
		decisionID := uuid.New().String()
		reason := fmt.Sprintf("read-only posture active: write-path tool call %q is blocked; only read-path operations are permitted", connectorType)
		// Canonical "blocked" audit row so the deny is visible in the portal
		// decisions feed. query is a non-PII descriptor (the raw statement MUST
		// NOT land in audit_logs.query).
		writeMCPDecisionAudit(ctx, usageDB,
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_policy", fmt.Sprintf("mcp check_policy: %s", connectorType), "",
			mcpVerdictBlocked,
			[]string{readOnlyPosturePolicyID},
			[]string{reason},
			nil,
			"",                                   // MCP-server session has no inbound traceparent → singleton
			nil,                                  // #3365: guard id resolves via the builtin table
			time.Since(startTime).Milliseconds(), // #3424: agent-local check_policy evaluation, no proxy hop
			connectorType, tool)                  // #2904: tool_server, tool_name
		return map[string]interface{}{
			"allowed":           false,
			"decision_id":       decisionID,
			"block_reason":      reason,
			"blocked_by":        readOnlyPosturePolicyID,
			"read_only_posture": true,
		}, nil
	}

	// Auto-detect only after the deployment posture admits the call. A refused
	// write must not mutate integration activation state merely because it named
	// a connector.
	AutoDetectIntegration(usageDB, connectorType)

	var params map[string]interface{}
	if p, ok := args["parameters"].(map[string]interface{}); ok {
		params = p
	}

	// THE ANCHORED ENGINE AUTHORS THE REQUEST PASS'S VERDICT (PRD v11 §1.1,
	// mcp_request_enforcing_seam.go). No segment gate stands here any more: the
	// anchored engine reads no segments, as on decide.
	//
	// v9 Phase 8 #2384 PR-C1: orgID plumbed through for RLS-aware audit writes.
	// #2581: per-org posture; an org with no override row keeps the stored
	// policy actions.
	//
	// decision_id is minted up front (Plugin Batch 1 / ADR-042 / ADR-043): every
	// governance decision carries one, so a caller can correlate it with
	// /explain/{id} without an extra round trip.
	decisionID := uuid.New().String()
	ctx = withMCPRequestSeam(ctx)
	seam := mcpRequestSeamFrom(ctx)
	mcpDetectionCfg := ResolveMCPDetectionConfig(ctx, session.orgID)
	// The Indonesia checksum validator acts BEFORE the pass, named (#4122).
	evaluated := maskIndonesiaBeforeTheRequestPass(ctx, session.orgID, session.tenantID, decisionID, statement, mcpDetectionCfg)
	outcome := evaluateInputPolicies(ctx,
		session.tenantID, session.orgID, session.userID,
		connectorType,
		// The caller runs the tool and reports its own name, which is the
		// premise capability scoping rests on (#2801, #2904, #3717).
		tool,
		evaluated, params,
		mcpDetectionCfg)
	observation := observationOf(outcome.StaticResult)
	// A challenge holds as a pending approval bound to exactly this call
	// (#4370): the governed tool, its connector, the operation, the statement
	// as governed (after the #2803 metadata strip, before any masking) and its
	// parameters. The approval id is read beside them and never bound.
	approvalArg, _ := args[approvalIDArgument].(string)
	approvalID, approvalIDConflict := approvalIDFor(approvalIDHeaderFrom(ctx), approvalArg)
	enforced, held := enforceMCPRequestHolding(ctx, requestPassInput{
		orgID:          session.orgID,
		decisionID:     decisionID,
		query:          evaluated,
		observation:    observation,
		finCrime:       finCrimeParametersFromContext(params),
		finCrimeTarget: fincrime.Target{ClientID: session.clientID, Plane: "mcp", Server: connectorType, Tool: tool, Operation: operation},
		// The session's principal: the per-user token a validator accepted
		// when the session was created, else its client credential.
		subject: sessionSubject(session),
	}, pepHandshake, &approvalHoldCall{
		plane:              approvalHoldPlaneMCPRequest,
		route:              "check_policy",
		orgID:              session.orgID,
		tenantID:           session.tenantID,
		clientID:           session.clientID,
		userEmail:          sessionValidatedEmail(session),
		input:              mcpStatementInput(connectorType, tool, operation, statement, params),
		approvalID:         approvalID,
		approvalIDConflict: approvalIDConflict,
		descriptor:         fmt.Sprintf("mcp check_policy: %s", connectorType),
		label:              mcpHoldLabel(connectorType, tool),
		// The wire's refusals of an allow, run against the approval's permit
		// before it is spent, on a throwaway seam so they record nothing.
		preflight: func(allowed requestPassEnforcement) (string, string) {
			p := projectMCPStatement(withMCPRequestSeam(ctx), session.orgID, allowed, pepHandshake, statement, evaluated, outcome.Options, observation)
			if p.unavailable != "" {
				return approvalPreflightOutage, p.unavailable
			}
			if !p.allowed {
				return p.reasonCode, p.blockReason
			}
			return "", ""
		},
	})
	projected := projectMCPStatement(ctx, session.orgID, enforced, pepHandshake, statement, evaluated, outcome.Options, observation)
	descriptor := fmt.Sprintf("mcp check_policy: %s", connectorType)

	if projected.unavailable != "" {
		// FAIL CLOSED (PRD v11 §1.7): the JSON-RPC error names the cause, and the
		// canonical "error" row keeps the attempt portal-visible (#2641).
		recordAnchoredEnforcement(mcpRequestSeamScope, enforced.engine, anchoredenforcer.VerdictUnavailable, projected.unavailable)
		writeMCPDecisionAudit(ctx, usageDB,
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_policy", descriptor, "",
			mcpVerdictError,
			[]string{"decision_enforcement_unavailable"},
			[]string{projected.unavailable},
			nil,
			"",                                   // MCP-server session has no inbound traceparent → singleton
			nil,                                  // #3365: guard id resolves via the builtin table
			time.Since(startTime).Milliseconds(), // #3424: agent-local check_policy evaluation, no proxy hop
			connectorType, tool)                  // #2904: tool_server, tool_name
		return nil, fmt.Errorf("%s: %s", projected.unavailable, enforceCauseMessages[projected.unavailable])
	}

	resp := map[string]interface{}{
		"allowed":     projected.allowed,
		"decision_id": decisionID,
	}
	if outcome.StaticResult != nil {
		resp["policies_evaluated"] = outcome.StaticResult.PoliciesEvaluated
	}

	if !projected.allowed {
		recordAnchoredEnforcement(mcpRequestSeamScope, enforced.engine, VerdictDeny, projected.reasonCode)
		matches := anchoredPolicyMatches(enforced)
		resp["block_reason"] = projected.blockReason
		if len(enforced.evaluatedPolicies) > 0 {
			resp["blocked_by"] = enforced.evaluatedPolicies[0]
		}
		if len(matches) > 0 {
			resp["policy_matches"] = matches
		}
		if held.pending != nil {
			// Pending is not allow: allowed stays false, and nothing runs.
			resp["pending_approval"] = held.pending
		}
		// Dual-write so explainDecision(id) resolves against audit_logs. The
		// query column carries a NON-PII descriptor; the statement hash keeps it
		// correlatable (#2641).
		// #4711: a held call's row is a hold (needs_approval), not a block.
		writeExplainableAuditLogAs(ctx, usageDB, mcpRefusalAuditVerdict(held),
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_policy", descriptor, computeStatementHash(statement),
			projected.blockReason, "", matches,
			"",                                   // #2598: MCP-server session has no inbound traceparent → singleton
			time.Since(startTime).Milliseconds(), // #3424: agent-local check_policy evaluation, no proxy hop
			connectorType, tool)                  // #2904: tool_server, tool_name
		seam.stamp(resp)
		return resp, nil
	}

	recordAnchoredEnforcement(mcpRequestSeamScope, enforced.engine, VerdictAllow, projected.reasonCode)
	if held.outcome == approvalSpentOutcome && !projected.redacted {
		// An approval admitted this call: an allow the plane otherwise leaves
		// unrecorded gets a row, so every spend is countable per organization
		// with the approval that paid for it (the redacted arm below writes
		// its own row, which carries the same reasons).
		_, pids, reasons, pnames := mcpInputDecisionVerdict(enforced, false)
		writeMCPDecisionAudit(ctx, usageDB,
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_policy", descriptor, computeStatementHash(descriptor),
			mcpVerdictAllowed,
			pids,
			reasons,
			nil,
			"",
			pnames,
			time.Since(startTime).Milliseconds(),
			connectorType, tool)
	}
	if held.outcome == approvalSpentOutcome {
		// Every answer an approval admitted names it, the redacted arm too.
		resp["approval_id"] = held.approvalID
	}
	// The anchored decision ran and its redaction, if any, was discharged here,
	// so a plugin fulfilling a redact_pii obligation may forward what it is
	// handed (#2563 B1, #2746).
	resp["redaction_evaluated"] = true
	if projected.redacted {
		resp["requires_redaction"] = true
		if projected.statementRedacted {
			resp["redacted_statement"] = projected.statement
		}
		if len(projected.redactedParameters) > 0 {
			resp["redacted_parameters"] = projected.redactedParameters
		}
		// A redact-and-allow is its own verdict, not a clean allow (#2641 MCPIN);
		// the query column is a non-PII descriptor.
		_, pids, reasons, pnames := mcpInputDecisionVerdict(enforced, true)
		writeMCPDecisionAudit(ctx, usageDB,
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_policy", descriptor, computeStatementHash(descriptor),
			mcpVerdictRedacted,
			pids,
			reasons,
			projected.redactedFields(),
			"",                                   // MCP-server session has no inbound traceparent → singleton
			pnames,                               // #3365
			time.Since(startTime).Milliseconds(), // #3424: agent-local check_policy evaluation, no proxy hop
			connectorType, tool)                  // #2904: tool_server, tool_name
	}
	seam.stamp(resp)
	return resp, nil
}

// check_output: uses Agent-internal evaluateOutputPolicies() directly.
func mcpToolCheckOutput(ctx context.Context, session *mcpSession, args map[string]interface{}, pepHandshake pepHandshakeResolution) (interface{}, error) {
	// #3424: agent-local response evaluation (evaluateOutputPolicies), no proxy
	// hop -- see mcpToolCheckPolicy above.
	startTime := time.Now()
	// #3430 R3: see mcpToolCheckPolicy's identical guard.
	if session == nil {
		return nil, fmt.Errorf("unauthenticated MCP session")
	}
	connectorType, _ := args["connector_type"].(string)
	tool, _ := args["tool"].(string) // #2955: caller-sent tool identity, distinct from connector_type/server
	if connectorType == "" {
		return nil, fmt.Errorf("connector_type is required")
	}

	message, _ := args["message"].(string)

	var rows []map[string]interface{}
	if rd, ok := args["response_data"].([]interface{}); ok {
		for _, item := range rd {
			if m, ok := item.(map[string]interface{}); ok {
				rows = append(rows, m)
			}
		}
	}

	rowCount := len(rows)
	checkExfil := rows != nil

	// #3447: the org scope evaluateOutputPolicies takes explicitly - the same
	// value the context carries.
	//
	// No segment gate stands here any more. It withheld the response when a
	// caller's governance segments could not be resolved, on behalf of an
	// organization's segment-scoped response rows, and those rows no longer
	// decide: the response pass's verdict is the anchored engine's, which reads
	// no segments (PRD v11 §1.1, §1.2). So the pass is evaluated with no segment
	// set, and a segment resolution that would fail changes nothing.
	outEvalOrgID := OrgIDFromContext(ctx)

	// Mint decision_id up front for the same reason as
	// mcpToolCheckPolicy — surface it on every decision (allow + deny
	// + redact) per Plugin Batch 1 / ADR-042 / ADR-043. Minted BEFORE the
	// evaluation (#3564) so the enforcing seam's request carries the same id
	// the response and every audit row do.
	decisionID := uuid.New().String()
	// #3564: the MCP response pass's enforcing seam reads the session's subject
	// and the admitted handshake off the context, and records which engine
	// decided for the response body and the audit writers below.
	ctx = withMCPResponseSeam(ctx, decisionID, sessionSubject(session), pepHandshake)

	outcome := evaluateOutputPolicies(
		ctx,
		session.tenantID,
		outEvalOrgID, // #3447: explicit org scope, same value the ctx carried
		session.userID,
		connectorType,
		tool, // toolIdentity: advisory plane, caller-sent tool identity (#2801, #2904, #2955) — distinct from connector_type/server; empty ⇒ full (fail-closed) evaluation, no fallback
		rows,
		message,
		nil, // messageMetadata
		rowCount,
		checkExfil,
		true, // isGateway: check_output is a PEP/gateway caller (no managed connector)
	)

	blocked := outcome.StaticResult != nil && outcome.StaticResult.Blocked

	// #3766 / ADR-065 invariant 8: an enforcement point that DECLARED it cannot
	// discharge field_redact must not be handed redacted_data / redacted_message
	// and trusted to forward it in place of the original.
	//
	// Scoped to `!blocked`: a blocked response is already refused, the caller
	// receives no masked content, and there is no obligation to discharge - so
	// asking the capability question there would convert one deny into a
	// different deny and lose the real block reason from the audit row.
	//
	// Raised BEFORE any redacted member is written into resp, because handing
	// over the content and then reporting a refusal would leak exactly what the
	// refusal exists to withhold.
	if !blocked {
		if reason, denied := applyMCPRedactionRefusal(pepHandshake, outcome.WasRedacted()); denied {
			log.Printf("[pep-handshake] check_output denied on plane %s: the advertising enforcement point cannot discharge the inline redaction (decision_id=%s)",
				PlaneMCP, decisionID)
			writeMCPDecisionAudit(ctx, usageDB,
				decisionID, uuid.New().String(),
				session.tenantID, session.orgID, session.clientID, session.userEmail,
				session.userID, session.userRole,
				"mcp_check_output", fmt.Sprintf("mcp check_output: %s", connectorType), "",
				mcpVerdictBlocked,
				[]string{pepCapabilityUnsupportedCode},
				[]string{reason},
				nil,
				"",
				nil,
				time.Since(startTime).Milliseconds(),
				connectorType, tool)
			resp := map[string]interface{}{
				"allowed":      false,
				"decision_id":  decisionID,
				"block_reason": reason,
			}
			// The refusal names the engine, the bundle and the policy packs the
			// pass decided under, as its REST twin's body does (#4196).
			mcpResponseSeamFrom(ctx).stamp(resp)
			return resp, nil
		}
	}

	resp := map[string]interface{}{
		"allowed":     !blocked,
		"decision_id": decisionID,
	}

	if outcome.StaticResult != nil {
		resp["policies_evaluated"] = outcome.StaticResult.PoliciesEvaluated
	}
	// #3564: which engine authored the verdict.
	mcpResponseSeamFrom(ctx).stamp(resp)
	// #2865: mirror check_input — report whether the response redaction pipeline
	// ran so a plugin governing post-tool results via tools/call can fail closed
	// when it did not (absence/false ⇒ don't trust an un-redacted response).
	resp["redaction_evaluated"] = outcome.RedactionEvaluated
	// Redacted content is surfaced independently of StaticResult: an Indonesia-only
	// redaction (the OJK/UU-PDP NIK path) leaves StaticResult nil, and gating the
	// masked data on StaticResult would forward the UNMASKED original to the MCP
	// client (#2563 round-2 leak). RedactedRows/RedactedMessage are set whenever
	// any source redacted.
	if outcome.RedactedRows != nil {
		resp["redacted_data"] = outcome.RedactedRows
	}
	if outcome.RedactedMessage != "" {
		resp["redacted_message"] = outcome.RedactedMessage
	}

	if outcome.ExfilInfo != nil {
		resp["exfiltration_info"] = outcome.ExfilInfo
	}

	// #2641 (MCPSRV-CHECKOUTPUT-REDACT-NO-AUDIT — the worst writer): a
	// redact-and-allow leaves blocked=false and early-returns below, writing ZERO
	// audit rows, so an OJK NIK/NPWP response mask was completely invisible to the
	// portal. Emit the canonical "redacted" row (with redacted_fields) before the
	// allow return. query is a non-PII descriptor — raw response_data MUST NOT land
	// in audit_logs.query.
	if !blocked && outcome.WasRedacted() {
		_, redactPolicyIDs, redactReasons, redactPolicyNames := mcpOutputDecisionVerdict(outcome)
		writeMCPDecisionAudit(ctx, usageDB,
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_output", fmt.Sprintf("mcp check_output: %s", connectorType), "",
			mcpVerdictRedacted, redactPolicyIDs, redactReasons, outcome.RedactedFieldNames(),
			"",                                   // MCP-server session has no inbound traceparent → singleton
			redactPolicyNames,                    // #3365
			time.Since(startTime).Milliseconds(), // #3424: agent-local check_output evaluation, no proxy hop
			connectorType, tool)                  // #2955: tool_server, tool_name
	}

	// Allowed — no richer context needed.
	if !blocked {
		return resp, nil
	}

	// Block path: the richer context and the audit dual-write, as on
	// check_policy. No session override applies: the anchored engine authors
	// this verdict, and nothing flips it (PRD v11 §1.1).
	resp["block_reason"] = outcome.StaticResult.BlockReason

	var matches []RicherPolicyMatch
	var topRisk string
	var overrideAvail *bool
	var overrideExistingID string
	if outcome.StaticResult != nil && outcome.StaticResult.Blocked {
		matches, topRisk, overrideAvail, overrideExistingID =
			buildRicherCheckInputBlock(ctx, usageDB, session.tenantID, session.userEmail,
				outcome.StaticResult.MatchedPolicies)

		// Dual-write for explainability. #2641 (R3 Finding 12 / PII safety): hash the
		// actual response content for correlation, but record only a NON-PII
		// descriptor in the `query` column (the /explain + /decisions endpoints read
		// policy_details, not this column) so a PII-bearing response never lands in a
		// long-retained audit column.
		hashed := message
		if hashed == "" {
			hashed = fmt.Sprintf("(rows=%d)", rowCount)
		}
		writeExplainableAuditLog(ctx, usageDB,
			decisionID, uuid.New().String(),
			session.tenantID, session.orgID, session.clientID, session.userEmail,
			session.userID, session.userRole,
			"mcp_check_output", fmt.Sprintf("mcp check_output: %s", connectorType), computeStatementHash(hashed),
			outcome.StaticResult.BlockReason, topRisk, matches,
			"",                                   // #2598: MCP-server session has no inbound traceparent → singleton
			time.Since(startTime).Milliseconds(), // #3424: agent-local check_output evaluation, no proxy hop
			connectorType, tool)                  // #2955: tool_server, tool_name
	}

	if topRisk != "" {
		resp["risk_level"] = topRisk
	}
	if len(matches) > 0 {
		resp["policy_matches"] = matches
	}
	if overrideAvail != nil {
		resp["override_available"] = *overrideAvail
	}
	if overrideExistingID != "" {
		resp["override_existing_id"] = overrideExistingID
	}

	return resp, nil
}

// audit_tool_call: proxies to Orchestrator.
func mcpToolAuditCall(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	toolName, _ := args["tool_name"].(string)
	if toolName == "" {
		return nil, fmt.Errorf("tool_name is required")
	}

	// #2912: caller_name (which client made the call) replaces the misnamed
	// tool_type. Both are forwarded as-provided, raw — the orchestrator's
	// ToolCallAuditEntry resolves the caller_name/tool_type/default fallback
	// chain centrally, so every caller of POST /api/v1/audit/tool-call (this
	// MCP tool AND any direct REST caller, e.g. the openclaw plugin) gets
	// identical resolution instead of the agent pre-baking a default here.
	callerName, _ := args["caller_name"].(string)
	toolType, _ := args["tool_type"].(string)

	body := map[string]interface{}{
		"tool_name":     toolName,
		"input":         args["input"],
		"output":        args["output"],
		"success":       args["success"],
		"error_message": args["error_message"],
		"duration_ms":   args["duration_ms"],
	}
	if callerName != "" {
		body["caller_name"] = callerName
	}
	if toolType != "" {
		body["tool_type"] = toolType
	}

	resp, err := mcpProxyToOrchestrator(session, "POST", "/api/v1/audit/tool-call", body)
	if err != nil {
		return nil, fmt.Errorf("audit recording failed: %w", err)
	}

	return map[string]interface{}{
		"recorded":  true,
		"tool_name": toolName,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"details":   resp,
	}, nil
}

// list_policies: fetches the static policies from the Agent and the dynamic
// policies from the Orchestrator. Both APIs return {policies: [...],
// pagination: {...}}. We request limit=200 to get all policies in one call
// (typical deployments have <200 policies).
func mcpToolListPolicies(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	// Static policies are served by the Agent itself, read over loopback with
	// the internal-service credential (mcpProxyToLocal). Dynamic policies are
	// served by the Orchestrator, read with its proxy credential and the
	// session's identity like every other tool that reads it
	// (mcpProxyToOrchestrator). Both reads carried no credential before #4265,
	// so on an Enterprise deployment each answered 401.
	agentPort := getEnv("PORT", "8080")
	staticResp, staticErr := mcpProxyToLocal(session, "GET", "http://localhost:"+agentPort+"/api/v1/static-policies?limit=200")
	dynamicResp, dynamicErr := mcpProxyToOrchestrator(session, "GET", "/api/v1/dynamic-policies?limit=200", nil)

	if staticErr != nil && dynamicErr != nil {
		return nil, fmt.Errorf("failed to list policies: static: %v, dynamic: %v", staticErr, dynamicErr)
	}
	if staticErr != nil {
		log.Printf("[MCP-Server] list_policies: static fetch failed (continuing with dynamic only): %v", staticErr)
	}
	if dynamicErr != nil {
		log.Printf("[MCP-Server] list_policies: dynamic fetch failed (continuing with static only): %v", dynamicErr)
	}

	var allPolicies []interface{}

	// Extract policies from paginated response: {policies: [...], pagination: {...}}
	extractPolicies := func(resp interface{}, source string) {
		if resp == nil {
			return
		}
		respMap, ok := resp.(map[string]interface{})
		if !ok {
			return
		}
		policies, ok := respMap["policies"].([]interface{})
		if !ok {
			return
		}
		for _, p := range policies {
			if pm, ok := p.(map[string]interface{}); ok {
				pm["source"] = source
				allPolicies = append(allPolicies, pm)
			}
		}
	}

	extractPolicies(staticResp, "static")
	extractPolicies(dynamicResp, "dynamic")

	category, _ := args["category"].(string)
	severity, _ := args["severity"].(string)

	if category == "" && severity == "" {
		return map[string]interface{}{"policies": allPolicies, "count": len(allPolicies)}, nil
	}

	var filtered []interface{}
	for _, p := range allPolicies {
		pm, ok := p.(map[string]interface{})
		if !ok {
			continue
		}
		if category != "" {
			if pc, _ := pm["category"].(string); pc != category {
				continue
			}
		}
		if severity != "" {
			if ps, _ := pm["severity"].(string); ps != severity {
				continue
			}
		}
		filtered = append(filtered, p)
	}

	return map[string]interface{}{"policies": filtered, "count": len(filtered)}, nil
}

// get_policy_stats: proxies to Orchestrator audit summary (POST).
// Defaults to last 24 hours if no date range is provided, because the
// backend requires start_time and end_time.
func mcpToolGetPolicyStats(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	now := time.Now().UTC()

	from, _ := args["from"].(string)
	to, _ := args["to"].(string)

	// Default to last 24 hours if not provided
	if from == "" {
		from = now.Add(-24 * time.Hour).Format("2006-01-02T15:04:05Z")
	} else if len(from) == 10 {
		from += "T00:00:00Z"
	}
	if to == "" {
		to = now.Format("2006-01-02T15:04:05Z")
	} else if len(to) == 10 {
		to += "T23:59:59Z"
	}

	body := map[string]interface{}{
		"start_time": from,
		"end_time":   to,
	}
	if ct, ok := args["connector_type"].(string); ok && ct != "" {
		body["connector_type"] = ct
	}

	resp, err := mcpProxyToOrchestrator(session, "POST", "/api/v1/audit/summary", body)
	if err != nil {
		return nil, fmt.Errorf("failed to get policy stats: %w", err)
	}
	return resp, nil
}

// --- Internal HTTP Calls ---

// mcpProxyToAgent makes an HTTP call to the Agent's own proxy endpoints (localhost).
// Used for endpoints that are proxied through the Agent (audit, static policies).
// Authenticates using Basic auth so the Agent's proxy middleware resolves the client
// and sets internal headers (X-Tenant-ID, X-Axonflow-Proxy-Auth) before forwarding.
// search_audit_events: searches individual audit records via Orchestrator.
func mcpToolSearchAuditEvents(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	now := time.Now().UTC()

	from, _ := args["from"].(string)
	to, _ := args["to"].(string)

	// Default to last 15 minutes if not provided (keeps response size manageable)
	if from == "" {
		from = now.Add(-15 * time.Minute).Format("2006-01-02T15:04:05Z")
	} else if len(from) == 10 {
		from += "T00:00:00Z"
	}
	if to == "" {
		to = now.Format("2006-01-02T15:04:05Z")
	} else if len(to) == 10 {
		to += "T23:59:59Z"
	}

	limit := 20
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
		if limit > 100 {
			limit = 100
		}
	}

	body := map[string]interface{}{
		"start_time": from,
		"end_time":   to,
		"limit":      limit,
	}
	if rt, ok := args["request_type"].(string); ok && rt != "" {
		body["request_type"] = rt
	}

	// #2922 role-scoped reads. The AUTHORITATIVE enforcement is server-side:
	// the orchestrator resolves the caller's scope from the validated role +
	// identity this session forwards over the proxy-auth channel (see
	// mcpProxyToOrchestrator) and applies an exact-match SQL predicate. The
	// injection below is the agent-plane belt on top of that: a non-admin's
	// request body always carries their OWN identity as the user_email
	// filter — a caller-supplied user_email argument is honored only for
	// admin/owner (widening-by-argument is structurally impossible for
	// everyone else). session.userEmail is never empty (canonical pseudo-
	// identity fallback), so the filter always narrows.
	if sessionCanReadTenant(session) {
		if ue, ok := args["user_email"].(string); ok && ue != "" {
			body["user_email"] = ue
		}
	} else {
		body["user_email"] = session.userEmail
	}

	resp, err := mcpProxyToOrchestrator(session, "POST", "/api/v1/audit/search", body)
	if err != nil {
		return nil, fmt.Errorf("audit search failed: %w", err)
	}

	// Trim response to keep output size manageable. The orchestrator returns
	// full request/response payloads per event which can be 10KB+ each.
	// Strip large fields and keep only what's useful for debugging/compliance.
	if respMap, ok := resp.(map[string]interface{}); ok {
		if entries, ok := respMap["entries"].([]interface{}); ok {
			for i, entry := range entries {
				if e, ok := entry.(map[string]interface{}); ok {
					delete(e, "request_body")
					delete(e, "response_body")
					delete(e, "raw_request")
					delete(e, "raw_response")
					if q, ok := e["query"].(string); ok && len(q) > 200 {
						e["query"] = q[:200] + "...(truncated)"
					}
					entries[i] = e
				}
			}
			respMap["entries"] = entries
		}
	}

	return resp, nil
}

func mcpProxyToAgent(session *mcpSession, method, url string, body interface{}) (interface{}, error) {
	var reqBody io.Reader
	if body != nil {
		bodyBytes, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		reqBody = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequest(method, url, reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	// v9 identity wire (ADR-052 §5 / ADR-053 §Step 2): X-Client-ID is the
	// canonical credential identity; X-Tenant-ID is the deprecated alias.
	// X-Org-ID is the RLS boundary (Phase 4 + future Phase 8 RLS roll-in).
	req.Header.Set("X-Tenant-ID", session.tenantID)
	req.Header.Set("X-Client-ID", session.clientID)
	req.Header.Set("X-Org-ID", session.orgID)
	// Basic auth required by the Orchestrator's audit handler even when proxied
	// through the Agent. In community mode any credentials work.
	req.SetBasicAuth(session.clientID, "internal")

	// Use internal service auth for Agent-internal calls
	if proxyTokenGenerator != nil {
		req.Header.Set("X-Axonflow-Proxy-Auth", serviceauth.GetInternalServiceToken(proxyTokenGenerator))
	}

	resp, err := orchestratorHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agent request failed: %w", err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, mcpMaxResponseBody)
	respBody, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("agent returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return string(respBody), nil
	}
	return result, nil
}

// errLoopbackUnsigned refuses a loopback read an ENTERPRISE agent cannot sign:
// without the internal-service secret it would reach the route as an
// unauthenticated caller. Community and Community-SaaS admit the public
// fallback token instead, so the refusal does not apply there (#4265).
var errLoopbackUnsigned = fmt.Errorf("this agent has no %s configured, so it cannot sign its read of its own policy routes; set it to the value the orchestrator and the customer portal use", serviceauth.SecretEnvVar)

// errLoopbackUnscoped refuses a loopback read for a session with no tenant or
// organization: the internal service would be scoped to a default instead of
// the session (#4265).
var errLoopbackUnscoped = errors.New("this MCP session carries no tenant or organization to scope the agent's read of its own policy routes to")

// mcpProxyToLocal makes an HTTP call to the Agent's own endpoints (localhost).
// Used for read-only endpoints like static policies that don't need a body.
//
// The call carries the internal-service credential internalServiceHints reads
// (auth.go), signed as the sibling forwarders sign the orchestrator's proxy
// header, and the session's tenant and organization, which the admitted
// internal service is scoped to: the read answers what the session's own
// credential would (#4265). Without the secret, or without the session's
// scope, it is refused rather than sent.
func mcpProxyToLocal(session *mcpSession, method, url string) (interface{}, error) {
	// Community and Community-SaaS ADMIT the public fallback token this call
	// falls back to (serviceauth.GetInternalServiceToken with no generator,
	// accepted by IsValidInternalServiceRequest under the allowFallback the
	// community arm sets, authenticator.go). The documented community
	// configuration ships no secret at all, so refusing here would turn a
	// working count into a partial answer on a shipped path. Enterprise admits
	// no fallback, so there the refusal stands: an unsigned read would reach
	// the route as an unauthenticated caller.
	if proxyTokenGenerator == nil && !isCommunityMode() && !isCommunitySaasMode() {
		return nil, errLoopbackUnsigned
	}
	if session.tenantID == "" || session.orgID == "" {
		return nil, errLoopbackUnscoped
	}
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	// v9 identity wire (ADR-052 §5): forward all three so local proxy
	// callees can read either alias during compat.
	req.Header.Set("X-Tenant-ID", session.tenantID)
	req.Header.Set("X-Client-ID", session.clientID)
	req.Header.Set("X-Org-ID", session.orgID)
	req.Header.Set(serviceauth.ServiceIDHeader, serviceauth.ClientID)
	req.Header.Set(serviceauth.ServiceTokenHeader, serviceauth.GetInternalServiceToken(proxyTokenGenerator))

	resp, err := orchestratorHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("local request failed: %w", err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, mcpMaxResponseBody)
	respBody, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("agent returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return string(respBody), nil
	}
	return result, nil
}

// =============================================================================
// Plugin Batch 1 (ADR-044 + ADR-043) MCP tool handlers.
// Reviewer-caught: pre-existing PR shipped the HTTP endpoints but forgot to
// register these MCP tools even though plugin messages point users to them.
// =============================================================================

// mcpToolExplainDecision proxies to GET /api/v1/decisions/:id/explain.
func mcpToolExplainDecision(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	decisionID, _ := args["decision_id"].(string)
	if decisionID == "" {
		return nil, fmt.Errorf("decision_id is required")
	}
	// url.PathEscape is used here to guard against IDs containing "/".
	path := "/api/v1/decisions/" + url.PathEscape(decisionID) + "/explain"
	resp, err := mcpProxyToOrchestrator(session, "GET", path, nil)
	if err != nil {
		return nil, fmt.Errorf("explain decision failed: %w", err)
	}
	return resp, nil
}

// errOverrideWriteRetired is what the create_override and delete_override tools
// answer from v11 (#4252, PRD v11 §1.5): the freeze's code and remedy, rendered
// here rather than proxied, so the caller reads the code instead of a flattened
// "orchestrator returned 409" string. The remedy loses only its closing full
// stop: a Go error string does not end in punctuation (staticcheck ST1005),
// because a caller may wrap it.
var errOverrideWriteRetired = errors.New(legacyfreeze.ErrCode + ": " + strings.TrimSuffix(legacyfreeze.OverrideMessage, "."))

// mcpToolCreateOverride answers the v11 freeze. The shared-identity refusal
// answers first (#2896, #3077), as the orchestrator route's identity guard does
// in the #4279 order: a session attributed to the client-shared pseudo-identity
// is told what is wrong with its identity, and a session with a real one is told
// where the write went.
func mcpToolCreateOverride(session *mcpSession, _ map[string]interface{}) (interface{}, error) {
	if isClientSharedPseudoIdentity(session.userEmail) {
		return nil, errSharedIdentityRefusal(session, "per-user session overrides")
	}
	return nil, errOverrideWriteRetired
}

// mcpToolDeleteOverride answers the v11 freeze for every caller. It never carried
// the create path's shared-identity guard (#3077: community grants a tenant-wide
// revoke scope), and with the freeze no revoke is left for that guard to
// protect.
func mcpToolDeleteOverride(_ *mcpSession, _ map[string]interface{}) (interface{}, error) {
	return nil, errOverrideWriteRetired
}

// mcpToolListRecentDecisions proxies to GET /api/v1/decisions with the
// caller's filters, preserving the V1 429 upgrade envelope as a structured
// result so plugin hosts (Cursor / Claude / Codex / OpenClaw) can render the
// upgrade prompt — never swallow it as a generic error per
// feedback_429_no_upgrade_hint_is_conversion_gap.md.
//
// Does NOT use the shared mcpProxyToOrchestrator helper because that helper
// collapses every non-2xx into a Go error string, which would drop the
// envelope on the floor. This function does its own GET, branches on 429
// to return {envelope: ..., upgrade_required: true} as the result, and
// otherwise mirrors the orchestrator response directly.
func mcpToolListRecentDecisions(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	if orchestratorURL == "" {
		return nil, fmt.Errorf("orchestrator not configured")
	}

	query := url.Values{}
	if v, ok := args["since"].(string); ok && v != "" {
		query.Set("since", v)
	}
	if v, ok := args["decision"].(string); ok && v != "" {
		query.Set("decision", v)
	}
	if v, ok := args["policy_id"].(string); ok && v != "" {
		query.Set("policy_id", v)
	}
	if v, ok := args["tool_signature"].(string); ok && v != "" {
		query.Set("tool_signature", v)
	}
	// JSON numbers decode as float64 in encoding/json default mode; cast
	// to int for the query string. Negative / zero values are server-side
	// rejected (400) which we forward through.
	if v, ok := args["limit"].(float64); ok && v > 0 {
		query.Set("limit", fmt.Sprintf("%d", int(v)))
	}
	target := orchestratorURL + "/api/v1/decisions"
	if qs := query.Encode(); qs != "" {
		target += "?" + qs
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// v9 identity wire (ADR-052 §5 / ADR-053 §Step 2).
	req.Header.Set("X-Tenant-ID", session.tenantID)
	req.Header.Set("X-Client-ID", session.clientID)
	req.Header.Set("X-Org-ID", session.orgID)
	if session.userID != "" {
		req.Header.Set("X-User-ID", session.userID)
	}
	if session.userEmail != "" {
		req.Header.Set("X-User-Email", session.userEmail)
	}
	// #2753: forward the AI-tool session id alongside user identity so any
	// audit row the agent-side handler writes carries session attribution too.
	if session.clientSessionID != "" {
		req.Header.Set("X-Session-Id", session.clientSessionID)
	}
	// Forward the per-tenant SaaS Plugin tier so the orchestrator-side
	// resolveDecisionListTier picks Free or Hosted Starter correctly. The agent
	// captured this tier at authenticate time (the Hosted Starter
	// subscription, #4821); mcpSession persists it across the MCP session.
	if session.tier != "" {
		req.Header.Set(license.EffectiveTierHeader, license.EffectiveTierHeaderValue(license.Tier(session.tier)))
	}
	// #2922: validated per-user role over the trusted channel (see
	// mcpProxyToOrchestrator for the trust rationale) so listDecisionsHandler
	// resolves tenant-wide vs own-rows scope.
	if session.userRole != "" {
		req.Header.Set(sharedidentity.HeaderUserRole, session.userRole)
	}
	// ADR-052 §5: BasicAuth username is the credential identity (clientID),
	// not the tenant scope. Matches sibling forwarder mcpProxyToAgent at
	// line 1497 so all three orchestrator forwarders agree.
	req.SetBasicAuth(session.clientID, "internal")
	if proxyTokenGenerator != nil {
		req.Header.Set("X-Axonflow-Proxy-Auth", serviceauth.GetInternalServiceToken(proxyTokenGenerator))
	}

	resp, err := orchestratorHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("orchestrator request failed: %w", err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, mcpMaxResponseBody)
	respBody, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// 429 is the V1 cap-hit envelope path. Preserve the structured body
	// so the host LLM/UI can render upgrade.compare_url + the wording.
	// Wrap with `upgrade_required: true` so a host parser doesn't have
	// to introspect the limit_type field to know this is a paywall hit.
	if resp.StatusCode == http.StatusTooManyRequests {
		var envelope map[string]interface{}
		if jsonErr := json.Unmarshal(respBody, &envelope); jsonErr != nil {
			// Bare 429 with no envelope — pre-V1.1 deployment or a
			// transport-layer rejection. Surface the raw body so the
			// host gets at least the textual upgrade prompt.
			envelope = map[string]interface{}{"error": string(respBody)}
		}
		return map[string]interface{}{
			"upgrade_required": true,
			"envelope":         envelope,
		}, nil
	}

	if resp.StatusCode >= 400 {
		// Non-429 4xx/5xx — forward as a structured error string. Tests
		// covering 401/400 paths rely on this.
		return nil, fmt.Errorf("orchestrator returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result interface{}
	if jsonErr := json.Unmarshal(respBody, &result); jsonErr != nil {
		return string(respBody), nil
	}
	return result, nil
}

// mcpToolListOverrides proxies to GET /api/v1/overrides with query params.
func mcpToolListOverrides(session *mcpSession, args map[string]interface{}) (interface{}, error) {
	query := url.Values{}
	if policyID, ok := args["policy_id"].(string); ok && policyID != "" {
		query.Set("policy_id", policyID)
	}
	if includeRevoked, ok := args["include_revoked"].(bool); ok && includeRevoked {
		query.Set("include_revoked", "true")
	}
	path := "/api/v1/overrides"
	if qs := query.Encode(); qs != "" {
		path += "?" + qs
	}
	resp, err := mcpProxyToOrchestrator(session, "GET", path, nil)
	if err != nil {
		return nil, fmt.Errorf("list overrides failed: %w", err)
	}
	return resp, nil
}

// --- Internal Orchestrator Proxy ---

func mcpProxyToOrchestrator(session *mcpSession, method, path string, body interface{}) (interface{}, error) {
	if orchestratorURL == "" {
		return nil, fmt.Errorf("orchestrator not configured")
	}

	target := orchestratorURL + path

	var reqBody io.Reader
	if body != nil {
		bodyBytes, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		reqBody = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequest(method, target, reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	// v9 identity wire (ADR-052 §5 / ADR-053 §Step 2).
	req.Header.Set("X-Tenant-ID", session.tenantID)
	req.Header.Set("X-Client-ID", session.clientID)
	req.Header.Set("X-Org-ID", session.orgID)
	// Plugin Batch 1 endpoints (/api/v1/overrides, /api/v1/decisions/*)
	// require an authenticated user identity per ADR-044. Forward the
	// per-user identity captured at authenticate time — userID and
	// userEmail are now distinct so the orchestrator can scope explain
	// access control, historical hit count, and override ownership by
	// real caller rather than a shared synthetic ID.
	if session.userID != "" {
		req.Header.Set("X-User-ID", session.userID)
	}
	if session.userEmail != "" {
		req.Header.Set("X-User-Email", session.userEmail)
	}
	// #2753: forward the AI-tool session id so the orchestrator's
	// auditToolCallHandler persists it into audit_logs.session_id (sibling of
	// X-User-Email). Omitted when the caller didn't send X-Session-Id.
	if session.clientSessionID != "" {
		req.Header.Set("X-Session-Id", session.clientSessionID)
	}
	// #2922: forward the VALIDATED per-user role over the trusted proxy-auth
	// channel so the orchestrator's read handlers can resolve tenant-wide vs
	// own-rows scope. session.userRole is only ever non-empty when a per-user
	// token validated (authenticateMCPServerRequest) — never from a client
	// header — and this function builds a fresh request, so an inbound forged
	// role header can never ride along.
	if session.userRole != "" {
		req.Header.Set(sharedidentity.HeaderUserRole, session.userRole)
	}
	// Basic auth required by Orchestrator audit endpoints. ADR-052 §5: the
	// BasicAuth username is the credential identity (clientID), not the
	// tenant scope. Matches sibling forwarder mcpProxyToAgent (line 1497)
	// so all three orchestrator forwarders agree.
	req.SetBasicAuth(session.clientID, "internal")

	if proxyTokenGenerator != nil {
		req.Header.Set("X-Axonflow-Proxy-Auth", serviceauth.GetInternalServiceToken(proxyTokenGenerator))
	}

	resp, err := orchestratorHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("orchestrator request failed: %w", err)
	}
	defer resp.Body.Close()

	// Limit response body to prevent OOM
	limited := io.LimitReader(resp.Body, mcpMaxResponseBody)
	respBody, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("orchestrator returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return string(respBody), nil
	}
	return result, nil
}

// --- Response Helpers ---

func writeJSONRPCResult(w http.ResponseWriter, id interface{}, result interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}); err != nil {
		log.Printf("[MCP-Server] Failed to write JSON-RPC result: %v", err)
	}
}

func writeJSONRPCError(w http.ResponseWriter, id interface{}, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	if code == jsonRPCParseError || code == jsonRPCInvalidRequest {
		w.WriteHeader(http.StatusBadRequest)
	}
	if err := json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: message},
	}); err != nil {
		log.Printf("[MCP-Server] Failed to write JSON-RPC error: %v", err)
	}
}

func writeJSONRPCAuthError(w http.ResponseWriter, id interface{}, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", "Basic realm=\"AxonFlow MCP Server\"")
	w.WriteHeader(http.StatusUnauthorized)
	if err := json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: jsonRPCAuthError, Message: message},
	}); err != nil {
		log.Printf("[MCP-Server] Failed to write JSON-RPC auth error: %v", err)
	}
}

// writeMCPAuthUnavailable answers an authentication that could not be decided
// (a database or entitlement lookup failed) with 503 and Retry-After, never
// 401: a client discards its credential on 401, so a 401 for an outage signs
// every connected user out (#4781 review).
func writeMCPAuthUnavailable(w http.ResponseWriter, id interface{}, err error) bool {
	var authErr *AuthError
	if !errors.As(err, &authErr) || authErr.HTTPStatus != http.StatusServiceUnavailable {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "5")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: jsonRPCInternalError, Message: authErr.Message},
	})
	return true
}

func writeMCPPaymentRequired(w http.ResponseWriter, id interface{}, err error) bool {
	var authErr *AuthError
	if !errors.As(err, &authErr) || authErr.Code != "hosted_payment_required" {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Axonflow-Checkout-URL", authErr.CheckoutURL)
	w.WriteHeader(http.StatusPaymentRequired)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &jsonRPCError{Code: -32042, Message: authErr.Message, Data: map[string]any{
			"error": "hosted_payment_required", "checkout_url": authErr.CheckoutURL,
			"checkout_method": http.MethodPost, "tenant_id": authErr.TenantID,
		}},
	})
	return true
}

// writeMCPMonthlyLimitReached is the MCP form of the at-limit envelope
// (#5214): JSON-RPC -32043 and the X-Axonflow-Tier-Limit header, as the
// shipped plugins read them, with the envelope's message and its fields as
// the error's data.
func writeMCPMonthlyLimitReached(w http.ResponseWriter, id interface{}, envelope *hostedLimitEnvelope) {
	w.Header().Set("Content-Type", "application/json")
	limitType := "monthly_governed_events"
	rpcErr := &jsonRPCError{Code: -32043, Message: "Monthly hosted governance allowance reached."}
	if envelope != nil {
		limitType = envelope.LimitType
		rpcErr.Message = envelope.Message()
		rpcErr.Data = hostedLimitBody(*envelope)
		if envelope.isFreeDaily() {
			w.Header().Set("Retry-After", "300")
		}
	}
	w.Header().Set("X-Axonflow-Tier-Limit", limitType)
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: rpcErr})
}

func writeMCPEventIDConflict(w http.ResponseWriter, id interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0", ID: id,
		Error: &jsonRPCError{Code: -32044, Message: "This hosted event ID was already used for a different governance request."},
	})
}

func writeMCPEventIDUnverifiable(w http.ResponseWriter, id interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0", ID: id,
		Error: &jsonRPCError{Code: -32044, Message: hostedEventIDUnverifiableMessage},
	})
}

// writeMCPAuthRateLimited answers a credential the pre-credential per-minute
// limiter refused with a 429, its Retry-After and the per-minute envelope
// (#4261). Before #4261 that refusal was flattened into the 401
// "Authentication required", which reads as a bad credential, not a limit.
// For every other error it writes nothing and returns false.
func writeMCPAuthRateLimited(w http.ResponseWriter, id interface{}, err error) bool {
	var authErr *AuthError
	if !errors.As(err, &authErr) || authErr.HTTPStatus != http.StatusTooManyRequests {
		return false
	}
	retrySecs, convErr := strconv.Atoi(authErr.RetryAfter)
	if convErr != nil || retrySecs < 1 {
		retrySecs = 60
	}
	writeMinuteRateLimitErrorJSONRPC(w, id, "", "", authErr.Limit, retrySecs)
	return true
}
