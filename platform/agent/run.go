// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// Build trigger: Test AWS OIDC authentication for GitHub Actions

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/lib/pq" // PostgreSQL driver
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/cors"

	"axonflow/platform/agent/circuitbreaker"
	"axonflow/platform/agent/hitl"
	"axonflow/platform/agent/license"
	"axonflow/platform/agent/marketplace"
	"axonflow/platform/agent/node_enforcement"
	"axonflow/platform/agent/telemetry"
	"axonflow/platform/common/usage"
	"axonflow/platform/decision/contract"
	"axonflow/platform/orchestrator/cost"
	"axonflow/platform/shared/anchoredenforcer"
	"axonflow/platform/shared/deploymode"
	"axonflow/platform/shared/edition"
	"axonflow/platform/shared/heartbeat"
	"axonflow/platform/shared/idempotency"
	sharedidentity "axonflow/platform/shared/identity"
	"axonflow/platform/shared/licence/awsmp"
	"axonflow/platform/shared/licence/lapsegate"
	logutil "axonflow/platform/shared/logger"
	sharedpolicy "axonflow/platform/shared/policy"
	"axonflow/platform/shared/retiredenv"
	"axonflow/platform/shared/secretenv"
	"axonflow/platform/shared/serviceauth"
)

// AxonFlow Agent - Authentication, Authorization & Static Policy Enforcement Gateway
// This service sits between clients and the AxonFlow Orchestrator

// envIntDefault parses an integer env var, returning the default on missing
// or invalid values (logs a warning so a typo in the override doesn't
// silently fall through to defaults). Centralised so circuit-breaker
// thresholds, future numeric knobs, and the existing bespoke parsers can
// share one bug-for-bug consistent fallback path.
func envIntDefault(key string, def int) int {
	raw := os.Getenv(key)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("[Env] WARNING: %s=%q is not a valid int, using default %d: %v", key, raw, def, err)
		return def
	}
	return v
}

// isCommunityMode reports whether this process runs the Community posture.
//
// The DEFINITION lives in platform/shared/deploymode. Until #3713 it was
// written out here, byte-identically in platform/orchestrator/run.go, and a
// third time in platform/shared/corspolicy - so the contract (exactly one
// token, no trim, no case-fold, unset fails closed) and its #3096 history were
// stated three times and were free to drift. deploymode.IsCommunityPosture
// carries all of it now; this is a local name for the shared answer, not a
// second decision.
//
// It is kept as a package-local helper because 100-odd call sites read better
// for it and because platform/shared/corspolicy cannot import a package main.
func isCommunityMode() bool {
	return deploymode.CurrentIsCommunityPosture()
}

// isCommunitySaasMode returns true when running as the shared community SaaS
// server: no Ed25519 license, but registration credentials ARE required, rate
// limits are enforced (20/min + 500/day), Ollama only. Intentionally NOT in
// isCommunityMode's true set.
//
// Same story as isCommunityMode: three copies before #3713 (here,
// platform/orchestrator/run.go, and platform/orchestrator/llm/bootstrap.go,
// which wrote the comparison inline rather than calling either).
func isCommunitySaasMode() bool {
	return deploymode.CurrentIsCommunitySaasPosture()
}

// selfHostedEnterpriseServicesEnabled reports whether this process owns the
// self-hosted Enterprise schema. The AxonFlow-operated Community SaaS fleet
// deliberately runs the Enterprise binary for hosted features, but applies
// the migrations/community-saas schema rather than migrations/enterprise.
// Starting services backed only by Enterprise tables in that posture turns a
// healthy boot into recurring missing-relation errors and can make governed
// requests fail after they clear the paid gate.
func selfHostedEnterpriseServicesEnabled() bool {
	return !isCommunitySaasMode()
}

// getDeploymentOrgID returns the canonical deployment org_id from the ORG_ID env var.
// This is the single source of truth for org identity — set at deployment time in
// docker-compose or platform config. License org_id must match this value.
// Defaults to "local-dev-org" if not set — matches docker-compose.yml default.
// This default MUST NOT change across versions — existing installs rely on the
// implicit value for data continuity via the RLS org_id column.
func getDeploymentOrgID() string {
	orgID := os.Getenv("ORG_ID")
	if orgID == "" {
		return "local-dev-org"
	}
	return orgID
}

// getDeploymentKind returns the deployment-kind signal ("dev" or "production")
// from the DEPLOYMENT_KIND env var. Issue #2320 — defense-in-depth for migration
// 094's Pass-2 backfill: distinguishing dev-default (legitimate local
// docker-compose / community-mode) from prod-forgot-ORG_ID (operator deployed
// to a real stack without setting ORG_ID → getDeploymentOrgID() falls back to
// 'local-dev-org' → Pass-2 would silently stamp historical empty-org_id rows
// across 9 audit tables with the dev sentinel, forward-only + unrecoverable).
//
// CFN templates set DEPLOYMENT_KIND=production on agent + orchestrator task
// defs. docker-compose.yml + docker-compose.enterprise.yml default to "dev".
// Unset → "dev" (matches the docker-compose default; on prod a missing CFN env
// is itself a misconfiguration and the migration 094 precondition is the
// catcher of last resort).
func getDeploymentKind() string {
	kind := os.Getenv("DEPLOYMENT_KIND")
	if kind == "" {
		return "dev"
	}
	return kind
}

// openMigrationDB opens the migration connection WITH a server-message handler.
//
// database/sql's plain Open discards every NOTICE and WARNING the server sends:
// lib/pq only delivers them through pq.ConnectorWithNoticeHandler, and nothing
// on this path installed one. Migrations tell their entire diagnostic story
// through RAISE NOTICE / RAISE WARNING — how many owner assignments were
// backfilled, which orgs were left without one and need the break-glass
// endpoint, and the RLS canaries in core/149 and core/151 that report the
// migration role cannot see `organizations` at all — and none of it has ever
// reached the agent log. A migration that "warns" into a connection that throws
// warnings away is not a signal; it is the silent failure it was written to
// prevent, one layer down.
//
// Errors are NOT routed here: a failed migration comes back through Exec and
// run.go log.Fatalf's on it. This is for the messages that accompany a
// SUCCESSFUL apply, which are exactly the ones that were being lost.
func openMigrationDB(dbURL string) (*sql.DB, error) {
	base, err := pq.NewConnector(dbURL)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(pq.ConnectorWithNoticeHandler(base, func(n *pq.Error) {
		if n == nil {
			return
		}
		// WARNING is the only elevated severity that can arrive here: lib/pq
		// dispatches this handler on NoticeResponse ('N') only, and an
		// ErrorResponse ('E') goes to the error path instead — which is why the
		// note above says errors are not routed here. Listing ERROR/FATAL/PANIC
		// arms would be dead code contradicting that.
		//
		// Prefixed distinctly because a migration WARNING means the apply
		// SUCCEEDED but did less than it claims, which is the case an operator
		// must not scroll past.
		if n.Severity == "WARNING" {
			log.Printf("⚠️  [migration %s] %s", n.Severity, n.Message)
			return
		}
		log.Printf("[migration %s] %s", n.Severity, n.Message)
	}))
	// set_config(..., false) is scoped to a PostgreSQL session. The three
	// migration settings and every migration Exec must use the same connection.
	db.SetMaxOpenConns(1)
	return db, nil
}

// setMigrationSessionVars seeds the Postgres session GUCs that downstream
// migration SQL reads via current_setting():
//
//   - app.db_password: required by migration 017's dblink_exec call to
//     create the Grafana database outside transaction context.
//   - app.deployment_org_id: required by migration 094 Pass-2 to backfill
//     empty-org_id audit rows from ORG_ID rather than silently stamping
//     the 'local-dev-org' default.
//
// Migration 094 raises an EXCEPTION ONLY when this GUC is NULL/empty AND
// any non-cs_* empty-org_id row exists (catches the regression where
// run.go skips this helper entirely). When the GUC is 'local-dev-org'
// the migration accepts it (legitimate dev/community-mode default) but
// emits a RAISE WARNING so operators running against real deployments
// see a paper trail. See commit ac704a5d on PR #2309 for the narrowing
// rationale and the follow-up issue tracking proper dev/prod detection
// via an app.deployment_kind GUC.
//
// Errors are logged and returned. RunMigrations refuses to report ready when
// any required setting failed, even if no pending SQL happened to read it.
// buildAPICallClientID returns the credential identity that downstream
// usage_events.client_id rows should carry, per ADR-052 §5 (this is
// client.ClientID — the api_key_id for API-keyed callers post Fix 4 of
// PR #2309 — NOT client.ID which is the legacy compat org_id).
//
// Extracted so the field-mapping has a single mutation-testable surface:
// asserting on `client.ClientID` directly in a test is tautological (the
// test reads back the value it just wrote into the struct). Routing
// both the test AND run.go's usage.APICallEvent construction through
// this helper means reverting the helper's return expression fails the
// test.
//
// Residual: removing the helper call at the RecordAPICall site and
// inlining client.ID directly is NOT caught by the helper test —
// closing that would require driving the handler with a mock recorder.
func buildAPICallClientID(client *Client) string {
	return client.ClientID
}

// stampAuthContext is the canonical AuthResult → request-context mapping
// for authenticated request handlers that bypass apiAuthMiddleware
// (chiefly clientRequestHandler for the /api/request body-style endpoint).
//
// ADR-052 §5: ContextKeyClientID is the credential identity (api_key_id for
// API-keyed callers post Fix 4 of PR #2309), not the org boundary — see the
// contract docstring on auth.go:505-507. apiAuthMiddleware (auth.go:658-661)
// stamps four keys (TenantID, OrgID, ClientID, AuthKind); this helper must
// stamp the same four so callers that build the context directly from
// *Client + AuthKind agree with the middleware path. Issue #2319 (preserved
// by PR #2315's extraction) — AuthKind was missing, leaving AuthKindFromContext
// to silently return the default AuthKindEnterprise for body-auth requests.
//
// Extracted (R3 finding F1-A on PR #2309's gap-closure train) so a single
// unit test can mutation-prove the invariant without driving the full
// HTTP handler. Also picks up telemetry tenant identity so the outer
// telemetry middleware's per-request container is non-empty.
func stampAuthContext(ctx context.Context, client *Client, kind AuthKind) context.Context {
	ctx = context.WithValue(ctx, ContextKeyTenantID, client.TenantID)
	ctx = context.WithValue(ctx, ContextKeyOrgID, client.OrgID)
	ctx = context.WithValue(ctx, ContextKeyClientID, client.ClientID)
	ctx = context.WithValue(ctx, ContextKeyAuthKind, kind)
	SetTelemetryTenantID(ctx, client.TenantID)
	return ctx
}

func setMigrationSessionVars(db *sql.DB, dbPassword, deploymentOrgID, deploymentKind string) error {
	var firstErr error
	if _, err := db.Exec("SELECT set_config('app.db_password', $1, false)", dbPassword); err != nil {
		log.Printf("⚠️  Failed to set session variable app.db_password: %v", err)
		firstErr = fmt.Errorf("set app.db_password: %w", err)
	} else {
		log.Println("✅ Set app.db_password session variable for dblink migrations")
	}
	if _, err := db.Exec("SELECT set_config('app.deployment_org_id', $1, false)", deploymentOrgID); err != nil {
		log.Printf("⚠️  Failed to set session variable app.deployment_org_id: %v", err)
		if firstErr == nil {
			firstErr = fmt.Errorf("set app.deployment_org_id: %w", err)
		}
	} else {
		log.Printf("✅ Set app.deployment_org_id=%s session variable for migration 094 backfill", deploymentOrgID)
	}
	if _, err := db.Exec("SELECT set_config('app.deployment_kind', $1, false)", deploymentKind); err != nil {
		log.Printf("⚠️  Failed to set session variable app.deployment_kind: %v", err)
		if firstErr == nil {
			firstErr = fmt.Errorf("set app.deployment_kind: %w", err)
		}
	} else {
		log.Printf("✅ Set app.deployment_kind=%s session variable for migration 094 prod-safety precondition (#2320)", deploymentKind)
	}
	// Paper trail (#2320): if DEPLOYMENT_KIND was unset on the agent process,
	// the migration runner will treat this as `dev`. That's correct for local
	// docker-compose + community-mode, but on a real stack this means CFN
	// drift — log a WARNING so operators see it in container logs.
	if os.Getenv("DEPLOYMENT_KIND") == "" {
		log.Println("⚠️  DEPLOYMENT_KIND env unset — defaulted to 'dev'. On real deployments this should be 'production' (CFN templates set it; if you see this on a non-dev stack, the task definition is drifted).")
	}
	return firstErr
}

// promoteDeploymentOrgTier upserts the deployment org's organizations row to
// the licensed tier / max_nodes / expires_at via the SECURITY DEFINER helper
// promote_deployment_org_license_returning (#2535, #4007). The durable fix for
// the agent storing the parsed license tier in-memory only: the portal,
// node-limit enforcement, and compliance-evidence paths read organizations.tier
// from the DB, which migration 094 seeds 'Community' (ON CONFLICT DO NOTHING)
// and nothing else promotes.
//
// The write is issued as `SELECT ... FROM promote_deployment_org_license_returning(...)`
// (#4007 moved the row-reporting body under that name; the old name remains as
// a VOID forwarder so older binaries keep working) so it
// executes as the function's OWNER — the migration/table-owning role, which
// bypasses FORCE RLS on organizations (mig 103). This is the same RLS-safe
// posture register_org (mig 104) relies on, and it means a raw INSERT/UPDATE
// here under AXONFLOW_DB_USE_APP_ROLE (axonflow_app_role is NOBYPASSRLS, so mig
// 103 would reject it) is avoided. The helper's ON CONFLICT DO UPDATE ... WHERE
// (tier|max_nodes|expires_at) IS DISTINCT FROM EXCLUDED guard makes a re-boot
// with the same license a no-op (no error, no flapping).
//
// Failures are logged, NOT fatal: the agent's in-memory tier (and /health) are
// already correct, so a transient DB hiccup here must not crash the agent — the
// next boot re-attempts the sync.
//
// #3957 item 1: it now READS THE ROW BACK. "The write did not error" is not the
// same claim as "the row holds the licensed values", and the gap between them
// is where a licensed deployment sits at Community/2-nodes with nothing saying
// so — see license_tier_sync.go for why that outranks every other item on that
// audit, and for the mig-117 shape in which this call SUCCEEDS having written
// nothing.
func promoteDeploymentOrgTier(db *sql.DB, orgID, tier string, maxNodes int, expiresAt time.Time) {
	want := licenseSyncValues{Tier: tier, MaxNodes: maxNodes, ExpiresAt: expiresAt}

	// ONE CALL. The helper writes and then reports the row from INSIDE its own
	// SECURITY DEFINER body (core/175), so the read has the write's privileges
	// rather than this connection's - see license_tier_sync.go for why a SELECT
	// issued here instead would rest on a FORCE RLS precondition nobody has
	// measured.
	got, gotRow, callErr := promoteAndReadDeploymentOrgLicense(db, orgID, want)
	publishLicenseSync(verifyLicenseSync(want, got, gotRow, callErr), orgID)
}

// Internal service URLs - auto-discovered based on environment (ADR-024: Single Entry Point)
// Docker Compose services communicate via service names on the axonflow-network.
// No configuration required - the Agent detects Docker and uses appropriate URLs.
const (
	// DefaultOrchestratorURL is the internal URL for the Orchestrator service in Docker
	DefaultOrchestratorURL = "http://axonflow-orchestrator:8081"

	// DefaultPortalURL is the internal URL for the Customer Portal service in Docker
	// Service name: axonflow-customer-portal, internal port: 8080 (mapped to 8082 externally)
	DefaultPortalURL = "http://axonflow-customer-portal:8080"

	// LocalOrchestratorURL is used for local development without Docker
	LocalOrchestratorURL = "http://localhost:8081"

	// LocalPortalURL is used for local development without Docker
	LocalPortalURL = "http://localhost:8082"
)

// Configuration
var (
	// JWT_SECRET feeds straight into HMAC-SHA256. Trim via secretenv.Get
	// so an SM-resolved value with trailing whitespace doesn't produce a
	// silently-different signature than what the orchestrator computes
	// from the same logical secret.
	jwtSecret              = []byte(secretenv.Get("JWT_SECRET"))
	orchestratorURL        = getOrchestratorURL()         // Auto-discovered based on environment
	authDB                 *sql.DB                        // Database for Option 3 authentication
	usageDB                *sql.DB                        // Database for usage metering
	meteringService        *marketplace.MeteringService   // AWS Marketplace metering
	costService            *cost.Service                  // Cost tracking and budget enforcement (Issue #1082)
	circuitBreakerInstance *circuitbreaker.CircuitBreaker // Circuit breaker for auto-trip on error/violation thresholds (#1176)
	// mcpHITLService is the long-lived HITL service the MCP-tool dispatcher
	// reuses for `axonflow_request_approval`. Wiring it here (rather than
	// constructing a new Service per call) means the MCP-tool path inherits
	// the same tier gate, validation, history-write, and pending-cap logic
	// the HTTP handler path uses — single chokepoint, no parallel
	// enforcement layers to drift.
	mcpHITLService *hitl.Service
	// decisionTracerProvider holds the OTel-backed DecisionTracer wired
	// at boot (#2426 WS4). When AXONFLOW_OTEL_ENDPOINT is unset, the
	// provider's Tracer is the noop impl — handlers can call
	// RecordDecision unconditionally without nil-checks. Provider is
	// kept around so Run() can flush spans during graceful shutdown.
	decisionTracerProvider *telemetry.Provider
	// mcpIdempStore is the long-lived idempotency Store used by handlers
	// that authenticate inside their own body (mcp/check-input, hitl/queue
	// via the SetIdempotencyWrap shim). Wired in run.go after the admin
	// pool is opened. nil-safe — handlers tolerate a nil store as a
	// pass-through. Read-only after wiring.
	mcpIdempStore *idempotency.Store
	// decisionChainTracker is the WRITING per-record-signing tracker (#2732,
	// FU-1 of epic #2716). It signs (Ed25519) and prev_hash-chains every live
	// decision into decision_chain so the verify endpoints prove authorship of
	// REAL traffic, not just synthetic records. Distinct from
	// decisionTracerProvider above: that is OTel telemetry, this is the
	// non-repudiation signing chain (#2722). Wired in run.go after usageDB is
	// open; the SAME instance also backs the /api/v1/audit/*/verify endpoints.
	// nil-safe: recordSignedDecision is a no-op when this is nil (DB-less
	// deployments), so no handler needs a nil-check. Signing happens in the
	// tracker's async workers, OFF the decision hot path.
	decisionChainTracker *DecisionChainTracker
)

// categorySecurityAdmin is the seeded sys_admin_* rows' category (core/031),
// which shared/policy has no constant for: its CategoryAdminAccess spells
// "admin-access", a mismatch #3323 owns. #4253 admits it on /api/request alone;
// legacycompile's proxyAdmission says why.
const categorySecurityAdmin sharedpolicy.PolicyCategory = "security-admin"

// proxyPolicyCategories is the set of policy categories evaluated for proxy requests.
// Read by proxyDetectorPass, which /api/request and its preview share.
//
// #2965: the PII portion is sourced from sharedpolicy.AllTextPIICategories() (the
// single canonical pii-* list) rather than hand-listed here — the old hand list
// omitted pii-indonesia, so the KTP/NIK policy was filtered out BEFORE evaluation
// on this plane and a matching query was silently ungoverned under every posture.
//
// #3529: the COMPLIANCE portion is sourced from sharedpolicy.AllComplianceCategories()
// for the same reason: the hand list dropped compliance-gdpr and compliance-hipaa.
//
// #4131: sharedpolicy.LegacyTemplateCategories() admits the organization template's
// DROP/TRUNCATE, SQL-injection and PII rows, whose v10 categories core/127 never
// canonicalised; without it this plane filtered all eight out before evaluation.
//
// #4253: categorySecurityAdmin admits the four sys_admin_* rows, whose stored
// block the route's retired second pass enforced and legacycompile now binds on
// this plane (PlaneSpec.EnforcesRetiredTierPassRead). The organization template's
// nine rows that rule also keeps are admitted already, by the compliance and
// LegacyTemplateCategories portions above.
var proxyPolicyCategories = append(append(append([]sharedpolicy.PolicyCategory{
	sharedpolicy.CategorySecuritySQLi,
	sharedpolicy.CategorySecurityDangerous,
	sharedpolicy.CategoryAdminAccess,
	categorySecurityAdmin,
	sharedpolicy.CategorySensitiveData,
}, sharedpolicy.AllComplianceCategories()...), sharedpolicy.AllTextPIICategories()...), sharedpolicy.LegacyTemplateCategories()...)

// Prometheus metrics
var (
	promRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "axonflow_agent_requests_total",
			Help: "Total number of requests processed by the agent",
		},
		[]string{"status"},
	)
	promRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "axonflow_agent_request_duration_milliseconds",
			Help:    "Request duration in milliseconds",
			Buckets: []float64{1, 2, 5, 10, 20, 50, 100, 200, 500},
		},
		[]string{"type"},
	)
	promPolicyEvaluations = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "axonflow_agent_policy_evaluations_total",
			Help: "Total number of policy evaluations",
		},
	)
	promBlockedRequests = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "axonflow_agent_blocked_requests_total",
			Help: "Total number of blocked requests",
		},
	)
)

func init() {
	// Register Prometheus metrics
	prometheus.MustRegister(promRequestsTotal)
	prometheus.MustRegister(promRequestDuration)
	prometheus.MustRegister(promPolicyEvaluations)
	prometheus.MustRegister(promBlockedRequests)
}

// AgentMetrics tracks real performance metrics
type AgentMetrics struct {
	mu sync.RWMutex

	// Request counters
	totalRequests   int64
	successRequests int64
	failedRequests  int64
	blockedRequests int64

	// Latency tracking (in nanoseconds)
	latencies     []int64
	lastLatencies []int64 // Keep last 1000 for P99 calculation

	// Throughput
	startTime     time.Time
	lastResetTime time.Time

	// Policy evaluation metrics (end-to-end by policy type)
	staticPolicyLatencies  []int64
	dynamicPolicyLatencies []int64

	// Per-stage timing metrics (in milliseconds)
	authTimings         []int64 // Client + user validation + tenant check
	staticPolicyTimings []int64 // Static policy evaluation only
	networkTimings      []int64 // Agent → Orchestrator network time

	// Request type breakdown (for detailed analysis)
	requestTypeCounters map[string]*RequestTypeMetrics

	// Connector-specific metrics
	connectorMetrics map[string]*ConnectorMetrics

	// Error tracking for error rate calculation
	errorTimestamps []time.Time // Track recent error timestamps for rate calculation

	// Health status tracking
	healthCheckPassed bool
	consecutiveErrors int64
}

// RequestTypeMetrics tracks metrics per request type (sql, llm_chat, rag_search, mcp-query)
type RequestTypeMetrics struct {
	TotalRequests   int64
	SuccessRequests int64
	FailedRequests  int64
	BlockedRequests int64
	Latencies       []int64 // Last 1000 latencies in ms
}

// ConnectorMetrics tracks metrics per MCP connector
type ConnectorMetrics struct {
	ConnectorName   string
	TotalRequests   int64
	SuccessRequests int64
	FailedRequests  int64
	Latencies       []int64 // Last 1000 latencies in ms
	LastError       string
	LastErrorTime   time.Time
}

// Global metrics instance
var agentMetrics *AgentMetrics

// Client request structures
type ClientRequest struct {
	Query       string                 `json:"query"`
	UserToken   string                 `json:"user_token"`
	ClientID    string                 `json:"client_id"`
	RequestType string                 `json:"request_type"`       // "sql", "llm_chat", "rag_search"
	SkipLLM     bool                   `json:"skip_llm,omitempty"` // Skip LLM calls for hourly tests
	Context     map[string]interface{} `json:"context"`
	PlanID      string                 `json:"plan_id,omitempty"` // For execute-plan requests
	Media       []MediaContentRequest  `json:"media,omitempty"`   // Optional media (images) for multimodal governance
	// RequestID is minted by the Agent after authentication and is never read
	// from client JSON. It binds the Orchestrator forward, canonical usage row
	// and governed-model receipt to one identifier.
	RequestID string `json:"-"`

	// recordPrompt is the query as a record of this request must store it,
	// masked by this process's detectors (the installed packs' included), for
	// the Orchestrator to store if it refuses or fails the forward (#4726,
	// sharedidentity.HeaderRecordPrompt). Unexported: client JSON cannot set it.
	recordPrompt string
}

// MediaContentRequest represents a media item in the client API request.
type MediaContentRequest struct {
	Source     string `json:"source"`                // "base64" or "url"
	Base64Data string `json:"base64_data,omitempty"` // Base64-encoded image data
	URL        string `json:"url,omitempty"`         // Image URL
	MIMEType   string `json:"mime_type"`             // e.g., "image/jpeg"
}

type ClientResponse struct {
	Success                bool                        `json:"success"`
	Data                   interface{}                 `json:"data,omitempty"`
	Result                 string                      `json:"result,omitempty"`   // For multi-agent planning - MUST match SDK type
	PlanID                 string                      `json:"plan_id,omitempty"`  // For multi-agent planning
	Steps                  []interface{}               `json:"steps,omitempty"`    // For multi-agent planning - workflow steps
	Metadata               map[string]interface{}      `json:"metadata,omitempty"` // For multi-agent planning - MUST match SDK type
	Error                  string                      `json:"error,omitempty"`
	Code                   string                      `json:"code,omitempty"` // #4276: a tier-limit refusal's ERR_TIER_LIMIT_<DIMENSION> (writeTierLimitClientRefusal)
	Blocked                bool                        `json:"blocked"`
	BlockReason            string                      `json:"block_reason,omitempty"`
	PolicyInfo             *PolicyEvaluationInfo       `json:"policy_info,omitempty"`
	BudgetInfo             *BudgetInfo                 `json:"budget_info,omitempty"`    // Issue #1082: Budget enforcement status
	MediaAnalysis          interface{}                 `json:"media_analysis,omitempty"` // Media governance analysis results
	RequestID              string                      `json:"request_id,omitempty"`
	TraceID                string                      `json:"trace_id,omitempty"`
	ProviderInfo           map[string]interface{}      `json:"provider_info,omitempty"`
	AuthenticatedPrincipal *AuthenticatedPrincipalInfo `json:"authenticated_principal,omitempty"`
	UsageReceipt           *ModelUsageReceipt          `json:"usage_receipt,omitempty"`
}

type PolicyEvaluationInfo struct {
	// MatchedPolicies lists the IDs of policies that matched the request.
	// This is the canonical field and what callers should consume going forward.
	MatchedPolicies []string `json:"matched_policies"`
	// PoliciesEvaluated is a backward-compatibility alias that emits the same
	// list under the historical (mislabeled) field name. The original name
	// suggested "every policy the engine ran against the input", but the
	// value has always been the matched-policies list. Keep it populated for
	// existing SDK / dashboard consumers; new code should read MatchedPolicies.
	// TODO(deprecation): drop this on the next major release.
	PoliciesEvaluated []string `json:"policies_evaluated"`
	StaticChecks      []string `json:"static_checks"`
	ProcessingTime    string   `json:"processing_time"`
	TenantID          string   `json:"tenant_id"`
	// CodeArtifact contains metadata about detected code in LLM responses
	// Part of Issue #761: Governed Code Generation
	CodeArtifact *CodeArtifactMetadata `json:"code_artifact,omitempty"`
}

// User represents authenticated user information.
//
// v9 Phase 8 #2384 PR-C1: OrgID is the multi-tenant scope key needed by
// RLS-aware downstream writes (policy_metrics, policy_violations,
// agent_audit_logs). Populated alongside TenantID by the authenticate
// middleware.
type User struct {
	ID          int      `json:"id"`
	Email       string   `json:"email"`
	Name        string   `json:"name"`
	Department  string   `json:"department"`
	Role        string   `json:"role"`
	Region      string   `json:"region"`
	Permissions []string `json:"permissions"`
	TenantID    string   `json:"tenant_id"`
	OrgID       string   `json:"org_id"`

	// TokenClaims is the VERIFIED claim set of the per-user token this user
	// was resolved from, carried solely so the ADR-065 identity compatibility
	// adapter (#3550) can build the credential it verifies realm policy over.
	// Empty for every path that synthesizes a user without a token.
	//
	// `json:"-"` IS LOAD-BEARING. This struct is marshalled into the body of
	// the agent's governed forward to the orchestrator (forwardToOrchestrator)
	// and into several handler responses. Serializing the raw claims would put
	// a token's contents on a wire they have never been on, and would change
	// the request body byte-for-byte with the adapter switched OFF - which is
	// exactly the guarantee this change is required to keep.
	//
	// It is also not an authorization input anywhere: every field this plane
	// decides on is already resolved into the exported fields above.
	TokenClaims map[string]any `json:"-"`
}

// recordLatency adds a latency measurement to the appropriate buckets
func (m *AgentMetrics) recordLatency(latencyMs int64, policyType string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Add to general latencies (for overall P99 calculation)
	m.latencies = append(m.latencies, latencyMs)

	// Keep only last 1000 entries for P99 calculation
	if len(m.lastLatencies) >= 1000 {
		m.lastLatencies = m.lastLatencies[1:]
	}
	m.lastLatencies = append(m.lastLatencies, latencyMs)

	// Add to policy-type specific latencies
	switch policyType {
	case "static":
		if len(m.staticPolicyLatencies) >= 1000 {
			m.staticPolicyLatencies = m.staticPolicyLatencies[1:]
		}
		m.staticPolicyLatencies = append(m.staticPolicyLatencies, latencyMs)
	case "dynamic":
		if len(m.dynamicPolicyLatencies) >= 1000 {
			m.dynamicPolicyLatencies = m.dynamicPolicyLatencies[1:]
		}
		m.dynamicPolicyLatencies = append(m.dynamicPolicyLatencies, latencyMs)
	}
}

// Client represents an authenticated client.
//
// v9 identity model (ADR-052):
//   - OrgID    — customer/account organization identity (RLS boundary).
//   - ClientID — authenticated API credential/app identity. Always equal
//     to ID during the v9 window; carried as a separate field so the
//     codebase can converge on the v9 name without a rename diff.
//   - TenantID — v9 compatibility alias. For the Enterprise whitelist
//     and DB-backed paths it carries the legacy hardcoded scope tag
//     (e.g. "healthcare_tenant") rather than the credential identity;
//     Phase 1/2 of Epic #2230 classifies each remaining row.
type Client struct {
	ID            string    `json:"id"` // Client identifier (from Basic auth username)
	Name          string    `json:"name"`
	OrgID         string    `json:"org_id"`    // Organization ID from license (entitlement scope)
	ClientID      string    `json:"client_id"` // v9 alias of ID; set by every auth path
	TenantID      string    `json:"tenant_id"` // v9 compatibility alias — see struct comment
	Permissions   []string  `json:"permissions"`
	RateLimit     int       `json:"rate_limit"`
	Enabled       bool      `json:"enabled"`
	LicenseTier   string    `json:"license_tier,omitempty"`
	LicenseExpiry time.Time `json:"license_expiry,omitempty"`
	APIKeyID      string    `json:"api_key_id,omitempty"`   // For Option 3 usage tracking
	ServiceName   string    `json:"service_name,omitempty"` // For V2 service licenses

	// ADR-050 §4: per-request client identity captured from the X-Axonflow-Client
	// header on community-saas auth. Empty when the caller didn't set the header
	// (defaults to "full" scope per the ADR). Surfaced for telemetry + future
	// per-client policy gates.
	ClientHeader string `json:"client_header,omitempty"`
	Scope        string `json:"scope,omitempty"` // derived from ClientHeader (plugin/sdk/full)

	// EffectiveTier is the per-tenant SaaS Plugin tier resolved inline by
	// `validateCommunitySaasAuth` (per ADR-049 §3 + ADR-050 §9 Pattern B):
	// the tenant's tier scales WITHIN the deployment ceiling. Free baseline;
	// an active Hosted Starter subscription promotes it to the paid rung.
	// The Plugin Pro licence token (X-License-Token) is retired and earns
	// nothing (#4821). Self-hosted callers leave this empty — they read the
	// process-wide tier via `license.GetCurrentTier(ctx)`. Downstream
	// handlers that need tenant-scoped limits (audit retention, daily
	// quota, capability gates) read EffectiveTier and call
	// `license.GetTierLimits(EffectiveTier)`.
	EffectiveTier string `json:"effective_tier,omitempty"`

	// hostedReservation is the Hosted governed event this request reserved
	// in authentication, on a route that runs work (#4809). It is released
	// when the handler refuses before the work starts, so a request that
	// never ran is neither billed nor told "already processed" on retry.
	hostedReservation *hostedEventReservation

	// hostedHandlerMeter is set when the Hosted paid gate applies to a paid
	// tenant on a handler_metered route (#4835 PR-B, AuthZEN): authentication
	// reserved nothing, and the handler reserves one event per evaluation
	// through it before any evaluation runs. Nil everywhere else, so a handler
	// meters exactly when authentication would have.
	hostedHandlerMeter *hostedHandlerMeter

	// HostedPaid marks a request that passed the subscription gate. Downstream
	// quota code uses it to avoid applying the retired daily prepaid quota on
	// top of the monthly Hosted Starter allowance.
	HostedPaid bool `json:"hosted_paid,omitempty"`

	// HostedPlan is the paid Hosted plan this request was admitted under
	// (#5177): its source (subscription or operator grant) and the allowance
	// it is metered against. Set exactly when HostedPaid is; nil otherwise.
	// Never serialised: it is resolved per request, not carried by a client.
	HostedPlan *hostedPlan `json:"-"`
	// hostedMeteredByAuth: authentication reserved this request's governed
	// event in the Hosted ledger and checked its burst there (#4839), so the
	// per-minute check in enforceCommunitySaasDailyCap does not count it again.
	hostedMeteredByAuth bool

	// hostedFree marks a Hosted Free request (#5215): a tenant with no paid
	// plan, admitted under the Free daily allowance instead of 402.
	hostedFree bool
	// hostedMeteredRoute: the route is a governed event (the Hosted route
	// census classes it execution or evaluation). A Free tenant's daily
	// allowance counts only these (#5215).
	hostedMeteredRoute bool

	// ConnectorGrantID is set when the request authenticated with a public MCP
	// connector access token (#4766, ADR-074 decision 3): the Hosted Portal
	// grant the token belongs to. Empty for every other credential. An MCP
	// session opened with one grant accepts no other credential.
	ConnectorGrantID string `json:"connector_grant_id,omitempty"`
	// ConnectorClientFamily is the grant's client family (claude, chatgpt,
	// cursor, other), for attribution only.
	ConnectorClientFamily string `json:"connector_client_family,omitempty"`
	// ConnectorMemberEmail is the grant's verified member, which becomes the
	// MCP session's user identity, so two members of one tenant are told apart
	// in audit and in the per-request session check.
	ConnectorMemberEmail string `json:"connector_member_email,omitempty"`
}

// substituteGrafanaPassword substitutes {{GRAFANA_PASSWORD}} in SQL.
// Returns empty string if migration should be skipped (Grafana not deployed).
func substituteGrafanaPassword(sqlContent string) (string, error) {
	if !strings.Contains(sqlContent, "{{GRAFANA_PASSWORD}}") {
		return sqlContent, nil
	}
	password := os.Getenv("GRAFANA_PASSWORD")
	if password == "" || password == "not-deployed" {
		return "", nil // skip migration
	}
	if len(password) < 16 {
		return "", fmt.Errorf("GRAFANA_PASSWORD too short (%d chars, need 16+)", len(password))
	}
	return strings.ReplaceAll(sqlContent, "{{GRAFANA_PASSWORD}}", password), nil
}

// Application readiness state for health checks
// The health endpoint responds during initialization, but returns HTTP 503 until
// routes and migrations are ready. ECS and ALB use its HTTP status for readiness.
var appReady atomic.Bool

// licenseTier is captured at license-validation time and surfaced in
// /health so operators (and the setup-e2e-testing script's `jq .tier`
// check) can distinguish Community / Evaluation / Professional /
// Enterprise without hitting a separate license endpoint. Empty string
// means "license not yet validated" (startup phase) or "community
// build" (no license required).
var licenseTier atomic.Value // string

// Global router and server - accepts health probes while initialization happens
var (
	globalRouter *mux.Router
	globalCORS   *cors.Cors
)

// initServerImmediately starts the HTTP server immediately with just /health endpoint.
// This allows ECS/ALB health checks to observe the potentially slow initialization
// phase (database connections, migrations, Redis, etc.) without routing traffic
// to an unready process. Other routes are added
// after initialization completes. The server NEVER shuts down - eliminating any
// transition gaps that could cause health check failures.
// buildAgentHandler assembles the handler the agent actually serves, from the
// CORS-wrapped router inward.
//
// # WHY THIS IS A NAMED FUNCTION AND NOT ONE INLINE LINE
//
// Same argument as the orchestrator's buildOrchestratorHandler, and the same
// history: a wrap that exists only inside a goroutine inside
// initServerImmediately is a wrap no test can observe, so deleting it leaves
// every unit test green. The orchestrator learned that when reverting the whole
// of #3068 broke nothing that was watching.
//
// # WHAT IT WRAPS, AND WHY OUTERMOST (#3817)
//
// sharedidentity.SyntheticProbeMiddleware stamps the request context with the
// synthetic-probe fact. It sits OUTSIDE CORS and outside every auth middleware
// because the fact is needed by observation sites deep inside the identity
// plane - which receive a context and no request - and because a stamp
// applied per handler is a stamp eleven Authenticate callers can forget. It
// decides nothing: the value sets one metric label.
func buildAgentHandler(corsWrapped http.Handler) http.Handler {
	return sharedidentity.SyntheticProbeMiddleware(corsWrapped)
}

func initServerImmediately(port string) {
	globalRouter = mux.NewRouter()

	// JSON-only error responses for unmatched routes / wrong methods. gorilla/
	// mux's default 404/405 emit Go's plaintext "404 page not found" /
	// "Method Not Allowed". Some MCP clients (Claude Code), after a 401 on the
	// MCP endpoint, probe an open-ended set of OAuth-discovery URLs and parse
	// each non-2xx body as an OAuth error JSON — a plaintext body makes them
	// crash with "HTTP 404: Invalid OAuth error response ... Raw body: 404
	// page not found" and mark the server failed. Returning a parseable,
	// RFC 6749 §5.2-shaped JSON body everywhere makes those probes degrade
	// gracefully instead. (The /.well-known/oauth-* routes registered with the
	// MCP handler return a more specific advisory naming AXONFLOW_AUTH.)
	globalRouter.NotFoundHandler = http.HandlerFunc(jsonNotFoundHandler)
	globalRouter.MethodNotAllowedHandler = http.HandlerFunc(jsonMethodNotAllowedHandler)

	// CORS middleware - configured once, used for all requests.
	// #3096: the origin policy is resolved from configuration rather than
	// hardcoded to `"*"` + AllowCredentials. See resolveCORSOptions (cors.go).
	globalCORS = cors.New(resolveCORSOptions())

	// Register health check immediately - responds even during initialization
	globalRouter.HandleFunc("/health", readinessAwareHealthHandler).Methods("GET")

	// Start server immediately in a goroutine; probes return 503 until ready.
	go func() {
		handler := buildAgentHandler(globalCORS.Handler(globalRouter))
		log.Printf("🚀 AxonFlow Agent starting on port %s (status: starting)", port)
		// ADR-075 H2: a 10 s bound on request headers, on every route.
		if err := newAgentServer(":"+port, handler, agentReadHeaderTimeout).ListenAndServe(); err != nil {
			log.Fatalf("Server error: %v", err)
		}
	}()

	// Small delay to ensure server is ready to accept connections
	time.Sleep(50 * time.Millisecond)
	log.Println("✅ Health endpoint listening - initialization can proceed safely")
}

// jsonNotFoundHandler / jsonMethodNotAllowedHandler replace gorilla/mux's
// plaintext defaults so every unmatched route / wrong method returns a
// parseable, RFC 6749 §5.2-shaped JSON body. This keeps MCP-client OAuth
// discovery probes (which parse non-2xx bodies as OAuth errors) from crashing
// on plaintext — see initServerImmediately for the full rationale.
func jsonNotFoundHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "not_found",
		"error_description": "No such endpoint on the AxonFlow agent. If you are an MCP client doing OAuth discovery: this server uses HTTP Basic auth (base64(org_id:license_key)) via AXONFLOW_AUTH, not OAuth.",
	})
}

func jsonMethodNotAllowedHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusMethodNotAllowed)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "method_not_allowed",
		"error_description": "HTTP method not allowed on this AxonFlow endpoint.",
	})
}

// readinessAwareHealthHandler returns health status based on initialization state
func readinessAwareHealthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	status := "starting"
	if appReady.Load() {
		status = "healthy"
	} else {
		// /health is the existing ECS container and ALB readiness probe. A
		// 200 here would let ECS retire the old serving task before migrations
		// and route registration finish.
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	body := map[string]interface{}{
		"status":               status,
		"service":              "axonflow-agent",
		"tier":                 currentLicenseTier(),
		"timestamp":            time.Now().UTC(),
		"version":              GetPlatformVersion(),
		"capabilities":         getCapabilities(),
		"sdk_compatibility":    getSDKCompatibility(),
		"plugin_compatibility": getPluginCompatibility(),
		// #3593: the tier-admission ledger's health, so an operator reading a
		// dependency_unreachable refusal can see the cause here. On THIS
		// handler because this is the one /health is registered to (line ~781);
		// healthHandler below carries the same member and is registered
		// nowhere, which the first version of this change got the wrong way
		// round - the runtime suite read `null` off a live agent.
		"tier_admission": tierAdmissionHealth(),
		// #4249 row 5681489141 (b): whether the orchestrator has answered since
		// this process started. Additive: `status` does not read it.
		"upstream": upstreamHealth(),
	}
	// ADR-076 §7: the licence state of an AWS Marketplace deployment. New
	// public contract surface (licence_state is what an operator and the
	// SDKs read to see a lapse coming). Absent on every other licence source.
	if mpRT := marketplaceRuntime.Load(); mpRT != nil {
		snap := mpRT.Snapshot()
		body["licence"] = map[string]interface{}{
			"source":       "aws-marketplace",
			"state":        string(snap.State),
			"node_ceiling": snap.Ceiling,
			"days_left":    snap.WarningDaysLeft(time.Now()),
		}
	}
	// #3330: the Engine B scorer's health, on Enterprise only (nil on
	// Community, whose body is unchanged). Additive: `status` does not read it.
	if risk := riskScoreFactHealth(); risk != nil {
		body["risk_score_fact"] = risk
	}
	// ADR-075 phase 1 (#4955): the voice detectors' last health probe, on
	// Enterprise with a version 2 profile only. Additive: `status` does not
	// read it.
	if d := voiceRiskDetectorHealth(); d != nil {
		body["voice_risk_detectors"] = d
	}
	// ADR-075 phase 2a (#4956): the voice signal signing key's standing
	// (warns 14 days before not_after), on Enterprise in mode A only.
	// Additive: `status` does not read it.
	if k := voiceRiskKeyHealth(); k != nil {
		body["voice_risk_signing_key"] = k
	}
	// #4786 D1: this instance's voice gate publication for the orchestrator
	// (degraded once it has not published for over the window).
	if g := voiceGatePublicationHealth(); g != nil {
		body["voice_gate_publication"] = g
	}
	// K3: this instance's kr-ai-governance activation publication (the
	// evidence the portal's Korean AI governance view reads), so a gap is
	// visible here rather than only in the log. Additive: `status` does not
	// read it.
	if k := krAIGovernancePublicationHealth(); k != nil {
		body["kr_ai_governance_publication"] = k
	}
	// ADR-075 section 2 (Q3): the voice intake route's limits, which are per
	// process (N replicas admit N times them), on Enterprise when the route
	// is registered. Additive: `status` does not read it.
	if v := voiceIntakeHealth(); v != nil {
		body["voice_intake"] = v
	}
	// #3957 item 1: whether the LICENSED tier verifiably reached the database,
	// beside the in-memory `tier` above that it can now be compared against.
	// This handler and not healthHandler below, for the reason the
	// tier_admission comment records: that one is registered nowhere, and the
	// first version of THAT change read `null` off a live agent.
	//
	// OMITTED when no promotion was attempted (community / community-saas /
	// central-agent modes have no licence to sync), so a client can tell "not
	// applicable" from "attempted and unverified" — the same rule the
	// platform-identity members below follow.
	if ls := licenseSyncHealth(); ls != nil {
		body["license_sync"] = ls
	}
	// Platform-identity members (#3660): `edition` and `deployment_mode`,
	// ADDITIVE beside `tier`. They are here because /health is the response the
	// SDK heartbeats already fetch, so an SDK can relay them with no new
	// request — the design rule for the whole lane.
	//
	// A member the platform cannot determine is OMITTED rather than emitted
	// empty, so a client can tell "not reported" from a real value. See
	// heartbeat.HealthIdentityMembers, including the warning that a relaying
	// client must map this `deployment_mode` onto the ping's
	// `platform_deployment_mode` and NOT onto the ping's own `deployment_mode`,
	// which is a different dimension.
	for k, v := range heartbeat.HealthIdentityMembers(edition.Current) {
		body[k] = v
	}
	// #3895 PR-A2: which planes the anchored engine decides on this process,
	// so an operator reads the decision posture off a running deployment
	// rather than off its environment (PRD v11 §5.1).
	if posture := decisionPostureHealth(); posture != nil {
		body["decision"] = posture
	}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("Error encoding health response: %v", err)
	}
}

// wireEnforcingSeams installs the anchored enforcer that authors every scope in
// enforcingSeams (#3895 PR-A2, #3564), and refuses to boot when it cannot.
//
// FATAL, NOT DEGRADED. The anchored engine is the only author of these scopes'
// verdicts (PRD v11 §1.1); a process that serves them with no enforcer would
// fail every request closed, an outage that reads as a policy decision. A
// container that will not start is the failure an operator sees immediately.
func wireEnforcingSeams(db *sql.DB) {
	if err := installAnchoredEnforcer(db, identityAdmission); err != nil {
		log.Fatalf("❌ %v", err)
	}
	// #4706: the per-tenant kr-ai-governance pack, instantiated now that the
	// realms are settled, so a pack that cannot be refuses the process here.
	if err := instantiateKRAIGovernanceAtBoot(); err != nil {
		log.Fatalf("❌ %v", err)
	}
	serving := servingSeams()
	names := make([]string, 0, len(serving))
	for _, seam := range serving {
		names = append(names, seam.scope.String())
	}
	log.Printf("✅ [ANCHORED-ENFORCE] the ADR-065 decision plane authors every verdict on: %s", strings.Join(names, ", "))
}

// currentLicenseTier returns the tier captured at license validation, or
// "community" for builds that ran without a license (community mode).
// Safe to call before initialization — returns "starting".
func currentLicenseTier() string {
	v := licenseTier.Load()
	if v == nil {
		if appReady.Load() {
			return "community"
		}
		return "starting"
	}
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return "community"
}

// Run is the exported entry point for the agent service.
//
// Testing Note: This function is currently at 0% test coverage because it:
// 1. Calls log.Fatal() which exits the process (untestable)
// 2. Calls http.ListenAndServe() which blocks forever (untestable)
// 3. Has hard-coded dependencies (env vars, file paths, network calls)
// 4. Performs 10+ different operations (license, migrations, DB, Redis, HTTP server)
//
// To make this testable, it should be refactored to:
// - Extract initialization logic into NewApp(config) (*App, error)
// - Extract server logic into app.Run() error
// - Use dependency injection for all external dependencies
// - Return errors instead of calling log.Fatal()
//
// Refactoring planned for Phase 5 (Open Source Preparation).
// Current architecture is functional but not ideal for testing.
func Run() {
	// Start the server immediately with /health returning 503 during
	// initialization. Other routes are added after initialization completes.
	// The server NEVER shuts down - eliminating transition gaps.
	port := getEnv("PORT", "8080")

	// #3068: mint the internal-service signing key BEFORE the server starts
	// accepting requests. /api/request → forwardToOrchestrator is registered
	// long before NewReverseProxyHandler used to initialize this, so any
	// request landing in that window would reach the orchestrator without a
	// proxy-auth token and now be refused. Doing it here also means the
	// package-level generator is written once, before any request goroutine
	// exists, so there is no concurrent read/write on it.
	InitProxyTokenGenerator()

	initServerImmediately(port)

	// License validation (optional for central agent deployments and community mode)
	// Central agents validate CLIENT license keys during request processing
	// Community mode skips license validation entirely (for local development)
	// This validation is only needed for customer-deployed agents
	licenseKey := os.Getenv("AXONFLOW_LICENSE_KEY")

	// Capture the validated license tier/limits so the post-migration step can
	// sync them into the deployment org's organizations.tier row (#2535). The
	// agent surfaces the tier in-memory at /health, but the portal, node-limit
	// enforcement, and compliance-evidence paths all read organizations.tier
	// from the DB — which migration 094 seeds 'Community' and never promotes.
	// licenseValidated stays false in community / community-saas / central-
	// agent (no key) modes, which skip the DB promotion below.
	var (
		licenseValidated  bool
		licensedTier      string
		licensedMaxNodes  int
		licensedExpiresAt time.Time
	)

	// AWS Marketplace licence source (ADR-076): an in-VPC deployment bought
	// through an AWS Marketplace contract reads its entitlement from the
	// buyer's License Manager instead of AXONFLOW_LICENSE_KEY. Boot is a no-op
	// (nil, nil) unless the source is requested and applies; any refusal is
	// fatal with its own remedy (not entitled, License Manager not set up, IAM,
	// Region, account mismatch, unreachable after the retry window).
	mpRuntime, mpErr := awsmp.Boot(context.Background(), os.Getenv)
	if mpErr != nil {
		log.Fatalf("❌ AWS Marketplace licence: %v", mpErr)
	}
	marketplaceRuntime.Store(mpRuntime)
	if mpRuntime != nil {
		// ADR-076 §7a: the lapse gate, before every handler and before
		// authentication, default-deny over this router.
		globalRouter.Use(lapsegate.Middleware(marketplaceLapseState(mpRuntime)))
	}

	if isCommunityMode() {
		log.Println("🏠 Community mode - skipping license validation")
		log.Println("   Perfect for Community contributors and local development")
	} else if isCommunitySaasMode() {
		log.Println("🌐 Community SaaS mode — shared evaluation server (try.getaxonflow.com)")
		log.Println("   Tenants self-register at POST /api/v1/register")
		log.Println("   LLM: Ollama only. Rate limits: enforced. No license required.")
		log.Println("   No SLA, no security guarantee, 30-day data retention.")
	} else if mpRuntime != nil {
		log.Printf("✅ AWS Marketplace licence: tier=Enterprise agent-node ceiling=%d org=%s", mpRuntime.Licence.MaxNodes, mpRuntime.OrgID)
		licenseTier.Store("Enterprise")
		licensedTier = "Enterprise"
		licensedMaxNodes = mpRuntime.Licence.MaxNodes
		licensedExpiresAt = time.Time{} // contract end is tracked by the lapse state, not a key expiry
		licenseValidated = true
		go mpRuntime.Run(context.Background())
	} else if licenseKey == "" {
		log.Println("⚠️  AXONFLOW_LICENSE_KEY not set - running in central agent mode")
		log.Println("   Central agents validate client license keys during request processing")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		result, err := license.ValidateWithRetry(ctx, licenseKey, 3)
		if err != nil {
			log.Fatalf("License validation failed: %v", err)
		}

		if !result.Valid {
			log.Fatalf("Invalid license: %s (error: %s)", result.Message, result.Error)
		}
		if err := refuseOrgLessLicence(result); err != nil {
			log.Fatalf("❌ %v", err)
		}

		// Validate license org_id matches deployment ORG_ID.
		// ORG_ID is the canonical deployment identity (set in docker-compose/env).
		// License org_id must match — mismatch means data will split across orgs.
		// A licence naming no organization was refused just above.
		deploymentOrgID := getDeploymentOrgID()
		if result.OrgID != deploymentOrgID {
			log.Fatalf("❌ License org_id mismatch: license has org_id=%q but deployment ORG_ID=%q. "+
				"These must match or data will be split across organizations. "+
				"Either update ORG_ID in your docker-compose/env to match the license, "+
				"or request a new license with org_id=%q.",
				result.OrgID, deploymentOrgID, deploymentOrgID)
		}

		log.Printf("✅ License validated successfully")
		log.Printf("   Tier: %s", result.Tier)
		licenseTier.Store(string(result.Tier))
		log.Printf("   Org: %s", deploymentOrgID)
		log.Printf("   Max Nodes: %d", result.MaxNodes)
		log.Printf("   Expires: %s", result.ExpiresAt.Format("2006-01-02"))

		// Hand the licensed tier/limits to the post-migration DB sync (#2535).
		licensedTier = string(result.Tier)
		licensedMaxNodes = result.MaxNodes
		licensedExpiresAt = result.ExpiresAt
		licenseValidated = true

		if result.DaysUntilExpiry <= 3 && result.DaysUntilExpiry > 0 {
			log.Printf("   ⚠️  LICENSE EXPIRING IN %d DAYS — renew at https://getaxonflow.com/evaluation-license", result.DaysUntilExpiry)
		} else if result.DaysUntilExpiry <= 30 {
			log.Printf("   ⚠️  License expires in %d days - contact sales for renewal", result.DaysUntilExpiry)
		}
	}

	// Initialize metrics with all tracking structures
	agentMetrics = &AgentMetrics{
		lastLatencies:          make([]int64, 0, 1000),
		staticPolicyLatencies:  make([]int64, 0, 1000),
		dynamicPolicyLatencies: make([]int64, 0, 1000),
		authTimings:            make([]int64, 0, 1000),
		staticPolicyTimings:    make([]int64, 0, 1000),
		networkTimings:         make([]int64, 0, 1000),
		requestTypeCounters:    make(map[string]*RequestTypeMetrics),
		connectorMetrics:       make(map[string]*ConnectorMetrics),
		errorTimestamps:        make([]time.Time, 0, 1000),
		startTime:              time.Now(),
		lastResetTime:          time.Now(),
		healthCheckPassed:      true,
	}
	// Note: mu (sync.RWMutex) is automatically initialized to zero value (unlocked state)

	// Run database migrations first (Principle 11: Proper setup before operations)
	// Build connection string from separate env vars (12-Factor App methodology)
	// URI format requires URL encoding for password with special characters
	dbHost := os.Getenv("DATABASE_HOST")
	dbPort := os.Getenv("DATABASE_PORT")
	dbName := os.Getenv("DATABASE_NAME")
	dbUser := os.Getenv("DATABASE_USER")
	dbPassword := os.Getenv("DATABASE_PASSWORD")
	dbSSLMode := os.Getenv("DATABASE_SSLMODE")

	// Fallback: Support legacy DATABASE_URL for backward compatibility
	dbURL := os.Getenv("DATABASE_URL")
	if dbHost != "" && dbPassword != "" {
		// Build connection string with URL-encoded password for URI format
		if dbPort == "" {
			dbPort = "5432"
		}
		if dbName == "" {
			dbName = "axonflow"
		}
		if dbUser == "" {
			dbUser = "axonflow_app"
		}
		if dbSSLMode == "" {
			dbSSLMode = "require"
		}
		// URL-encode password to handle special characters in URI format
		dbURL = fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s",
			url.QueryEscape(dbUser), url.QueryEscape(dbPassword), dbHost, dbPort, dbName, dbSSLMode)
		log.Println("✅ Built database connection string from separate env vars (12-Factor App)")
	}

	if dbURL != "" {

		log.Println("Running database migrations...")
		// /app/migrations/ is the Docker-mount default. AXONFLOW_MIGRATIONS_PATH
		// overrides it so runtime-e2e tests can exercise the real runner
		// against a temp copy of migrations/ without needing /app/ on disk.
		// Production deployments leave the env var unset and pick up the
		// container's mount.
		migrationsPath := os.Getenv("AXONFLOW_MIGRATIONS_PATH")
		if migrationsPath == "" {
			migrationsPath = "/app/migrations/"
		}

		// Multi-path migration collection (ADR-011)
		// Collects migrations from core/, enterprise/, industry/* based on DEPLOYMENT_MODE
		//
		// A collection failure is FATAL, not a warning. It used to
		// "continue anyway", which then fell through to the len==0 arm
		// and booted with an unmigrated database. Since #3167 the
		// realistic failure is an unrecognised DEPLOYMENT_MODE: the
		// selector refuses to guess a schema rather than applying the
		// widest set, and this is the refusal.
		migrations, err := collectMigrations(migrationsPath)
		if err != nil {
			log.Fatalf("❌ Cannot determine which database migrations to apply: %v", err)
		} else if len(migrations) == 0 {
			log.Fatalf("❌ No migration files found at %s; refusing to start with an unverified schema", migrationsPath)
		} else {
			// Validate migration dependencies before running
			if err := validateMigrationDependencies(migrations); err != nil {
				log.Fatalf("❌ Migration dependency validation failed: %v", err)
			}

			// Connect to database for migrations with retry logic
			// Retry is needed because Docker DNS (127.0.0.11:53) takes a few seconds to initialize
			// after container startup. Without retry, RDS hostname resolution fails immediately.
			maxRetries := 5
			var migrationDB *sql.DB
			var err error

			for attempt := 1; attempt <= maxRetries; attempt++ {
				migrationDB, err = openMigrationDB(dbURL)
				if err == nil {
					// Test connection with ping
					err = migrationDB.Ping()
					if err == nil {
						log.Printf("✅ Connected to database for migrations (attempt %d/%d)", attempt, maxRetries)
						break
					}
				}

				// Connection or ping failed
				if attempt < maxRetries {
					backoff := time.Duration(attempt*2) * time.Second
					log.Printf("⚠️  Database connection failed (attempt %d/%d): %v", attempt, maxRetries, err)
					log.Printf("   Retrying in %v... (Docker DNS may still be initializing)", backoff)
					time.Sleep(backoff)
				}
			}

			if err != nil {
				log.Printf("❌ Failed to connect to database after %d attempts: %v", maxRetries, err)
				log.Fatalf("Database migrations failed. Exiting to prevent incomplete setup.")
			}

			defer func() { _ = migrationDB.Close() }()

			// The boot migration runner is RunMigrations (migration_helpers.go): the
			// schema_migrations table, the session variables the migration SQL reads,
			// the applied set, every migration in order, then #3905's view-write
			// closure. It is one function so the v10.2.0 -> v11 upgrade test (#3894)
			// drives the code this boot runs rather than a copy of it. Each failure
			// exits with the message it logged when the loop was inline here.
			if _, _, err := RunMigrations(migrationDB, migrations, MigrationSessionVars{
				DBPassword:      dbPassword,
				DeploymentOrgID: getDeploymentOrgID(),
				DeploymentKind:  getDeploymentKind(),
			}); err != nil {
				fatalMigrationError(err)
			}

			// PRD v11 §1.5: the once-only import of legacy per-policy overrides into
			// an unpublished typed draft per organization (migrations/core/183). After
			// the enforcer, so every migration has applied; never fatal, because an
			// organization whose import fails has no record and is tried again at the
			// next boot, and nothing any engine enforces depends on it.
			importPolicyOverrideDrafts(migrationDB)

			// #5130: a stack that provisions the two database roles itself
			// (AXONFLOW_DB_PROVISION_APP_ROLES=true) has their passwords set
			// here, after migration 098 created them and before any pool
			// opens as either role. A no-op when the variable is unset.
			provisionAppRoleLoginsAtBoot(migrationDB, roleDBTarget{
				host: dbHost, port: dbPort, name: dbName, sslmode: dbSSLMode,
			}, os.Getenv)

			// #2535: sync the validated license tier into the deployment org's
			// organizations.tier row. Runs here — after migrations, on the
			// migrationDB connection on which the promote helpers were just
			// defined. The org_id is passed to the helper explicitly (it does
			// NOT read app.deployment_org_id), so this does not depend on which
			// pooled connection set_config landed on. The promotion goes through
			// the SECURITY DEFINER helper promote_deployment_org_license_returning
			// (#4007; a SELECT, executed as the function owner) so the write is RLS-safe
			// under AXONFLOW_DB_USE_APP_ROLE rather than a raw INSERT/UPDATE that
			// FORCE RLS on organizations (mig 103) would reject. No-op in
			// community / central-agent modes (licenseValidated == false).
			if licenseValidated {
				promoteDeploymentOrgTier(migrationDB, getDeploymentOrgID(), licensedTier, licensedMaxNodes, licensedExpiresAt)
			}
			// AWS Marketplace (ADR-076 §1a, §1b): pin the organization (a
			// changed ORG_ID refuses rather than hiding every row under RLS)
			// and insert the stack's bootstrap client key once. Both after the
			// organization row exists (the promotion above writes it).
			if mpRuntime != nil {
				marketplaceDeploymentDB(migrationDB, mpRuntime.OrgID)
			}
			// ADR-076 rev 7 §9a: a stack running a workflow module renews its
			// eligibility from the contract, after migrations (215) ran. A
			// no-op unless AXONFLOW_MARKETPLACE_OUTCOME_MODULE is set.
			startMarketplaceModuleRenewal(context.Background(), os.Getenv, mpRuntime)
		}
	}

	// Installed policy packs (PRD v11 §1.9, #4126), loaded before the shared
	// engine below is built, because their detectors ride on its every load. A
	// variable naming a pack this image cannot install refuses the process here.
	if err := installPolicyPacks(); err != nil {
		log.Fatalf("❌ %v", err)
	}

	// Initialize database, audit manager, and policy engine.
	//
	// There is no no-DB mode here. The else arm is fatal: without PostgreSQL
	// the agent cannot enforce policy, write audit rows or hold the tier-limit
	// ledger, so it refuses to start rather than serving traffic with those
	// switched off. The comment that used to sit here still described a
	// removed "engine with nil DB (community fallback) + JSONL audit" fallback,
	// which reads as though unsetting DATABASE_URL degrades the agent instead
	// of stopping it - and therefore as though it were a way to serve traffic
	// with the #3593 scale limits unenforced. It is not, and
	// TestNoDatabaseMeansNoServingRatherThanNoLimit keeps it that way.
	if dbURL != "" {
		var err error
		bootCtx := context.Background()
		authDB, err = OpenAppRoleConnection(bootCtx, dbURL, 5)
		if err != nil {
			log.Fatalf("Failed to connect to authentication database: %v", err)
		}
		defer func() { _ = authDB.Close() }()

		var connectedRole string
		if err := authDB.QueryRowContext(bootCtx, "SELECT current_user").Scan(&connectedRole); err != nil {
			log.Fatalf("Failed to query current_user on authDB: %v", err)
		}
		log.Printf("✅ authDB connected as current_user=%s (UseAppRoleEnabled=%v, %s=%v)",
			connectedRole, UseAppRoleEnabled(), EnvAppRoleURL, os.Getenv(EnvAppRoleURL) != "")
		if isCommunitySaasMode() {
			if err := verifyHostedCustomerDataRLS(bootCtx, authDB); err != nil {
				log.Fatalf("❌ Community SaaS tenant isolation verification failed: %v", err)
			}
			log.Printf("✅ Community SaaS tenant isolation verified: %d-table explicit inventory plus direct-key schema census", len(hostedCustomerDataTables))
		}

		usageDB = authDB
		log.Println("✅ Usage metering database connected")

		// #2924 R3: back the decide-plane per-user-token revocation lookup with
		// the mig-135 deny-list over the same app-role pool. Enterprise-only
		// (community NewDBRevocationStore returns ErrEnterpriseOnly → no-op).
		wireUserTokenRevocation(usageDB)

		// #2932: register the fleet/MCP-server per-user token validators NOW —
		// deterministically at startup, with usageDB set above and jwtSecret
		// already initialized from the environment — instead of lazily on the
		// first enterprise MCP request. This closes the silent-disable window
		// where a first request could trip the sync.Once before the wiring was
		// ready, register nothing, and permanently ignore per-user tokens. The
		// per-request ensureFleetValidatorsRegistered() calls remain as
		// idempotent no-ops. Community builds register nothing (constructors
		// return ErrEnterpriseOnly) — a harmless no-op there.
		ensureFleetValidatorsRegistered()

		// #3593: tier scale limits. The ledger, the node lease store and the
		// refusal audit sink all ride the application pool; the seen-set is
		// warmed for the deployment organization in the background; and this
		// agent admits ITSELF as a node before it serves - fatal only on a
		// positive "another node holds the only lease" answer, never on an
		// unreachable store (see admitNodeAtBoot).
		initTierAdmission(usageDB, getDeploymentOrgID())
		// Drain the admission's background write queue on the way out. A
		// queued telemetry record is a principal this process knows and the
		// ledger does not; see shutdownTierAdmission for what losing one costs.
		defer shutdownTierAdmission()
		admitNodeAtBoot(bootCtx, getDeploymentOrgID())

		// Audit manager with DB — writes to Postgres
		initAuditManager(usageDB)
		if auditManager != nil {
			defer func() {
				if err := auditManager.Shutdown(context.Background()); err != nil {
					log.Printf("⚠️ Audit manager shutdown error: %v", err)
				}
			}()
			if recovered, err := auditManager.RecoverEntries(); err != nil {
				log.Printf("⚠️ Failed to recover audit entries: %v", err)
			} else if recovered > 0 {
				log.Printf("✅ Recovered %d audit entries from fallback file", recovered)
			}
		}

		// Per-org detection-action overrides (#2581). Wires the short-TTL cache
		// to authDB so the MCP + gateway check paths can resolve an organization's
		// recorded PII / SQLi / dangerous-* override - the only thing that may
		// replace a stored policy action (#3961). No-op in no-DB mode (cache stays
		// nil → no override resolves; the stored actions decide everywhere).
		InitDetectionOverrides(authDB)

		// Per-org require_user_token posture (#3476, ADR-060 follow-up). Wires
		// the short-TTL cache to authDB so /decide, the MCP-server plane, and
		// the four MCP REST routes can resolve whether a token-less enterprise
		// caller must be rejected rather than given a synthetic service
		// identity. No-op in no-DB mode (resolution then falls back to the
		// AXONFLOW_REQUIRE_USER_TOKEN env default, unchanged today's behaviour).
		InitRequireUserToken(authDB)

		// Activate integration-specific policies before policy engine init
		// so the shared engine sees enabled rows on first load.
		ActivateIntegrationsFromEnv(usageDB)

		// Shared policy engine with DB — loads policies from database
		var sharedAuditQueue sharedpolicy.AuditQueue
		if auditManager != nil {
			sharedAuditQueue = &SharedPolicyAuditAdapter{queue: auditManager.GetQueue()}
		}
		// #2801: capability-scoping levers (kill switch + Enterprise
		// text-document registry extension) ride the engine config.
		sharedpolicy.SetGlobalEngine(sharedpolicy.NewUnifiedPolicyEngine(authDB, capabilityScopedEngineConfig(), sharedAuditQueue))
		log.Println("✅ Policy enforcement: DB-backed shared engine (with audit)")

		// Cost service for budget enforcement (requires DB)
		costRepo := cost.NewPostgresRepository(authDB)
		costService = cost.NewService(costRepo, nil)
		log.Println("✅ Cost service initialized (budget enforcement enabled)")

		// AWS Marketplace metering (requires DB)
		if os.Getenv("ENABLE_MARKETPLACE_METERING") == "true" {
			productCode := os.Getenv("MARKETPLACE_PRODUCT_CODE")
			if productCode == "" {
				log.Fatal("❌ MARKETPLACE_PRODUCT_CODE required when ENABLE_MARKETPLACE_METERING=true")
			}

			// v9 Brief 11.5 R3-HIGH-3: getActiveNodeCount queries
			// agent_heartbeats CROSS-ORG (no WHERE org_id filter — it counts
			// every active node for the entire deployment for marketplace
			// billing). Under FORCE RLS on agent_heartbeats (mig 107) as
			// axonflow_app_role, this silently returns 0 → undercharging /
			// SoX issue. Route through admin DB if available.
			RequirePlatformAdminOrFatal("Marketplace")
			meteringDB := authDB
			adminDB, adminErr := OpenPlatformAdminConnection(context.Background(), 3)
			// #3159: the guard above only checks the DSN string is set. A DSN
			// that yields no pool used to land in the WARNING branch below and
			// meter on the RLS-blind pool — 0 nodes, undercharge.
			RequirePlatformAdminPoolOrFatal("Marketplace", adminDB, adminErr)
			if adminErr != nil {
				log.Printf("[Marketplace] failed to open admin connection (%v); falling back to authDB", adminErr)
			} else if adminDB != nil {
				log.Println("[Marketplace] using axonflow_platform_admin (BYPASSRLS) connection for cross-org node-count metering")
				meteringDB = adminDB
			} else {
				log.Printf("[Marketplace] WARNING: AXONFLOW_DB_PLATFORM_ADMIN_URL not set; falling back to authDB. Under FORCE RLS as app_role, metering reports 0 nodes — undercharge / SoX risk.")
			}
			var mErr error
			meteringService, mErr = marketplace.NewMeteringService(meteringDB, productCode)
			if mErr != nil {
				log.Fatalf("❌ Failed to create AWS Marketplace metering service: %v", mErr)
			}

			ctx := context.Background()
			if mErr := meteringService.Start(ctx); mErr != nil {
				log.Printf("⚠️  Failed to start AWS Marketplace metering: %v", mErr)
			} else {
				log.Println("✅ AWS Marketplace metering service started")
			}
		}
	} else {
		// AxonFlow requires PostgreSQL for policy enforcement, audit logging,
		// and execution tracking. Without a database, the platform cannot
		// provide governance guarantees. Refuse to start.
		log.Fatal("❌ DATABASE_URL is required. AxonFlow requires PostgreSQL for policy enforcement, " +
			"audit logging, and execution tracking. Set DATABASE_URL or use 'docker compose up -d' " +
			"which includes PostgreSQL. See: https://docs.getaxonflow.com/docs/deployment/quickstart")
	}

	// v11 retired the decision mode and its shadow observer (PRD v11 §1.1,
	// §5.1), and no process flag narrows what the decision plane decides
	// (§1.7): a process whose environment still sets one refuses to start,
	// naming it, rather than running in a posture its own configuration
	// misdescribes.
	if err := retiredenv.Refuse(); err != nil {
		log.Fatalf("❌ %v", err)
	}
	if err := refuseNarrowedDetection(); err != nil {
		log.Fatalf("❌ %v", err)
	}
	// The Engine B risk-score fact's scorer (#3330): a configuration that
	// could never score anything refuses to start rather than scoring nothing.
	if err := wireRiskScoreFact(); err != nil {
		log.Fatalf("❌ %v", err)
	}

	// ADR-065 identity compatibility adapters (#3550). Installed here, AFTER
	// the database block, because the built-in trust realms are derived from
	// what that block actually wired (a SCIM directory, a revocation deny-list,
	// a tenant OIDC provider), and DirectorySourceNone / RevocationSourceNone
	// are positive declarations that a source does not exist rather than
	// absences.
	//
	// It runs unconditionally, in every deployment mode.
	initIdentityPlane()

	// ADR-065: the anchored engine is the only author of every enforcing
	// plane's verdict (PRD v11 §1.1). AFTER initIdentityPlane, because every
	// request's subject is admitted through the identity plane it bootstraps.
	// A process that cannot wire the enforcer cannot decide anything, so it
	// refuses to start (wireEnforcingSeams).
	wireEnforcingSeams(usageDB)

	// DB-independent initializations (work in both DB and no-DB mode)
	sharedpolicy.InitGlobalExfiltrationChecker()
	exfilLimits := sharedpolicy.GetGlobalExfiltrationChecker().GetLimits()
	log.Printf("✅ Exfiltration checker initialized (enabled=%v, maxRows=%d, maxBytes=%d)",
		exfilLimits.Enabled, exfilLimits.MaxRowsPerQuery, exfilLimits.MaxBytesPerQuery)

	// The removed detection-posture variables (#3961): one WARN line and one
	// axonflow_ignored_posture_env_total increment per variable still set. Boot
	// continues - the stored policy actions decide - so a deployment upgrading
	// with PII_ACTION in its environment learns it here instead of from a
	// verdict that changed without explanation.
	ReportIgnoredPostureEnv("agent")

	InitDetectionConfigs()
	log.Println("✅ Detection configs cached (MCP + Gateway static policy settings)")

	// Redis rate limiting (works without DB)
	redisURL := os.Getenv("REDIS_URL")
	if redisURL != "" {
		if err := initRedis(redisURL); err != nil {
			log.Printf("Warning: Failed to initialize Redis: %v", err)
			log.Println("Falling back to in-memory rate limiting")
		} else {
			log.Println("✅ Redis rate limiting enabled")
			defer func() {
				if err := closeRedis(); err != nil {
					log.Printf("Error closing Redis: %v", err)
				}
			}()
		}
	} else {
		log.Println("ℹ️  REDIS_URL not set - using in-memory rate limiting")
	}

	// Initialize node enforcement (heartbeat + monitoring)
	var heartbeatService *node_enforcement.HeartbeatService
	var nodeMonitor *node_enforcement.NodeMonitor
	if !selfHostedEnterpriseServicesEnabled() {
		log.Println("ℹ️  Community SaaS mode - skipping self-hosted node heartbeat service")
	} else if usageDB != nil {
		// Determine instance type
		instanceType := "agent"

		// Extract orgID from environment (for customer-deployed agents)
		// In central mode, this will be empty and heartbeats won't be recorded
		// In customer mode, ORG_ID must be set to enable node enforcement
		orgID := os.Getenv("ORG_ID")
		if orgID == "" {
			// Central agent mode - skip heartbeat (agents don't have their own orgID)
			log.Println("ℹ️  ORG_ID not set - skipping node enforcement (central agent mode)")
		} else {
			// Customer-deployed agent mode - enable heartbeat
			// Note: licenseKey may be empty for testing, but should be set in production
			heartbeatService = node_enforcement.NewHeartbeatService(
				usageDB,
				instanceType,
				licenseKey,
				orgID,
			)

			// Start heartbeat service
			ctx := context.Background()
			if err := heartbeatService.Start(ctx); err != nil {
				log.Printf("⚠️  Failed to start heartbeat service: %v", err)
			} else {
				log.Println("✅ Heartbeat service started")
			}

			// Initialize node monitor (only if explicitly enabled).
			//
			// v9 Phase 8 (#2305 Brief 11.5, Item 2): NodeMonitor iterates
			// across orgs (checkAllNodeCounts uses GetActiveNodesByOrg's
			// GROUP BY org_id). Under FORCE RLS on agent_heartbeats (mig
			// 107) as axonflow_app_role, cross-org SELECT silently returns
			// 0 rows. Open admin (BYPASSRLS) connection if configured;
			// fall back to usageDB for legacy deployments.
			if os.Getenv("ENABLE_NODE_MONITOR") == "true" {
				RequirePlatformAdminOrFatal("NodeMonitor")
				alerter := node_enforcement.NewMultiChannelAlerter()
				monitorDB := usageDB
				adminDB, adminErr := OpenPlatformAdminConnection(ctx, 3)
				// #3159: a configured-but-unusable admin DSN previously fell
				// through to usageDB, where the cross-org node count reads 0.
				RequirePlatformAdminPoolOrFatal("NodeMonitor", adminDB, adminErr)
				if adminErr != nil {
					log.Printf("[NodeMonitor] failed to open admin connection (%v); falling back to usageDB", adminErr)
				} else if adminDB != nil {
					log.Println("[NodeMonitor] using axonflow_platform_admin (BYPASSRLS) connection for cross-org node counts")
					monitorDB = adminDB
				} else {
					log.Println("[NodeMonitor] WARNING: AXONFLOW_DB_PLATFORM_ADMIN_URL not set; falling back to usageDB. Under FORCE RLS as app_role, NodeMonitor will not observe cross-org rows.")
				}
				nodeMonitor = node_enforcement.NewNodeMonitor(monitorDB, alerter)
				nodeMonitor.Start(ctx)
				log.Println("✅ Node monitoring started")
			}
		}
	}

	// Cleanup services on shutdown
	if heartbeatService != nil {
		defer heartbeatService.Stop()
	}
	if nodeMonitor != nil {
		defer nodeMonitor.Stop()
	}
	if meteringService != nil {
		defer meteringService.Stop()
	}

	// Initialize MCP connector registry (ADR-006: three-tier configuration)
	// Configuration priority: Database > Config File (AXONFLOW_CONFIG_FILE) > Environment Variables
	if configFile := os.Getenv("AXONFLOW_CONFIG_FILE"); configFile != "" {
		log.Printf("[MCP] Using config file from AXONFLOW_CONFIG_FILE: %s", configFile)
	}
	if err := InitializeMCPRegistryWithDB(authDB); err != nil {
		log.Printf("Warning: Failed to initialize MCP registry: %v", err)
		log.Println("Agent will run without MCP connector support")
	} else {
		log.Println("AxonFlow Agent initialized with MCP connector support")
		// Ensure connectors are properly disconnected on shutdown
		defer func() {
			if mcpRegistry != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				mcpRegistry.DisconnectAll(ctx)
			}
		}()
	}

	// Initialize TenantConnectorRegistry for per-tenant connector management (ADR-006)
	// This provides dynamic connector loading with three-tier configuration:
	// Database > Config File > Environment Variables
	tenantConnectorEnabled := os.Getenv("TENANT_CONNECTOR_REGISTRY_ENABLED") != "false"
	if tenantConnectorEnabled {
		runtimeConfigSvc := GetRuntimeConfigService()
		if runtimeConfigSvc == nil {
			log.Println("Warning: RuntimeConfigService not available, per-tenant connector registry disabled")
			tenantConnectorEnabled = false
		} else {
			connectorFactory := DefaultConnectorFactory()
			tenantRegistry := InitTenantConnectorRegistry(runtimeConfigSvc, connectorFactory)
			if tenantRegistry != nil {
				log.Println("AxonFlow Agent initialized with per-tenant connector registry (ADR-006)")
				// Start periodic cleanup of expired connectors (StartPeriodicCleanup spawns its own goroutine)
				tenantRegistry.StartPeriodicCleanup(context.Background(), 5*time.Minute)
				// Ensure tenant connectors are properly disconnected on shutdown
				defer func() {
					if reg := GetTenantConnectorRegistry(); reg != nil {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						reg.DisconnectAll(ctx)
					}
				}()
			}
		}
	} else {
		log.Println("Per-tenant connector registry disabled via TENANT_CONNECTOR_REGISTRY_ENABLED=false")
	}

	// Community-SaaS inactivity sweep (ADR-048): daily background job that
	// terminates tenants idle for >3 months or past the 1-year hard cap, with
	// cascade-delete of tenant-scoped data. Opt-in per deploy via
	// COMMUNITY_SAAS_SWEEP_ENABLED=true. Only runs in community-saas mode and
	// only when the license tier is community — see the helper.
	if communitySaasSweepShouldStart() {
		// v9 Phase 8 (#2305 Brief 11.5, Item 2): sweep iterates ACROSS orgs
		// (terminates idle tenants from any org). Under FORCE RLS as
		// axonflow_app_role, cross-org queries return 0 rows. Open admin
		// (BYPASSRLS) connection if AXONFLOW_DB_PLATFORM_ADMIN_URL is set;
		// fall back to authDB (master role) for legacy deployments. The
		// admin DB handle is leaked intentionally — sweep runs for the
		// agent process lifetime; the conn closes on process exit.
		RequirePlatformAdminOrFatal("CSAAS-SWEEP")
		sweepDB := authDB
		adminDB, adminErr := OpenPlatformAdminConnection(context.Background(), 3)
		// #3159: a configured-but-unusable admin DSN previously fell through
		// to authDB, where the cross-org sweep observes no rows at all.
		RequirePlatformAdminPoolOrFatal("CSAAS-SWEEP", adminDB, adminErr)
		if adminErr != nil {
			log.Printf("[CSAAS-SWEEP] failed to open admin connection (%v); falling back to authDB", adminErr)
		} else if adminDB != nil {
			log.Printf("[CSAAS-SWEEP] using axonflow_platform_admin (BYPASSRLS) connection for cross-org sweep")
			sweepDB = adminDB
		} else {
			log.Printf("[CSAAS-SWEEP] WARNING: AXONFLOW_DB_PLATFORM_ADMIN_URL not set; falling back to authDB. Under FORCE RLS as app_role, sweep will not observe cross-org rows.")
		}
		StartCommunitySaasSweep(context.Background(), sweepDB)
	}

	// Register all routes on the global router (server is already running with /health)
	// /health was registered in initServerImmediately() - now add all other routes

	// Metrics endpoint for real performance data (JSON format)
	globalRouter.HandleFunc("/metrics", metricsHandler).Methods("GET")

	// Prometheus metrics endpoint (Prometheus exposition format)
	globalRouter.Handle("/prometheus", promhttp.Handler()).Methods("GET")

	// Main client request endpoint - all requests flow through here
	globalRouter.HandleFunc("/api/request", clientRequestHandler).Methods("POST")
	// Subject-bound internal services use the same governed proxy pipeline
	// without placing service, tenant or organization identity in request JSON.
	globalRouter.HandleFunc("/api/v1/governed/model", governedModelRequestHandler).Methods("POST")
	globalRouter.HandleFunc("/api/v1/governed/model/readiness", governedModelReadinessHandler).Methods("GET")
	globalRouter.HandleFunc("/api/v1/governed/model/status", governedModelStatusHandler).Methods("GET")
	if err := RegisterHostedActionGatewayRoutes(globalRouter, usageDB); err != nil {
		log.Fatalf("Hosted action gateway startup refused: %v", err)
	}

	// Client management endpoints
	globalRouter.Handle("/api/clients", apiAuthMiddleware(http.HandlerFunc(listClientsHandler))).Methods("GET")
	globalRouter.Handle("/api/clients", apiAuthMiddleware(http.HandlerFunc(createClientHandler))).Methods("POST")

	// Policy testing endpoint — protected by auth middleware (tenant from credentials)
	globalRouter.Handle("/api/policies/test", apiAuthMiddleware(http.HandlerFunc(policyTestHandler))).Methods("POST")

	// Register MCP connector endpoints
	RegisterMCPHandlers(globalRouter)

	// Register MCP server protocol endpoint (Claude Code plugin — #1484)
	RegisterMCPServerHandler(globalRouter)

	// ADR-065 Shared Signals / CAEP push endpoint (#3550, session ADR65-I).
	// Registered only when this process derived HasCAEP=true at boot, which
	// is when the collaborators it needs were all wired; fatal if that
	// derivation and the registration ever disagree, because a realm
	// declaring a revocation channel that does not exist is the exact failure
	// BuiltinRealmDeployment exists to prevent. Community builds resolve to a
	// no-op.
	RegisterCAEPReceiver(globalRouter, usageDB)

	// Register connector refresh API endpoints (ADR-006)
	// These endpoints allow manual cache invalidation for connector configurations.
	// #3067 (S-6): RegisterConnectorRefreshHandlers now wraps every route in
	// apiAuthMiddleware and binds the tenancy to the authenticated credential,
	// so registering here — ahead of the reverse proxy — no longer leaves an
	// anonymous cache-eviction lever exposed. #2883 is the missing-authentication
	// defect this PR closes, NOT a route-ordering ticket. The registration ORDER
	// relative to the proxy prefix is a separate AVAILABILITY concern tracked as
	// #3102: these exact paths win only because gorilla/mux matches in registration
	// order, and a re-order would 404/405 them via the orchestrator rather than
	// making them anonymous — the gate is applied inside the register function.
	if tenantConnectorEnabled {
		RegisterConnectorRefreshHandlers(globalRouter)
	}

	// Wire the OTel decision tracer (#2426 WS4 / Brief 25-C). Empty
	// AXONFLOW_OTEL_ENDPOINT yields the noop tracer — Community-tier
	// safe, no required infra. Handlers call RecordDecision
	// unconditionally; the noop impl returns "" so SDKs receive an
	// empty trace_id field they can ignore.
	decisionTracerProvider = telemetry.NewDecisionTracer(context.Background())

	// Register Gateway Mode endpoints (pre-check and audit)
	RegisterGatewayHandlers(globalRouter)

	// Register Decision Mode endpoint (POST /api/v1/decide) -- ADR-056 / epic #2426.
	// Same shared-policy engine as Gateway Mode pre-check; surfaced for an
	// infrastructure-gateway caller (PEP) rather than application code.
	//
	// Decision Mode env vars (read at request time, no restart needed for the
	// allowlist since decisionContextAllowlist() reads os env per call):
	//   AXONFLOW_DECISION_EXPIRES_AFTER     — PEP-cache TTL (Go duration; default 5m)
	//   AXONFLOW_DECISION_CONTEXT_ALLOWLIST — comma-separated request-context keys
	//       persisted to the audit JSONB + emitted as request.context.<key> OTel
	//       span attributes. Matching is case/separator-insensitive; a trailing
	//       "*" is a prefix match. Default:
	//       "x-ai-agent,x-session-id,x-leader-identity,x-tenant-*" (#2509).
	RegisterDecisionHandlers(globalRouter)
	// ADR-075 section 2: POST /api/v1/decide/voice, the mode A voice intake.
	// Registered only on a self-hosted Enterprise mode with a mode A
	// organization in the reviewed profile; never on Hosted or Community.
	// After the packs are installed (installPolicyPacks above).
	RegisterVoiceIntakeHandlers(globalRouter)
	RegisterPolicyPackSummaryHandler(globalRouter)
	// #4771: the orchestrator's step-gate review events, signed here
	// (Enterprise; nothing is registered on Community).
	registerStepGateChainHandler(globalRouter)
	// #4722: an organization binds a pack's approver pool to a directory group
	// (Enterprise; a no-op on Community).
	RegisterPackPoolBindingRoutes(globalRouter)
	// #4728: the portal-managed approver group (Hosted only; 404 elsewhere).
	RegisterPackPoolApproverRoutes(globalRouter)

	// Register the AuthZEN surface (POST /api/v1/access/evaluation) -- ADR-065
	// compatibility plan, #3603. It is an ADAPTER over the same evaluation
	// RegisterDecisionHandlers exposes, not a second evaluator: the AuthZEN
	// envelope maps onto a DecideRequest, runs through the Decision API handler,
	// and the verdict is rendered back as an AuthZEN response. /api/v1/decide is
	// unchanged and stays wire-stable; this route is purely additive.
	//
	// At v11 the engine behind this route flips to the new Policy Decision
	// Point with no wire change, so an SDK user migrates once rather than twice.
	RegisterAuthZENHandlers(globalRouter)

	// Register OpenAI-compatible gateway endpoint (Issue #2351 / Epic #2360).
	// POST /v1/chat/completions accepts standard OpenAI SDK requests, runs
	// the shared policy engine, forwards to upstream, records audit.
	RegisterOpenAICompatHandlers(globalRouter)

	// Register Static Policy API endpoints (ADR-019: Unified Policy Management)
	// This enables the Customer Portal to list static policies from the Agent
	RegisterStaticPolicyHandlers(globalRouter, usageDB)

	// Register the dev-mode token endpoint (#2541, design §2/§4). FAIL-CLOSED:
	// RegisterDevTokenHandler registers POST /api/v1/dev/token ONLY on an
	// explicit DEVELOPMENT environment - {development, dev, local}, or the
	// explicit community mode - and never where production is stated (#4249
	// row 5680659356: a staging-typed stack is a deployed stack). Otherwise it
	// leaves the route unregistered (→ 404) and logs the stance.
	RegisterDevTokenHandler(globalRouter)

	// Wire shared idempotency store (#2420). Opens an admin pool once at
	// boot for the background sweep; nil-tolerant if it fails (sweep no-ops
	// with a louder warning). Lookup/Store run on usageDB (axonflow_app_role)
	// under FORCE RLS wrapped in WithOrgAndTenantScope.
	idempAdminDB, idempAdminErr := OpenPlatformAdminConnection(context.Background(), 3)
	// #3159: an unset DSN keeps the documented nil-tolerant fallback (this site
	// never required the pool). A DSN that IS configured and yields nothing is
	// a misconfiguration, not a posture — the sweep silently stops and
	// idempotency_keys grows unbounded.
	RequirePlatformAdminPoolOrFatal("Idempotency", idempAdminDB, idempAdminErr)
	if idempAdminErr != nil {
		log.Printf("[Idempotency] WARN admin pool unavailable, sweep DISABLED — idempotency_keys table will grow unbounded under USE_APP_ROLE=true: %v", idempAdminErr)
		idempAdminDB = nil
	} else {
		log.Printf("✅ [Idempotency] using axonflow_platform_admin (BYPASSRLS) connection for cross-tenant sweep")
	}
	idempStore := idempotency.NewStore(usageDB, idempAdminDB)
	// Inject the wrap fn into the hitl package so the HITL CreateRequest
	// handler can dedup on Idempotency-Key without a hard import edge.
	hitl.SetIdempotencyWrap(func(w http.ResponseWriter, r *http.Request, orgID, tenantID, endpoint string, next func(http.ResponseWriter, *http.Request)) {
		idempotency.Wrap(w, r, idempStore, orgID, tenantID, endpoint, next)
	})
	// And expose to the MCP check-input handler so the same dedup applies
	// on the /api/v1/mcp/check-input path. Read by mcp_handler.go.
	mcpIdempStore = idempStore
	// Start the sweep ticker. Hourly is fine — TTL is 24h so a single
	// missed tick doesn't bloat the table appreciably.
	if idempAdminDB != nil {
		go func() {
			ticker := time.NewTicker(1 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				n, err := idempStore.Sweep(context.Background())
				if err != nil {
					log.Printf("[Idempotency] sweep error: %v", err)
				} else if n > 0 {
					log.Printf("[Idempotency] swept %d expired key(s)", n)
				}
			}
		}()
	}

	// ADR-065 requirements cleanup (#3625). The reservation and proof-execution
	// stores shipped in v10.3.0 with a correct, tested Reap and NO CALLER: no
	// ticker, no cron, no boot-time goroutine. Lapsed holds therefore never
	// released their capacity - an organization's budget stayed pinned at its
	// high-water mark for ever - and consumed proof nonces were never deleted
	// from a table whose insert is on the execution path.
	//
	// The admin pool is opened through the same triple every cross-org worker
	// here uses. StartRequirementsReaper is a no-op on a community build and
	// when either pool is absent: the two tables are created by
	// migrations/enterprise/148 and /149, which a community deployment does not
	// apply, so there is nothing to reap and a loop that ran anyway would error
	// every interval against tables that do not exist.
	// The POOL guard only, not the name guard.
	//
	// RequirePlatformAdminOrFatal fires when the app-role gate is on and the
	// admin DSN is blank - it tests only that the DSN is a non-empty STRING -
	// and calling it here unconditionally would make a missing admin DSN FATAL
	// for a population that has never needed one: every existing cross-org
	// worker pairs it with a condition (the CSAAS sweep with
	// communitySaasSweepShouldStart, the idempotency and HITL sites with their
	// own). This loop's own gate is the deployment mode above, and its answer
	// to an unusable pool is to log and not start - which is strictly better
	// than killing an agent over a cleanup.
	reqReapAdminDB, reqReapAdminErr := OpenPlatformAdminConnection(context.Background(), 3)
	RequirePlatformAdminPoolOrFatal("REQUIREMENTS-REAP", reqReapAdminDB, reqReapAdminErr)
	if reqReapAdminErr != nil {
		log.Printf("⚠️ [REQUIREMENTS-REAP] admin pool unavailable, cleanup DISABLED — lapsed reservation holds will "+
			"not release their capacity and decision_proof_executions will grow unbounded: %v", reqReapAdminErr)
		reqReapAdminDB = nil
	}
	// The rate source is nil here on purpose: this owner only reaps and sweeps,
	// and neither path converts units. A conversion attempted without a rate
	// source is REFUSED by the store rather than assumed to be identity, so a
	// future caller that does need one cannot silently get the wrong answer
	// through this construction.
	StartRequirementsReaper(context.Background(), usageDB, reqReapAdminDB, nil)
	// ADR-075 / #4995: in voice mode A, every live claim's reference key must
	// still be configured; a key dropped too early would reopen its clips.
	// Checked on the same admin pool, once the database is up.
	if err := checkVoiceRiskClaimKeys(context.Background(), reqReapAdminDB); err != nil {
		log.Fatalf("❌ %v", err)
	}
	// #4786: publish this instance's voice-gated targets for the orchestrator
	// at boot, an empty set included (a failure refuses startup), then every
	// minute, so the orchestrator's union over recent instances includes it.
	if err := publishVoiceGate(context.Background(), usageDB); err != nil {
		log.Fatalf("❌ %v", err)
	}
	startVoiceGatePublisher(context.Background(), usageDB)
	// ADR-077 T4: a profile that transcribes needs media_transcripts
	// (enterprise/181) for the transcript record; without it, refuse.
	if err := checkVoiceTranscriptTable(context.Background(), usageDB); err != nil {
		log.Fatalf("❌ %v", err)
	}
	// K3: publish the kr-ai-governance pack's activated flows for the portal's
	// Korean AI governance view, at boot and then periodically. Evidence, not
	// enforcement: a failure is logged and never refuses startup.
	publishKRAIGovernanceAtBoot(context.Background(), usageDB)

	// HITL expire ticker — open admin pool once and reuse for the process
	// lifetime. The previous shape (open + close per tick) was wasteful
	// AND silently skipped expirations on transient DB blips. Sister fix:
	// uses ExpireStaleAcrossTenants so the cross-tenant scan fires under
	// FORCE RLS (the legacy ExpireStaleRequests path silently matches zero
	// rows for axonflow_app_role with no GUC set — same bug class as #2400).
	hitlExpireAdminDB, hitlExpireErr := OpenPlatformAdminConnection(context.Background(), 3)
	// #3159: same split. Unset DSN → documented fallback; configured but
	// unusable → stale-request expiration stops AND the #3048 by-request-id
	// reads below lose their BYPASSRLS handle, so approve/reject dies on
	// "approval request not found".
	RequirePlatformAdminPoolOrFatal("HITL", hitlExpireAdminDB, hitlExpireErr)
	if hitlExpireErr != nil {
		log.Printf("[HITL] WARN expire-ticker admin pool unavailable — stale-request expiration DISABLED: %v", hitlExpireErr)
		hitlExpireAdminDB = nil
	} else {
		log.Printf("✅ [HITL] expire-ticker using axonflow_platform_admin (BYPASSRLS) for cross-tenant scan")
	}

	// Register HITL (Human-in-the-Loop) API endpoints (EU AI Act Article 14)
	// Enterprise feature: Human oversight queue for high-risk AI decisions
	hitlRepo := hitl.NewRepository(usageDB)
	// #3048: the repo's by-request-id discovery reads (GetByRequestID /
	// GetHistory) and the deployment queue view (List) read ZERO rows through
	// mig 025's RLS on the app-role pool — approve/reject/override flows died
	// on "approval request not found". Route them through the BYPASSRLS admin
	// pool already opened for the expire ticker above; when it is
	// unavailable the repo falls back to the main pool (owner-pool
	// deployments are unaffected, app-role deployments log the WARN above).
	if hitlExpireAdminDB != nil {
		hitlRepo.SetCrossOrgDB(hitlExpireAdminDB)
	}
	// Read pending approval limit from license tier
	hitlLimits := license.GetCurrentLimits(context.Background())
	hitlService := hitl.NewService(hitlRepo, hitl.ServiceConfig{
		MaxPendingApprovals: hitlLimits.MaxPendingApprovals,
	})
	// Wire the outbound webhook dispatcher (#2419). nil-safe — when
	// AXONFLOW_HITL_WEBHOOK_SIGNING_KEY is unset, dispatcher.Enqueue
	// drops the POST with a warning so an operator can spot the
	// misconfiguration in logs without breaking the approve/reject path.
	hitlService.SetWebhookDispatcher(hitl.NewWebhookDispatcher())
	// Expose the HITL service to the MCP-tool dispatcher so
	// `axonflow_request_approval` (mcp_v1_pro_tools.go) routes through the
	// same Service the HTTP handler uses, instead of writing to the
	// `hitl_approval_queue` table directly. Single enforcement chokepoint
	// for the tier gate + pending cap + history.
	mcpHITLService = hitlService
	// The request planes that hold a challenge as a pending approval
	// (mcp:request, decide; #4370) queue through the same chokepoint the
	// step gate does, on the same pool. A no-op on the Community build.
	wireApprovalHold(usageDB)
	hitlHandler := hitl.NewHandler(hitlService)
	// HITL routes need apiAuthMiddleware so X-Org-ID/X-Tenant-ID headers are set
	// from auth credentials (same pattern as circuit breaker).
	hitlSub := globalRouter.NewRoute().Subrouter()
	hitlSub.Use(apiAuthMiddleware)
	hitlHandler.RegisterRoutes(hitlSub)
	// which are set by proxyAuthMiddleware for proxied requests or directly by clients.

	// #2760 (WS-6): Cowork / Claude Code OTEL ingest plane. Enterprise-gated
	// (the community build mounts a 501 stub). Mounts POST /v1/logs behind
	// apiAuthMiddleware so inbound telemetry is authenticated and org/tenant-tagged
	// from the license — never from the (spoofable) OTEL resource attributes. Each
	// event lands as a canonical audit_logs row (redacted at the collector, signed
	// into decision_chain); it is NOT a parallel store.
	registerCoworkOTELIngest(globalRouter)
	registerAgentCapabilities(globalRouter)

	// Start HITL expiration background job (1-hour ticker).
	// Enterprise: expires stale pending approval requests + dispatches the
	// notify_url webhook for any expired row that carried one. Community:
	// no-op. Reuses the long-lived admin pool opened above
	// (hitlExpireAdminDB) so the cross-tenant scan fires under FORCE RLS
	// without per-tick churn. If the pool wasn't available at boot, the
	// ticker is skipped entirely (the boot WARN named the failure mode).
	if hitlExpireAdminDB != nil {
		go func() {
			ticker := time.NewTicker(1 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				count, err := hitlService.ExpireStaleAcrossTenants(context.Background(), hitlExpireAdminDB)
				if err != nil {
					log.Printf("[HITL] Expiration error: %v", err)
				} else if count > 0 {
					log.Printf("[HITL] Expired %d stale approval requests", count)
				}
			}
		}()
	}

	// Register Circuit Breaker API endpoints (EU AI Act Article 14)
	// Enterprise feature: Emergency stop/interrupt capability for AI operations
	// Issue #1176: Wire circuit breaker into request pipeline with meaningful thresholds
	//
	// Thresholds are overridable via env. Defaults stay at the Article-14
	// production posture (10 errors / 20 policy violations per 5-min window
	// per client). Benchmark stacks need to drive sustained traffic past
	// those thresholds without the breaker pre-empting requests after the
	// first second of load — they set the env vars to high numbers (or 0
	// for "disabled" semantically — 0 still trips on the first violation
	// per the existing logic, so use a large positive value instead).
	if !selfHostedEnterpriseServicesEnabled() {
		circuitBreakerInstance = nil
		log.Println("ℹ️  Community SaaS mode - skipping self-hosted circuit breaker service")
	} else {
		cbErrorThreshold := envIntDefault("AXONFLOW_CB_ERROR_THRESHOLD", 10)
		cbPolicyViolationThreshold := envIntDefault("AXONFLOW_CB_POLICY_VIOLATION_THRESHOLD", 20)
		cbRepo := circuitbreaker.NewRepository(usageDB)
		circuitBreakerInstance = circuitbreaker.New(cbRepo, circuitbreaker.Config{
			DefaultTimeout:           5 * time.Minute,
			MaxTimeout:               1 * time.Hour,
			ErrorThreshold:           cbErrorThreshold,
			PolicyViolationThreshold: cbPolicyViolationThreshold,
			PolicyViolationWindow:    5 * time.Minute,
			EnableAutoRecovery:       true,
		})
		if cbErrorThreshold != 10 || cbPolicyViolationThreshold != 20 {
			log.Printf("[CB] thresholds overridden: error=%d policy_violation=%d (defaults are 10/20)", cbErrorThreshold, cbPolicyViolationThreshold)
		}
		notifService := circuitbreaker.NewNotificationService(cbRepo)
		circuitBreakerInstance.SetTripCallback(notifService.HandleTripEvent)
		cbHandler := circuitbreaker.NewHandler(circuitBreakerInstance)
		cbHandler.SetNotificationService(notifService)
		cbHandler.RegisterRoutes(globalRouter, mux.MiddlewareFunc(apiAuthMiddleware))
		// Note: In community edition, RegisterRoutes is a no-op (Circuit Breaker is an enterprise feature)

		// Load active circuits from DB so they survive agent restarts
		if err := circuitBreakerInstance.LoadCircuits(context.Background(), ""); err != nil {
			log.Printf("⚠️  Failed to load active circuits: %v", err)
		}

		// Background goroutine to expire open circuits after their timeout
		go func() {
			ticker := time.NewTicker(1 * time.Minute)
			defer ticker.Stop()
			for range ticker.C {
				if err := circuitBreakerInstance.ExpireCircuits(context.Background()); err != nil {
					log.Printf("[CircuitBreaker] Expiration error: %v", err)
				}
			}
		}()
	}

	// Audit non-repudiation: per-record Ed25519 signing + prev_hash chain over
	// decision_chain (#2722). The signing key is loaded from the environment;
	// when unset, records are hash-chained but unsigned and the verify
	// endpoints report that honestly. Registered before the reverse proxy so
	// the /api/v1/audit/* verification routes are served locally rather than
	// proxied. Reads are RLS-scoped to the authenticated org.
	if usageDB != nil {
		auditSigningKey, auditSigningKeyID, signErr := LoadAuditSigningKeyFromEnv()
		if signErr != nil {
			log.Printf("⚠️  [AuditSigning] %v; decision-chain records will be hash-chained but NOT signed", signErr)
		}
		auditVerifyKeys, verifyErr := LoadAuditVerifyKeysFromEnv()
		if verifyErr != nil {
			log.Printf("⚠️  [AuditSigning] %v; retired verification keys will be ignored", verifyErr)
		}
		// FU-1 (#2732): this is now a WRITING tracker. The live decision points
		// (recordSignedDecision, called from handleDecide and the Gateway
		// pre-check) enqueue real decisions here; the async workers sign +
		// prev_hash-chain each one into decision_chain off the request hot path.
		// AsyncQueueSize:0 takes the default (1000-deep buffer, 2 workers); a
		// full queue degrades to a synchronous write rather than dropping the
		// record. The SAME instance still backs the verify endpoints below, so a
		// record signed here verifies against the keys loaded here.
		var dctErr error
		decisionChainTracker, dctErr = NewDecisionChainTracker(DecisionChainTrackerConfig{
			DB:               usageDB,
			SystemID:         "axonflow-agent/decision-chain",
			AsyncQueueSize:   0, // writing instance: default 1000-deep async queue + workers
			SigningKey:       auditSigningKey,
			SigningKeyID:     auditSigningKeyID,
			VerificationKeys: auditVerifyKeys,
		})
		if dctErr != nil {
			log.Printf("⚠️  [AuditSigning] failed to initialize decision chain tracker: %v", dctErr)
			decisionChainTracker = nil // keep recordSignedDecision a safe no-op
		} else {
			RegisterAuditVerificationHandlers(globalRouter, decisionChainTracker)
			log.Println("✅ Audit verification endpoints enabled: GET /api/v1/audit/{chains,records}/.../verify")
			log.Println("✅ Decision-chain signing ENABLED on the live decision path (signed, hash-chained records)")
		}
	}

	// Register Reverse Proxy routes (ADR-024: Single Entry Point Architecture)
	// Proxies requests to Orchestrator and Portal based on path
	proxyConfig := GetProxyConfig()
	proxyHandler, err := NewReverseProxyHandler(proxyConfig)
	if err != nil {
		log.Printf("⚠️  Failed to initialize reverse proxy: %v", err)
		log.Println("   SDK clients will need to connect directly to backend services")
	} else {
		proxyHandler.RegisterProxyRoutes(globalRouter)
		log.Println("✅ Reverse proxy initialized (ADR-024: Single Entry Point)")
	}

	// Community SaaS: self-registration endpoint (no auth — bootstrap credential)
	// and telemetry middleware for usage tracking
	if isCommunitySaasMode() {
		RegisterCommunityRegistrationHandler(globalRouter, usageDB)
		log.Println("✅ Community SaaS registration endpoint enabled: POST /api/v1/register")

		// W3 tenant-credential recovery (free tier): POST /api/v1/recover and
		// /api/v1/recover/verify. Intentionally NOT behind apiAuthMiddleware —
		// this is the recovery path for users who have lost their auth secret.
		// Magic-link email is delivered via Resend (or Noop in dev).
		// v9 Phase 8 (#2305 Brief 11.5, Item 2): recovery handler is PRE-AUTH
		// (the whole point is to issue magic links to email addresses with no
		// session yet). It reads community_saas_recovery_tokens for rate
		// limits and community_saas_registrations (mig 105 FORCEd) for
		// recovery cap checks. Under app_role + FORCE these silently return 0.
		// Use admin connection if configured; fall back to usageDB.
		RequirePlatformAdminOrFatal("CSAAS-RECOVERY")
		recoveryDB := usageDB
		adminDB, adminErr := OpenPlatformAdminConnection(context.Background(), 3)
		// #3159: recovery is itself a PRE-AUTH lookup — a configured-but-unusable
		// admin DSN previously fell through to usageDB, where every magic-link
		// token and registration read returns nothing and the operator sees an
		// authentication failure for a credential that was never wrong.
		RequirePlatformAdminPoolOrFatal("CSAAS-RECOVERY", adminDB, adminErr)
		if adminErr != nil {
			log.Printf("[CSAAS-RECOVERY] failed to open admin connection (%v); falling back to usageDB", adminErr)
		} else if adminDB != nil {
			log.Println("[CSAAS-RECOVERY] using axonflow_platform_admin (BYPASSRLS) connection for pre-auth recovery lookups")
			recoveryDB = adminDB
		} else {
			log.Println("[CSAAS-RECOVERY] WARNING: AXONFLOW_DB_PLATFORM_ADMIN_URL not set; falling back to usageDB. Under FORCE RLS as app_role, recovery will fail to find tokens/registrations.")
		}
		RegisterCommunityRecoveryHandler(globalRouter, recoveryDB, nil)
		log.Println("✅ Community SaaS recovery endpoints enabled: POST /api/v1/recover[/verify]")

		// GDPR right-to-erasure (issue #1896): two-step email-verified deletion.
		// Intentionally NOT behind apiAuthMiddleware — the auth proof is the
		// single-use confirmation token sent to the email-on-file. Stripe
		// customer archive is best-effort post-DB-commit (the operator-side
		// erasure must complete regardless of Stripe API availability).
		//
		// v9 (#2397): the handler issues per-tenant SELECT/DELETE on
		// community_saas_registrations (mig 105 FORCE-RLS) + usage_events
		// (mig 081 ENABLE-RLS) before any session/org_id is established.
		// Under axonflow_app_role with no app.current_org_id set, the USING
		// predicate evaluates to NULL → rows silently filtered out:
		// delete-request issues no token (SELECT EXISTS = false) and
		// delete-confirm returns HTTP 200 with a tenant_deletion_log row
		// asserting "deletion done" while the registration + usage_events
		// rows remain on disk (silent SoX-class corruption + lying GDPR
		// Article 17 receipt). Route on the admin pool — same pattern as
		// CSAAS-RECOVERY above; same session-less email-validated lifecycle.
		RequirePlatformAdminOrFatal("CSAAS-DELETE")
		deleteDB := usageDB
		// Distinct names from the CSAAS-RECOVERY pair above: both live in this
		// same block scope, so a second `adminDB, adminErr :=` here is a
		// compile error ("no new variables on left side of :="), not a silent
		// rebind. Naming them separately is what keeps the two pools legible.
		deleteAdminDB, deleteAdminErr := OpenPlatformAdminConnection(context.Background(), 3)
		// #3159: a configured-but-unusable admin DSN previously fell through to
		// usageDB, where delete-confirm issues an incomplete cascade under a
		// receipt asserting the erasure completed.
		RequirePlatformAdminPoolOrFatal("CSAAS-DELETE", deleteAdminDB, deleteAdminErr)
		if deleteAdminErr != nil {
			log.Printf("[CSAAS-DELETE] failed to open admin connection (%v); falling back to usageDB", deleteAdminErr)
		} else if deleteAdminDB != nil {
			log.Println("[CSAAS-DELETE] using axonflow_platform_admin (BYPASSRLS) connection for GDPR cascade DELETEs")
			deleteDB = deleteAdminDB
		} else {
			log.Println("[CSAAS-DELETE] WARNING: AXONFLOW_DB_PLATFORM_ADMIN_URL not set; falling back to usageDB. Under FORCE RLS as app_role, delete-confirm will silently issue an incomplete cascade with a lying GDPR receipt and delete-request will issue no tokens.")
		}
		RegisterTenantDeletionHandler(globalRouter, deleteDB, nil)
		log.Println("✅ Community SaaS tenant deletion endpoints enabled: POST /api/v1/tenant/{id}/delete-{request,confirm}")

		// W4 paid Pro v1 tier: Stripe-driven license issuance. The webhook is
		// intentionally NOT behind apiAuthMiddleware — Stripe-Signature HMAC
		// validation + IP allowlist + per-source rate limit are the auth
		// stack. Returns early without registering when STRIPE_WEBHOOK_SIGNING_SECRET
		// is unset (dev / test stacks routinely run without payment config).
		// Stripe events arrive before an authenticated tenant scope exists and
		// resolve tenant ownership from Stripe identifiers. Route this one
		// cross-tenant writer through the asserted BYPASSRLS pool. Authenticated
		// checkout, status, and portal reads stay on usageDB and set a scoped GUC.
		RegisterBillingWebhook(globalRouter, deleteDB)
		RegisterHostedBillingRoutes(globalRouter, usageDB)

		// #4821: the retired Plugin Pro licence token (X-License-Token) is
		// stripped from every request and answered with a notice; nothing
		// reads it. The licence-metrics poller over plugin_user_licenses is
		// gone with it.
		globalRouter.Use(retiredLicenseTokenNotice)

		// Usage telemetry middleware — sends to SQS (disabled when queue URL is empty).
		// Post-#2010 the agent never writes DDB direct: the ingest Lambda
		// (ee/platform/csaas-telemetry-ingest) is the SOLE writer to
		// community-saas-telemetry-events. Local dev / CI without
		// COMMUNITY_SAAS_TELEMETRY_SQS_URL set leaves the middleware
		// disabled exactly as the empty-table case did before.
		telQueueURL := getEnv("COMMUNITY_SAAS_TELEMETRY_SQS_URL", "")
		tel := NewCommunitySaaSTelemetry(telQueueURL, GetPlatformVersion())
		globalRouter.Use(tel.Middleware)
	}

	// #4249 row 5681489141: learn when the orchestrator first answers, so
	// connections refused before then are not counted against a client's
	// circuit and /health can say whether it has been reached.
	startUpstreamReadinessProbe(upstreamOrchestrator, orchestratorURL)

	// Mark application as ready - /health will now return "healthy"
	appReady.Store(true)
	log.Println("✅ All initialization complete - application ready")
	log.Printf("🚀 AxonFlow Agent fully operational on port %s", port)

	// Anonymous platform startup telemetry (#2004 PR2). Fire-and-forget
	// in a goroutine — the call has a 5s ceiling but we don't block the
	// startup log on it, and the agent is already serving requests by
	// this point. AXONFLOW_TELEMETRY=off short-circuits inside the call.
	//
	// Community-SaaS mode NO LONGER short-circuits (#3660): suppressing at
	// the emitter made the platform table's deployment-mode column
	// single-valued by construction. AxonFlow-operated stacks now report and
	// are classified internal at the receiver from their `axonflow-` org_id.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		sent, err := MaybeSendStartupTelemetry(ctx)
		if err != nil {
			log.Printf("[startup-telemetry] error: %v", err)
		} else if sent {
			log.Println("[startup-telemetry] ping delivered")
		}
	}()

	// Wait for SIGTERM/SIGINT so we can flush the OTel decision tracer
	// before the process exits (#2426 WS4). Without a handler the
	// process is killed before BatchSpanProcessor flushes — the
	// telemetry Provider exposes a 5s-bounded Shutdown so this blocks
	// at most that long. The HTTP server stays in its goroutine; this
	// is intentionally a *flush*, not a graceful server drain.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("⏸️  Received %s — flushing decision tracer before exit", sig)
	if mpRT := marketplaceRuntime.Load(); mpRT != nil {
		// Hygiene: return the License Manager checkout (ADR-076 §8).
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
		mpRT.Stop(stopCtx)
		stopCancel()
	}
	if decisionTracerProvider != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		if err := decisionTracerProvider.Shutdown(shutdownCtx); err != nil {
			log.Printf("[telemetry] decision tracer Shutdown error: %v", err)
		}
		cancel()
	}
	// Drain the decision-chain signing workers so any decisions still queued at
	// SIGTERM are signed + persisted before exit (#2732). Bounded so a wedged DB
	// can't hang shutdown; unflushed records are simply lost on a timeout, which
	// is the same best-effort posture the live path already holds.
	if decisionChainTracker != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		if err := decisionChainTracker.Shutdown(shutdownCtx); err != nil {
			log.Printf("[DecisionChain] Shutdown error: %v", err)
		}
		cancel()
	}
	log.Println("👋 Goodbye")
}

//nolint:unused // Used in tests
func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"status":               "healthy",
		"service":              "axonflow-agent",
		"tier":                 currentLicenseTier(),
		"timestamp":            time.Now().UTC(),
		"version":              GetPlatformVersion(),
		"capabilities":         getCapabilities(),
		"sdk_compatibility":    getSDKCompatibility(),
		"plugin_compatibility": getPluginCompatibility(),
		// #3593: the tier-admission ledger's health, so an operator reading a
		// dependency_unreachable refusal can see the cause here.
		"tier_admission": tierAdmissionHealth(),
	}); err != nil {
		log.Printf("Error encoding health response: %v", err)
	}
}

// boundedRequestCapture retains only enough bytes to reconstruct a request
// eligible for Hosted metering. TeeReader must still report the full write so
// non-Hosted JSON decoding keeps its prior behavior for larger requests.
type boundedRequestCapture struct {
	bytes.Buffer
	exceeded bool
}

func (capture *boundedRequestCapture) Write(p []byte) (int, error) {
	written := len(p)
	remaining := hostedMeteringBodyLimit + 1 - capture.Len()
	if len(p) > remaining {
		capture.exceeded = true
		p = p[:remaining]
	}
	_, err := capture.Buffer.Write(p)
	return written, err
}

type decodedRequestBody struct {
	io.Reader
	io.Closer
	captureExceeded bool
}

// decodeClientRequestPreservingBody keeps the exact bounded wire body available
// to Authenticate, which fingerprints paid Hosted requests after this decode.
func decodeClientRequestPreservingBody(r *http.Request, req *ClientRequest) error {
	original := r.Body
	var capture boundedRequestCapture
	if err := json.NewDecoder(io.TeeReader(original, &capture)).Decode(req); err != nil {
		return err
	}
	if capture.exceeded {
		// The captured prefix is incomplete. Hosted metering must reject it;
		// other callers retain the preexisting post-decode body position.
		r.Body = &decodedRequestBody{Reader: original, Closer: original, captureExceeded: true}
		return nil
	}
	r.Body = &decodedRequestBody{Reader: io.MultiReader(bytes.NewReader(capture.Bytes()), original), Closer: original}
	return nil
}

func clientRequestHandler(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()
	strictGovernedModel := isGovernedModelRequest(r.Context())
	atomic.AddInt64(&agentMetrics.totalRequests, 1)

	// Log incoming request with headers
	log.Printf("📨 Incoming request from %s - Method: %s, Path: %s", r.RemoteAddr, r.Method, logutil.Sanitize(r.URL.Path))
	log.Printf("   Headers: X-License-Key: %s, X-Client-Secret: %s, Content-Type: %s",
		maskString(r.Header.Get("X-License-Key")),
		maskString(r.Header.Get("X-Client-Secret")),
		r.Header.Get("Content-Type"))

	var req ClientRequest
	if err := decodeClientRequestPreservingBody(r, &req); err != nil {
		atomic.AddInt64(&agentMetrics.failedRequests, 1)
		log.Printf("❌ Request body parse failed: %v", err)
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest, nil)
		return
	}
	// This is an Agent-owned transport control, not caller context. Erase any
	// caller value on every route. The authenticated strict seam is asserted
	// later on a fresh, trusted hop header rather than in caller JSON. Strict
	// calls make one provider attempt so the canonical receipt never loses a
	// failed primary attempt behind fallback behavior.
	if req.Context == nil {
		req.Context = make(map[string]interface{})
	}
	delete(req.Context, governedModelDisableFailoverContextKey)
	parseTime := time.Since(startTime)
	log.Printf("[TIMING] Request parse: %v", parseTime)
	// The prompt's LENGTH, never its text (#4710): a prefix of a prompt is where
	// an identifier most often sits, and the log is a copy nobody masks.
	log.Printf("   Request body: ClientID='%s', RequestType='%s', SkipLLM=%v, QueryLength=%d",
		logutil.Sanitize(req.ClientID), logutil.Sanitize(req.RequestType), req.SkipLLM, len(req.Query))

	// 1. Validate client authentication via unified authenticator
	validateClientStart := time.Now()

	authHints := &AuthHints{ClientID: req.ClientID}
	if isGovernedModelRequest(r.Context()) {
		// The governed model seam has no body identity. Its subject-bound
		// internal-service pair is lifted from the established credential
		// headers and Authenticate verifies that pair against the entire
		// canonical subject before deriving org/tenant/principal.
		authHints = internalServiceHints(r)
	}
	auth, authErr := Authenticate(r, authHints)
	if authErr != nil {
		// /api/request authenticates in this handler rather than through
		// apiAuthMiddleware. Keep its Hosted refusal contract identical to the
		// other governed routes so clients receive the checkout or limit action.
		if authErr.Code == "hosted_payment_required" {
			writeHostedPaymentRequired(w, authErr.CheckoutURL, authErr.TenantID)
			return
		}
		if authErr.Code == "hosted_monthly_limit_reached" {
			writeHostedLimitReachedWorkWaits(w, authErr.LimitEnvelope)
			return
		}
		if writeHostedEventRefusal(w, authErr.Code, authErr.Message) {
			return
		}
		// #4276: the licence ceiling refusing the credential's service
		// principal, in the one shape both tier-limit branches answer.
		if isTierLimitAuthError(authErr) {
			writeTierLimitClientRefusal(w, authErr)
			return
		}
		if authErr.RetryAfter != "" {
			w.Header().Set("Retry-After", authErr.RetryAfter)
		}
		sendErrorResponse(w, authErr.Message, authErr.HTTPStatus, nil)
		return
	}
	client := auth.Client
	// #4809: a Hosted event reserved in authentication is released only if
	// this handler refuses for a service fault before any byte of the request
	// left for the orchestrator: the circuit breaker, enforcement unavailable,
	// or a DIAL failure (refused, no such host). The request never ran, so it
	// uses no allowance and its retry under the same event ID is not "already
	// processed". Any other forward error keeps the row, since the work may
	// have run; a policy refusal is a decision made and stays metered.
	if client != nil && client.hostedReservation != nil {
		var release func()
		w, release = client.hostedReservation.guard(r.Context(), w)
		defer release()
	}

	validateClientTime := time.Since(validateClientStart)
	log.Printf("[TIMING] Client validation: %v (mode: %s)", validateClientTime, auth.Kind)

	// Set auth-derived identity in request context for downstream use.
	r = r.WithContext(stampAuthContext(r.Context(), client, auth.Kind))

	// 2. Resolve user identity via unified ResolveUser
	validateUserStart := time.Now()
	user, userAuthErr := ResolveUser(auth, req.UserToken)
	if userAuthErr != nil {
		// #4276: the licence ceiling refusing the user token's human
		// principal, in the same shape as the credential branch above.
		if isTierLimitAuthError(userAuthErr) {
			writeTierLimitClientRefusal(w, userAuthErr)
			return
		}
		sendErrorResponse(w, userAuthErr.Message, userAuthErr.HTTPStatus, nil)
		return
	}

	// Stamp the v9 UserID into request context now that the user is
	// resolved. RequestIdentityFromContext (ADR-052/053 Step 2) returns
	// an empty UserID before this point, which is the correct shape for
	// service-to-service callers — and we preserve that shape here too:
	// AuthKindInternalService synthesises User{ID:0,...} (no human user
	// behind the call), and a downstream reader of UserIDFromContext that
	// does `if uid != "" { ... }` must NOT see "0" as a real user.
	{
		var stamped string
		if user.ID != 0 {
			stamped = fmt.Sprintf("%d", user.ID)
		}
		ctx := context.WithValue(r.Context(), ContextKeyUserID, stamped)
		r = r.WithContext(ctx)
	}

	validateUserTime := time.Since(validateUserStart)
	log.Printf("[TIMING] User token validation: %v", validateUserTime)

	// 3. Verify tenant isolation
	tenantCheckStart := time.Now()
	log.Printf("🔍 Checking tenant isolation: User TenantID='%s', Client TenantID='%s'", logutil.Sanitize(user.TenantID), logutil.Sanitize(client.TenantID))
	if user.TenantID != client.TenantID {
		log.Printf("❌ TENANT MISMATCH: User TenantID='%s' does not match Client TenantID='%s'", logutil.Sanitize(user.TenantID), logutil.Sanitize(client.TenantID))
		sendErrorResponse(w, "Tenant mismatch", http.StatusForbidden, nil)
		return
	}
	tenantCheckTime := time.Since(tenantCheckStart)
	log.Printf("✅ Tenant isolation check passed")
	log.Printf("[TIMING] Tenant isolation check: %v", tenantCheckTime)

	// Canonical audit_logs coverage for the agent /api/request proxy plane
	// (#2684 — closes the audit-coverage gate DEFERRED for clientRequestHandler).
	// Every TERMINAL deny below — circuit breaker, the anchored refusal,
	// budget — records an explainable plane=agent row through the
	// established decide writer, so the portal /decisions feed + the SEBI/
	// EU-AI-Act/OJK/RBI exporters see the agent-side block. Previously these
	// denies were recorded only on the legacy agent_audit_logs plane, which has
	// NO portal reader and is slated for retirement (#2674, ADR-058 Phase 4); an
	// ALLOW forwards to the orchestrator, which audits the forwarded request.
	// Identity is fixed now (user resolved + tenant verified) so it is stable
	// across every deny branch. plane=agent stores the verdict verbatim (the
	// writer only canonicalizes the decision/openai_compat planes), so the
	// canonical AuditVerdict* values are passed directly.
	proxyTraceID := traceIDFromHeader(r.Header.Get("traceparent"))
	if proxyTraceID == "" {
		proxyTraceID = newW3CTraceID()
	}
	proxyDecisionID := uuid.New().String()
	var governedCorrelation GovernedModelCorrelation
	if strictGovernedModel {
		var ok bool
		governedCorrelation, ok = governedModelCorrelation(r.Context())
		if !ok {
			sendErrorResponse(w, "Governed model correlation is missing", http.StatusBadRequest, nil)
			return
		}
		proxyDecisionID = governedCorrelation.RequestID
		proxyTraceID = governedCorrelation.TraceID
	}
	req.RequestID = proxyDecisionID
	// proxyOpts are the options the detector pass runs with, and so the options
	// every masking of this prompt runs with (#4710, #4718).
	proxyOpts, proxyDetects := proxyDetectorOptions(r.Context(), user)
	// The context members forwarded to a provider as text are scanned with the
	// prompt by the PII policies of a recorded posture (#4718 R3 M2, #4727 N1),
	// and masked with it by an in-line redaction.
	if reach := proxySystemPromptReach(proxyOpts.ActionOverrides); reach != nil {
		proxyOpts.Parameters = proxyScannedMembers(req.Context)
		proxyOpts.ParameterCategories = reach
	}
	// THE RECORD NEVER HOLDS THE RAW PROMPT OF A REFUSED REQUEST (#4710). A deny
	// row stores the prompt as the in-line redaction masked it, when one ran
	// (promptRecorded), and otherwise masked for the record by the writer
	// itself (queryForDecisionRecord), so no deny branch below can forget.
	proxyAudit := &decisionAuditInput{
		clientID:      client.ClientID,
		requestID:     proxyDecisionID,
		userEmail:     user.Email,
		userRole:      user.Role,
		userID:        user.ID,
		query:         req.Query,
		plane:         PlaneAgent,
		correlationID: proxyTraceID,
	}
	auditProxyDeny := func(verdict string, policyIDs, reasons []string) {
		recordDecideDecision(r.Context(), proxyDecisionID, user.OrgID, user.TenantID,
			DecisionStageLLM, verdict, policyIDs, time.Since(startTime).Milliseconds(),
			reasons, proxyTraceID, nil, false, proxyAudit)
	}

	// 3.5 Circuit breaker check — block if circuit is open for this client/tenant/org (#1176)
	//
	// ADR-052 §5 (issue #2318): the CircuitBreaker has four scopes (Client,
	// Policy, Tenant, Global), all namespaced by OrgID. ScopeClient enables
	// surgical per-credential tripping (one bad API key) while ScopeGlobal
	// handles per-org/per-customer billing-abuse mitigation. ClientID is the
	// CREDENTIAL IDENTITY here (api_key_id for API-keyed callers, Basic-auth
	// username for legacy Basic callers), routed through `client.ClientID`
	// per ADR-052 §5 — NOT `client.ID` which is the legacy compat field that
	// for Basic auth still carries the org_id collapse. Same routing as
	// usage_events.client_id (via buildAPICallClientID at line ~1966).
	if circuitBreakerInstance != nil {
		cbResult, cbErr := circuitBreakerInstance.Check(r.Context(), circuitbreaker.CheckInput{
			OrgID:    client.OrgID,
			TenantID: client.TenantID,
			ClientID: client.ClientID,
		})
		if cbErr != nil {
			log.Printf("⚠️ Circuit breaker check error: %v", cbErr)
		} else if !cbResult.Allowed {
			log.Printf("🔴 Request blocked by circuit breaker: scope=%s reason=%s", logutil.Sanitize(string(cbResult.Scope)), logutil.Sanitize(string(cbResult.Reason)))
			auditProxyDeny(AuditVerdictBlocked, []string{"circuit_breaker"},
				[]string{fmt.Sprintf("circuit breaker active (scope=%s, reason=%s)", cbResult.Scope, cbResult.Reason)})
			if retryAfter := circuitBreakerRetryAfter(cbResult.ExpiresAt); retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			sendErrorResponse(w, fmt.Sprintf("Service temporarily unavailable: circuit breaker active (reason: %s)", cbResult.Reason), http.StatusServiceUnavailable, nil)
			return
		}
	}

	// 4. Apply static policy enforcement
	//
	// ONE PASS (#4253, PRD v11 §1 item 1). The shared engine's evaluation below
	// is the anchored engine's DETECTOR input: its verdict fields name the
	// evaluated rows for the audit rows and are then replaced by the anchored
	// engine's verdict (proxyEnforced) before anything decides on them. The second
	// pass that used to follow an anchored approval, over the stored action column
	// and the organization's legacy per-policy overrides, is retired with the
	// proxy_tier plane; what it refused on a shipped row, the anchored engine
	// refuses (legacycompile's proxy_request PlaneSpec). The segment gate that fed
	// it went with it: the anchored engine reads no governance segments, so a
	// segment resolution decides nothing on this route, as on decide.
	policyEvalStart := time.Now()
	log.Printf("📋 Evaluating static policies for request type: %s", req.RequestType)
	// proxyEvaluation is the shared engine's evaluation, whose row facts are the
	// anchored engine's detector inputs below; nil when nothing evaluated.
	// The detector pass runs with proxyOpts, the options every masking of this
	// prompt runs with, resolved once.
	proxyEvaluation := proxyDetectorPass(r.Context(), req.Query, proxyOpts, proxyDetects)
	// Every deny row below must mask what these detectors matched (#4710 M1).
	proxyAudit.recordMustMask = promptMatchedDetectors(proxyEvaluation)
	if proxyEvaluation != nil {
		// #3365: evaluation-time display names for the ids the deny audit rows
		// below record. The pre-evaluation deny (the circuit breaker) carries only
		// a builtin-resolvable guard id.
		proxyAudit.policyNames = convertSharedResultToStatic(proxyEvaluation).PolicyNames
		log.Printf("[Proxy] Shared policy engine evaluated %d policies in %dms",
			proxyEvaluation.PoliciesEvaluated, proxyEvaluation.ProcessingTimeMs)
	}

	// #3564 wave two: THE ANCHORED ENGINE AUTHORS THIS ROUTE'S POLICY VERDICT
	// (PRD v11 §1.1). Its verdict REPLACES policyResult before anything below
	// reads it - the budget check and every record. It is the only verdict: the
	// agent's pass runs no second pass, holds nothing, spends no approval (#4253).
	proxyEnforced := enforceRequestPass(r.Context(), proxyRequestSeamScope, requestPassInput{
		orgID:        client.OrgID,
		decisionID:   proxyDecisionID,
		stage:        DecisionStageLLM,
		query:        req.Query,
		auth:         auth,
		user:         user,
		userIdentity: callerUserIdentity(auth.Kind, userAuthErr, req.UserToken),
		observation:  observationOf(proxyEvaluation),
		// The route discharges a redaction of the prompt in line (#4718), so it is
		// decided as an enforcement point that can (proxyRequestPEPProfile).
		pep: proxyRequestPEPProfile(),
	})
	proxyAudit.decisionEngine = proxyEnforced.engine
	proxyAudit.decisionSubjectType = proxyEnforced.subjectType
	if proxyEnforced.unavailable != "" {
		// FAIL CLOSED, NEVER BACK TO LEGACY, for decide's reason: answering with
		// the legacy engine's verdict because a dependency failed would turn
		// enforcement off during exactly the incidents it exists for.
		recordAnchoredEnforcement(proxyRequestSeamScope, proxyEnforced.engine, anchoredenforcer.VerdictUnavailable, proxyEnforced.unavailable)
		auditProxyDeny(AuditVerdictError, []string{"decision_enforcement_unavailable"}, []string{proxyEnforced.unavailable})
		promRequestsTotal.WithLabelValues("error").Inc()
		writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
			Success:     false,
			Blocked:     true,
			BlockReason: enforceCauseMessages[proxyEnforced.unavailable],
			PolicyInfo: &PolicyEvaluationInfo{
				MatchedPolicies:   []string{"decision_enforcement_unavailable"},
				PoliciesEvaluated: []string{"decision_enforcement_unavailable"},
				ProcessingTime:    time.Since(startTime).String(),
				TenantID:          user.TenantID,
			},
		}, proxyEnforced)
		return
	}
	policyResult, proxyReason := proxyEnforced.staticPolicyResult(proxyRequestSeamScope)
	proxyAudit.decisionPolicyBundle = proxyEnforced.policyBundle
	proxyAudit.decisionReasonCode = proxyReason
	proxyAudit.carryAnchoredIdentity(proxyEnforced)

	// THE REDACTION IS DISCHARGED IN LINE (#4718): the prompt is masked by the
	// one masking pass for request content and the MASKED text is what is
	// forwarded and what every record of this request stores. A redaction this
	// route cannot apply refuses below, through the ordinary block branch; one
	// the pass could not attempt fails closed, forwarding nothing.
	proxyRedacted := false
	if !policyResult.Blocked && policyResult.RequiresRedaction {
		discharged := dischargeProxyRequestRedaction(r.Context(), client.OrgID, proxyEnforced, req.Query, req.RequestType, req.Context, proxyOpts, observationOf(proxyEvaluation))
		switch {
		case discharged.unavailable != "":
			recordAnchoredEnforcement(proxyRequestSeamScope, proxyEnforced.engine, anchoredenforcer.VerdictUnavailable, discharged.unavailable)
			auditProxyDeny(AuditVerdictError, []string{"decision_enforcement_unavailable"}, []string{discharged.unavailable})
			promRequestsTotal.WithLabelValues("error").Inc()
			writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
				Success:     false,
				Blocked:     true,
				BlockReason: enforceCauseMessages[discharged.unavailable],
				PolicyInfo: &PolicyEvaluationInfo{
					MatchedPolicies:   []string{"decision_enforcement_unavailable"},
					PoliciesEvaluated: []string{"decision_enforcement_unavailable"},
					ProcessingTime:    time.Since(startTime).String(),
					TenantID:          user.TenantID,
				},
			}, proxyEnforced)
			return
		case discharged.refusal != "":
			policyResult = &StaticPolicyResult{Blocked: true, TriggeredPolicies: policyResult.TriggeredPolicies, Reason: discharged.refusal}
			proxyReason = string(contract.ReasonUnsupportedObligation)
			proxyAudit.decisionReasonCode = proxyReason
		default:
			req.Query = discharged.masked
			for k, v := range discharged.maskedMembers {
				req.Context[k] = v
			}
			proxyAudit.query, proxyAudit.promptRecorded = discharged.masked, true
			proxyAudit.redactedFields = discharged.fields
			proxyRedacted = true
		}
	}

	policyEvalTime := time.Since(policyEvalStart)
	log.Printf("✅ Policy evaluation complete: Blocked=%v, TriggeredPolicies=%d", policyResult.Blocked, len(policyResult.TriggeredPolicies))
	log.Printf("[TIMING] Policy evaluation: %v", policyEvalTime)

	if policyResult.Blocked {
		log.Printf("Request blocked by static policy for user %s: %s", logutil.Sanitize(user.Email), logutil.Sanitize(policyResult.Reason))

		// Canonical audit row for the static/tenant policy block (#2684).
		auditProxyDeny(AuditVerdictBlocked, policyResult.TriggeredPolicies, []string{policyResult.Reason})

		// Record policy violation for auto-trip threshold tracking (#1176)
		// ADR-052 §5 (issue #2318): clientID is the credential identity, not
		// legacy `client.ID`. See contract block at the Check call above.
		if circuitBreakerInstance != nil && violationFeedsCircuitBreaker(proxyReason) {
			for _, policyID := range policyResult.TriggeredPolicies {
				if err := circuitBreakerInstance.RecordPolicyViolation(r.Context(), client.OrgID, client.TenantID, client.ClientID, policyID); err != nil {
					log.Printf("⚠️ Circuit breaker RecordPolicyViolation error: %v", err)
				}
			}
		}

		// Track blocked request metrics
		if agentMetrics != nil {
			atomic.AddInt64(&agentMetrics.blockedRequests, 1)
			latencyMs := int64(time.Since(startTime).Milliseconds())
			agentMetrics.recordLatency(latencyMs, "static")
		}

		// Record Prometheus metrics
		promRequestsTotal.WithLabelValues("blocked").Inc()
		promBlockedRequests.Inc()
		promPolicyEvaluations.Inc()
		promRequestDuration.WithLabelValues("static").Observe(float64(time.Since(startTime).Milliseconds()))

		response := ClientResponse{
			Success:     false,
			Blocked:     true,
			BlockReason: policyResult.Reason,
			PolicyInfo: &PolicyEvaluationInfo{
				MatchedPolicies:   policyResult.TriggeredPolicies,
				PoliciesEvaluated: policyResult.TriggeredPolicies,
				StaticChecks:      policyResult.ChecksPerformed,
				ProcessingTime:    time.Since(startTime).String(),
				TenantID:          user.TenantID,
			},
		}

		writeProxyResponse(w, http.StatusForbidden, response, proxyEnforced)
		// The FINAL verdict is what is counted, as on decide, under the engine
		// that authored it: the anchored engine, this route's one pass (#4253).
		recordAnchoredEnforcement(proxyRequestSeamScope, proxyEnforced.engine, VerdictDeny, proxyReason)
		return
	}

	// Rate limiting is now handled inside validateClientCredentials() during authentication
	rateLimitTime := time.Duration(0)

	// Issue #1082: Budget enforcement - check before allowing request
	budgetCheckStart := time.Now()
	var budgetInfo *BudgetInfo
	if costService != nil {
		ctx := r.Context()
		log.Printf("💰 [clientRequestHandler] Checking budget: OrgID=%s, TenantID=%s, UserID=%d", client.OrgID, client.TenantID, user.ID)
		var budgetDecision *cost.BudgetDecision
		var err error
		if strictGovernedModel {
			budgetDecision, err = costService.CheckBudgetStrict(ctx, client.OrgID, "", "", fmt.Sprintf("%d", user.ID), client.TenantID)
		} else {
			budgetDecision, err = costService.CheckBudget(ctx, client.OrgID, "", "", fmt.Sprintf("%d", user.ID), client.TenantID)
		}
		if err != nil {
			if strictGovernedModel {
				log.Printf("❌ [clientRequestHandler] Governed model budget check failed closed: %v", err)
				auditProxyDeny(AuditVerdictError, []string{"budget_check_unavailable"}, []string{err.Error()})
				writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
					Success: false, Blocked: true, BlockReason: "Budget enforcement unavailable",
					RequestID: proxyDecisionID, TraceID: proxyTraceID,
					AuthenticatedPrincipal: principalPointer(authenticatedPrincipalFor(auth, client, r)),
				}, proxyEnforced)
				return
			}
			log.Printf("⚠️ [clientRequestHandler] Budget check failed: %v (allowing request)", err)
		} else {
			log.Printf("💰 [clientRequestHandler] Budget decision: Allowed=%v, BudgetID=%s, UsedUSD=%.4f, LimitUSD=%.4f, Percentage=%.2f",
				budgetDecision.Allowed, budgetDecision.BudgetID, budgetDecision.UsedUSD, budgetDecision.LimitUSD, budgetDecision.Percentage)
		}
		if budgetDecision != nil {
			budgetInfo = &BudgetInfo{
				BudgetID:   budgetDecision.BudgetID,
				BudgetName: budgetDecision.BudgetName,
				UsedUSD:    budgetDecision.UsedUSD,
				LimitUSD:   budgetDecision.LimitUSD,
				Percentage: budgetDecision.Percentage,
				Exceeded:   !budgetDecision.Allowed || budgetDecision.Percentage >= 100,
				Action:     string(budgetDecision.Action),
			}

			// Block if budget exceeded and action is block
			if !budgetDecision.Allowed {
				log.Printf("💰 [clientRequestHandler] Request blocked by budget: %s", budgetDecision.Message)
				// Canonical audit row for the budget block (#2684).
				auditProxyDeny(AuditVerdictBlocked, []string{"budget_exceeded"}, []string{budgetDecision.Message})
				response := ClientResponse{
					Success:     false,
					Blocked:     true,
					BlockReason: budgetDecision.Message,
					BudgetInfo:  budgetInfo,
					PolicyInfo: &PolicyEvaluationInfo{
						MatchedPolicies:   []string{"budget_exceeded"},
						PoliciesEvaluated: []string{"budget_exceeded"},
						StaticChecks:      policyResult.ChecksPerformed,
						ProcessingTime:    time.Since(startTime).String(),
						TenantID:          user.TenantID,
					},
				}
				writeProxyResponse(w, http.StatusPaymentRequired, response, proxyEnforced) // 402 Payment Required
				// Counted under its OWN reason, not the engine's. A budget
				// refusal is not a policy verdict, and recording it as
				// {verdict=deny, reason=permitted} is a contradiction on a
				// dashboard and indistinguishable from a policy denial.
				recordAnchoredEnforcement(proxyRequestSeamScope, proxyEnforced.engine, VerdictDeny, enforceReasonBudgetExceeded)
				return
			}

			// Warn if exceeded but action is warn
			if budgetDecision.Percentage >= 100 && budgetDecision.Action == cost.OnExceedWarn {
				log.Printf("⚠️ [clientRequestHandler] Budget exceeded with warn action: %s", budgetDecision.Message)
				w.Header().Set("X-Budget-Warning", budgetDecision.Message)
			}
		}
	} else if strictGovernedModel {
		log.Printf("❌ [clientRequestHandler] Governed model budget enforcement unavailable")
		auditProxyDeny(AuditVerdictError, []string{"budget_check_unavailable"}, []string{"cost service is not configured"})
		writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
			Success: false, Blocked: true, BlockReason: "Budget enforcement unavailable",
			RequestID: proxyDecisionID, TraceID: proxyTraceID,
			AuthenticatedPrincipal: principalPointer(authenticatedPrincipalFor(auth, client, r)),
		}, proxyEnforced)
		return
	}
	budgetCheckTime := time.Since(budgetCheckStart)
	log.Printf("[TIMING] Budget check: %v", budgetCheckTime)

	// Calculate auth time (client + user + tenant validation)
	authTime := validateClientTime + validateUserTime + tenantCheckTime

	// Record per-stage metrics (convert to milliseconds)
	if agentMetrics != nil {
		agentMetrics.mu.Lock()
		// Auth timing
		authMs := authTime.Milliseconds()
		if len(agentMetrics.authTimings) >= 1000 {
			agentMetrics.authTimings = agentMetrics.authTimings[1:]
		}
		agentMetrics.authTimings = append(agentMetrics.authTimings, authMs)

		// Static policy timing
		policyMs := policyEvalTime.Milliseconds()
		if len(agentMetrics.staticPolicyTimings) >= 1000 {
			agentMetrics.staticPolicyTimings = agentMetrics.staticPolicyTimings[1:]
		}
		agentMetrics.staticPolicyTimings = append(agentMetrics.staticPolicyTimings, policyMs)
		agentMetrics.mu.Unlock()
	}

	// Send response
	totalProcessingTime := time.Since(startTime)
	log.Printf("[TIMING] Total processing time: %v (parse: %v, client: %v, user: %v, tenant: %v, policy: %v, ratelimit: %v)",
		totalProcessingTime, parseTime, validateClientTime, validateUserTime, tenantCheckTime, policyEvalTime, rateLimitTime)

	// The policy verdict is FINAL HERE: the one anchored pass and the budget
	// have both had their say, and what follows
	// is the forward and the orchestrator's own answer. An orchestrator failure
	// is not a policy verdict, so the allow is counted before it (#3564).
	if strictGovernedModel {
		if costService == nil {
			writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
				Success: false, Blocked: true, BlockReason: "Model attempt journal unavailable",
				Error:     "Governed model was not forwarded because durable intent could not be recorded",
				RequestID: proxyDecisionID, TraceID: proxyTraceID,
				AuthenticatedPrincipal: principalPointer(authenticatedPrincipalFor(auth, client, r)),
				UsageReceipt:           &ModelUsageReceipt{RequestID: proxyDecisionID, Status: "not_attempted"},
			}, proxyEnforced)
			return
		}
		journalContext, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), governedModelUsageCommitTimeout)
		journalErr := costService.BeginGovernedModelAttempt(journalContext, &cost.GovernedModelAttempt{
			RequestID: proxyDecisionID, OrgID: client.OrgID, TenantID: client.TenantID, Status: "forwarding",
			TraceID: governedCorrelation.TraceID, Module: governedCorrelation.Module,
			CaseID: governedCorrelation.CaseID, EvidenceVersion: governedCorrelation.EvidenceVersion,
			InvestigationKey: governedCorrelation.InvestigationKey,
		})
		cancel()
		if journalErr != nil {
			log.Printf("❌ [clientRequestHandler] Governed model attempt intent failed: %v", journalErr)
			writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
				Success: false, Blocked: true, BlockReason: "Model attempt journal unavailable",
				Error:     "Governed model was not forwarded because durable intent could not be recorded",
				RequestID: proxyDecisionID, TraceID: proxyTraceID,
				AuthenticatedPrincipal: principalPointer(authenticatedPrincipalFor(auth, client, r)),
				UsageReceipt:           &ModelUsageReceipt{RequestID: proxyDecisionID, Status: "not_attempted"},
			}, proxyEnforced)
			return
		}
	}
	recordAnchoredEnforcement(proxyRequestSeamScope, proxyEnforced.engine, VerdictAllow, proxyReason)
	if proxyRedacted {
		// The agent's own decision on this request differs from a plain allow, so
		// it is recorded here as redacted, with what was masked, beside the row the
		// orchestrator writes for the masked request it receives (#4718).
		recordDecideDecision(r.Context(), proxyDecisionID, user.OrgID, user.TenantID,
			DecisionStageLLM, AuditVerdictRedacted, policyResult.TriggeredPolicies, time.Since(startTime).Milliseconds(),
			nil, proxyTraceID, nil, false, proxyAudit)
	}

	// THE RECORD TEXT FOR THE ORCHESTRATOR (#4726): forwardRecordText.
	req.recordPrompt = forwardRecordText(r.Context(), req.Query, proxyOpts, proxyEvaluation, proxyRedacted, proxyAudit.recordMustMask)

	// 6. Forward to AxonFlow Orchestrator (include skip_llm flag for hourly tests)
	orchestratorStart := time.Now()
	log.Printf("🚀 Forwarding request to orchestrator: ClientID=%s, RequestType=%s", req.ClientID, req.RequestType)
	orchestratorResp, err := forwardToOrchestrator(req, user, client, auth.Synthetic, strictGovernedModel)
	orchestratorTime := time.Since(orchestratorStart)
	if client.hostedReservation != nil && (err == nil || !isDialFailure(err)) {
		// The bytes left: the orchestrator may have received the request and
		// run the work upstream, so the reservation stands whatever happens
		// next - a reset, a timeout, a non-JSON or cut-off answer, or an
		// outcome_unknown (master R3 round 2 on #4831: releasing on those gave
		// free re-runs). Only a dial failure, where nothing was sent, leaves
		// the reservation releasable.
		client.hostedReservation.markForwarded()
	}
	if err != nil {
		log.Printf("❌ Orchestrator forward failed: %v (time: %v)", err, orchestratorTime)
	} else {
		log.Printf("✅ Orchestrator responded successfully (time: %v)", orchestratorTime)
	}

	// Record network timing (Agent → Orchestrator)
	if agentMetrics != nil && err == nil {
		agentMetrics.mu.Lock()
		networkMs := orchestratorTime.Milliseconds()
		if len(agentMetrics.networkTimings) >= 1000 {
			agentMetrics.networkTimings = agentMetrics.networkTimings[1:]
		}
		agentMetrics.networkTimings = append(agentMetrics.networkTimings, networkMs)
		agentMetrics.mu.Unlock()
	}

	if err != nil {
		if strictGovernedModel {
			journalContext, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), governedModelUsageCommitTimeout)
			journalErr := costService.FinishGovernedModelAttempt(journalContext, &cost.GovernedModelAttempt{
				RequestID: proxyDecisionID, OrgID: client.OrgID, TenantID: client.TenantID,
				Status: "outcome_unknown", Error: err.Error(),
				UsageReceipt: modelUsageReceiptMap(ModelUsageReceipt{Attempted: true, Recorded: false,
					RequestID: proxyDecisionID, Status: "outcome_unknown"}),
			})
			cancel()
			if journalErr != nil {
				log.Printf("❌ [clientRequestHandler] Governed model unknown-outcome reconciliation failed: %v", journalErr)
			}
			writeProxyResponse(w, http.StatusServiceUnavailable, ClientResponse{
				Success: false, Blocked: true, BlockReason: "Governed model outcome unknown",
				Error:     "Orchestrator response was unavailable after durable forward intent; provider spend may require reconciliation",
				RequestID: proxyDecisionID, TraceID: proxyTraceID,
				AuthenticatedPrincipal: principalPointer(authenticatedPrincipalFor(auth, client, r)),
				UsageReceipt:           &ModelUsageReceipt{Attempted: true, Recorded: false, RequestID: proxyDecisionID, Status: "outcome_unknown"},
			}, proxyEnforced)
			return
		}
		// Track failed request
		if agentMetrics != nil {
			atomic.AddInt64(&agentMetrics.failedRequests, 1)
		}
		// Record error for circuit breaker auto-trip (#1176 Phase 2B)
		// ADR-052 §5 (issue #2318): clientID = credential identity.
		//
		// A connection to an orchestrator that has never answered is not an
		// error this client caused (#4249 row 5681489141): see upstream_reach.go.
		if circuitBreakerInstance != nil && upstreamErrorCountsAgainstClient(upstreamOrchestrator, err) {
			if cbErr := circuitBreakerInstance.RecordError(r.Context(), client.OrgID, client.TenantID, client.ClientID); cbErr != nil {
				log.Printf("[CircuitBreaker] RecordError failed: %v", cbErr)
			}
		}
		sendErrorResponse(w, "Orchestrator error: "+err.Error(), http.StatusInternalServerError, nil)
		return
	}

	// Detect orchestrator-level errors (e.g., 409 cancelled, 410 expired, 403 blocked).
	// forwardToOrchestrator returns nil error for any HTTP response with valid JSON,
	// even non-2xx status codes. We must inspect the response body to determine
	// if the orchestrator reported a business-level failure.
	orchSuccess := true
	orchError := ""
	orchHTTPStatus := 200
	orchMap, _ := orchestratorResp.(map[string]interface{})
	if orchMap != nil {
		if s, exists := orchMap["success"]; exists {
			if sb, ok := s.(bool); ok {
				orchSuccess = sb
				if !sb {
					orchHTTPStatus = 500
				}
			}
		}
		if e, exists := orchMap["error"]; exists {
			if es, ok := e.(string); ok && es != "" {
				orchError = es
			}
		}
	}

	// THE RESPONSE PLANE'S DECISION ON WHAT CAME BACK (PRD v11 §1.1). The
	// orchestrator decides the LLM response on the anchored engine, for the
	// client credential this hop carried; this route repeats that decision to
	// its caller and interprets exactly one outcome, a response the plane
	// withheld. It is a DIFFERENT decision from proxyEnforced above, which is
	// this route's own request pass.
	responsePlane := responsePlaneOf(orchMap)
	responsePlaneWithheld := responsePlane != nil && responsePlane.Verdict == responsePlaneVerdictBlocked

	// Track request outcome based on orchestrator response
	latencyMs := int64(time.Since(startTime).Milliseconds())
	if orchSuccess {
		if agentMetrics != nil {
			atomic.AddInt64(&agentMetrics.successRequests, 1)
			agentMetrics.recordLatency(latencyMs, "dynamic")
		}
		promRequestsTotal.WithLabelValues("success").Inc()
	} else {
		if agentMetrics != nil {
			atomic.AddInt64(&agentMetrics.failedRequests, 1)
			agentMetrics.recordLatency(latencyMs, "dynamic")
		}
		promRequestsTotal.WithLabelValues("orchestrator_error").Inc()
		log.Printf("[clientRequestHandler] Orchestrator returned error: %s", orchError)
		// Record orchestrator-level error for circuit breaker auto-trip (#1176 Phase 2B)
		// ADR-052 §5 (issue #2318): clientID = credential identity.
		//
		// A RESPONSE THE GOVERNANCE PLANE WITHHELD IS NOT AN ERROR THIS CLIENT
		// CAUSED (#4280's rule, one plane further out). The request was allowed,
		// the provider answered, and a policy refused what it answered: recording
		// it would break the client's circuit for governance working as intended,
		// and the identical request from a client whose organization records no
		// such constraint is served. Every other orchestrator failure still counts.
		if circuitBreakerInstance != nil && !responsePlaneWithheld {
			if cbErr := circuitBreakerInstance.RecordError(r.Context(), client.OrgID, client.TenantID, client.ClientID); cbErr != nil {
				log.Printf("[CircuitBreaker] RecordError failed: %v", cbErr)
			}
		}
	}
	promPolicyEvaluations.Inc()
	promRequestDuration.WithLabelValues("dynamic").Observe(float64(latencyMs))

	// Record canonical provider usage before answering. The strict governed-model
	// seam treats provider_info as an attempt receipt even when the Orchestrator
	// subsequently rejects malformed model output or withholds it by policy.
	var providerInfo map[string]interface{}
	usageReceipt := ModelUsageReceipt{RequestID: proxyDecisionID, Status: "not_attempted"}
	var usageErr error
	if strictGovernedModel || orchSuccess {
		providerInfo, usageReceipt, usageErr = recordCanonicalModelUsage(
			r.Context(), orchMap, proxyDecisionID, client, user, strictGovernedModel,
		)
	}
	if usageErr != nil {
		log.Printf("💰 [clientRequestHandler] Failed to record canonical model usage: %v", usageErr)
	} else if usageReceipt.Recorded {
		log.Printf("💰 [clientRequestHandler] Recorded canonical model attempt request_id=%s", proxyDecisionID)
	}
	if strictGovernedModel && orchSuccess && !usageReceipt.Attempted {
		usageErr = fmt.Errorf("successful model response omitted provider attempt metadata")
	}
	if strictGovernedModel {
		status := "completed"
		journalError := ""
		if usageErr != nil {
			status, journalError = "usage_record_failed", usageErr.Error()
		} else if !orchSuccess {
			status, journalError = "provider_rejected", orchError
		}
		journalContext, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), governedModelUsageCommitTimeout)
		journalErr := costService.FinishGovernedModelAttempt(journalContext, &cost.GovernedModelAttempt{
			RequestID: proxyDecisionID, OrgID: client.OrgID, TenantID: client.TenantID,
			Status: status, ProviderInfo: providerInfo, UsageReceipt: modelUsageReceiptMap(usageReceipt),
			Error: journalError,
		})
		cancel()
		if journalErr != nil {
			usageErr = fmt.Errorf("reconcile governed model attempt journal: %w", journalErr)
		}
	}

	// 7. Detect code artifacts in response (Issue #761: Governed Code Generation)
	var codeArtifact *CodeArtifactMetadata
	if responseContent := extractResponseContent(orchestratorResp); responseContent != "" {
		codeArtifact = DetectCodeInResponse(responseContent)
		if codeArtifact != nil {
			// Evaluate code-specific policies
			policiesChecked, _ := EvaluateCodePolicies(responseContent)
			codeArtifact.PoliciesChecked = policiesChecked
			log.Printf("[AUDIT] Code artifact detected: language=%s, type=%s, size=%d bytes, secrets=%d, unsafe=%d",
				codeArtifact.Language, codeArtifact.CodeType, codeArtifact.SizeBytes,
				codeArtifact.SecretsDetected, codeArtifact.UnsafePatterns)
		}
	}

	// 8. Return response with policy information
	// Issue #1082: Extract "data" field from orchestratorResp (which now contains full response)
	responseData := orchestratorResp
	if orchMap != nil {
		if data, exists := orchMap["data"]; exists {
			responseData = data
		}
	}

	// orchSuccess and orchError were extracted above (after forwardToOrchestrator)
	// and used for metrics, cost tracking, and now the client response.
	response := ClientResponse{
		Success: orchSuccess,
		Data:    responseData,
		Error:   orchError,
		PolicyInfo: &PolicyEvaluationInfo{
			MatchedPolicies:   policyResult.TriggeredPolicies,
			PoliciesEvaluated: policyResult.TriggeredPolicies,
			StaticChecks:      policyResult.ChecksPerformed,
			ProcessingTime:    time.Since(startTime).String(),
			TenantID:          user.TenantID,
			CodeArtifact:      codeArtifact,
		},
		BudgetInfo: budgetInfo, // Issue #1082: Include budget status in response
	}
	if strictGovernedModel {
		principal := authenticatedPrincipalFor(auth, client, r)
		response.RequestID = proxyDecisionID
		response.TraceID = proxyTraceID
		response.ProviderInfo = providerInfo
		response.AuthenticatedPrincipal = &principal
		response.UsageReceipt = &usageReceipt
		if !orchSuccess {
			// A failed or governance-withheld model result is not caller output.
			// Keep only the authenticated principal and attempt/usage evidence.
			response.Data = nil
			response.Result = ""
			response.Steps = nil
			response.Metadata = nil
		}
		if usageErr != nil {
			response.Success = false
			response.Blocked = true
			response.BlockReason = "Canonical usage commit unavailable"
			response.Error = "Governed model attempt could not be committed: " + usageErr.Error()
			// Do not release a model result whose provider attempt could not be
			// attributed durably. Provider/receipt evidence remains available for
			// reconciliation, but the paid output does not fail open.
			response.Data = nil
			response.Result = ""
			response.Steps = nil
			response.Metadata = nil
			orchHTTPStatus = http.StatusServiceUnavailable
		}
	}

	// A withheld response did not come back, so the wire says so with the flag
	// every SDK already reads for a refusal. The reason travels in
	// response_plane below, never rewritten into this route's own verdict
	// members, which name the request pass.
	if responsePlaneWithheld {
		response.Blocked = true
	}

	// Extract media_analysis from orchestrator response (media governance results)
	if orchMap != nil {
		if mediaAnalysis, exists := orchMap["media_analysis"]; exists && mediaAnalysis != nil {
			response.MediaAnalysis = mediaAnalysis
		}
	}

	// For multi-agent planning requests (GeneratePlan and ExecutePlan), flatten orchestrator response fields to top level
	// This allows client SDKs to access plan_id, result, metadata directly
	if req.RequestType == "multi-agent-plan" || req.RequestType == "execute-plan" {
		if orchMap, ok := orchestratorResp.(map[string]interface{}); ok {
			if planID, exists := orchMap["plan_id"]; exists {
				if planIDStr, ok := planID.(string); ok {
					response.PlanID = planIDStr
				}
			}
			if result, exists := orchMap["result"]; exists {
				// Convert to string to match SDK ClientResponse type
				if resultStr, ok := result.(string); ok {
					response.Result = resultStr
					log.Printf("[DEBUG] Extracted result from orchestrator: type=string, length=%d", len(resultStr))
				} else {
					// Fallback: convert to string representation
					response.Result = fmt.Sprintf("%v", result)
					log.Printf("[WARN] result field is not a string, type=%T, converted to string", result)
				}
			} else {
				log.Printf("[WARN] No 'result' field found in orchestrator response, keys: %v", getKeys(orchMap))
			}
			if metadata, exists := orchMap["metadata"]; exists {
				// Convert to map[string]interface{} to match SDK ClientResponse type
				if metadataMap, ok := metadata.(map[string]interface{}); ok {
					response.Metadata = metadataMap
				} else {
					log.Printf("[WARN] metadata field is not a map, type=%T", metadata)
				}
			}
			if steps, exists := orchMap["steps"]; exists {
				// Convert steps to []interface{} for SDK
				if stepsSlice, ok := steps.([]interface{}); ok {
					response.Steps = stepsSlice
					log.Printf("[DEBUG] Extracted steps from orchestrator: count=%d", len(stepsSlice))
				} else {
					log.Printf("[WARN] steps field is not a slice, type=%T", steps)
				}
			} else {
				log.Printf("[DEBUG] No 'steps' field in orchestrator response (may be expected for failed plans)")
			}
		} else {
			log.Printf("[WARN] orchestratorResp is not a map, type=%T", orchestratorResp)
		}
	}

	log.Printf("[DEBUG] Sending response: Success=%v, ResultType=%T, ResultLength=%d, PlanID=%s",
		response.Success, response.Result, getStringLength(response.Result), response.PlanID)

	// Marshal to bytes to log actual JSON being sent. The embedded form carries
	// the engine that authored the verdict and the subject type (#3564), and
	// response_plane carries the separate decision the orchestrator made on the
	// response itself (#4291).
	body := proxyResponseFor(response, proxyEnforced)
	body.ResponsePlane = responsePlane
	if proxyRedacted {
		body.Redacted, body.RedactedFields = true, proxyAudit.redactedFields
	}
	responseBytes, err := json.Marshal(body)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal response: %v", err)
		sendErrorResponse(w, "Internal marshaling error", http.StatusInternalServerError, nil)
		return
	}

	// Log JSON structure (truncate result field for readability)
	var logStruct map[string]interface{}
	if err := json.Unmarshal(responseBytes, &logStruct); err == nil {
		if resultVal, ok := logStruct["result"]; ok {
			if resultStr, ok := resultVal.(string); ok && len(resultStr) > 100 {
				logStruct["result"] = resultStr[:100] + "...[truncated]"
			}
		}
		if logJSON, err := json.Marshal(logStruct); err == nil {
			log.Printf("[DEBUG] Actual JSON being sent: %s", string(logJSON))
		}
	}
	log.Printf("[DEBUG] Full response length: %d bytes", len(responseBytes))

	w.Header().Set("Content-Type", "application/json")
	if strictGovernedModel && orchHTTPStatus != http.StatusOK {
		w.WriteHeader(orchHTTPStatus)
	}
	if _, err := w.Write(responseBytes); err != nil {
		log.Printf("Error writing response: %v", err)
	}

	// Record usage asynchronously (don't block response)
	if usageDB != nil && client != nil && client.OrgID != "" {
		go func() {
			recorder := usage.NewUsageRecorder(usageDB)
			instanceID := os.Getenv("HOSTNAME") // Docker container ID
			if instanceID == "" {
				instanceID = "agent-unknown"
			}

			err := recorder.RecordAPICall(usage.APICallEvent{
				OrgID: client.OrgID,
				// ADR-052 §5: usage_events.client_id is the credential identity.
				// Routed through buildAPICallClientID so the field-mapping has
				// a single mutation-testable surface (R3-F1 on PR #2315).
				ClientID:       buildAPICallClientID(client),
				InstanceID:     instanceID,
				InstanceType:   "agent",
				HTTPMethod:     r.Method,
				HTTPPath:       r.URL.Path,
				HTTPStatusCode: orchHTTPStatus,
				LatencyMs:      time.Since(startTime).Milliseconds(),
			})

			if err != nil {
				log.Printf("[USAGE] Failed to record API call: %v", err)
			}
		}()
	}
}

// validateClient was a legacy mock function that accepted any client_id from
// the request body and returned a fake "Demo Client" with the deployment's
// own org_id. It enabled a critical multi-tenant security hole: in enterprise
// mode, any request without Basic auth but with a client_id in the JSON body
// was silently authenticated as that client, with every workflow, audit log,
// and policy decision attributed to the deployment's own org rather than the
// caller's real identity.
//
// Removed in v6.2.0. All handlers now require proper OAuth2 Client Credentials
// (Basic auth with a cryptographically signed license key) or reject the
// request with 401 Unauthorized.

func validateUserToken(tokenString string, expectedTenantID string) (*User, error) {
	// Community mode: Don't require a token for local development
	// Uses DEPLOYMENT_MODE check - simple and clean pattern
	if isCommunityMode() {
		log.Printf("[Community] Authentication bypassed for tenant %s", expectedTenantID)
		return &User{
			ID:          1,
			Email:       "local-dev@axonflow.local",
			Name:        "Local Development User",
			Role:        "admin",
			Region:      "local",
			Permissions: []string{"query", "llm", "mcp_query", "admin"},
			TenantID:    expectedTenantID,
			// v9 Phase 8 #2384 PR-C1: in community mode tenantID == orgID; no
			// separate identity layer is configured.
			OrgID: expectedTenantID,
		}, nil
	} else if isCommunitySaasMode() {
		// Community-SaaS mode: no JWT required — tenant identity comes from Basic auth.
		// v9 Phase 6 (mig 100) sets community_saas_registrations.org_id = tenant_id
		// for every row, so the OrgID == TenantID invariant holds here too.
		return &User{
			ID:          1,
			Email:       "evaluator@try.getaxonflow.com",
			Name:        "Evaluation User",
			Role:        "evaluator",
			Region:      "us-east-1",
			Permissions: []string{"query", "llm", "mcp_query"},
			TenantID:    expectedTenantID,
			OrgID:       expectedTenantID,
		}, nil
	} else if tokenString == "" {
		return nil, fmt.Errorf("token required")
	}

	// Fail closed on an unconfigured secret (#2541 hardening). Reaching here
	// means a non-community deployment that REQUIRES a user_token. If
	// JWT_SECRET is empty, HMAC-validating against the empty key would accept
	// any token forged with that same empty key — so reject every token
	// instead of silently validating forgeries. (Community / Community-SaaS
	// modes returned above and are unaffected.)
	if len(jwtSecret) == 0 {
		return nil, fmt.Errorf("JWT_SECRET not configured; refusing to validate user_token")
	}

	// Validate JWT token using the configured secret.
	// Generate tokens using: scripts/generate-jwt.sh, or the dev-mode endpoint
	// POST /api/v1/dev/token (development environments only, #2541, #4249 row
	// 5680659356).
	//
	// Algorithm pinning (#2541 §5.4): the keyfunc asserts the token's signing
	// method is HMAC before returning the symmetric secret, and
	// WithValidMethods pins the accepted algorithm to HS256. Returning the
	// shared secret without checking the method is the classic
	// algorithm-confusion shape; both guards reject alg:none and any
	// non-HS256 (e.g. RS256/ES256) token.
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %q (only HS256 accepted)", token.Header["alg"])
		}
		return jwtSecret, nil
	}, jwt.WithValidMethods([]string{"HS256"}))

	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid token: %v", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Extract user information from token
	// In production, you might need to fetch additional details from database
	tenantID := getClaimString(claims, "tenant_id")
	if tenantID == "" {
		// Tenant-inherit (#2541 §2): when the token omits the tenant_id claim,
		// default to the authenticated credential's tenant (the Basic-auth
		// username, passed as expectedTenantID) rather than the legacy
		// "tenant_1" sentinel. This way a token minted without an explicit
		// tenant_id still satisfies the tenant_id == username binding enforced
		// at gateway_handlers.go:443 / decision_handler.go:304, instead of
		// being rejected as a mismatch. The explicit (claim-present) path is
		// unchanged.
		if expectedTenantID != "" {
			tenantID = expectedTenantID
		} else {
			tenantID = "tenant_1" // last-resort legacy fallback (no credential tenant available)
		}
	}
	// v9 Phase 8 #2384 PR-C1: org_id claim — populated by callers running v9
	// JWTs (post-v9 stack). For legacy JWTs without an org_id claim we fall
	// back to tenantID to preserve the OrgID == TenantID invariant of mig 100.
	orgID := getClaimString(claims, "org_id")
	if orgID == "" {
		orgID = tenantID
	}

	// #2924 R3: revocation takes effect on this plane too. A per-user token
	// minted by the provisioning API carries a jti; if it (or the user's
	// tokens en masse) has been revoked, reject here — not only exp closes it.
	// No-op for jti-less legacy tokens and community builds; fails closed on a
	// revocation-store error (checkUserTokenRevoked).
	if err := checkUserTokenRevoked(claims, orgID); err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	// Extract user_id - handle both string and numeric types
	var userID int
	switch v := claims["user_id"].(type) {
	case float64:
		userID = int(v)
	case string:
		userID = 1 // Default for string-based user IDs
	default:
		userID = 1
	}

	return &User{
		ID:          userID,
		Email:       getClaimString(claims, "email"),
		Name:        getClaimString(claims, "name"),
		Department:  getClaimString(claims, "department"),
		Role:        getClaimString(claims, "role"),
		Region:      getClaimString(claims, "region"),
		Permissions: getClaimStringArray(claims, "permissions"),
		TenantID:    tenantID,
		OrgID:       orgID,
		// The verified claim set, for the ADR-065 compat adapter only (#3550).
		// Never serialized (json:"-") and never an authorization input.
		TokenClaims: map[string]any(claims),
	}, nil
}

// checkRateLimit moved to auth.go as part of license-based authentication

func forwardToOrchestrator(req ClientRequest, user *User, client *Client, synthetic, disableLLMFailover bool) (interface{}, error) {
	// Prepare orchestrator request
	// Copy context and add plan_id if present (for execute-plan requests)
	context := req.Context
	if req.PlanID != "" {
		if context == nil {
			context = make(map[string]interface{})
		}
		context["plan_id"] = req.PlanID
	}
	requestID := req.RequestID
	if requestID == "" {
		requestID = fmt.Sprintf("req_%d", time.Now().UnixNano())
	}
	orchestratorReq := map[string]interface{}{
		"query":        req.Query,
		"user":         user,
		"client":       client,
		"request_type": req.RequestType,
		"skip_llm":     req.SkipLLM,
		"context":      context,
		"request_id":   requestID,
	}

	// Forward media items (images) to orchestrator for media governance analysis
	if len(req.Media) > 0 {
		orchestratorReq["media"] = req.Media
	}

	jsonData, err := json.Marshal(orchestratorReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %v", err)
	}

	// Determine orchestrator endpoint based on request type
	var orchEndpoint string
	switch req.RequestType {
	case "multi-agent-plan", "generate-plan":
		// Route GeneratePlan requests to /api/v1/plan (stores plan without executing)
		orchEndpoint = "/api/v1/plan"
		log.Printf("[ROUTING] GeneratePlan request detected, routing to %s", orchEndpoint)
	case "execute-plan":
		// Route ExecutePlan requests to /api/v1/plan/execute (executes stored plan)
		orchEndpoint = "/api/v1/plan/execute"
		log.Printf("[ROUTING] ExecutePlan request detected, routing to %s", orchEndpoint)
	default:
		// Route all other requests (sql, chat, completion, embedding) to /api/v1/process
		orchEndpoint = "/api/v1/process"
	}

	// Make HTTP call to orchestrator
	orchURL := orchestratorURL + orchEndpoint
	log.Printf("🚀 Forwarding to orchestrator: %s (ClientID: %s, Type: %s, SkipLLM: %v)", orchURL, req.ClientID, req.RequestType, req.SkipLLM)
	orchReq, err := http.NewRequest("POST", orchURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, fmt.Errorf("failed to create orchestrator request: %v", err)
	}
	orchReq.Header.Set("Content-Type", "application/json")
	// Platform-owned, trusted-hop transport control. orchReq is constructed
	// fresh above, so no inbound header can survive onto it. The Orchestrator
	// consumes this assertion only after the proxy HMAC validates.
	if disableLLMFailover {
		orchReq.Header.Set(sharedidentity.HeaderDisableLLMFailover, sharedidentity.DisableLLMFailoverAsserted)
	}
	// The record text (#4726), on the same freshly built, proxy-authenticated
	// request: no inbound header survives onto it.
	if value := recordPromptHeaderValue(req.recordPrompt); value != "" {
		orchReq.Header.Set(sharedidentity.HeaderRecordPrompt, value)
	}

	// #3179: stamp the VALIDATED per-user identity onto this hop.
	//
	// validateUserToken has already resolved `user` from verified HS256 claims
	// a few lines above. Until now this forward passed that identity only in the
	// request BODY — a channel the orchestrator cannot distinguish from a
	// client-chosen one, which is exactly what #3152 removed as a trust source.
	// Without this the governed plane would be left with NO identity channel at
	// all: audit_logs.user_email would go empty on POST /api/request, and a
	// {user.role not_in <privileged>} policy would stop EXEMPTING a caller whose
	// JWT says they are privileged.
	//
	// This is not a new forgeable channel. The request is constructed fresh at
	// http.NewRequest above — nothing is copied from the inbound request — so
	// these headers cannot carry a client-supplied value. The competing reverse-
	// proxy path (proxy.go) Dels both headers unconditionally and re-Sets them
	// only from a cryptographically validated per-user token.
	//
	// SAFE ON THE AUTHORIZATION AXIS, established rather than assumed: the role
	// header is consumed for authorization only by read_scope.go:280
	// (RoleCanReadTenant -> AdminAuthority), which runs inside
	// resolveCallerReadScope — called only from the audit / decisions / explain
	// read handlers. This forward targets exactly /api/v1/process, /api/v1/plan
	// and /api/v1/plan/execute, none of which call it and none of which appear
	// in gatedDomainRoutes or tenantWideAuditExportPaths. So the "admin" that
	// community mode synthesises, and the "evaluator" community-SaaS mints,
	// cannot become read authority here. They remain what they already were on
	// this plane: a value policy conditions may match on.
	//
	// NB the JWT `role` claim is NOT vocabulary-normalised (getClaimString is
	// verbatim, unlike the per-user-token path's identity.NormalizeRole). That
	// is acceptable for policy matching and would NOT be acceptable for an
	// authorization decision — which is the reason the paragraph above has to
	// hold, not merely be likely.
	if user != nil {
		if user.Email != "" {
			orchReq.Header.Set("X-User-Email", user.Email)
			// The request is built fresh above, so no inbound marker can be
			// on it. Set only for an email from a verified token's claims
			// (ADR-067 step 1b): TokenClaims is set by validateUserToken's
			// verified-claims return alone, and every synthesised user (the
			// community, community-SaaS and internal-service arms, and
			// validateUserToken's own community bypasses) carries none.
			if user.TokenClaims != nil {
				orchReq.Header.Set(sharedidentity.HeaderIdentitySource, sharedidentity.IdentitySourceValidatedToken)
			}
		}
		if user.Role != "" {
			orchReq.Header.Set(sharedidentity.HeaderUserRole, user.Role)
		}
	}
	// #3068: prove this hop came from the Agent. This is the MAIN governance
	// forward (/api/v1/process, /api/v1/plan, /api/v1/plan/execute) and it is
	// NOT the reverse proxy — proxy.go's Director never runs for it, so it was
	// the one agent→orchestrator path that stamped no internal-service token.
	// The orchestrator now requires one on every non-exempt route
	// (requireInternalProxyAuth), so without this the governed request path
	// itself would 403. Mirrors the MCP forwarders in mcp_server_handler.go.
	// #3602, kept for #4120: propagate the synthetic-probe tag onto the
	// governed forward.
	//
	// Without this the orchestrator would see every canary request as
	// ordinary tenant traffic, and the synthetic split would be readable on
	// one plane and not the other. It is set from the AUTHENTICATED request's
	// flag, never copied from the inbound headers: this request is
	// constructed fresh at http.NewRequest above.
	if synthetic {
		orchReq.Header.Set(sharedidentity.SyntheticProbeHeader, "1")
	}
	if proxyTokenGenerator != nil {
		orchReq.Header.Set("X-Axonflow-Proxy-Auth", serviceauth.GetInternalServiceToken(proxyTokenGenerator))
	}
	// Forward tenant/org/client context so orchestrator handlers can access them.
	// X-Org-ID comes from the authenticated client's license (client.OrgID),
	// matching the Single Entry Point proxy behavior in proxy.go. This enables
	// multi-tenant SaaS where one deployment serves many orgs, each scoped by
	// their own cryptographically validated license. X-Client-ID is the v9
	// successor of X-Tenant-ID (ADR-052 §5 / ADR-053 §Step 2); both are
	// emitted during the v9 compatibility window.
	if user != nil && user.TenantID != "" {
		orchReq.Header.Set("X-Tenant-ID", user.TenantID)
	}
	if client != nil {
		if client.OrgID != "" {
			orchReq.Header.Set("X-Org-ID", client.OrgID)
		}
		if (user == nil || user.TenantID == "") && client.TenantID != "" {
			orchReq.Header.Set("X-Tenant-ID", client.TenantID)
		}
		// v9 ADR-052: prefer ClientID (the canonical field) and fall
		// back to ID for the compat window where every auth path sets
		// both to the same value. Future code that diverges the two
		// MUST land here intentionally.
		if v := client.ClientID; v != "" {
			orchReq.Header.Set("X-Client-ID", v)
		} else if client.ID != "" {
			orchReq.Header.Set("X-Client-ID", client.ID)
		}
	}
	resp, err := http.DefaultClient.Do(orchReq)
	if err != nil {
		log.Printf("❌ ERROR: Failed to call orchestrator at %s: %v", orchURL, err)
		// %w, so the circuit breaker's caller can tell a dial failure from
		// any other (upstreamErrorCountsAgainstClient). The text is unchanged.
		return nil, fmt.Errorf("orchestrator connection failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	markUpstreamReached(upstreamOrchestrator) // #4249 row 5681489141
	log.Printf("✅ Orchestrator responded with status: %d", resp.StatusCode)

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode orchestrator response: %v", err)
	}

	// Issue #1082: Return full response to preserve provider_info for cost tracking
	// The caller will extract "data" as needed, but provider_info is accessible
	return result, nil
}

func listClientsHandler(w http.ResponseWriter, r *http.Request) {
	// Mock client list
	clients := []Client{
		{
			ID:          "client_1",
			Name:        "Customer Support App",
			TenantID:    "tenant_1",
			Permissions: []string{"query", "llm"},
			RateLimit:   100,
			Enabled:     true,
		},
		{
			ID:          "client_2",
			Name:        "Healthcare Analytics",
			TenantID:    "tenant_2",
			Permissions: []string{"query", "llm", "rag"},
			RateLimit:   50,
			Enabled:     true,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(clients); err != nil {
		log.Printf("Error encoding clients response: %v", err)
	}
}

func createClientHandler(w http.ResponseWriter, r *http.Request) {
	var client Client
	if err := json.NewDecoder(r.Body).Decode(&client); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest, nil)
		return
	}

	// In production, save to database
	client.Enabled = true

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(client); err != nil {
		log.Printf("Error encoding client response: %v", err)
	}
}

// proxyDetectorPass is /api/request's detector input: the shared engine's
// evaluation of the query over the categories the route admits
// (proxyPolicyCategories), whose row facts the anchored engine decides on
// (observationOf). The route and its preview (policyTestHandler) share it, so
// the preview evaluates exactly what the route evaluates. nil when detection is
// disabled for the organization or no shared engine is initialized; every
// detector is then ABSENT to the anchored engine.
//
// It takes the options proxyDetectorOptions resolved rather than resolving
// them itself, so a handler that masks the prompt later masks it under the
// options it was detected with (#4718): the posture is read once per request.
func proxyDetectorPass(ctx context.Context, query string, opts sharedpolicy.EvalOptions, detects bool) *sharedpolicy.RequestResult {
	if !detects {
		return nil
	}
	return sharedpolicy.GetGlobalEngine().EvaluateRequest(ctx, query, opts)
}

// proxyDetectorOptions are the options /api/request's detector pass runs with
// for user, and whether it runs: not when the organization's posture disables
// detection or no engine is installed. The options are returned either way,
// because the prompt is masked for the record under them too (promptForRecord),
// and the record of a request no detector looked at must still not hold an
// identifier.
func proxyDetectorOptions(ctx context.Context, user *User) (sharedpolicy.EvalOptions, bool) {
	// #2581: resolve per-org posture (org with no override → the stored policy actions decide).
	gatewayDetectionCfg := ResolveGatewayDetectionConfig(ctx, user.OrgID)
	skipCats := append([]sharedpolicy.PolicyCategory(nil), gatewayDetectionCfg.SkipCategories...)
	// #3001: routed through the shared role predicate rather than a literal
	// `== "admin"`. The literal excluded `owner`, so an owner - a strict SUPERSET
	// of admin since #2993 - was enforced MORE strictly than an admin on
	// admin-access queries. `user` is the ResolveUser-validated identity, not a
	// client-supplied field.
	//
	// categorySecurityAdmin is deliberately NOT skipped: /api/request's retired
	// second pass refused the sys_admin_* rows for administrators too, and #4253
	// keeps that rather than loosening it inside a deletion (#3323 owns the call).
	if sharedidentity.RoleIsAdministrative(user.Role) {
		skipCats = append(skipCats, sharedpolicy.CategoryAdminAccess)
	}
	opts := sharedpolicy.EvalOptions{
		TenantID:        user.TenantID,
		OrgID:           user.OrgID,
		OrgScope:        sharedpolicy.OrgScopePtr(user.OrgID), // #3048 R3 HIGH-3 (N2)
		ConnectorName:   "proxy",
		UserID:          fmt.Sprintf("%d", user.ID),
		Categories:      proxyPolicyCategories,
		SkipCategories:  skipCats,
		ActionOverrides: gatewayDetectionCfg.BuildActionOverrides(),
	}
	if !gatewayDetectionCfg.Enabled {
		return opts, false
	}
	if sharedpolicy.GetGlobalEngine() == nil {
		log.Println("[Proxy] WARNING: No policy engine available (shared engine not initialized)")
		return opts, false
	}
	return opts, true
}

// policyTestHandler previews what /api/request would decide for the calling
// credential, through the same pass: the same detector evaluation
// (proxyDetectorPass) and the same enforcing seam (proxyRequestSeamScope). A
// policy is tested against the engine that enforces it (PRD v11 §1 item 10).
//
// IT RECORDS NO DECISION: no audit_logs row, no enforce-decision count, no
// circuit-breaker violation and no signed decision. enforceRequestPass writes
// none of them - the route's own handler does - and a pass that cannot decide
// only logs (failClosed). The detector pass is the shared engine's own
// evaluation, whose metrics collector counts it and, where the engine carries
// an audit queue, logs it and any matched block (policy_violations), as the
// preview's evaluation did before #4253.
//
// The body's user_email is accepted and ignored: a body field is not a
// principal. The preview is decided for the authenticated credential
// (subject_type=Client): on Community the deployment's user, as /api/request
// decides a request that carries no user token; on Enterprise, where
// /api/request requires a user token, the credential's service identity, as
// decide decides a token-less caller - and refused 401 where the
// organization's posture requires a user token, as decide refuses it. Before #4253 it
// previewed two legacy passes and resolved the named user's governance
// segments; the anchored engine reads no segments, so nothing is resolved and
// segments_resolved is no longer in the response.
func policyTestHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var testReq struct {
		Query       string `json:"query"`
		UserEmail   string `json:"user_email"`
		RequestType string `json:"request_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&testReq); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest, nil)
		return
	}

	// apiAuthMiddleware authenticated this request and kept the whole result:
	// authenticating again would admit the service principal a second time.
	auth, ok := authResultFromContext(r.Context())
	if !ok {
		sendErrorResponse(w, "Authentication required", http.StatusUnauthorized, nil)
		return
	}
	user, userErr := ResolveUser(auth, "")
	if userErr != nil {
		// An Enterprise credential presents no user token here - the body has no
		// member for one - so it is decided as the credential's service
		// identity, the one decide synthesizes for a token-less caller
		// (decision_handler.go). Where the organization's posture requires a
		// user token (#3476), decide refuses that caller and so does this.
		if auth.Kind != AuthKindEnterprise || ResolveRequireUserToken(r.Context(), auth.OrgID) {
			sendErrorResponse(w, userErr.Message, userErr.HTTPStatus, nil)
			return
		}
		user = &User{
			ID:       0,
			Email:    auth.ClientID + "@axonflow.local",
			Name:     auth.ClientID,
			TenantID: auth.TenantID,
			OrgID:    auth.OrgID,
			Role:     "service",
		}
	}

	testOpts, testDetects := proxyDetectorOptions(r.Context(), user)
	evaluation := proxyDetectorPass(r.Context(), testReq.Query, testOpts, testDetects)
	enforced := enforceRequestPass(r.Context(), proxyRequestSeamScope, requestPassInput{
		orgID:        auth.OrgID,
		decisionID:   uuid.New().String(),
		stage:        DecisionStageLLM,
		query:        testReq.Query,
		auth:         auth,
		user:         user,
		userIdentity: callerUserIdentity(auth.Kind, nil, ""),
		observation:  observationOf(evaluation),
		// The preview is decided as the route is (#4718).
		pep: proxyRequestPEPProfile(),
	})

	checks := []string{}
	if evaluation != nil {
		checks = append(checks, convertSharedResultToStatic(evaluation).ChecksPerformed...)
	}
	body := map[string]interface{}{
		"checks_performed":   checks,
		"processing_time_ms": time.Since(start).Milliseconds(),
		"engine":             enforced.engine,
		"subject_type":       enforced.subjectType,
		"policy_bundle":      enforced.policyBundle,
	}
	status := http.StatusOK
	if enforced.unavailable != "" {
		// The route answers 503 without a verdict here, and so does its preview.
		status = http.StatusServiceUnavailable
		body["blocked"] = true
		body["reason"] = enforceCauseMessages[enforced.unavailable]
		body["triggered_policies"] = []string{"decision_enforcement_unavailable"}
	} else {
		result, _ := enforced.staticPolicyResult(proxyRequestSeamScope)
		triggered := append([]string{}, result.TriggeredPolicies...)
		body["blocked"] = result.Blocked
		body["reason"] = result.Reason
		body["triggered_policies"] = triggered
		// The route would mask the prompt in line and forward the masked text
		// (#4718); the preview says so rather than reading as a plain allow.
		body["requires_redaction"] = !result.Blocked && result.RequiresRedaction
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("Error encoding policy test response: %v", err)
	}
}

// Utility functions
func sendErrorResponse(w http.ResponseWriter, message string, statusCode int, policyInfo *PolicyEvaluationInfo) {
	response := ClientResponse{
		Success:    false,
		Error:      message,
		PolicyInfo: policyInfo,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding error response: %v", err)
	}
}

// circuitBreakerRetryAfter computes a Retry-After value in seconds from the circuit's ExpiresAt.
// Returns empty string for indefinite/manual trips (no ExpiresAt) so the header is omitted.
func circuitBreakerRetryAfter(expiresAt *time.Time) string {
	if expiresAt == nil {
		return ""
	}
	seconds := int(time.Until(*expiresAt).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("%d", seconds)
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// getOrchestratorURL returns the Orchestrator URL based on environment.
// Priority:
// 1. ORCHESTRATOR_URL env var (explicit override, required for ECS/K8s)
// 2. Docker detection (/.dockerenv or hex hostname) → axonflow-orchestrator:8081
// 3. Fallback to localhost:8081 for local development
func getOrchestratorURL() string {
	// Check for explicit override first (required for ECS, Kubernetes, etc.)
	if envURL := os.Getenv("ORCHESTRATOR_URL"); envURL != "" {
		log.Printf("[Agent] Using ORCHESTRATOR_URL from env: %s", envURL)
		return envURL
	}
	// Auto-detect Docker Compose environments
	if isRunningInDocker() {
		log.Printf("[Agent] Docker detected, using orchestrator URL: %s", DefaultOrchestratorURL)
		return DefaultOrchestratorURL
	}
	log.Printf("[Agent] Local mode, using orchestrator URL: %s", LocalOrchestratorURL)
	return LocalOrchestratorURL
}

// dockerEnvMarkerPath is a seam for tests that need to exercise the local-host
// fallback while the test binary itself runs in a container.
var dockerEnvMarkerPath = "/.dockerenv"

// isRunningInDocker detects if the process is running inside a Docker container
func isRunningInDocker() bool {
	// Method 1: Check for /.dockerenv file (most reliable)
	if _, err := os.Stat(dockerEnvMarkerPath); err == nil {
		return true
	}

	// Method 2: Check if HOSTNAME looks like a container ID (12+ hex chars)
	hostname := os.Getenv("HOSTNAME")
	if len(hostname) >= 12 {
		isHex := true
		for _, c := range hostname[:12] {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				isHex = false
				break
			}
		}
		if isHex {
			return true
		}
	}

	return false
}

func getClaimString(claims jwt.MapClaims, key string) string {
	if val, ok := claims[key].(string); ok {
		return val
	}
	return ""
}

func getClaimStringArray(claims jwt.MapClaims, key string) []string {
	// Handle JSON array (from standard JWT)
	if arr, ok := claims[key].([]interface{}); ok {
		result := make([]string, 0, len(arr))
		for _, v := range arr {
			if s, ok := v.(string); ok {
				result = append(result, s)
			}
		}
		return result
	}
	// Handle comma-separated string (legacy format)
	if val, ok := claims[key].(string); ok {
		if val == "" {
			return []string{}
		}
		return strings.Split(val, ",")
	}
	return []string{}
}

// metricsHandler returns real-time performance metrics
func metricsHandler(w http.ResponseWriter, r *http.Request) {
	// Safety check for nil metrics
	if agentMetrics == nil {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"error":     "Metrics not initialized",
			"timestamp": time.Now().UTC(),
		}); err != nil {
			log.Printf("Error encoding metrics error response: %v", err)
		}
		return
	}

	agentMetrics.mu.RLock()

	// Calculate metrics
	uptime := time.Since(agentMetrics.startTime).Seconds()
	totalReqs := atomic.LoadInt64(&agentMetrics.totalRequests)
	successReqs := atomic.LoadInt64(&agentMetrics.successRequests)
	failedReqs := atomic.LoadInt64(&agentMetrics.failedRequests)
	blockedReqs := atomic.LoadInt64(&agentMetrics.blockedRequests)

	// Calculate RPS
	rps := float64(0)
	if uptime > 0 {
		rps = float64(totalReqs) / uptime
	}

	// Calculate comprehensive latency percentiles (P50, P95, P99)
	staticP50 := calculateP50(agentMetrics.staticPolicyLatencies)
	staticP95 := calculateP95(agentMetrics.staticPolicyLatencies)
	staticP99 := calculateP99(agentMetrics.staticPolicyLatencies)
	avgLatency := calculateAverage(agentMetrics.lastLatencies)

	// Overall latency percentiles
	overallP50 := calculateP50(agentMetrics.lastLatencies)
	overallP95 := calculateP95(agentMetrics.lastLatencies)
	overallP99 := calculateP99(agentMetrics.lastLatencies)

	// Calculate per-stage metrics
	authP50 := calculateP50(agentMetrics.authTimings)
	authP95 := calculateP95(agentMetrics.authTimings)
	authP99 := calculateP99(agentMetrics.authTimings)
	authAvg := calculateAverage(agentMetrics.authTimings)

	staticPolicyP50 := calculateP50(agentMetrics.staticPolicyTimings)
	staticPolicyP95 := calculateP95(agentMetrics.staticPolicyTimings)
	staticPolicyP99 := calculateP99(agentMetrics.staticPolicyTimings)
	staticPolicyAvg := calculateAverage(agentMetrics.staticPolicyTimings)

	networkP50 := calculateP50(agentMetrics.networkTimings)
	networkP95 := calculateP95(agentMetrics.networkTimings)
	networkP99 := calculateP99(agentMetrics.networkTimings)
	networkAvg := calculateAverage(agentMetrics.networkTimings)

	// Calculate error rate (errors per second over last 60 seconds)
	errorRate := calculateErrorRate(agentMetrics.errorTimestamps)

	// Success rate
	successRate := float64(100.0)
	if totalReqs > 0 {
		successRate = float64(successReqs) * 100.0 / float64(totalReqs)
	}

	// Health status determination
	isHealthy := true
	healthStatus := "healthy"
	if agentMetrics.consecutiveErrors > 5 {
		isHealthy = false
		healthStatus = "degraded"
	}
	if agentMetrics.consecutiveErrors > 10 {
		healthStatus = "unhealthy"
	}

	// Release read lock before calling methods that acquire their own locks
	errorTimestampsCopy := make([]time.Time, len(agentMetrics.errorTimestamps))
	copy(errorTimestampsCopy, agentMetrics.errorTimestamps)
	agentMetrics.mu.RUnlock()

	// Get request type and connector metrics (these methods acquire their own locks)
	requestTypeMetrics := agentMetrics.getRequestTypeMetrics()
	connectorMetrics := agentMetrics.getConnectorMetrics()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"agent_metrics": map[string]interface{}{
			// Core counters
			"uptime_seconds":   uptime,
			"total_requests":   totalReqs,
			"success_requests": successReqs,
			"failed_requests":  failedReqs,
			"blocked_requests": blockedReqs,
			"success_rate":     successRate,
			"rps":              rps,

			// Error rate (NEW - for Grafana error rate panel)
			"error_rate_per_sec": errorRate,

			// Overall latency percentiles (NEW - complete distribution)
			"p50_ms":         overallP50,
			"p95_ms":         overallP95,
			"p99_ms":         overallP99,
			"avg_latency_ms": avgLatency,

			// Legacy static policy metrics (backward compatibility)
			"static_policy_p50_ms": staticP50,
			"static_policy_p95_ms": staticP95,
			"static_policy_p99_ms": staticP99,

			// Per-stage authentication metrics
			"auth_p50_ms": authP50,
			"auth_p95_ms": authP95,
			"auth_p99_ms": authP99,
			"auth_avg_ms": authAvg,

			// Per-stage static policy evaluation metrics
			"static_policy_eval_p50_ms": staticPolicyP50,
			"static_policy_eval_p95_ms": staticPolicyP95,
			"static_policy_eval_p99_ms": staticPolicyP99,
			"static_policy_eval_avg_ms": staticPolicyAvg,

			// Per-stage network metrics
			"network_p50_ms": networkP50,
			"network_p95_ms": networkP95,
			"network_p99_ms": networkP99,
			"network_avg_ms": networkAvg,
		},

		// Health status (NEW - for Grafana health status panel)
		"health": map[string]interface{}{
			"status":             healthStatus,
			"healthy":            isHealthy,
			"consecutive_errors": agentMetrics.consecutiveErrors,
			"up":                 1, // Always 1 if responding (for Prometheus up metric)
		},

		// Request type breakdown (NEW - for detailed analysis)
		"request_types": requestTypeMetrics,

		// Connector metrics (NEW - for per-connector dashboards)
		"connectors": connectorMetrics,

		"timestamp": time.Now().UTC(),
	}); err != nil {
		log.Printf("Error encoding metrics response: %v", err)
	}
}

// Helper function to calculate P99
func calculateP99(latencies []int64) float64 {
	if len(latencies) == 0 {
		return 0
	}

	// Make a copy to avoid modifying original
	sorted := make([]int64, len(latencies))
	copy(sorted, latencies)

	// Simple bubble sort for small arrays
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[i] > sorted[j] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}

	// Get 99th percentile
	idx := int(float64(len(sorted)) * 0.99)
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}

	// Return P99 in milliseconds
	return float64(sorted[idx])
}

// Helper function to calculate average
func calculateAverage(latencies []int64) float64 {
	if len(latencies) == 0 {
		return 0
	}

	var sum int64
	for _, lat := range latencies {
		sum += lat
	}

	// Return average in milliseconds
	return float64(sum) / float64(len(latencies))
}

// calculatePercentile calculates any percentile from latencies
func calculatePercentile(latencies []int64, percentile float64) float64 {
	if len(latencies) == 0 {
		return 0
	}

	// Make a copy to avoid modifying original
	sorted := make([]int64, len(latencies))
	copy(sorted, latencies)

	// Simple sort (use sort package for larger arrays in future)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[i] > sorted[j] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}

	// Calculate index for given percentile
	idx := int(float64(len(sorted)) * percentile)
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}

	return float64(sorted[idx])
}

// calculateP50 calculates the 50th percentile (median)
func calculateP50(latencies []int64) float64 {
	return calculatePercentile(latencies, 0.50)
}

// calculateP95 calculates the 95th percentile
func calculateP95(latencies []int64) float64 {
	return calculatePercentile(latencies, 0.95)
}

// calculateErrorRate calculates errors per second over the last minute
func calculateErrorRate(errorTimestamps []time.Time) float64 {
	if len(errorTimestamps) == 0 {
		return 0
	}

	// Count errors in last 60 seconds
	cutoff := time.Now().Add(-60 * time.Second)
	count := 0
	for _, ts := range errorTimestamps {
		if ts.After(cutoff) {
			count++
		}
	}

	// Return errors per second
	return float64(count) / 60.0
}

// recordError records an error timestamp for error rate calculation
//
//nolint:unused // Used in tests
func (m *AgentMetrics) recordError() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.errorTimestamps = append(m.errorTimestamps, time.Now())

	// Keep only last 1000 error timestamps
	if len(m.errorTimestamps) > 1000 {
		m.errorTimestamps = m.errorTimestamps[len(m.errorTimestamps)-1000:]
	}

	// Update consecutive error tracking
	m.consecutiveErrors++
}

// recordSuccess resets consecutive error counter
//
//nolint:unused // Used in tests
func (m *AgentMetrics) recordSuccess() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.consecutiveErrors = 0
}

// recordRequestTypeMetrics records metrics for a specific request type
//
//nolint:unused // Used in tests
func (m *AgentMetrics) recordRequestTypeMetrics(requestType string, latencyMs int64, success bool, blocked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.requestTypeCounters == nil {
		m.requestTypeCounters = make(map[string]*RequestTypeMetrics)
	}

	if _, exists := m.requestTypeCounters[requestType]; !exists {
		m.requestTypeCounters[requestType] = &RequestTypeMetrics{
			Latencies: make([]int64, 0, 1000),
		}
	}

	rtm := m.requestTypeCounters[requestType]
	rtm.TotalRequests++

	if blocked {
		rtm.BlockedRequests++
	} else if success {
		rtm.SuccessRequests++
	} else {
		rtm.FailedRequests++
	}

	// Record latency
	rtm.Latencies = append(rtm.Latencies, latencyMs)
	if len(rtm.Latencies) > 1000 {
		rtm.Latencies = rtm.Latencies[1:]
	}
}

// recordConnectorMetrics records metrics for a specific MCP connector
//
//nolint:unused // Used in tests
func (m *AgentMetrics) recordConnectorMetrics(connector string, latencyMs int64, success bool, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.connectorMetrics == nil {
		m.connectorMetrics = make(map[string]*ConnectorMetrics)
	}

	if _, exists := m.connectorMetrics[connector]; !exists {
		m.connectorMetrics[connector] = &ConnectorMetrics{
			ConnectorName: connector,
			Latencies:     make([]int64, 0, 1000),
		}
	}

	cm := m.connectorMetrics[connector]
	cm.TotalRequests++

	if success {
		cm.SuccessRequests++
	} else {
		cm.FailedRequests++
		cm.LastError = errMsg
		cm.LastErrorTime = time.Now()
	}

	// Record latency
	cm.Latencies = append(cm.Latencies, latencyMs)
	if len(cm.Latencies) > 1000 {
		cm.Latencies = cm.Latencies[1:]
	}
}

// getRequestTypeMetrics returns a map of request type metrics for export
func (m *AgentMetrics) getRequestTypeMetrics() map[string]map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make(map[string]map[string]interface{})

	for name, rtm := range m.requestTypeCounters {
		successRate := float64(100.0)
		if rtm.TotalRequests > 0 {
			successRate = float64(rtm.SuccessRequests) * 100.0 / float64(rtm.TotalRequests)
		}

		result[name] = map[string]interface{}{
			"total_requests":   rtm.TotalRequests,
			"success_requests": rtm.SuccessRequests,
			"failed_requests":  rtm.FailedRequests,
			"blocked_requests": rtm.BlockedRequests,
			"success_rate":     successRate,
			"p50_ms":           calculateP50(rtm.Latencies),
			"p95_ms":           calculateP95(rtm.Latencies),
			"p99_ms":           calculateP99(rtm.Latencies),
			"avg_ms":           calculateAverage(rtm.Latencies),
		}
	}

	return result
}

// getConnectorMetrics returns a map of connector metrics for export
func (m *AgentMetrics) getConnectorMetrics() map[string]map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make(map[string]map[string]interface{})

	for name, cm := range m.connectorMetrics {
		successRate := float64(100.0)
		if cm.TotalRequests > 0 {
			successRate = float64(cm.SuccessRequests) * 100.0 / float64(cm.TotalRequests)
		}

		result[name] = map[string]interface{}{
			"total_requests":   cm.TotalRequests,
			"success_requests": cm.SuccessRequests,
			"failed_requests":  cm.FailedRequests,
			"success_rate":     successRate,
			"p50_ms":           calculateP50(cm.Latencies),
			"p95_ms":           calculateP95(cm.Latencies),
			"p99_ms":           calculateP99(cm.Latencies),
			"avg_ms":           calculateAverage(cm.Latencies),
			"last_error":       cm.LastError,
			"last_error_time":  cm.LastErrorTime,
		}
	}

	return result
}

// maskString masks a string for logging (shows first 8 chars and last 4)
func maskString(s string) string {
	if s == "" {
		return "<empty>"
	}
	if len(s) <= 12 {
		return s[:4] + "***"
	}
	return s[:8] + "..." + s[len(s)-4:]
}

// truncateString truncates a string for logging
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func getStringLength(v interface{}) int {
	if v == nil {
		return 0
	}
	if str, ok := v.(string); ok {
		return len(str)
	}
	return -1
}

func getKeys(m map[string]interface{}) []string {
	if m == nil {
		return []string{}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// encodePostgreSQLPassword manually parses a PostgreSQL URL and encodes the password
// This is necessary because CloudFormation resolves Secrets Manager passwords without URL encoding,
// and special characters in passwords (like ;, <, >, &, etc.) cause url.Parse() to fail.
//
// PostgreSQL URL format: postgresql://username:password@host:port/database?params
//
// We cannot use url.Parse() directly because it fails when the password contains unencoded special chars.
// Instead, we manually extract the password, encode it, and reconstruct the URL.
//
//nolint:unused // Used in tests
func encodePostgreSQLPassword(dbURL string) string {
	// Find the scheme end (://)
	schemeEnd := strings.Index(dbURL, "://")
	if schemeEnd == -1 {
		log.Printf("⚠️  Database URL missing scheme (://), using as-is")
		return dbURL
	}

	// Extract scheme (postgresql)
	scheme := dbURL[:schemeEnd+3] // Include ://

	// Find the @ that separates userinfo from host
	atIndex := strings.Index(dbURL[schemeEnd+3:], "@")
	if atIndex == -1 {
		log.Printf("⚠️  Database URL missing @ separator, using as-is")
		return dbURL
	}
	atIndex += schemeEnd + 3 // Adjust for offset

	// Extract userinfo (username:password)
	userInfo := dbURL[schemeEnd+3 : atIndex]

	// Find the : that separates username from password
	colonIndex := strings.Index(userInfo, ":")
	if colonIndex == -1 {
		// No password, just username
		log.Println("✓ Database URL has no password, no encoding needed")
		return dbURL
	}

	// Extract username and password
	username := userInfo[:colonIndex]
	password := userInfo[colonIndex+1:]

	// Extract everything after @
	hostAndRest := dbURL[atIndex+1:]

	// Use url.UserPassword() for proper userinfo encoding
	// This is the CORRECT way to encode passwords for username:password@host URLs
	// url.QueryEscape() is WRONG - it's for query parameters, not userinfo
	userPassword := url.UserPassword(username, password)
	encodedUserInfo := userPassword.String()

	// Reconstruct the URL
	reconstructed := scheme + encodedUserInfo + "@" + hostAndRest

	log.Printf("✓ Database URL password encoded using url.UserPassword() (%d chars → %d chars)",
		len(password), len(encodedUserInfo))

	return reconstructed
}
