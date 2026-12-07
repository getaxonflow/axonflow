// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	mathRand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	_ "github.com/lib/pq" // PostgreSQL driver
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/cors"

	"axonflow/platform/agent"
	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/agent/license"
	"axonflow/platform/agent/node_enforcement"
	"axonflow/platform/orchestrator/cloudstorage"     // Cloud storage backends for audit exports (#589)
	"axonflow/platform/orchestrator/compliancereport" // Unified compliance report facade (#3241) - Community stub or EE impl
	"axonflow/platform/orchestrator/cost"             // Cost controls & budget management (#764)
	"axonflow/platform/orchestrator/euaiact"          // EU AI Act compliance - Community stub or EE impl
	"axonflow/platform/orchestrator/krai"             // Korean AI governance evidence (K3) - Community stub or EE impl
	"axonflow/platform/orchestrator/llm"
	"axonflow/platform/orchestrator/masfeat"   // MAS FEAT module - Community stub or EE impl
	"axonflow/platform/orchestrator/media"     // Media governance analysis pipeline
	"axonflow/platform/orchestrator/ojk"       // OJK module - Community stub or EE impl
	"axonflow/platform/orchestrator/planning"  // MAP two-step execution (#927)
	"axonflow/platform/orchestrator/rbi"       // RBI FREE-AI module - Community stub or EE impl
	"axonflow/platform/orchestrator/replay"    // Execution replay/debug mode (#763)
	"axonflow/platform/orchestrator/sebi"      // SEBI AI/ML module - Community stub or EE impl
	"axonflow/platform/orchestrator/ui"        // Embedded execution viewer UI
	"axonflow/platform/orchestrator/usbanking" // US banking module (ADR-063) - Community stub or EE impl
	"axonflow/platform/orchestrator/usinsurance"
	"axonflow/platform/orchestrator/ussecurities" // US securities module (ADR-064) - Community stub or EE impl
	"axonflow/platform/orchestrator/webhooks"
	"axonflow/platform/orchestrator/workflow_control" // Workflow Control Plane V1 (#834)
	"axonflow/platform/shared/authoringvocabulary"
	"axonflow/platform/shared/deploymode"
	"axonflow/platform/shared/edition"
	"axonflow/platform/shared/execution" // Unified execution tracking (#1075)
	"axonflow/platform/shared/heartbeat"
	"axonflow/platform/shared/idempotency"             // HTTP Idempotency-Key dedup (#2420)
	sharedidentity "axonflow/platform/shared/identity" // Canonical identity key + role model (#2922)
	"axonflow/platform/shared/licence/awsmp"
	"axonflow/platform/shared/licence/lapsegate"
	logutil "axonflow/platform/shared/logger"
	sharedpolicy "axonflow/platform/shared/policy"
	"axonflow/platform/shared/policypath"
	"axonflow/platform/shared/retiredenv"
	"axonflow/platform/shared/secretenv"
	"axonflow/platform/shared/serviceauth"
	"axonflow/platform/shared/tenantscope"
)

// AxonFlow Orchestrator - Dynamic Policy Enforcement & LLM Routing Engine
// This service handles intelligent request routing and response processing

// contextKey is a private type for context keys to avoid collisions
type contextKey string

const (
	ctxKeyRequestID contextKey = "request_id"
	ctxKeyUser      contextKey = "user"
	ctxKeyClient    contextKey = "client"
	// ctxKeyRedactionInfo carries the response-plane *RedactionInfo (verdict +
	// redacted fields) from the handler to LogSuccessfulRequest (#2626). A typed
	// key avoids the string-key collision/lint smell the old "redaction_info"
	// literal carried.
	ctxKeyRedactionInfo contextKey = "redaction_info"
	// ctxKeyCorrelationID carries the request's W3C correlation_id (#2611) so the
	// response-plane audit row can be stitched to the request-plane decision.
	ctxKeyCorrelationID contextKey = "correlation_id"
)

// Configuration
var (
	dynamicPolicyEngine interface {
		EvaluateDynamicPolicies(context.Context, OrchestratorRequest) *PolicyEvaluationResult
		// ListActivePolicies is the raw DEPLOYMENT-WIDE cache dump (every
		// tenant's policies). Internal consumers only — HTTP handlers MUST
		// use ListActivePoliciesForTenant.
		ListActivePolicies() []DynamicPolicy
		// segmentIDs (ADR-060 #2989 P3b) — see
		// DatabaseDynamicPolicyEngine.ListActivePoliciesForTenant's doc
		// (db_dynamic_policies.go) for the parameter contract; every call
		// site in this file passes nil today (no verified per-user identity
		// available at those disclosure endpoints).
		ListActivePoliciesForTenant(tenantID string, segmentIDs []string) []DynamicPolicy
		// ListActivePoliciesForOrgInEverySegment is the row set for a caller
		// whose segment membership is not established (ADR-067 step 1b).
		ListActivePoliciesForOrgInEverySegment(orgID string) []DynamicPolicy
		IsHealthy() bool
	}
	// Note: Legacy llmRouter *LLMRouter removed in v2.3.0.
	// All LLM routing now uses llmRouterWrapper LLMRouterInterface.
	responseProcessor       *ResponseProcessor
	auditLogger             *AuditLogger
	metricsCollector        *MetricsCollector
	workflowEngine          *WorkflowEngine
	hitlEnabled             bool                               // AXONFLOW_HITL_ENABLED, parsed and ignored since v11.1.0 (#4382)
	planningEngine          *PlanningEngine                    // Multi-Agent Planning v0.1
	resultAggregator        *ResultAggregator                  // Multi-Agent Planning v0.1
	mcpQueryRouter          *MCPQueryRouter                    // MCP query routing to agent
	agentMCPEndpoint        string                             // Agent MCP handler endpoint
	usageDB                 *sql.DB                            // Database for usage metering
	heartbeatService        *node_enforcement.HeartbeatService // Node enforcement
	nodeMonitor             *node_enforcement.NodeMonitor      // Node enforcement
	policyAPIHandler        *PolicyAPIHandler                  // Policy CRUD API handler
	dynamicPolicyAPIHandler *DynamicPolicyAPIHandler           // Dynamic Policy API handler (ADR-024)
	templateAPIHandler      *TemplateAPIHandler                // Policy Templates API handler
	llmProviderRouter       *llm.UnifiedRouter                 // Unified LLM provider router (ADR-006, ADR-021)
	llmRouterWrapper        LLMRouterInterface                 // Interface for router compatibility (ADR-021 Phase 6)
	llmProviderAPIHandler   *LLMProviderAPIHandler             // LLM Provider REST API handler

	// Enterprise Compliance Modules
	sebiModule    *sebi.SEBIModule // SEBI AI/ML Guidelines compliance (India)
	rbiModule     *rbi.RBIModule   // RBI FREE-AI Framework compliance (India Banking)
	euaiactModule *euaiact.Module  // EU AI Act compliance (Europe)
	masfeatModule *masfeat.Module  // MAS FEAT compliance (Singapore)
	ojkModule     *ojk.OJKModule   // OJK AI Governance compliance (Indonesia)
	// usInsuranceModule backs the NAIC Supplement exhibit set (#3531).
	usInsuranceModule *usinsurance.Module
	// US federal banking + Farm Credit examination evidence (ADR-063, #3530).
	// Unlike its siblings this module owns NO tables: it reads audit_logs, the
	// HITL queue and the provider configuration read-only.
	usbankingModule *usbanking.Module

	// ussecuritiesModule is the US securities (SEC/FINRA) compliance module
	// (ADR-064, #3532). Declared untagged like every sibling: run.go compiles in
	// both editions and the community build resolves this to the package's no-op
	// stub.
	ussecuritiesModule *ussecurities.Module

	// kraiModule is the Korean AI governance evidence module (lane K3): reads
	// what the kr-ai-governance pack records (enterprise/182 activations, the
	// decide rows naming the pack, its holds). Untagged here like its siblings;
	// the community build resolves it to the package's no-op stub.
	kraiModule *krai.Module

	// Unified compliance report facade (#3241, epic #2892). Sits IN FRONT of
	// the seven modules above as a read-only consumer: it constructs after them
	// so it can be handed the live modules, and a module that failed to
	// initialize arrives as nil, which the facade reports as report_state
	// "not_available" rather than as an error.
	complianceReportModule *compliancereport.Module

	// Execution Replay/Debug Mode (#763)
	replayService *replay.Service // Execution replay service
	replayHandler *replay.Handler // Execution replay HTTP handlers

	// Cost Controls & Budget Management (#764)
	costService *cost.Service // Cost tracking and budget management
	costHandler *cost.Handler // Cost control HTTP handlers

	// HTTP Idempotency-Key dedup (#2420)
	orchIdempStore *idempotency.Store

	// MAP Two-Step Execution (#925)
	planService         *planning.Service             // Plan storage and retrieval for GeneratePlan/ExecutePlan
	mapExecutionTracker *MAPExecutionTracker          // Unified execution tracking for MAP (#1075)
	executionRepo       execution.ExecutionRepository // Execution history repository
	mapWCPExecutor      *MAPWCPExecutor               // WCP-backed executor for confirm/step modes

	// Workflow Control Plane V1 (#834)
	workflowControlService *workflow_control.Service // Workflow governance service
	workflowControlHandler *workflow_control.Handler // Workflow Control HTTP handlers
	webhookHandler         *webhooks.Handler         // Webhook notification HTTP handlers

	// Unified Execution Tracking (#1075)
	unifiedExecutionHandler *UnifiedExecutionHandler // Unified execution status API

	// Media Governance Pipeline
	mediaPipeline       *media.Pipeline              // Media analysis pipeline (image governance)
	mediaGovConfigStore *MediaGovernanceConfigStore  // Per-tenant media governance config
	mediaGovHandler     *MediaGovernanceHandler      // Media governance API handler
	mediaAuditHandler   *MediaGovernanceAuditHandler // Media audit export handler (Enterprise)

	// Tier enforcement
	tierChecker         LicenseChecker       // Global tier-aware license checker
	auditCleanupService *AuditCleanupService // Tier-aware audit log cleanup

	// Evaluation tier features
	policySimulationHandler *PolicySimulationHandler // Policy simulation + impact report
	evidenceExportHandler   *EvidenceExportHandler   // Evidence export + summary

	// Proxy auth validation — verifies requests came through the Agent gateway
	proxyTokenValidator *serviceauth.TokenValidator
)

// Per-stage metrics (similar to Agent)
type OrchestratorMetrics struct {
	mu                   sync.RWMutex
	dynamicPolicyTimings []int64 // Dynamic policy evaluation time
	llmTimings           []int64 // LLM routing + inference time
	startTime            time.Time

	// Request counters
	totalRequests   int64
	successRequests int64
	failedRequests  int64
	blockedRequests int64

	// Error tracking for error rate calculation
	errorTimestamps []time.Time

	// Health status tracking
	healthCheckPassed bool
	consecutiveErrors int64

	// Per-request-type metrics
	requestTypeMetrics map[string]*RequestTypeOrchestratorMetrics

	// Per-LLM-provider metrics
	providerMetrics map[string]*LLMProviderMetrics
}

// RequestTypeOrchestratorMetrics tracks metrics per request type
type RequestTypeOrchestratorMetrics struct {
	TotalRequests   int64
	SuccessRequests int64
	FailedRequests  int64
	BlockedRequests int64
	Latencies       []int64
}

// LLMProviderMetrics tracks metrics per LLM provider
type LLMProviderMetrics struct {
	ProviderName string
	TotalCalls   int64
	SuccessCalls int64
	FailedCalls  int64
	TotalTokens  int64
	TotalCost    float64
	Latencies    []int64
}

var orchestratorMetrics *OrchestratorMetrics

// Prometheus metrics
var (
	promRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "axonflow_orchestrator_requests_total",
			Help: "Total number of requests processed by the orchestrator",
		},
		[]string{"status"},
	)
	promRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "axonflow_orchestrator_request_duration_milliseconds",
			Help:    "Request duration in milliseconds",
			Buckets: []float64{10, 50, 100, 200, 500, 1000, 2000, 5000, 10000},
		},
		[]string{"type"},
	)
	promPolicyEvaluations = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "axonflow_orchestrator_policy_evaluations_total",
			Help: "Total number of dynamic policy evaluations",
		},
	)
	promBlockedRequests = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "axonflow_orchestrator_blocked_requests_total",
			Help: "Total number of blocked requests by dynamic policies",
		},
	)
	promLLMCalls = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "axonflow_orchestrator_llm_calls_total",
			Help: "Total number of LLM API calls",
		},
		[]string{"provider", "status"},
	)
	promPlanCleanups = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "axonflow_orchestrator_plan_cleanups_total",
			Help: "Total number of expired plans cleaned up",
		},
	)
	// promPolicyConditionUnevaluableTotal is the #3296 Slice 2 / epic #3293
	// catch-all for the class of failure where a configured policy silently
	// does not enforce: a dynamic-policy condition that could not be
	// genuinely evaluated (as opposed to being evaluated and simply not
	// matching) is otherwise indistinguishable from a legitimate no-match.
	// reason is one of the sharedpolicy.Reason* constants (a closed set:
	// unknown_operator, empty_conditions, non_numeric_operand,
	// non_string_pattern, invalid_pattern, conditions_unmarshal_failed,
	// field_unresolved) —
	// never a policy ID, tenant ID, field name, or operator value, so this
	// stays low-cardinality by construction. plane identifies the call site:
	// "memory" (DynamicPolicyEngine), "database" (DatabaseDynamicPolicyEngine),
	// "mcp" (the retired MCP dynamic-policy handler), or "policy_test" (PolicyService.TestPolicy).
	// See condition_unevaluable_metrics.go for the adapter that binds plane
	// per call site and satisfies sharedpolicy.UnevaluableRecorder — that
	// indirection is what keeps platform/shared/policy free of a Prometheus
	// import.
	promPolicyConditionUnevaluableTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "axonflow_policy_condition_unevaluable_total",
			Help: "Count of dynamic-policy conditions that could not be evaluated (unknown operator, non-numeric operand, non-string or non-compiling regex pattern, corrupt/empty conditions, or an unresolved field), labeled by reason and plane. A policy that silently fails to enforce is otherwise invisible (epic #3293).",
		},
		[]string{"reason", "plane"},
	)
)

func init() {
	// Register Prometheus metrics
	prometheus.MustRegister(promRequestsTotal)
	prometheus.MustRegister(promRequestDuration)
	prometheus.MustRegister(promPolicyEvaluations)
	prometheus.MustRegister(promBlockedRequests)
	prometheus.MustRegister(promLLMCalls)
	prometheus.MustRegister(promPlanCleanups)
	prometheus.MustRegister(promPolicyConditionUnevaluableTotal)
}

// Request structures
type OrchestratorRequest struct {
	RequestID   string                 `json:"request_id"`
	Query       string                 `json:"query"`
	RequestType string                 `json:"request_type"`
	SkipLLM     bool                   `json:"skip_llm,omitempty"` // Skip LLM calls for hourly tests
	User        UserContext            `json:"user"`
	Client      ClientContext          `json:"client"`
	Context     map[string]interface{} `json:"context"`
	Media       []MediaContentRequest  `json:"media,omitempty"` // Optional media (images) for multimodal requests
	Timestamp   time.Time              `json:"timestamp"`

	// record is what the Agent sent about this request's record: the prompt as
	// a record must store it, computed with the Agent's detectors (the installed
	// policy packs' included) and carried on the trusted hop
	// (sharedidentity.HeaderRecordPrompt, #4726), bound to the query it was sent
	// with. Unexported, so no JSON body can set it: only the proxy-authenticated
	// Agent forward reaches it, through the authn middleware. The zero value
	// when the Agent sent nothing.
	record agentRecord

	// mediaAnalysis is the media analysis this process wrote for the request
	// (#4254, R3 A-H2), read by the fact producer. Unexported, so a caller can
	// never set it: context.media_analysis is the caller's to send, and a
	// caller's claim is not a detector finding.
	mediaAnalysis map[string]interface{}

	// mediaAttached is whether the request carried media when it arrived.
	// Governed audio is removed from Media BEFORE the anchored decision (its
	// raw bytes go no further, ADR-077 sections 7 and 8), so len(Media) no
	// longer says whether media was attached; the fact producer reads this
	// instead, or a request whose only item was audio would read as carrying
	// no media and state has_pii as a KNOWN false. Unexported for the reason
	// mediaAnalysis is.
	mediaAttached bool

	// stepCost is what the platform needs to price the step this request will
	// run, for signal.cost_estimate (#4249 row 5664825929, step_cost_estimate.go).
	// Unexported for the reason mediaAnalysis is: a caller may send
	// context.cost_estimate, and a caller's claim is not a detector finding, so
	// there must be no field, tag or context key by which one can reach this.
	// The two step adapters fill it from the step's own definition; every other
	// plane leaves it nil and the fact is unstated.
	stepCost *stepCostInputs

	// disableLLMFailover comes only from the proxy-authenticated Agent hop.
	// Unexported and populated from request context after JSON decode, so no
	// /api/v1/process body can mint this platform routing control.
	disableLLMFailover bool
}

// MediaContentRequest represents a media item in the API request.
type MediaContentRequest struct {
	Source     string `json:"source"`                // "base64" or "url"
	Base64Data string `json:"base64_data,omitempty"` // Base64-encoded image data
	URL        string `json:"url,omitempty"`         // Image URL
	MIMEType   string `json:"mime_type"`             // e.g., "image/jpeg"
}

type UserContext struct {
	ID          int      `json:"id"`
	Email       string   `json:"email"`
	Role        string   `json:"role"`
	Region      string   `json:"region"` // User's region for geo-based routing policies
	Permissions []string `json:"permissions"`
	TenantID    string   `json:"tenant_id"`
	OrgID       string   `json:"org_id"` // Org for multi-tenant isolation; populated from X-Org-ID header set by the agent
}

type ClientContext struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	OrgID    string `json:"org_id"` // Organization ID for usage tracking
	TenantID string `json:"tenant_id"`
}

type OrchestratorResponse struct {
	RequestID      string                  `json:"request_id"`
	Success        bool                    `json:"success"`
	Data           interface{}             `json:"data,omitempty"`
	Error          string                  `json:"error,omitempty"`
	Redacted       bool                    `json:"redacted"`
	RedactedFields []string                `json:"redacted_fields,omitempty"`
	PolicyInfo     *PolicyEvaluationResult `json:"policy_info"`
	ProviderInfo   *ProviderInfo           `json:"provider_info"`
	MediaAnalysis  *MediaAnalysisResponse  `json:"media_analysis,omitempty"` // Results of media governance analysis
	ProcessingTime string                  `json:"processing_time"`
	// Engine, SubjectType, PolicyBundle and Verdict name the response plane's
	// decision on an LLM response: the engine that authored it (always
	// anchored), the type of principal it was decided for, the digest of the
	// policy set that decided, and the verdict (allowed, redacted or blocked).
	// Omitted on an answer no response-plane decision covers.
	Engine       string `json:"engine,omitempty"`
	SubjectType  string `json:"subject_type,omitempty"`
	PolicyBundle string `json:"policy_bundle,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
}

// MediaAnalysisResponse contains aggregated media analysis results in the API response.
type MediaAnalysisResponse struct {
	Results        []MediaAnalysisItemResponse `json:"results"`
	TotalCostUSD   float64                     `json:"total_cost_usd"`
	AnalysisTimeMs int64                       `json:"analysis_time_ms"`
}

// MediaAnalysisItemResponse contains analysis results for a single media item.
type MediaAnalysisItemResponse struct {
	MediaIndex          int      `json:"media_index"`
	SHA256Hash          string   `json:"sha256_hash"`
	HasFaces            bool     `json:"has_faces"`
	FaceCount           int      `json:"face_count"`
	HasBiometricData    bool     `json:"has_biometric_data"`
	NSFWScore           float64  `json:"nsfw_score"`
	ViolenceScore       float64  `json:"violence_score"`
	ContentSafe         bool     `json:"content_safe"`
	DocumentType        string   `json:"document_type,omitempty"`
	IsSensitiveDocument bool     `json:"is_sensitive_document"`
	HasPII              bool     `json:"has_pii"`
	PIITypes            []string `json:"pii_types,omitempty"`
	HasExtractedText    bool     `json:"has_extracted_text"`
	ExtractedTextLength int      `json:"extracted_text_length"`
	// Scanned names the capabilities that ran on this item (sorted: content_safety,
	// document, faces, pii, text). A signal above is a finding only when its
	// capability is listed: has_pii false without "pii" means not scanned.
	Scanned            []string             `json:"scanned"`
	EstimatedCostUSD   float64              `json:"estimated_cost_usd"`
	Warnings           []string             `json:"warnings,omitempty"`
	StructuredWarnings []media.MediaWarning `json:"structured_warnings,omitempty"`
	// Modality, AudioRef and Transcript are set for an audio item, whose
	// sha256_hash is always empty: a plain digest identifies a recording, so
	// only the keyed reference is emitted. Transcript carries no text
	// (ADR-077 section 7).
	Modality   media.Modality        `json:"modality,omitempty"`
	AudioRef   string                `json:"audio_ref,omitempty"`
	Transcript *media.TranscriptInfo `json:"transcript,omitempty"`
}

type PolicyEvaluationResult struct {
	Allowed          bool     `json:"allowed"`
	AppliedPolicies  []string `json:"applied_policies"`
	RiskScore        float64  `json:"risk_score"`
	Severity         string   `json:"severity,omitempty"`           // Highest severity of matched policies: critical, high, medium, low
	SeverityPolicyID string   `json:"severity_policy_id,omitempty"` // Policy that contributed the highest severity
	RequiredActions  []string `json:"required_actions"`
	ProcessingTimeMs int64    `json:"processing_time_ms"`
	DatabaseAccessed bool     `json:"database_accessed,omitempty"`

	// EvaluationError distinguishes "could not evaluate" from "evaluated,
	// found nothing to block" (S1, #3239 round 2) — the same pattern as
	// platform/shared/policy.RequestResult/ResponseResult.EvaluationError
	// (#2820/#2862, types.go). It is set true when the engine could NOT
	// complete evaluation because ADR-060 (#2989 P3b) segment resolution
	// failed (a genuine resolver/storage error, never "caller has zero
	// segments"), as opposed to a clean evaluation (Allowed=false with
	// EvaluationError=false is a real policy block). Before this field
	// existed, the ONLY signal was the magic string
	// AppliedPolicies=["segment_resolution_failed"] — a consumer had to
	// string-match to tell an availability failure apart from a genuine
	// policy match, exactly the anti-pattern EvaluationError exists to
	// kill. Allowed is always false when this is set (the engine fails
	// CLOSED on a segment resolution error, both on enforcement and on the
	// simulate/test preview after round 2's fail-closed convergence) — a
	// consumer that already checks Allowed gets the safe behavior even
	// without reading this field, but should audit/handle the two cases
	// differently ("could not govern" vs. "a policy said block").
	EvaluationError bool `json:"evaluation_error,omitempty"`

	// SegmentsResolved is Signal B (#3239 round 2, M1/M4): true only when a
	// resolved, non-empty ADR-060 (#2989 P3b) governance-segment set was
	// actually factored into this verdict. false covers every legitimate
	// org-only case — no identity supplied, no resolver wired (community /
	// no SCIM), or the caller belongs to zero segments — as well as the
	// EvaluationError case above. None of those are failures; the flag
	// exists purely so a consumer (in particular an admin reading the
	// SimulatePolicies/policy-test preview response) does not mistake a
	// legitimate org-only ALLOW for a segment-aware one. Distinct from
	// EvaluationError, which answers "could the engine evaluate at all?";
	// this answers "were segments in scope for the answer it gave?".
	SegmentsResolved bool `json:"segments_resolved,omitempty"`

	// BlockedBy names the layer that refused a request the engine did not
	// refuse, for the audit row only (policy_details.blocked_by): today the
	// route layer (blockedByRouteLayer), when the applying rows' route
	// restrictions permit no provider (#4249 row 5698088094). Empty for every
	// refusal the engine made. Not on the wire.
	BlockedBy string `json:"-"`

	// Structured per-policy detail (ADR-044 / ADR-043). Mirror of AppliedPolicies
	// with risk and override metadata, which the WCP step gate projects onto its
	// per-policy matches without re-querying policies.
	AppliedPoliciesDetail []AppliedPolicyDetail `json:"applied_policies_detail,omitempty"`

	// LLM Routing overrides from dynamic policies
	PreferredProvider string   `json:"preferred_provider,omitempty"` // Preferred LLM provider
	AllowedProviders  []string `json:"allowed_providers,omitempty"`  // Strict list for compliance (failover only within this list)
	RoutingReason     string   `json:"routing_reason,omitempty"`     // Why routing was changed

	// hold is the typed approval a challenge held a workflow step with (#4254).
	// It is unexported, so it is never on the wire: it rides from the step
	// gate's seam to the enqueue that writes the approval queue row, and
	// nowhere else.
	hold *stepGateHold
}

// AppliedPolicyDetail is the structured per-policy match carried inside
// PolicyEvaluationResult for use by the WCP adapter and explain handler.
// Introduced for ADR-044/ADR-043 — lets consumers decide override eligibility
// without a second database round-trip.
type AppliedPolicyDetail struct {
	PolicyID      string `json:"policy_id"`
	PolicyName    string `json:"policy_name"`
	Description   string `json:"description,omitempty"`
	Action        string `json:"action"`
	RiskLevel     string `json:"risk_level"`     // low|medium|high|critical
	AllowOverride bool   `json:"allow_override"` // false iff policy forbids session override
	MatchedRule   string `json:"matched_rule,omitempty"`

	// SegmentID (ADR-060 #2989 P3b) is the stable scim_groups.id this policy
	// is scoped to, or "" when it is not segment-scoped. Populated by both
	// dynamic-policy engines for ATTRIBUTION/AUDIT ONLY — which segment a
	// matched policy targeted. It is NOT read as an override-eligibility
	// signal anywhere: a segment-scoped policy uses the same AllowOverride
	// contract as a tenant policy (own allow_override column, not
	// critical-risk). The session override that read it was deleted in v11
	// (#4252): the step gate reads no session override.
	SegmentID string `json:"segment_id,omitempty"`
}

type ProviderInfo struct {
	Provider       string  `json:"provider"`
	Model          string  `json:"model"`
	ResponseTimeMs int64   `json:"response_time_ms"`
	TokensUsed     int     `json:"tokens_used,omitempty"`
	Cost           float64 `json:"cost,omitempty"`
}

// LoadLLMConfig loads LLM configuration from environment with hierarchy
// Hierarchy: environment-specific env vars > generic env vars > CloudFormation defaults
//
// Provider Configuration:
//   - OPENAI_API_KEY: OpenAI API key
//   - ANTHROPIC_API_KEY: Anthropic API key
//   - BEDROCK_REGION, BEDROCK_MODEL: AWS Bedrock configuration
//   - OLLAMA_ENDPOINT, OLLAMA_MODEL: Ollama configuration
//   - GOOGLE_API_KEY, GOOGLE_MODEL: Google Gemini configuration
//   - AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_KEY, AZURE_OPENAI_DEPLOYMENT_NAME: Azure OpenAI configuration
//
// Routing Configuration (Phase 1: Community):
//   - LLM_ROUTING_STRATEGY: "weighted" (default), "round_robin", "failover"
//   - PROVIDER_WEIGHTS: "openai:50,anthropic:30,bedrock:20" or "bedrock:100"
//   - DEFAULT_LLM_PROVIDER: fallback provider for failover strategy
func LoadLLMConfig() LLMRouterConfig {
	config := LLMRouterConfig{}

	// LLM API keys are read via secretenv.Get because every provider's
	// official SDK passes the key into an HTTP Authorization header
	// (Bearer / x-api-key) — Go's net/http rejects header values
	// containing control characters with `invalid header field value`.
	// AWS Secrets Manager secret values commonly carry trailing newlines,
	// which causes every LLM call to fail closed with a confusing
	// transport-layer error. Trimming defensively at boot avoids that.
	// Endpoints / model names / deployment names are kept on os.Getenv
	// because they're URLs / identifiers, not secrets.

	// OpenAI configuration
	config.OpenAIKey = secretenv.Get("OPENAI_API_KEY")

	// Anthropic configuration
	config.AnthropicKey = secretenv.Get("ANTHROPIC_API_KEY")

	// Bedrock configuration
	// Allow environment-specific overrides (e.g., BEDROCK_REGION_PROD)
	config.BedrockRegion = os.Getenv("BEDROCK_REGION")
	config.BedrockModel = os.Getenv("BEDROCK_MODEL")

	// Ollama configuration
	config.OllamaEndpoint = os.Getenv("OLLAMA_ENDPOINT")
	config.OllamaModel = os.Getenv("OLLAMA_MODEL")

	// Gemini configuration
	config.GeminiKey = secretenv.Get("GOOGLE_API_KEY")
	config.GeminiModel = os.Getenv("GOOGLE_MODEL")

	// Mistral configuration
	config.MistralKey = secretenv.Get("MISTRAL_API_KEY")
	config.MistralModel = os.Getenv("MISTRAL_MODEL")
	config.MistralEndpoint = os.Getenv("MISTRAL_ENDPOINT")

	// Azure OpenAI configuration
	config.AzureOpenAIEndpoint = os.Getenv("AZURE_OPENAI_ENDPOINT")
	config.AzureOpenAIAPIKey = secretenv.Get("AZURE_OPENAI_API_KEY")
	config.AzureOpenAIDeploymentName = os.Getenv("AZURE_OPENAI_DEPLOYMENT_NAME")
	config.AzureOpenAIAPIVersion = os.Getenv("AZURE_OPENAI_API_VERSION")

	// Backward compatibility: LocalEndpoint
	if config.OllamaEndpoint == "" {
		config.LocalEndpoint = os.Getenv("LOCAL_LLM_ENDPOINT")
	}

	// Load routing configuration
	routingConfig := LoadRoutingConfig()
	config.RoutingStrategy = routingConfig.Strategy
	config.ProviderWeights = routingConfig.ProviderWeights
	config.DefaultProvider = routingConfig.DefaultProvider

	log.Printf("[LLM Config] Loaded provider configuration:")
	if config.OpenAIKey != "" {
		log.Printf("  - OpenAI: enabled (key: %s...)", config.OpenAIKey[:min(10, len(config.OpenAIKey))])
	}
	if config.AnthropicKey != "" {
		log.Printf("  - Anthropic: enabled (key: %s...)", config.AnthropicKey[:min(10, len(config.AnthropicKey))])
	}
	if config.BedrockRegion != "" {
		log.Printf("  - Bedrock: enabled (region: %s, model: %s)", config.BedrockRegion, config.BedrockModel)
	}
	if config.OllamaEndpoint != "" {
		log.Printf("  - Ollama: enabled (endpoint: %s, model: %s)", config.OllamaEndpoint, config.OllamaModel)
	}
	if config.GeminiKey != "" {
		log.Printf("  - Gemini: enabled (key: %s..., model: %s)", config.GeminiKey[:min(10, len(config.GeminiKey))], config.GeminiModel)
	}
	if config.MistralKey != "" {
		log.Printf("  - Mistral: enabled (key: %s..., model: %s)", config.MistralKey[:min(10, len(config.MistralKey))], config.MistralModel)
	}
	if config.AzureOpenAIEndpoint != "" {
		log.Printf("  - Azure OpenAI: enabled (endpoint: %s, deployment: %s)", config.AzureOpenAIEndpoint, config.AzureOpenAIDeploymentName)
	}
	if config.LocalEndpoint != "" && config.OllamaEndpoint == "" {
		log.Printf("  - Local LLM: enabled (endpoint: %s) [deprecated: use OLLAMA_ENDPOINT]", config.LocalEndpoint)
	}

	return config
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Run is the exported entry point for the orchestrator service.
//
// It initializes all components (database, LLM providers, policy engine),
// sets up HTTP routes, and starts the server. The function blocks until
// the server is shut down.
//
// Environment variables used:
//   - PORT: HTTP server port (default: 8081)
//   - DATABASE_URL: PostgreSQL connection string
//   - OPENAI_API_KEY: OpenAI API key (optional)
//   - BEDROCK_REGION: AWS Bedrock region (optional)
//   - OLLAMA_ENDPOINT: Ollama endpoint URL (optional)
func Run() {
	log.Println("Starting AxonFlow Orchestrator...")

	// The removed detection-posture variables (#3961), reported here as well as
	// in the agent: the orchestrator's response plane read PII_ACTION directly,
	// so a deployment that set it on this process must learn here that it no
	// longer decides anything. One WARN line and one
	// axonflow_ignored_posture_env_total increment per variable still set.
	agent.ReportIgnoredPostureEnv("orchestrator")

	// AWS Marketplace licence source (ADR-076): resolved before any component
	// reads a tier. A no-op (nil, nil) on every other source; a refusal is
	// fatal with its remedy. Until InstallResolvedTier below, the LLM and media
	// gating hold the Community validator from init(), never an entitled one.
	mpRuntime, mpErr := awsmp.Boot(context.Background(), os.Getenv)
	if mpErr != nil {
		log.Fatalf("❌ AWS Marketplace licence: %v", mpErr)
	}
	if mpRuntime != nil {
		llm.InstallResolvedTier(license.TierEnterprise)
		media.InstallResolvedTier(license.TierEnterprise)
		go mpRuntime.Run(context.Background())
		// Check the checkout back in on SIGTERM/SIGINT (ADR-076 §8). Run ends
		// in log.Fatal(http.Serve(...)) and never returns, so a defer would
		// never run. After the check-in the signal is re-raised with its
		// default disposition, so shutdown behaves exactly as before.
		go func() {
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
			sig := <-sigCh
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			mpRuntime.Stop(stopCtx)
			cancel()
			signal.Stop(sigCh)
			if self, err := os.FindProcess(os.Getpid()); err == nil {
				_ = self.Signal(sig)
			}
		}()
	}

	// Initialize components
	initializeComponents()

	// Cleanup node enforcement on shutdown
	if heartbeatService != nil {
		defer heartbeatService.Stop()
	}
	if nodeMonitor != nil {
		defer nodeMonitor.Stop()
	}
	// Setup router
	r := mux.NewRouter()
	if mpRuntime != nil {
		// ADR-076 §7a: a lapsed licence refuses WCP/MAP step execution and
		// approval resume (and every other non-exempt route) here too.
		r.Use(lapsegate.Middleware(func() (bool, string) {
			snap := mpRuntime.Snapshot()
			return !snap.GovernedWorkAllowed(), string(snap.State)
		}))
	}

	// #2922/#2923 (R3): gate the whole-tenant audit-EXPORT endpoints
	// (evidence / media-governance / euaiact / sebi / ojk) on tenant-wide read
	// authority. These read audit_logs cross-user for the whole tenant — the
	// same data class the per-user read tools scope — so a non-admin holder of
	// the shared tenant credential must be DENIED, not served. Registered as a
	// router middleware so it covers both the in-package handlers and the
	// compliance sub-module routes uniformly; a no-op for every non-export path.
	r.Use(enforceTenantWideAuditExport)

	// #2934: gate the cost/usage and execution read+mutation surfaces
	// (usage summary/breakdown/records, budget CRUD/status/alerts, replay
	// executions, unified executions) on tenant-wide read authority. Neither
	// domain stamps a per-user identity, so a non-admin holder of the shared
	// tenant credential is DENIED rather than scoped down — the same posture
	// as the audit exports above. /api/v1/pricing stays open (static data);
	// POST /api/v1/budgets/check stays open with spend figures redacted for
	// non-admin callers (it is the budget-enforcement decision plane).
	r.Use(enforceDomainReadAuthority)

	// #4254 (R3 A-H1): install the credential subject the workflow step gate
	// decides for on every request, from the headers the agent Set on its hop
	// (wcp_enforcing_seam.go, installWCPPlaneSubject).
	r.Use(installWCPPlaneSubject)

	// CORS middleware.
	// #3096: the origin policy is resolved from configuration rather than
	// hardcoded to `"*"` + AllowCredentials. See resolveCORSOptions (cors.go).
	c := cors.New(resolveCORSOptions())

	// Health check
	r.HandleFunc("/health", healthHandler).Methods("GET")

	// Metrics endpoints
	r.HandleFunc("/metrics", simpleMetricsHandler).Methods("GET") // JSON metrics (legacy)
	r.Handle("/prometheus", promhttp.Handler()).Methods("GET")    // Prometheus native format

	// Main processing endpoint
	r.HandleFunc("/api/v1/process", processRequestHandler).Methods("POST")

	// Provider management
	r.HandleFunc("/api/v1/providers/status", providerStatusHandler).Methods("GET")
	r.HandleFunc("/api/v1/providers/weights", updateProviderWeightsHandler).Methods("PUT")

	// Metrics and monitoring
	r.HandleFunc("/api/v1/metrics", metricsHandler).Methods("GET")
	r.HandleFunc("/api/v1/audit/search", auditSearchHandler).Methods("POST")
	// #3060: audit search is POST-only (its criteria are a JSON body). Without
	// this explicit GET/HEAD variant the request fell through to the greedy
	// GET /api/v1/audit/{id} below with id="search" and auditGetByIDHandler
	// answered "audit record not found" — a 404 that lies about the resource
	// and sends anyone probing the API hunting for a data problem that does
	// not exist. Registered adjacent to the POST (and before {id}) so the
	// literal path wins for both methods.
	r.HandleFunc("/api/v1/audit/search", auditSearchMethodNotAllowedHandler).Methods("GET", "HEAD")
	// Operational log export (#2756) is owned by WS-2 #2767 (richer implementation
	// in this same package). WS-10 no longer registers it here to avoid a
	// duplicate-symbol collision; the WS-10 export tests target #2767's endpoint.
	r.HandleFunc("/api/v1/audit/tool-call", auditToolCallHandler).Methods("POST")
	r.HandleFunc("/api/v1/audit/tenant/{tenant_id}", tenantAuditLogsHandler).Methods("GET")
	// WS-2 (#2755/#2756/#2757) audit read/report/export. The literal export +
	// report POST routes are registered before the greedy GET /api/v1/audit/{id}
	// so they win; {id} only matches a single trailing segment, so the two-segment
	// /audit/tenant/{tenant_id} and the POST routes are never shadowed by it.
	r.HandleFunc("/api/v1/audit/export", auditExportHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/v1/audit/report", auditReportHandler).Methods("POST", "OPTIONS")
	// Session-summary reporting (#2759, WS-7, Enterprise-gated). Registered
	// before the greedy GET /api/v1/audit/{id} below so the literal path wins;
	// sessionSummaryHandler itself lives in session_summary_handler.go
	// (enterprise) / session_summary_handler_community.go (501 stub).
	r.HandleFunc("/api/v1/audit/session-summary", sessionSummaryHandler).Methods("GET")
	r.HandleFunc("/api/v1/audit/{id}", auditGetByIDHandler).Methods("GET")

	// Policy overrides (ADR-044) + explainability (ADR-043) — Plugin Batch 1
	registerOverrideRoutes(r)
	r.HandleFunc("/api/v1/decisions/{id}/explain", explainDecisionHandler).Methods("GET")
	// V1.1 decision-list companion (issue #1982). Lookback window + page
	// size are tier-gated (see decisions_list_handler.go); cap-hit returns
	// the V1 upgrade envelope at 429.
	r.HandleFunc("/api/v1/decisions", listDecisionsHandler).Methods("GET")
	r.HandleFunc("/api/v1/audit/summary", auditSummaryRequestHandler).Methods("POST", "OPTIONS")

	// Workflow endpoints
	r.HandleFunc("/api/v1/workflows/executions/tenant/{tenant_id}", tenantWorkflowExecutionsHandler).Methods("GET")
	r.HandleFunc("/api/v1/workflows/execute", executeWorkflowHandler).Methods("POST")
	r.HandleFunc("/api/v1/workflows/executions/{id}", getWorkflowExecutionHandler).Methods("GET")
	r.HandleFunc("/api/v1/workflows/executions", listWorkflowExecutionsHandler).Methods("GET")
	// HITL endpoints (Issue #1082)
	r.HandleFunc("/api/v1/workflows/executions/{id}/hitl-status", getHITLExecutionStatusHandler).Methods("GET")

	// Multi-Agent Planning endpoints (v0.1 + v1.0)
	r.HandleFunc("/api/v1/plan", planRequestHandler).Methods("POST")                                 // GeneratePlan (stores plan)
	r.HandleFunc("/api/v1/plan/execute", executePlanHandler).Methods("POST")                         // ExecutePlan (executes stored plan)
	r.HandleFunc("/api/v1/plan/{id}", getPlanStatusHandler).Methods("GET")                           // GetPlanStatus (retrieve plan)
	r.HandleFunc("/api/v1/plan/{id}/cancel", cancelPlanHandler).Methods("POST")                      // CancelPlan (MAP v1.0)
	r.HandleFunc("/api/v1/plan/{id}/versions", getPlanVersionsHandler).Methods("GET")                // GetPlanVersions (MAP v1.0)
	r.HandleFunc("/api/v1/plan/{id}", updatePlanHandler).Methods("PUT")                              // UpdatePlan (MAP v1.0)
	r.HandleFunc("/api/v1/plan/{id}/resume", resumePlanHandler).Methods("POST")                      // ResumePlan (MAP v1.0, Enterprise)
	r.HandleFunc("/api/v1/plan/{id}/rollback/{version:[0-9]+}", rollbackPlanHandler).Methods("POST") // RollbackPlan (MAP v1.0, Enterprise)

	// MAP step approval endpoints (v4.3.0, Enterprise — #1076; tier lowered
	// to Evaluation+ in v7.4.0 — #1677).
	r.HandleFunc("/api/v1/plans/{id}/steps/{step_id}/approve", mapStepApproveHandler).Methods("POST")
	r.HandleFunc("/api/v1/plans/{id}/steps/{step_id}/reject", mapStepRejectHandler).Methods("POST")
	// MAP plane-scoped pending approvals listing — the MAP counterpart of the
	// WCP /api/v1/workflows/approvals/pending endpoint (Issue #1680). Tier
	// gate is enforced inside the handler (hitlResolveAllowed) to match
	// approve/reject semantics. It names hitlResolveAllowed and not the
	// creation entitlement deliberately: all three are RESOLVE paths.
	r.HandleFunc("/api/v1/plans/approvals/pending", mapPendingApprovalsHandler).Methods("GET", "OPTIONS")

	// Cost Estimation endpoints (v4.3.0)
	r.HandleFunc("/api/v1/plans/estimate", estimatePlanCostHandler).Methods("POST") // EstimatePlanCost
	r.HandleFunc("/api/v1/plans/{id}/cost", getPlanCostHandler).Methods("GET")      // GetPlanCost

	// MCP Connector Marketplace endpoints (v0.2)
	r.HandleFunc("/api/v1/connectors", listConnectorsHandler).Methods("GET")
	r.HandleFunc("/api/v1/connectors/{id}", getConnectorDetailsHandler).Methods("GET")
	r.HandleFunc("/api/v1/connectors/{id}/install", installConnectorHandler).Methods("POST")
	r.HandleFunc("/api/v1/connectors/{id}/uninstall", uninstallConnectorHandler).Methods("DELETE")
	r.HandleFunc("/api/v1/connectors/{id}/health", connectorHealthCheckHandler).Methods("GET")

	// The legacy policy surface - /api/v1/policies*, /api/v1/templates*, the
	// tenant-policy family in both #1431 spellings, and simulation - is the v11
	// deprecated export surface (PRD §1.11): reads served, writes 409, every
	// response stamped. One registrar owns all of it; see
	// registerLegacyPolicyRoutes for why a legacy route registered anywhere
	// else is refused.
	registerLegacyPolicyRoutes(r, dynamicPolicyAPIHandler, policySimulationHandler)

	// Community typed-authoring write route (#3907, ADR-065).
	//
	// Registered UNCONDITIONALLY and on every edition, unlike the enterprise
	// portal's copy. Two reasons, and the second is the point of the issue:
	// the handler answers its own availability (503 naming the catalog
	// variable) so an operator who has not configured a vocabulary learns that
	// from the route rather than from its absence; and typed authoring is
	// `community_core` in ADR-066, so a build tag or a tier gate HERE would be
	// an edition boundary drawn at the transport - which is exactly the shape
	// #3906 withdrew. The boundary is carried by authoring.Profile at
	// publication, per document, on the constructs it uses.
	//
	// usageDB is passed so a publication is DURABLE (#3975). It is live here:
	// initializeComponents() above opened it, and nil only where DATABASE_URL
	// is unset or that connection failed - in which case the handler keeps the
	// in-process store and says so on /edition rather than pretending.
	//
	// THE DEPLOYMENT ACCESSOR IS A FUNCTION, AND THE VOCABULARY RESOLVES ON
	// FIRST USE (#3895). Whether this process wired a SCIM directory decides
	// whether the built-in realms carry a group graph in the authoring catalog.
	// initializeComponents() above has already settled that, so a value would be
	// correct today; passing the ACCESSOR is what keeps it correct if either
	// this line or that one ever moves.
	typedAuthoringRouteHandler := NewTypedAuthoringRouteHandler(usageDB, func() authoringvocabulary.CatalogDeployment {
		return orchestratorRealmDeployment
	})
	typedAuthoringRouteHandler.RegisterRoutes(r)
	complianceTypedAuthoring = typedAuthoringRouteHandler

	// LLM Provider Management API (ADR-006 - Pluggable LLM Providers)
	// Register routes only if bootstrap was successful
	if llmProviderAPIHandler != nil {
		llmProviderAPIHandler.RegisterRoutesWithMux(r)
		log.Println("LLM Provider API routes registered (/api/v1/llm-providers)")
	}

	// SEBI Compliance Module (Enterprise - India Regulatory)
	if sebiModule != nil {
		sebiModule.RegisterRoutesWithMux(r)
		if sebiModule.IsHealthy() {
			log.Println("SEBI Compliance API routes registered (/api/v1/sebi/...)")
		} else {
			log.Println("SEBI Compliance Module loaded (routes inactive — Enterprise build required)")
		}
	}

	// RBI FREE-AI Compliance Module (Enterprise - India Banking)
	if rbiModule != nil {
		rbiModule.RegisterRoutesWithMux(r)
		if rbiModule.IsHealthy() {
			log.Println("RBI FREE-AI Compliance API routes registered (/api/v1/rbi/...)")
		} else {
			log.Println("RBI FREE-AI Compliance Module loaded (routes inactive — Enterprise build required)")
		}
	}

	// EU AI Act Compliance Module (Enterprise - EU Regulatory)
	if euaiactModule != nil {
		euaiactModule.RegisterRoutesWithMux(r)
		if euaiactModule.IsHealthy() {
			log.Println("EU AI Act Compliance API routes registered (/api/v1/euaiact/...)")
		} else {
			log.Println("EU AI Act Compliance Module loaded (routes inactive — Enterprise build required)")
		}
	}

	// MAS FEAT Compliance Module (Enterprise - Singapore MAS)
	if masfeatModule != nil {
		masfeatModule.RegisterRoutesWithMux(r)
		if masfeatModule.IsHealthy() {
			log.Println("MAS FEAT Compliance API routes registered (/api/v1/masfeat/...)")
		} else {
			log.Println("MAS FEAT Compliance Module loaded (routes inactive — Enterprise build required)")
		}
	}

	// OJK Compliance Module (Enterprise - Indonesia OJK/BI/UU PDP)
	if ojkModule != nil {
		ojkModule.RegisterRoutesWithMux(r)
		if ojkModule.IsHealthy() {
			log.Println("OJK Compliance API routes registered (/api/v1/ojk/...)")
		} else {
			log.Println("OJK Compliance Module loaded (routes inactive — Enterprise build required)")
		}
	}

	// US Insurance Module (Enterprise - NAIC Supplement, NYDFS CL7, CO 10-1-1)
	if usInsuranceModule != nil {
		usInsuranceModule.RegisterRoutesWithMux(r)
		if usInsuranceModule.IsHealthy() {
			log.Println("US Insurance API routes registered (/api/v1/usinsurance/...)")
		} else {
			// NOT "routes inactive": on an enterprise build the routes ARE
			// registered and answer 503 with a cause, which is deliberate (see
			// usinsurance/wire.go). The unhealthy case here is almost always a
			// missing database, not a community build, and the community build
			// never reaches this line at all because its stub registers
			// nothing.
			log.Println("US Insurance Module loaded but not healthy - routes answer 503 with a cause (a database connection is required)")
		}
	}

	// US Banking Compliance Module (Enterprise - Federal banking + Farm Credit)
	if usbankingModule != nil {
		usbankingModule.RegisterRoutesWithMux(r)
		if usbankingModule.IsHealthy() {
			log.Println("US Banking Compliance API routes registered (/api/v1/usbanking/...)")
		} else {
			// Same wording as the US Insurance block above, and for the same
			// reason: on an enterprise build the routes ARE registered and
			// answer 503 with a cause. "Routes inactive" would be wrong here,
			// and the community build never reaches this line at all because
			// its stub registers nothing.
			log.Println("US Banking Compliance Module loaded but not healthy - routes answer 503 with a cause (a database connection is required)")
		}
	}

	// Korean AI governance evidence (Enterprise, K3). On an enterprise build the
	// routes register and answer typed refusals where the pack's tables or its
	// activation are absent (#5035); the community stub registers nothing.
	if kraiModule != nil {
		kraiModule.RegisterRoutesWithMux(r)
		if kraiModule.IsHealthy() {
			log.Println("Korean AI governance evidence routes registered (/api/v1/krai/...)")
		} else {
			log.Println("Korean AI governance evidence loaded but not healthy - routes answer 503 with a cause (a database connection is required)")
		}
	}

	// US Securities Compliance Module (Enterprise - SEC advisers + FINRA broker-dealers)
	if ussecuritiesModule != nil {
		ussecuritiesModule.RegisterRoutesWithMux(r)
		if ussecuritiesModule.IsHealthy() {
			log.Println("US Securities Compliance API routes registered (/api/v1/ussecurities/...)")
		} else {
			// Same wording as the two US blocks above, and for the same reason:
			// on an enterprise build the routes ARE registered and answer 503
			// with a cause, and the community build never reaches this line
			// because its stub registers nothing.
			log.Println("US Securities Compliance Module loaded but not healthy - routes answer 503 with a cause (a database connection is required)")
		}
	}

	// Unified Compliance Report facade (Enterprise - #3241, epic #2892).
	// Registration is UNCONDITIONAL, like every module above: IsHealthy gates
	// nothing here either, and the edition gate is the build tag plus the
	// community no-op stub.
	if complianceReportModule != nil {
		complianceReportModule.RegisterRoutesWithMux(r)
		if complianceReportModule.IsHealthy() {
			log.Println("Compliance Report API routes registered (/api/v1/compliance/reports)")
		} else {
			log.Println("Compliance Report facade loaded (routes inactive — Enterprise build required)")
		}
	}

	// Media Governance Config API (#1222)
	if mediaGovHandler != nil {
		mediaGovHandler.RegisterRoutes(r)
		log.Println("Media Governance Config API routes registered (/api/v1/media-governance/...)")
	}
	if mediaAuditHandler != nil {
		mediaAuditHandler.RegisterRoutes(r)
		log.Println("Media Governance Audit Export API registered (/api/v1/media-governance/audit/...)")
	}

	// Execution Replay/Debug Mode (#763)
	if replayHandler != nil {
		replayHandler.RegisterRoutes(r)
		log.Println("Execution Replay API routes registered (/api/v1/executions/...)")
	}

	// Embedded Execution Viewer UI
	uiHandler := ui.NewHandler()
	uiHandler.RegisterRoutes(r)
	log.Println("Execution Viewer UI registered (/ui/executions/)")

	// Cost Controls & Budget Management (#764)
	if costHandler != nil {
		costHandler.RegisterCommunityRoutes(r)
		log.Println("Cost pricing & usage summary API routes registered (community)")
		if !isCommunityMode() {
			costHandler.RegisterEnterpriseRoutes(r)
			log.Println("Budget management & analytics API routes registered (enterprise)")
		}
	}

	// Workflow Control Plane V1 (#834)
	// Governance gates for external orchestrators (LangChain, LangGraph, CrewAI)
	if workflowControlHandler != nil {
		workflowControlHandler.RegisterRoutes(r)
		log.Println("Workflow Control Plane API routes registered (/api/v1/workflows/...)")
		if !isCommunityMode() {
			workflowControlHandler.RegisterEnterpriseRoutes(r)
			log.Println("WCP Enterprise routes registered (approval/rejection)")
		} else if hitlResolveAllowed(tierChecker) {
			// NOT gated on IsHITLApprovalEnabled, and that is the whole point.
			//
			// These four routes RESOLVE work; they do not create it. Gating
			// them on the HITL entitlement made the 2026-08-26 Enterprise-only
			// decision reach further than the decision: flipping
			// EvaluationLimits.HITLApprovalEnabled to false would have
			// 404'd approve, reject and pending-list for an Evaluation
			// deployment that still HAS pending rows - stranding them
			// permanently, which is verbatim the phantom-row defect #3408
			// exists to close, reintroduced through a shared predicate.
			//
			// It would also have revoked CHECKPOINT RESUME, which this
			// function registers and which is not a HITL feature at all
			// (ADR-042; documented as an Evaluation capability in the
			// orchestrator spec and the feature matrix). Nothing in the
			// operator decision touches it.
			//
			// The entitlement is enforced where the work is CREATED - the
			// chokepoint in platform/agent/hitl/queue - so an unentitled tier
			// gets no NEW approval entries while keeping the ability to drain
			// and expire the ones it already has.
			workflowControlHandler.RegisterEvaluationRoutes(r)
			log.Println("WCP Evaluation routes registered (approve/reject/pending + checkpoint resume)")
		}
	}

	// Webhook management routes (available in all modes — webhooks are a core MAP v1.0 feature)
	if webhookHandler != nil {
		webhookHandler.RegisterRoutes(r)
		log.Println("Webhook API routes registered (/api/v1/webhooks/...)")
	}

	// Unified Execution Tracking (#1075)
	// Common API for tracking both MAP plans and WCP workflows
	if unifiedExecutionHandler != nil {
		unifiedExecutionHandler.RegisterRoutes(r)
		log.Println("Unified Execution API routes registered (/api/v1/unified/executions/...)")
	}

	// Evidence Export (Evaluation tier+)
	if evidenceExportHandler != nil {
		evidenceExportHandler.RegisterRoutes(r)
		log.Println("Evidence Export API routes registered (/api/v1/evidence/export, /api/v1/evidence/summary)")
	}

	// Agent Config CRUD API (MAP v1.0 — Enterprise)
	// Full CRUD for database-backed agent configs (EE binary overrides the 501 stub)
	if usageDB != nil && !isCommunityMode() {
		if factory := GetAgentCRUDHandlerFactory(); factory != nil {
			var registry *AgentRegistry
			if planningEngine != nil {
				registry = planningEngine.GetAgentRegistry()
			}
			agentCRUDHandler := factory(usageDB, registry)
			r.PathPrefix("/api/v1/agents").Handler(agentCRUDHandler)
			log.Println("Agent Config CRUD API routes registered (/api/v1/agents/...)")
		}
	}

	// Start server. Refactored from http.ListenAndServe → net.Listen +
	// http.Serve so the readiness signal (port-bound) precedes the
	// startup-telemetry goroutine. Pre-#2087 the goroutine fired BEFORE
	// the listener bound, so a process that failed to bind (port in use,
	// privilege denied, etc.) could still emit a "deployment started"
	// signal — false positive contradicting the locked rule "emit only
	// once /health would 200." Now the bind happens first; only on
	// success does the telemetry goroutine spawn.
	port := getEnv("PORT", "8081")

	handler := buildOrchestratorHandler(c, r)

	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		log.Fatalf("AxonFlow Orchestrator listen on port %s: %v", port, err)
	}
	log.Printf("AxonFlow Orchestrator listening on port %s", port)

	// Anonymous platform startup telemetry (#2004 PR3). Fire-and-forget
	// in a goroutine — runs concurrently with http.Serve below. The
	// 5s HTTP timeout inside MaybeSendStartupTelemetry caps blocking and
	// AXONFLOW_TELEMETRY=off short-circuits.
	//
	// Community-SaaS mode NO LONGER short-circuits (#3660) — see the matching
	// note in platform/agent/run.go and the platform/shared/heartbeat package
	// doc for why the suppression moved from the emitter to the receiver.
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

	log.Fatal(http.Serve(listener, handler))
}

func initializeComponents() {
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
		// Set DATABASE_URL for components that read it from environment
		// This ensures NewDatabaseDynamicPolicyEngine() and other components can access the constructed URL
		if err := os.Setenv("DATABASE_URL", dbURL); err != nil {
			log.Printf("Warning: failed to set DATABASE_URL: %v", err)
		}
	}

	if dbURL != "" {

		// NOTE: Database migrations are handled by Agent only
		// Orchestrator should NOT run migrations because:
		// 1. Agent has proper migration tracking (schema_migrations table)
		// 2. Agent sets required session variable (app.db_password for migration 017 dblink)
		// 3. Running migrations from both Agent and Orchestrator causes race conditions
		// 4. Some migrations (e.g., 017_grafana_database.sql) require session variables that Orchestrator doesn't provide
		//
		// Migration execution disabled: 2025-11-19
		// Previously caused: Migration 017 failed with "pq: password is required" because Orchestrator
		// doesn't set app.db_password session variable for dblink authentication
		log.Println("ℹ️  Database migrations handled by Agent (Orchestrator skips migrations)")

		/* DISABLED - migrations run by Agent only
		log.Println("Running database migrations...")
		migrationsPath := "/app/migrations/"

		// Simple SQL file execution (no golang-migrate dependency)
		// Read all .sql files in order
		files, err := filepath.Glob(filepath.Join(migrationsPath, "*.sql"))
		if err != nil {
			log.Printf("⚠️  Failed to list migration files: %v (continuing anyway)", err)
		} else if len(files) == 0 {
			log.Println("ℹ️  No migration files found")
		} else {
			// Sort files alphabetically (001_, 002_, etc.)
			sort.Strings(files)

			// Connect to database for migrations with retry logic
			// Retry is needed because Docker DNS (127.0.0.11:53) takes a few seconds to initialize
			// after container startup. Without retry, RDS hostname resolution fails immediately.
			maxRetries := 5
			var migrationDB *sql.DB
			var err error

			for attempt := 1; attempt <= maxRetries; attempt++ {
				migrationDB, err = sql.Open("postgres", dbURL)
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
				log.Printf("⚠️  Database migrations skipped. Orchestrator will continue but may have incomplete schema.")
			}

			if err == nil {
				defer func() { _ = migrationDB.Close() }()

				successCount := 0
				for _, file := range files {
					sqlBytes, err := os.ReadFile(file)
					if err != nil {
						log.Printf("⚠️  Failed to read migration %s: %v", filepath.Base(file), err)
						continue
					}

					_, err = migrationDB.Exec(string(sqlBytes))
					if err != nil {
						// Log error but continue (migrations may be idempotent)
						log.Printf("⚠️  Migration %s execution warning: %v", filepath.Base(file), err)
					} else {
						successCount++
					}
				}

				log.Printf("✅ Database migrations completed (%d/%d files processed)", successCount, len(files))
			}
		}
		*/ // End of disabled migration block

		// SECURITY: Don't log DATABASE_URL contents as it may contain credentials
		log.Printf("DATABASE_URL is set (length: %d chars)", len(dbURL))

		// Initialize usage metering database connection.
		// v9 Brief 11.5 / Session 20: route through agent.OpenAppRoleConnection so
		// AXONFLOW_DB_USE_APP_ROLE=true (default in v9.0.0) actually flips the
		// connection role to axonflow_app_role instead of silently using the
		// table-owner role and bypassing FORCE RLS.
		var err error
		bootCtx := context.Background()
		usageDB, err = agent.OpenAppRoleConnection(bootCtx, dbURL, 5)
		if err != nil {
			log.Printf("Warning: Failed to connect to usage database: %v", err)
			log.Println("Usage metering will be disabled")
			usageDB = nil
		} else {
			var connectedRole string
			if err := usageDB.QueryRowContext(bootCtx, "SELECT current_user").Scan(&connectedRole); err != nil {
				log.Printf("Warning: Failed to query current_user on usageDB: %v (continuing)", err)
			}
			log.Printf("✅ usageDB connected as current_user=%s (UseAppRoleEnabled=%v, %s=%v)",
				connectedRole, agent.UseAppRoleEnabled(), agent.EnvAppRoleURL, os.Getenv(agent.EnvAppRoleURL) != "")
		}
	} else {
		log.Println("WARNING: DATABASE_URL environment variable is NOT set!")
		log.Println("⚠️  Usage metering disabled - DATABASE_URL required")
	}

	// Wire idempotency dedup for /api/v1/audit/tool-call (#2420). Opens an
	// admin pool for the cross-tenant background sweep; appDB is the same
	// pool the audit handler already uses. nil-tolerant if admin open
	// fails — sweep is a soft cap, the table is small and the TTL is
	// 24h-bounded.
	if usageDB != nil {
		idempAdminDB, idempAdminErr := agent.OpenPlatformAdminConnection(context.Background(), 3)
		// #3159: unset DSN keeps the documented nil-tolerant fallback;
		// configured-but-unusable is a misconfiguration that silently stops the
		// sweep.
		agent.RequirePlatformAdminPoolOrFatal("Idempotency", idempAdminDB, idempAdminErr)
		if idempAdminErr != nil {
			log.Printf("[Idempotency] admin pool unavailable, sweep disabled: %v", idempAdminErr)
			idempAdminDB = nil
		}
		orchIdempStore = idempotency.NewStore(usageDB, idempAdminDB)
		if idempAdminDB != nil {
			go func() {
				ticker := time.NewTicker(1 * time.Hour)
				defer ticker.Stop()
				for range ticker.C {
					n, err := orchIdempStore.Sweep(context.Background())
					if err != nil {
						log.Printf("[Idempotency] sweep error: %v", err)
					} else if n > 0 {
						log.Printf("[Idempotency] swept %d expired key(s)", n)
					}
				}
			}()
		}
	}

	// Initialize node enforcement (heartbeat + monitoring)
	if usageDB != nil {
		// Determine instance ID and type
		instanceID := os.Getenv("HOSTNAME") // Docker container ID
		if instanceID == "" {
			log.Println("HOSTNAME not set, using default instance ID")
		}
		instanceType := "orchestrator"

		// Get license key and orgID from environment
		licenseKey := os.Getenv("AXONFLOW_LICENSE_KEY")
		orgID := os.Getenv("ORG_ID")

		if orgID != "" {
			// Customer-deployed orchestrator mode - enable heartbeat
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
			// Mirrors the agent's parallel site (platform/agent/run.go): the
			// EE GetActiveNodesByOrg runs `SELECT org_id, COUNT(*) FROM
			// agent_heartbeats ... GROUP BY org_id` — a cross-org sweep.
			// Under FORCE RLS on agent_heartbeats (mig 107) as
			// axonflow_app_role, that query silently returns 0 rows per org
			// and license-limit violations never fire. Open admin
			// (BYPASSRLS) connection if configured; fall back to usageDB
			// with a WARNING for legacy deployments + dev compose.
			if os.Getenv("ENABLE_NODE_MONITOR") == "true" {
				agent.RequirePlatformAdminOrFatal("NodeMonitor")
				alerter := node_enforcement.NewMultiChannelAlerter()
				monitorDB := usageDB
				adminDB, adminErr := agent.OpenPlatformAdminConnection(ctx, 3)
				// #3159: a configured-but-unusable admin DSN previously fell
				// through to usageDB, where per-org node counts read 0 and
				// license-limit violations never fire.
				agent.RequirePlatformAdminPoolOrFatal("NodeMonitor", adminDB, adminErr)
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
		} else {
			// Central orchestrator mode - skip heartbeat
			log.Println("ℹ️  ORG_ID not set - skipping node enforcement (central mode)")
		}
	}

	// Initialize RuntimeConfigService for ADR-006 three-tier config
	// Priority: Database > Config File > Env Vars
	selfHosted := os.Getenv("AXONFLOW_SELF_HOSTED") == "true"
	InitRuntimeConfigService(usageDB, selfHosted)
	log.Println("RuntimeConfigService initialized (ADR-006 compliant)")

	// Wire config file loader for Priority 2 (Community config file support)
	// Checks AXONFLOW_CONFIG_FILE or AXONFLOW_LLM_CONFIG_FILE env vars
	SetConfigFileLoaderFromEnv() // Logs its own success/failure messages

	// Initialize the Dynamic Policy Engine (#3319: one engine, always
	// constructed — there is no second, in-memory engine to fall back to
	// anymore). It starts serving the built-in default fallback policy set
	// and promotes itself to database-backed on its first successful load,
	// with no reconstruction needed even if the database is unreachable or
	// unconfigured at boot; see NewDatabaseDynamicPolicyEngine's doc.
	//
	// #3039 boot guard: the engine's gate-cache refresh is a cross-org read
	// that MUST run on the BYPASSRLS platform-admin pool under app-role —
	// a silent fallback means tenant dynamic policies are not enforced.
	// Refuse to boot instead (no-op when AXONFLOW_DB_USE_APP_ROLE=false).
	// Fired here at the production boot path, not in the constructor, so
	// tests can build the engine under app-role fixtures without an admin
	// DSN.
	agent.RequirePlatformAdminOrFatal("DatabaseDynamicPolicyEngine")
	dbEngine, err := NewDatabaseDynamicPolicyEngine()
	if err != nil {
		// As of #3319 this constructor always returns a nil error — a
		// boot-time database blip or an unconfigured database both degrade
		// to the default fallback policy set, not a construction failure.
		// The error return is retained for a genuinely fatal
		// misconfiguration; if one is ever introduced, failing the boot
		// loudly here is the correct response, not silently degrading to a
		// second engine that no longer exists.
		log.Fatalf("Failed to initialize dynamic policy engine: %v", err)
	}
	dynamicPolicyEngine = dbEngine
	log.Println("Dynamic Policy Engine initialized ✅ (source=" + dbEngine.PolicySetSource() + ")")

	// ADR-060 (#2989 P3b): wire the process-wide governance-segment resolver
	// used by the dynamic-policy engine's enforcement path
	// (resolveUserSegments, segment_policy_gate.go). Deterministic at
	// startup, right alongside the engine itself, mirroring the agent's
	// registerFleetValidators wiring — never lazy-on-first-request.
	initSegmentPolicyGate(usageDB)

	// v11 retired the decision mode and its shadow observer (PRD v11 §1.1,
	// §5.1): a process whose environment still sets one of its variables
	// refuses to start, naming it, rather than running in a posture its own
	// configuration misdescribes.
	if err := retiredenv.Refuse(); err != nil {
		log.Fatalf("❌ %v", err)
	}

	// Initialize LLM Router context (ADR-006)
	ctx := context.Background()
	tenantID := os.Getenv("ORG_ID") // Use org ID as tenant ID
	if tenantID == "" {
		tenantID = "local-dev-org" // Default — matches docker-compose.yml
		log.Println("⚠️  ORG_ID not set — defaulting to 'local-dev-org'. Set ORG_ID explicitly for production deployments.")
	}
	// Load runtime config and convert directly to provider configs, bypassing
	// goroutine-unsafe os.Setenv (see ApplyLLMConfigToEnv deprecation).
	runtimeLLMConfig := LoadLLMConfigFromService(ctx, tenantID)
	providerConfigs := LLMConfigToProviderConfigs(runtimeLLMConfig)

	// Initialize tier-aware license checker early (needed for LLM registry provider count limit)
	tierChecker = NewEnvLicenseChecker()
	log.Printf("License tier: %s", tierChecker.Tier())

	// Initialize pluggable LLM provider system (ADR-006 Phase 2, ADR-021)
	// This uses the factory pattern from llm/factories.go and bootstrap from llm/bootstrap.go
	log.Println("Initializing pluggable LLM provider system (ADR-006 Phase 2)...")
	// Create registry with tier-aware provider count limit
	llmRegistry := llm.NewRegistry(llm.WithMaxProviders(tierChecker.MaxLLMProviders()))
	bootstrapResult, err := llm.BootstrapFromEnv(&llm.BootstrapConfig{
		SkipHealthCheck: false, // Perform health checks on startup
		ProviderConfigs: providerConfigs,
		Registry:        llmRegistry,
	})
	if err != nil {
		log.Printf("⚠️  LLM bootstrap error: %v (LLM features may be unavailable)", err)
	} else if len(bootstrapResult.ProvidersBootstrapped) == 0 {
		log.Println("ℹ️  No LLM providers bootstrapped (check ANTHROPIC_API_KEY, OPENAI_API_KEY, or OLLAMA_ENDPOINT)")
	} else {
		log.Printf("✅ Bootstrapped %d LLM provider(s): %v", len(bootstrapResult.ProvidersBootstrapped), bootstrapResult.ProvidersBootstrapped)
		if len(bootstrapResult.Warnings) > 0 {
			for _, w := range bootstrapResult.Warnings {
				log.Printf("⚠️  LLM bootstrap warning: %s", w)
			}
		}

		// Create the new router from the already-bootstrapped registry
		// Note: We use the registry from bootstrapResult directly instead of calling
		// QuickBootstrap() which would bootstrap providers again.
		//
		// Use routing config from environment variables (ADR-020: LLM Provider Routing Control)
		routingConfig := LoadRoutingConfig()
		weights := make(map[string]float64)
		if len(routingConfig.ProviderWeights) > 0 {
			// Use custom weights from PROVIDER_WEIGHTS env var
			for _, name := range bootstrapResult.ProvidersBootstrapped {
				if w, ok := routingConfig.ProviderWeights[name]; ok {
					weights[name] = w
				}
			}
			log.Printf("[LLM Router] Using custom weights from PROVIDER_WEIGHTS: %v", weights)
		} else {
			// Fall back to equal weights if no custom weights configured
			equalWeight := 1.0 / float64(len(bootstrapResult.ProvidersBootstrapped))
			for _, name := range bootstrapResult.ProvidersBootstrapped {
				weights[name] = equalWeight
			}
		}

		// Create unified router that bridges legacy and new APIs (ADR-021: Router Consolidation)
		// Convert orchestrator.RoutingStrategy to llm.RoutingStrategy
		llmProviderRouter = llm.NewUnifiedRouter(llm.UnifiedRouterConfig{
			Registry: bootstrapResult.Registry,
			RoutingConfig: llm.RoutingConfig{
				Strategy:        llm.RoutingStrategy(routingConfig.Strategy),
				ProviderWeights: weights,
				DefaultProvider: routingConfig.DefaultProvider,
			},
		})
		log.Printf("[LLM Router] Unified router initialized with strategy: %s", routingConfig.Strategy)

		// Create wrapper for LLMRouterInterface compatibility (ADR-021 Phase 6)
		llmRouterWrapper = NewUnifiedRouterWrapper(llmProviderRouter)
		log.Println("[LLM Router] Interface wrapper created for legacy compatibility")

		// Create API handler using the underlying Router
		llmProviderAPIHandler = NewLLMProviderAPIHandlerWithRouter(llmProviderRouter.Router(), log.Default())
		if llmProviderAPIHandler != nil {
			log.Println("✅ LLM Provider API handler initialized (ADR-006 Phase 2)")
		} else {
			log.Println("⚠️  Failed to create LLM Provider API handler (router registry issue)")
		}
	}

	// Initialize Amadeus API Client
	amadeusClient := NewAmadeusClient()
	if amadeusClient.IsConfigured() {
		log.Println("Amadeus API Client initialized and configured ✅")
	} else {
		log.Println("Amadeus API Client initialized (not configured - will use mock data)")
	}

	// Initialize the shared policy engine in the orchestrator process. On the
	// response plane it is the DETECTOR layer and the redactor: its evaluation
	// produces the facts the anchored engine decides from, and RedactDecided
	// discharges a field_redact. It authors no verdict (PRD v11 §1.2). The agent
	// has its own instance; the orchestrator needs its own since they're
	// separate processes.
	if usageDB != nil {
		// The nil audit queue is by design: this engine authors no verdict, the
		// audit_logs decision row records every orchestrator evaluation, and a
		// queue would write policy_violations rows that duplicate it (#4249
		// comment 5705939386).
		sharedpolicy.SetGlobalEngine(sharedpolicy.NewUnifiedPolicyEngine(
			usageDB, sharedpolicy.DefaultEngineConfig(), nil))
		log.Println("Shared policy engine initialized for orchestrator response processing")

		// Wire the orchestrator's OWN per-org detection-action override cache
		// (#2612). Separate binary → separate cache instance + DB handle from the
		// agent's. Makes the response plane honor an organization's recorded redact/block/warn/log
		// override. Fail-safe to no override: the stored policy actions decide.
		InitDetectionOverrides(usageDB)
	}

	// Wire the anchored enforcer every orchestrator enforcing scope decides
	// through (PRD v11 §1.1). It refuses to boot without a database or when the
	// enforcer cannot be built (anchored_enforcement.go).
	wireOrchestratorEnforcer(usageDB)

	// Initialize the Response Processor. The anchored engine decides every LLM
	// response (response_enforcing_seam.go), over the shared engine's facts.
	responseProcessor = NewResponseProcessor()
	log.Println("Response Processor initialized: the anchored engine decides every LLM response")

	// Initialize Audit Logger
	auditLogger = NewAuditLogger(dbURL)
	log.Println("Audit Logger initialized")

	// Initialize Media Governance Pipeline
	log.Println("Initializing Media Governance Pipeline...")
	mediaResult, mediaErr := media.BootstrapFromEnv(nil)
	if mediaErr != nil {
		log.Printf("⚠️  Media bootstrap error: %v (media governance will be unavailable)", mediaErr)
	} else {
		mediaPipeline = media.NewPipeline(
			media.WithPipelineRegistry(mediaResult.Registry),
			media.WithPipelineAuditLogger(media.NewAuditLogger()),
		)
		// Audio governance (ADR-077): a configuration it cannot honour
		// refuses the start; with none configured, audio stays refused.
		if ok, audioErr := media.BootstrapAudioFromEnv(context.Background(), mediaResult.Registry, nil); audioErr != nil {
			log.Fatalf("❌ media audio governance: %v", audioErr)
		} else if ok {
			if err := wireMediaTranscripts(context.Background(), usageDB); err != nil {
				log.Fatalf("❌ media audio governance: %v", err)
			}
			log.Println("✅ Media audio governance initialized: audio items are transcribed and PII-scanned (ADR-077)")
		}
		if len(mediaResult.AnalyzersBootstrapped) > 0 {
			log.Printf("✅ Media Governance Pipeline initialized with %d analyzer(s): %v",
				len(mediaResult.AnalyzersBootstrapped), mediaResult.AnalyzersBootstrapped)
		} else {
			log.Println("ℹ️  Media Governance Pipeline initialized (no analyzers configured — governance signals will be empty)")
		}
	}

	// Initialize Media Governance Config Store (per-tenant config)
	if usageDB != nil {
		var configErr error
		mediaGovConfigStore, configErr = NewMediaGovernanceConfigStore(usageDB)
		if configErr != nil {
			log.Printf("⚠️  Failed to initialize media governance config store: %v", configErr)
		} else {
			mediaGovHandler = NewMediaGovernanceHandler(mediaGovConfigStore, tierChecker)
			mediaAuditHandler = NewMediaGovernanceAuditHandler(usageDB, tierChecker)
			log.Println("Media Governance Config Store initialized ✅")
		}
	}

	// Log media governance status for Community deployments
	if tierChecker != nil && !tierChecker.MediaGovernanceEnabled() {
		envVal := os.Getenv("MEDIA_GOVERNANCE_ENABLED")
		if envVal != "true" && envVal != "1" {
			log.Println("Media governance disabled. Set MEDIA_GOVERNANCE_ENABLED=true to activate.")
		}
	}

	// Initialize Audit Cleanup Service (tier-aware retention enforcement)
	// tierChecker already initialized above (before LLM registry creation)
	if usageDB != nil {
		auditCleanupService = NewAuditCleanupService(usageDB, tierChecker)
		WarnIfHostedRetentionUnset()
		WarnIfHostedFreeRetentionUnset()

		// #2590: config-governed retention executor for the six audit tables
		// that had a retention config row but no executing prune branch
		// (UU PDP / DPA deletion obligations). Dry-run unless the operator
		// opts in via AXONFLOW_AUDIT_RETENTION_ENFORCE=true. Cross-org deletes
		// and the FORCE-RLS reads (audit_retention_config, decision_chain)
		// route through the axonflow_platform_admin (BYPASSRLS) pool when
		// configured; mirror the NodeMonitor fallback + warning otherwise.
		retentionEnforce := auditRetentionEnforceEnabled()
		auditCleanupService.SetRetentionEnforce(retentionEnforce)
		adminDB, adminErr := agent.OpenPlatformAdminConnection(context.Background(), 3)
		// #3159: a configured-but-unusable admin DSN previously fell through to
		// usageDB, where the retention executor sees no cross-org rows and
		// deletion obligations silently go unmet.
		agent.RequirePlatformAdminPoolOrFatal("AuditRetention", adminDB, adminErr)
		if adminErr != nil {
			log.Printf("[AuditRetention] failed to open admin connection (%v); falling back to usageDB", adminErr)
		} else if adminDB != nil {
			auditCleanupService.SetRetentionAdminDB(adminDB)
			log.Println("[AuditRetention] using axonflow_platform_admin (BYPASSRLS) connection for cross-org retention")
		} else if agent.UseAppRoleEnabled() {
			log.Println("[AuditRetention] WARNING: AXONFLOW_DB_PLATFORM_ADMIN_URL not set; under FORCE RLS as app_role, per-org overrides + decision_chain retention will not see cross-org rows")
		}

		auditCleanupService.StartCleanupWorker(context.Background(), 1*time.Hour)
		log.Printf("Audit Cleanup Service initialized (tier retention: %d days; config-governed retention executor enforce=%v)",
			tierChecker.AuditRetentionDays(), retentionEnforce)
	}

	// Initialize Metrics Collector
	metricsCollector = NewMetricsCollector()
	log.Println("Metrics Collector initialized")

	// Initialize per-stage metrics
	orchestratorMetrics = &OrchestratorMetrics{
		dynamicPolicyTimings: make([]int64, 0, 1000),
		llmTimings:           make([]int64, 0, 1000),
		startTime:            time.Now(),
		errorTimestamps:      make([]time.Time, 0, 1000),
		healthCheckPassed:    true,
		requestTypeMetrics:   make(map[string]*RequestTypeOrchestratorMetrics),
		providerMetrics:      make(map[string]*LLMProviderMetrics),
	}
	log.Println("Per-stage metrics initialized (comprehensive)")

	// Initialize Workflow Engine
	log.Println("Initializing Workflow Engine...")
	workflowEngine = NewWorkflowEngine()
	if workflowEngine == nil {
		log.Println("WARNING: Workflow Engine failed to initialize - workflow endpoints will not be available")
	} else {
		workflowEngine.InitializeWithDependencies(llmRouterWrapper, amadeusClient)
		log.Println("Workflow Engine initialized successfully with API call support")

		// #4382: every multi-agent step is decided before it runs, on every
		// deployment and every posture (map_step_gate.go).
		wireMultiAgentEngines(workflowEngine, auditLogger)
	}

	// Initialize Planning Engine (Multi-Agent Planning v0.1)
	log.Println("Initializing Planning Engine...")
	if llmRouterWrapper != nil {
		planningEngine = NewPlanningEngine(llmRouterWrapper)
		log.Println("Planning Engine initialized with LLM-based decomposition")

		// Wire database agent source for enterprise mode (MAP v1.0)
		// This enables hybrid mode: file-based configs + database-backed configs (DB takes priority)
		if usageDB != nil && !isCommunityMode() {
			if factory := GetDatabaseAgentSourceFactory(); factory != nil {
				dbSource := factory(usageDB)
				orgID := os.Getenv("DEFAULT_ORG_ID")
				if orgID == "" {
					orgID = "default"
				}
				registry := planningEngine.GetAgentRegistry()
				registry.SetDatabaseSource(dbSource, orgID)
				if err := registry.LoadFromDatabase(context.Background()); err != nil {
					log.Printf("⚠️  Failed to load database agent configs: %v", err)
				} else {
					stats := registry.HybridStats()
					log.Printf("Database agent configs loaded (mode=%s, db_domains=%d, file_domains=%d)",
						stats.Mode, stats.DBSourcedDomains, stats.FileSourcedDomains)
				}
			}
		}
	} else {
		log.Println("WARNING: Planning Engine not initialized - LLM Router unavailable")
	}

	// Initialize generic connector router and wire to planning engine
	connectorRouter := InitDefaultConnectorRouter()
	if planningEngine != nil {
		planningEngine.SetConnectorRouter(connectorRouter)
		caps := connectorRouter.ListCapabilities()
		if len(caps) > 0 {
			log.Printf("Generic connector router wired to Planning Engine (%d capabilities)", len(caps))
		} else {
			log.Println("Generic connector router initialized (no capabilities configured)")
		}
	}

	// Initialize Result Aggregator (Multi-Agent Planning v0.1)
	log.Println("Initializing Result Aggregator...")
	if llmRouterWrapper != nil {
		resultAggregator = NewResultAggregator(llmRouterWrapper)
		log.Println("Result Aggregator initialized with LLM synthesis")
	} else {
		log.Println("WARNING: Result Aggregator not initialized - LLM Router unavailable")
	}

	// Initialize Connector Registry (MCP v0.2)
	log.Println("Initializing MCP Connector Registry...")
	initializeConnectorRegistry()
	log.Println("MCP Connector Registry initialized ✅")

	// Initialize MCP Query Router (MCP query forwarding to agent)
	log.Println("Initializing MCP Query Router...")
	agentMCPEndpoint = os.Getenv("AGENT_MCP_ENDPOINT")
	if agentMCPEndpoint == "" {
		agentMCPEndpoint = "http://localhost:8080" // Default for local development
		log.Printf("⚠️  AGENT_MCP_ENDPOINT not set, using default: %s (for local dev only)", agentMCPEndpoint)
	} else {
		log.Printf("Agent MCP endpoint configured: %s", agentMCPEndpoint)
	}
	mcpQueryRouter = NewMCPQueryRouter(agentMCPEndpoint)
	log.Println("MCP Query Router initialized ✅")

	// Initialize Policy CRUD API (Track A - Policy Enforcement)
	log.Println("Initializing Policy CRUD API...")
	if usageDB != nil {
		// ONE shared BYPASSRLS pool for the #3039 cross-org/discovery reads
		// in this init block: policy-repo cross-tenant counts and execution
		// by-id/by-metadata lookups. Same OpenPlatformAdminConnection split
		// as NodeMonitor and the idempotency sweep; nil-with-nil-err means
		// the admin DSN is unset (documented fallback contract).
		var rls3039AdminDB *sql.DB
		adminDB, adminErr := agent.OpenPlatformAdminConnection(context.Background(), 3)
		// #3159: `adminErr != nil || adminDB == nil` conflates "the operator
		// deliberately runs single-role" with "the configured DSN gave us
		// nothing". Only the second is a misconfiguration, and it is fatal.
		agent.RequirePlatformAdminPoolOrFatal("RLS-3039-ReadPool", adminDB, adminErr)
		if adminErr != nil || adminDB == nil {
			log.Printf("⚠️  #3039 cross-org read pool: platform-admin pool unavailable (err=%v) — policy counts / execution lookups fall back to the main pool (under app-role RLS they read 0 rows / 404)", adminErr)
		} else {
			adminDB.SetMaxOpenConns(4)
			adminDB.SetMaxIdleConns(1)
			rls3039AdminDB = adminDB
		}

		policyRepo := NewPolicyRepository(usageDB)
		if rls3039AdminDB != nil {
			policyRepo.SetCrossOrgDB(rls3039AdminDB)
		}
		// #3593: organization-root policy admissions ride the same pool the
		// repository writes through.
		initTierAdmission(usageDB)
		// Issue #1082: Pass the policy engine as a PolicyEngineRefresher so the
		// PolicyService can trigger immediate cache refresh after policy
		// changes. #3319: dbEngine is the one engine constructed above (no
		// second, in-memory engine to type-switch against anymore), and
		// DatabaseDynamicPolicyEngine implements RefreshPolicies() directly.
		var policyRefresher PolicyEngineRefresher = dbEngine
		policyService := NewPolicyServiceWithRefresher(policyRepo, policyRefresher)
		policyAPIHandler = NewPolicyAPIHandler(policyService)
		log.Println("Policy CRUD API initialized ✅")

		// Initialize Dynamic Policy API (ADR-024: Single Entry Point)
		dynamicPolicyAPIHandler = NewDynamicPolicyAPIHandler(policyService)
		log.Println("Dynamic Policy API initialized ✅ (ADR-024)")

		// Initialize Policy Simulation + Conflict Detection (Evaluation tier+)
		conflictService := NewPolicyConflictService(policyService)
		if tierChecker != nil && tierChecker.IsPolicySimulationEnabled() {
			policySimulationHandler = NewPolicySimulationHandler(dynamicPolicyEngine, policyService, conflictService, tierChecker)
			log.Println("Policy Simulation API initialized ✅ (Evaluation tier)")
		}

		// Initialize Evidence Export (Evaluation tier+)
		if tierChecker != nil && tierChecker.IsEvidenceExportEnabled() {
			evidenceExportHandler = NewEvidenceExportHandler(usageDB, tierChecker)
			log.Println("Evidence Export API initialized ✅ (Evaluation tier)")
		}

		// Initialize Policy Templates API (Track D - Policy Templates)
		log.Println("Initializing Policy Templates API...")
		templateRepo := NewTemplateRepository(usageDB)
		templateService := NewTemplateService(templateRepo, policyRepo)
		templateAPIHandler = NewTemplateAPIHandler(templateService)
		log.Println("Policy Templates API initialized ✅")

		// Initialize Execution Replay/Debug Mode (#763)
		log.Println("Initializing Execution Replay Service...")
		replayRepo := replay.NewPostgresRepository(usageDB)
		replayService = replay.NewService(replayRepo)
		replayHandler = replay.NewHandler(replayService)

		// Wire replay recorder to workflow engine
		if workflowEngine != nil {
			replayAdapter := NewReplayServiceAdapter(replayService)
			workflowEngine.SetReplayRecorder(replayAdapter)
			log.Println("Execution Replay Service wired to Workflow Engine ✅")
		}
		log.Println("Execution Replay Service initialized ✅")

		// Initialize Cost Controls & Budget Management (#764)
		log.Println("Initializing Cost Controls Service...")
		costRepo := cost.NewPostgresRepository(usageDB)
		pricing := cost.LoadPricingFromEnv()
		costService = cost.NewService(costRepo, pricing)
		costHandler = cost.NewHandler(costService)
		log.Println("Cost Controls Service initialized ✅")

		// Wire the deployment's pricing and its routable set into the fact
		// producer, so the multi-agent plane states signal.cost_estimate from
		// the platform's own estimate (#4249 row 5664825929). The gate is this
		// block's own `usageDB != nil` (:1691): LoadPricingFromEnv always
		// returns a config, so there is nothing further to check here.
		// A deployment that reaches neither wiring states nothing, which is
		// what the shipped advisory reads as unknown.
		setStepCostPricing(pricing.EstimateCostPriced)
		log.Println("Cost estimation wired to the policy fact producer ✅")
		if llmProviderRouter != nil {
			// The router's own registry answers what an unnamed step could be
			// routed to, so the ceiling follows this deployment's providers and
			// their configured models (R3 round 1, HIGH-1).
			setStepCostRoutable(routerRoutableCandidates(llmProviderRouter))
			log.Println("Routable provider set wired to the policy fact producer ✅")
		}

		// Wire cost estimation into planning engine for plan cost estimates
		if planningEngine != nil && pricing != nil {
			planningEngine.SetPricingConfig(pricing)
			log.Println("Cost estimation wired to Planning Engine ✅")
		}

		// Wire cost estimation into workflow engine for per-step cost tracking
		if workflowEngine != nil && pricing != nil {
			workflowEngine.SetPricingConfig(pricing)
			log.Println("Cost estimation wired to Workflow Engine ✅")
		}

		// Initialize MAP Two-Step Execution (#925)
		log.Println("Initializing Planning Service for MAP two-step execution...")
		planRepo := planning.NewPostgresRepository(usageDB)
		planRepo.SetAdminDB(rls3039AdminDB)
		// Use tier-appropriate plan limits
		planConfig := planning.ServiceConfig{
			MaxPlansWithVersioning: tierChecker.MaxPlans(),
			MaxVersionsPerPlan:     tierChecker.MaxVersionsPerPlan(),
		}
		planService = planning.NewServiceWithConfig(planRepo, planConfig)
		// Wire audit logging for MAP (Issue #1019, #1020)
		if auditLogger != nil {
			planService.SetAuditLogger(NewMAPAuditAdapter(auditLogger))
		}
		// Start background cleanup worker for expired plans (configurable interval)
		cleanupInterval := 15 * time.Minute
		if envInterval := os.Getenv("PLAN_CLEANUP_INTERVAL"); envInterval != "" {
			if parsed, err := time.ParseDuration(envInterval); err == nil && parsed > 0 {
				cleanupInterval = parsed
				log.Printf("Using custom plan cleanup interval: %v", cleanupInterval)
			} else {
				log.Printf("Invalid PLAN_CLEANUP_INTERVAL %q, using default 15m", envInterval)
			}
		}
		planService.StartCleanupWorkerWithMetrics(context.Background(), cleanupInterval, func(cleaned int, err error, duration time.Duration) {
			if err == nil && cleaned > 0 {
				promPlanCleanups.Add(float64(cleaned))
			}
		})
		log.Println("Planning Service initialized ✅")

		// Initialize unified execution tracking (#1075)
		log.Println("Initializing Unified Execution Tracker for MAP...")
		executionPGRepo := execution.NewPostgresRepository(usageDB)
		// By-id/by-metadata discovery reads (Get/GetByPlanID/GetByMetadata)
		// establish which tenant an execution belongs to — no GUC can be set
		// first, so under axonflow_app_role they read 0 rows through mig 042's
		// RLS and every lookup 404s (#3039). Route them through the shared
		// BYPASSRLS pool; callers post-authorize the result.
		if rls3039AdminDB != nil {
			executionPGRepo.SetCrossOrgDB(rls3039AdminDB)
		}
		// #3367 R3 MAJOR-2: tell the repository whether reads run through the
		// restricted app role. Without the BYPASSRLS pool an org-wide list is
		// filtered to zero rows by mig 042's tenant-keyed RLS, which would
		// silently restore the empty "Workflows Run" tile this fix removes; the
		// repository refuses that combination instead of serving a confident
		// empty page.
		//
		// Corrected: this posture is NOT bootable. RequirePlatformAdminOrFatal
		// runs above in initializeComponents (the DatabaseDynamicPolicyEngine
		// guard), and it fatals on exactly app-role-enabled plus an unset
		// AXONFLOW_DB_PLATFORM_ADMIN_URL, so the process crash-loops before it
		// can serve this route. The repository-level refusal is therefore
		// defence in depth against a future relaxation of that guard, not a
		// shape a running deployment reaches. Keep both.
		executionPGRepo.SetAppRolePredicate(agent.UseAppRoleEnabled)
		executionRepo = executionPGRepo
		mapExecutionTracker = NewMAPExecutionTracker(executionRepo, planService)
		mapExecutionTracker.MaxConcurrentExecutions = tierChecker.MaxConcurrentExecutions()
		// Wire execution repo to audit cleanup for history purging
		if auditCleanupService != nil {
			auditCleanupService.SetExecutionRepo(executionRepo)
		}
		log.Println("Unified Execution Tracker initialized ✅")

		// Initialize Workflow Control Plane V1 (#834)
		// Governance gates for external orchestrators (LangChain, LangGraph, CrewAI)
		log.Println("Initializing Workflow Control Plane Service...")
		workflowControlRepo := workflow_control.NewPostgresRepository(usageDB)
		workflowControlRepo.SetAdminDB(rls3039AdminDB)
		workflowControlConfig := &workflow_control.ServiceConfig{
			BaseURL: os.Getenv("PORTAL_BASE_URL"), // For generating approval URLs
		}
		// The step gate's adapter (Issue #1021): it decides each step on the anchored
		// engine (wcp_enforcing_seam.go, #4254).
		wcpPolicyAdapter := NewWCPPolicyAdapter()

		// Issue #1082: Wire WCP require_approval action to HITL queue (Enterprise only)
		if err := InitializeWCPHITL(usageDB, wcpPolicyAdapter); err != nil {
			log.Printf("⚠️  WCP HITL wiring failed: %v", err)
		}

		workflowControlService = workflow_control.NewService(workflowControlRepo, wcpPolicyAdapter, workflowControlConfig)

		// Wire audit logging for WCP (Issue #1019)
		if auditLogger != nil {
			workflowControlService.SetAuditLogger(NewWCPAuditAdapter(auditLogger))
		}

		// #4249 row 5701284807: the upgrade's step-mode first-step backfill,
		// anchored on migration 187's applied_at. The resume decides its own
		// plan too, so a pass that finds 187 not yet applied loses nothing.
		if usageDB != nil {
			stepModeCutover = sqlStepModeCutover(usageDB)
			if planService != nil {
				go func() {
					if rls3039AdminDB == nil {
						log.Printf("⚠️  Step-mode boot backfill skipped: platform-admin pool unavailable")
					} else if _, err := runStepModeFirstStepBackfill(context.Background(), sqlStepModePlans(rls3039AdminDB), planService, workflowControlService); err != nil {
						log.Printf("⚠️  [StepModeBackfill] %v", err)
					}
				}()
			}
		}

		// #3408: wire the decide-plane mirror resolver so approving or
		// rejecting a workflow step also resolves the hitl_approval_queue row
		// that step's gate wrote. Wired UNCONDITIONALLY, not under the same
		// condition as InitializeWCPHITL above: a deployment that stops being
		// able to write mirrors (licence downgrade, tier change) still has to
		// resolve the ones already in its database, and a resolver with
		// nothing to resolve is a no-op that costs one indexed UPDATE
		// matching zero rows. Gating it on the writer being wired is how a
		// phantom row outlives the feature that made it.
		if usageDB != nil {
			workflowControlService.SetHITLMirrorResolver(&wcpHITLMirrorResolver{db: usageDB})
			log.Println("✅ WCP HITL mirror resolver wired (#3408)")
		}
		// #4724: the reviewer clause a held step names is checked against a
		// verified reviewer's directory groups, read in this process.
		wireStepReviewerGate()
		// #4771: the step-gate review events are forwarded to the agent's
		// signed decision chain (Enterprise; a no-op on Community).
		wireStepGateChainForward(usageDB, rls3039AdminDB)
		// #4786: voice-gated WCP and MAP steps are denied here, read from the
		// agent's publication (enterprise/179).
		wireVoiceGate(usageDB)

		// Wire unified execution tracking for WCP (#1075)
		wcpExecutionTracker := NewWCPExecutionTracker(executionRepo, workflowControlService)
		wcpExecutionTracker.MaxConcurrentExecutions = tierChecker.MaxConcurrentExecutions()
		if pricing != nil {
			wcpExecutionTracker.SetCostEstimator(pricing)
		}
		workflowControlService.SetExecutionTracker(wcpExecutionTracker)

		// Create EventHub for SSE streaming (#1074)
		executionEventHub := execution.NewEventHub()
		mapExecutionTracker.SetEventHub(executionEventHub)
		wcpExecutionTracker.SetEventHub(executionEventHub)

		// Create unified execution handler for both MAP and WCP (#1075)
		unifiedExecutionHandler = NewUnifiedExecutionHandler(executionRepo, mapExecutionTracker, wcpExecutionTracker, executionEventHub, planService)
		unifiedExecutionHandler.SetLicenseChecker(tierChecker)
		log.Println("Unified Execution Handler initialized ✅")

		workflowControlHandler = workflow_control.NewHandler(workflowControlService)
		// #2896 WS1b: the step-gate's per-user identity keys the ADR-044
		// override apply — require the Agent gateway's proxy token so a
		// direct caller cannot forge it (Community mode without the secret
		// is exempt inside verifyAgentProxyAuth, mirroring audit-tool-call).
		workflowControlHandler.SetProxyAuthCheck(func(r *http.Request) (bool, string) {
			return verifyAgentProxyAuth(r, "WCP-StepGate")
		})
		workflowControlHandler.SetOversizedBodyRecorder(func() { recordStepBodyRefused(wcpSeamScope) })
		log.Println("Workflow Control Plane Service initialized ✅")

		// Initialize Webhook Notifications (MAP v1.0 Phase B)
		webhookRepo := webhooks.NewPostgresRepository(usageDB)
		webhookService := webhooks.NewService(webhookRepo, credentialEncryptor)
		webhookHandler = webhooks.NewHandler(webhookService)
		workflowControlService.SetWebhookNotifier(webhookService)
		log.Println("Webhook Notifications Service initialized ✅")

		// Initialize MAP WCP Executor for confirm/step modes (MAP v1.0 Phase 3a)
		if planService != nil {
			mapWCPExecutor = NewMAPWCPExecutor(workflowControlService, planService)
			// #4779: a step a requirement challenges is held on its own
			// approval row and spent from it, through the workflow step gate's
			// queue (the adapter InitializeWCPHITL wired, with its tier gate).
			mapWCPExecutor.SetRequirementHolds(wcpPolicyAdapter.hitlApproval, usageDB)
			log.Println("MAP WCP Executor initialized (confirm/step modes) ✅")
		}

		// Initialize cloud storage backend for audit exports (#589)
		var auditStorageBackend cloudstorage.StorageBackend
		storageCfg := cloudstorage.NewStorageConfigFromEnv()
		if storageCfg.Type != "" && storageCfg.Type != cloudstorage.StorageTypeLocal {
			backend, storageErr := cloudstorage.NewStorageBackend(context.Background(), storageCfg)
			if storageErr != nil {
				log.Printf("⚠️  Audit export cloud storage (%s) init failed: %v — falling back to local", storageCfg.Type, storageErr)
			} else {
				auditStorageBackend = backend
				log.Printf("Audit export cloud storage initialized: %s ✅", storageCfg.Type)
			}
		}

		// Initialize SEBI Compliance Module (Enterprise - India Regulatory)
		log.Println("Initializing SEBI Compliance Module...")
		sebiConfig := sebi.SEBIModuleConfig{
			DB:             usageDB,
			StorageBackend: auditStorageBackend,
			ActiveEffects:  complianceActiveEffects,
		}
		var sebiErr error
		sebiModule, sebiErr = sebi.NewSEBIModule(sebiConfig)
		if sebiErr != nil {
			log.Printf("⚠️  SEBI Module initialization error: %v", sebiErr)
		} else if sebiModule.IsHealthy() {
			log.Println("SEBI Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  SEBI Module initialized but not healthy - database may be required")
		}

		// Initialize RBI FREE-AI Compliance Module (Enterprise - India Banking)
		log.Println("Initializing RBI FREE-AI Compliance Module...")
		rbiConfig := rbi.DefaultConfig()
		rbiConfig.DB = usageDB
		rbiConfig.StorageBackend = auditStorageBackend
		var rbiErr error
		rbiModule, rbiErr = rbi.NewRBIModule(rbiConfig)
		if rbiErr != nil {
			log.Printf("⚠️  RBI Module initialization error: %v", rbiErr)
		} else if rbiModule.IsHealthy() {
			log.Println("RBI FREE-AI Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  RBI Module initialized but not healthy - database may be required")
		}

		// Initialize EU AI Act Compliance Module (Enterprise - EU Regulatory)
		log.Println("Initializing EU AI Act Compliance Module...")
		euaiactConfig := euaiact.ModuleConfig{
			DB:                   usageDB,
			StorageBackend:       auditStorageBackend,
			DefaultAccuracyMin:   0.80, // 80% minimum accuracy threshold
			DefaultBiasMax:       0.10, // 10% maximum bias score
			AlertCooldownMinutes: 15,   // 15 minutes between alerts
		}
		var euaiactErr error
		euaiactModule, euaiactErr = euaiact.NewModule(euaiactConfig)
		if euaiactErr != nil {
			log.Printf("⚠️  EU AI Act Module initialization error: %v", euaiactErr)
		} else if euaiactModule.IsHealthy() {
			log.Println("EU AI Act Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  EU AI Act Module initialized but not healthy - database may be required")
		}

		// Initialize MAS FEAT Compliance Module (Enterprise - Singapore MAS)
		log.Println("Initializing MAS FEAT Compliance Module...")
		masfeatConfig := masfeat.ModuleConfig{
			DB:                              usageDB,
			DefaultBiasThreshold:            0.10, // 10% maximum bias score
			DefaultAssessmentValidityMonths: 12,   // 12 months validity
		}
		var masfeatErr error
		masfeatModule, masfeatErr = masfeat.NewModule(masfeatConfig)
		if masfeatErr != nil {
			log.Printf("⚠️  MAS FEAT Module initialization error: %v", masfeatErr)
		} else if masfeatModule.IsHealthy() {
			log.Println("MAS FEAT Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  MAS FEAT Module initialized but not healthy - database may be required")
		}

		// Initialize OJK Compliance Module (Enterprise - Indonesia)
		log.Println("Initializing OJK Compliance Module...")
		ojkConfig := ojk.OJKModuleConfig{
			DB:             usageDB,
			StorageBackend: auditStorageBackend,
			ActiveEffects:  complianceActiveEffects,
		}
		var ojkErr error
		ojkModule, ojkErr = ojk.NewOJKModule(ojkConfig)
		if ojkErr != nil {
			log.Printf("⚠️  OJK Module initialization error: %v", ojkErr)
		} else if ojkModule.IsHealthy() {
			log.Println("OJK Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  OJK Module initialized but not healthy - database may be required")
		}

		// Initialize the US Insurance Module (Enterprise, #3531).
		//
		// It owns no tables: it READS audit_logs and hitl_approval_queue, so
		// it needs only the database handle. Constructed before the facade
		// below, which takes it as a read-only data provider.
		log.Println("Initializing US Insurance Module...")
		var usInsuranceErr error
		usInsuranceModule, usInsuranceErr = usinsurance.NewModule(usageDB)
		if usInsuranceErr != nil {
			log.Printf("⚠️  US Insurance Module initialization error: %v", usInsuranceErr)
		} else if usInsuranceModule.IsHealthy() {
			log.Println("US Insurance Module initialized ✅")
		} else {
			log.Println("⚠️  US Insurance Module initialized but not healthy - database may be required")
		}

		// Initialize US Banking Compliance Module (Enterprise - Federal + Farm Credit)
		//
		// Like the US Insurance module above it owns no tables: it READS
		// audit_logs, hitl_approval_queue and llm_provider_configs, so it needs
		// only the database handle. Constructed before the facade below, which
		// takes it as a read-only data provider.
		log.Println("Initializing US Banking Compliance Module...")
		usbankingConfig := usbanking.ModuleConfig{
			DB: usageDB,
		}
		var usbankingErr error
		usbankingModule, usbankingErr = usbanking.NewModule(usbankingConfig)
		if usbankingErr != nil {
			log.Printf("⚠️  US Banking Module initialization error: %v", usbankingErr)
		} else if usbankingModule.IsHealthy() {
			log.Println("US Banking Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  US Banking Module initialized but not healthy - database may be required")
		}

		// Initialize US Securities Compliance Module (Enterprise - SEC + FINRA)
		//
		// Like the two US modules above it owns no tables: it READS audit_logs,
		// decision_chain, hitl_approval_queue, static_policies and
		// llm_provider_configs, so it needs only the database handle.
		// Constructed before the facade below, which takes it as a read-only
		// data provider.
		log.Println("Initializing US Securities Compliance Module...")
		ussecuritiesConfig := ussecurities.ModuleConfig{
			DB:            usageDB,
			ActiveEffects: complianceActiveEffects,
		}
		var ussecuritiesErr error
		ussecuritiesModule, ussecuritiesErr = ussecurities.NewModule(ussecuritiesConfig)
		if ussecuritiesErr != nil {
			log.Printf("⚠️  US Securities Module initialization error: %v", ussecuritiesErr)
		} else if ussecuritiesModule.IsHealthy() {
			log.Println("US Securities Compliance Module initialized ✅")
		} else {
			log.Println("⚠️  US Securities Module initialized but not healthy - database may be required")
		}

		// Initialize the Korean AI governance evidence module (Enterprise, K3).
		// Owns no tables: it reads enterprise/182 through its definer function,
		// audit_logs and hitl_approval_queue. Constructed before the facade,
		// which takes it as a read-only data provider.
		log.Println("Initializing Korean AI governance evidence module...")
		var kraiErr error
		kraiModule, kraiErr = krai.NewModule(krai.ModuleConfig{DB: usageDB})
		if kraiErr != nil {
			log.Printf("⚠️  Korean AI governance evidence initialization error: %v", kraiErr)
		} else if kraiModule.IsHealthy() {
			log.Println("Korean AI governance evidence module initialized ✅")
		} else {
			log.Println("⚠️  Korean AI governance evidence initialized but not healthy - database may be required")
		}

		// Initialize the unified compliance report facade (Enterprise, #3241).
		// LAST in this block, deliberately: it takes the eight modules above as
		// read-only data providers, so it must see their final values.
		log.Println("Initializing Compliance Report facade...")
		complianceReportConfig := compliancereport.ModuleConfig{
			DB:             usageDB,
			StorageBackend: auditStorageBackend,
			Licenses:       tierChecker,
			EUAIAct:        euaiactModule,
			SEBI:           sebiModule,
			RBI:            rbiModule,
			MASFEAT:        masfeatModule,
			OJK:            ojkModule,
			USInsurance:    usInsuranceModule,
			USBanking:      usbankingModule,
			USSecurities:   ussecuritiesModule,
			KRAI:           kraiModule,
		}
		var complianceReportErr error
		complianceReportModule, complianceReportErr = compliancereport.NewModule(complianceReportConfig)
		if complianceReportErr != nil {
			log.Printf("⚠️  Compliance Report facade initialization error: %v", complianceReportErr)
		} else if complianceReportModule.IsHealthy() {
			log.Println("Compliance Report facade initialized ✅")
		} else {
			log.Println("⚠️  Compliance Report facade initialized but not healthy - database may be required")
		}
	} else {
		log.Println("⚠️  Policy CRUD API not initialized - database connection required")
		log.Println("⚠️  Policy Templates API not initialized - database connection required")
		log.Println("⚠️  SEBI Compliance Module not initialized - database connection required")
		log.Println("⚠️  RBI FREE-AI Compliance Module not initialized - database connection required")
		log.Println("⚠️  EU AI Act Compliance Module not initialized - database connection required")
		log.Println("⚠️  MAS FEAT Compliance Module not initialized - database connection required")
		log.Println("⚠️  OJK Compliance Module not initialized - database connection required")
		log.Println("⚠️  US Banking Compliance Module not initialized - database connection required")
		log.Println("⚠️  Compliance Report facade not initialized - database connection required")
	}

	// Initialize proxy auth validator — verifies requests came through the Agent gateway.
	// secretenv.Get trims SM-derived whitespace so the agent's HMAC signature
	// matches; otherwise the orchestrator's verifier would compute a different
	// digest from the same logical secret and fail-closed silently.
	if secret := secretenv.Get(serviceauth.SecretEnvVar); secret != "" {
		proxyTokenValidator = serviceauth.NewTokenValidator(secret, nil, serviceauth.DefaultClockSkew)
		log.Println("Proxy auth validation enabled for audit write endpoints")
	} else {
		log.Println("[SECURITY] Proxy auth validation disabled — AXONFLOW_INTERNAL_SERVICE_SECRET not set")
	}
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	// EVERY component is nil-checked, not four of five.
	//
	// /health is registered before the rest of initialization so a load
	// balancer can probe a starting process - that is the whole reason the
	// endpoint answers early - and four of these five globals were dereferenced
	// unguarded, so a probe arriving in that window panicked the handler while
	// `llm_router` alone was written defensively. The agent's /health has
	// answered `status: starting` through the same window since it was written.
	//
	// A component that has not been constructed yet is reported false, which is
	// the honest answer to "is it healthy": not "unknown", and certainly not a
	// dropped connection.
	components := map[string]bool{
		"policy_engine":      dynamicPolicyEngine != nil && dynamicPolicyEngine.IsHealthy(),
		"llm_router":         llmRouterWrapper != nil && llmRouterWrapper.IsHealthy(),
		"response_processor": responseProcessor != nil && responseProcessor.IsHealthy(),
		"audit_logger":       auditLogger != nil && auditLogger.IsHealthy(),
		"workflow_engine":    workflowEngine != nil && workflowEngine.IsHealthy(),
	}

	// Add Multi-Agent Planning components (v0.1)
	if planningEngine != nil {
		components["planning_engine"] = planningEngine.IsHealthy()
	}
	if resultAggregator != nil {
		components["result_aggregator"] = resultAggregator.IsHealthy()
	}

	// Add compliance modules
	if sebiModule != nil {
		components["sebi_compliance"] = sebiModule.IsHealthy()
	}
	if rbiModule != nil {
		components["rbi_compliance"] = rbiModule.IsHealthy()
	}
	if euaiactModule != nil {
		components["euaiact_compliance"] = euaiactModule.IsHealthy()
	}
	if usbankingModule != nil {
		components["usbanking_compliance"] = usbankingModule.IsHealthy()
	}
	if ussecuritiesModule != nil {
		components["ussecurities_compliance"] = ussecuritiesModule.IsHealthy()
	}
	if kraiModule != nil {
		components["krai_compliance"] = kraiModule.IsHealthy()
	}
	if masfeatModule != nil {
		components["masfeat_compliance"] = masfeatModule.IsHealthy()
	}
	// #3242: OJK was the one compliance module absent from this map, so /health
	// reported four of five regulator modules and an operator had no way to see
	// that the Indonesia module had failed to construct.
	//
	// HONEST SCOPE, stated because the sibling entries do not state it: this is
	// a BOOT-TIME latch, not a liveness signal. IsHealthy() is
	// `AuditService != nil`, fixed at NewOJKModule time (which returns a nil
	// service when the database is unavailable at startup). A database that dies
	// AFTER startup leaves this true while every OJK route 500s. Making it a
	// live probe would change the semantics of all five compliance entries at
	// once and belongs with the module-health work, not here; adding OJK to the
	// map with the same semantics as its siblings is what this closes.
	if usInsuranceModule != nil {
		components["usinsurance_compliance"] = usInsuranceModule.IsHealthy()
	}
	if ojkModule != nil {
		components["ojk_compliance"] = ojkModule.IsHealthy()
	}

	health := map[string]interface{}{
		"status":  "healthy",
		"service": "axonflow-orchestrator",
		// tier is the licence tier, and it is here because the agent's /health
		// has always carried it while this one did not (#3901 §3) - so a client
		// that probed the orchestrator port got an answer with a member missing,
		// breaking the rule stated in the comment below THIS handler's own
		// identity block. It is the licence tier vocabulary
		// (community/evaluation/professional/enterprise), NOT the policy scope
		// tier (system/organization/tenant) that GET /api/v1/policies?tier=
		// takes; the two vocabularies share a name and nothing else.
		"tier":                 orchestratorLicenseTier(),
		"version":              getPlatformVersion(),
		"timestamp":            time.Now().UTC(),
		"components":           components,
		"capabilities":         getCapabilities(),
		"sdk_compatibility":    getSDKCompatibility(),
		"plugin_compatibility": getPluginCompatibility(),
		"features": map[string]bool{
			"multi_agent_planning": planningEngine != nil && resultAggregator != nil,
			"sebi_compliance":      sebiModule != nil && sebiModule.IsHealthy(),
			"rbi_compliance":       rbiModule != nil && rbiModule.IsHealthy(),
			"euaiact_compliance":   euaiactModule != nil && euaiactModule.IsHealthy(),
		},
	}

	// Platform-identity members (#3660), same source as the agent's /health.
	// RUNBOOK_RELEASE_PREP.md records "agent vs orchestrator /health drift" as
	// failure mode 1 and that it has happened in a real train, so both planes
	// take these from one function rather than each building its own — a
	// client that probes whichever port it can reach must get the same answer.
	// See heartbeat.HealthIdentityMembers for the omission semantics and for
	// why a relaying client maps this `deployment_mode` onto the ping's
	// `platform_deployment_mode`.
	for k, v := range heartbeat.HealthIdentityMembers(edition.Current) {
		health[k] = v
	}
	// #4786: the voice gate's standing on this plane (Enterprise; additive,
	// `status` does not read it). "unknown" means every step that could be
	// voice-gated is being denied.
	if vg := voiceGateHealth(); vg != nil {
		health["voice_gate"] = vg
	}
	// Which scopes the anchored engine authors the verdict on in this process
	// (PRD v11 §5.1), the member the agent's /health carries for its own.
	if posture := orchestratorDecisionPosture(); posture != nil {
		health["decision"] = posture
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(health); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// =============================================================================
// #3066 C3-5 / C3-6 — governed request-plane tenancy binding
// =============================================================================
//
// Four handlers in this file used to resolve the tenancy they evaluate, store
// and audit under with the shape
//
//	if hdr := r.Header.Get("X-Tenant-ID"); hdr != "" { req.…TenantID = hdr }
//
// — an overlay with NO else branch. When the header was absent the body's
// tenancy simply survived, so the client chose the scope. That is C3-5 on
// /api/v1/process (a bisection oracle over another tenant's policy conditions
// through applied_policies_detail[], plus policy_metrics rows written under
// the victim's org) and C3-6 on /api/v1/workflows/execute and /api/v1/plan
// (writes whose org_id/tenant_id came from the body, or from nothing at all —
// the unstamped rows #3065's fail-open predicates then exposed to everyone).
//
// The helpers below are the single place those four handlers now resolve
// tenancy. Nothing about a request body may influence WHICH tenancy is used;
// the body may only agree with it or be refused.

// tenancyDimension names which half of an authenticated scope a body-borne
// tenancy claim is measured against. Org and tenant are independent keys —
// under a single enterprise license they routinely hold different values — so
// a claim must never be checked against "either one".
type tenancyDimension int

const (
	tenancyDimTenant tenancyDimension = iota
	tenancyDimOrg
)

// bodyTenancyClaim is one client-supplied tenancy value found in a request
// body, paired with the dimension of the authenticated scope it asserts.
type bodyTenancyClaim struct {
	field string // dotted JSON path, echoed back in the refusal
	dim   tenancyDimension
	value string
}

// resolveGovernedScope returns the tenancy a governed request may run as, or
// an HTTP status plus message to write. It never consults the request body.
//
// # Why this is a hard 401 and not a plane split
//
// #3066 C3-4 (the MCP policy-evaluation route, removed in v11) deliberately did NOT fail a
// header-less caller closed, because that route had a real internal-service
// plane — the agent's MCP dynamic-policy evaluator, deleted in v11, called it
// with the HMAC token, no tenancy headers and its own validated tenant in the
// body, and refused to absorb a 401/403 — so a blanket refusal there would
// have hard-blocked every governed MCP tool call.
//
// The four handlers here have no such caller. The census (see the PR body):
//
//   - platform/agent/proxy.go proxyAuthMiddleware Sets — never Adds — both
//     X-Tenant-ID and X-Org-ID from the validated credential on every proxied
//     route, and all four of these routes are proxied (/api/v1/process:659,
//     /api/v1/plan:675, /api/v1/workflows:726). That a client-supplied value
//     is OVERWRITTEN rather than appended is the load-bearing half, and it is
//     pinned on the agent side by TestSpoofing_ProxyHeadersOverwrittenByAuth
//     (platform/agent/auth_spoofing_test.go), which drives proxyAuthMiddleware
//     with a hostile X-Org-ID/X-Tenant-ID/X-Client-ID and asserts none of the
//     three survives.
//   - platform/agent/run.go forwardToOrchestrator, the agent's own governed
//     forward to /api/v1/process, /api/v1/plan and /api/v1/plan/execute,
//     stamps X-Tenant-ID from user.TenantID (falling back to
//     client.TenantID) and X-Org-ID from client.OrgID. Every auth kind
//     resolves a non-empty tenant — community uses the client id, community-
//     SaaS and enterprise the credential's, internal-service the HMAC hint —
//     so this hop always stamps a tenant, and clientRequestHandler has
//     already refused the request unless user.TenantID == client.TenantID.
//   - the customer portal's orchestrator proxy Sets both from the session
//     (ee/platform/customer-portal/api/orchestrator_proxy.go:199-200).
//
// No fourth caller exists in the tree. A request that reaches these handlers
// without a bindable scope therefore did not traverse an authenticating hop,
// and the only safe answer is to refuse it.
//
// carriesStampedTenancy (below, from #3066 C3-4) is used
// here for LOG FIDELITY ONLY, not to select a plane: both branches return the
// same 401. The distinction is worth keeping in the log because the two causes
// need different operator responses — "nothing stamped this request" points at
// a caller that bypassed the gateway, while "stamped but not bindable" points
// at an authenticating hop that resolved an empty or whitespace-only tenancy,
// which is a credential-provisioning bug. It tests PRESENCE, not emptiness,
// precisely so the second case cannot be mistaken for the first.
func resolveGovernedScope(r *http.Request, endpoint string) (tenantscope.Scope, int, string) {
	const refusal = "Unauthorized: an authenticated tenant scope is required. " +
		"X-Org-ID and X-Tenant-ID are set by the AxonFlow Agent gateway (or the customer portal proxy) " +
		"from the validated credential; they are not client-assertable."

	if !carriesStampedTenancy(r) {
		log.Printf("[%s] REFUSED: no gateway-stamped tenancy on this request — neither %s nor %s is present, "+
			"so it did not traverse an authenticating hop", endpoint, tenantscope.HeaderOrgID, tenantscope.HeaderTenantID)
		return tenantscope.Scope{}, http.StatusUnauthorized, refusal
	}

	scope, err := tenantscope.Bind(r)
	if err != nil {
		log.Printf("[%s] REFUSED: request carries stamped tenancy headers but no usable scope: %v", endpoint, err)
		return tenantscope.Scope{}, http.StatusUnauthorized, refusal
	}
	return scope, 0, ""
}

// carriesStampedTenancy reports whether this request traversed a hop that
// stamps the caller's AUTHENTICATED tenancy onto the request headers.
//
// It tests PRESENCE, not emptiness, and that distinction is the whole point.
// platform/agent/proxy.go Sets, never Adds, X-Tenant-ID and X-Org-ID from the
// validated credential on every proxied route, so on that plane the headers are
// present even when the credential resolved an empty tenancy. Reading presence
// keeps a stamped-but-empty tenancy apart from an unstamped request in
// resolveGovernedScope's log.
//
// Either header alone is enough: the gateway sets both together, so a request
// carrying exactly one did not come from it.
func carriesStampedTenancy(r *http.Request) bool {
	return len(r.Header.Values(tenantscope.HeaderTenantID)) > 0 ||
		len(r.Header.Values(tenantscope.HeaderOrgID)) > 0
}

// authorizeBodyTenancy refuses a body-borne tenancy that names a DIFFERENT
// tenancy than the authenticated one, rather than silently coercing it. A
// caller that asked to run as another tenant is told no; it is not handed its
// own answer under a name it did not ask for, which would make a cross-tenant
// attempt indistinguishable from a correct request in both the response and
// the audit trail.
//
// An absent (or whitespace-only) claim asserts nothing and is accepted; the
// caller overwrites it from the authenticated scope regardless. Returns
// (0, "") when every claim is authorized.
//
// # What is deliberately NOT passed in here
//
// user.org_id. On the agent's governed forward that field is DERIVED, not
// asserted: platform/agent/run.go validateUserToken fills it from the JWT's
// org_id claim and falls back to the JWT's tenant_id, while the X-Org-ID
// header comes from the LICENSE (client.OrgID). Those are independent sources
// that legitimately diverge on an enterprise deployment, so authorizing one
// against the other would 403 every governed enterprise request. The field is
// still overwritten from the authenticated scope at every call site — the
// value is bound either way; what this function decides is only whether the
// caller is told about the disagreement.
func authorizeBodyTenancy(scope tenantscope.Scope, endpoint string, claims ...bodyTenancyClaim) (int, string) {
	for _, c := range claims {
		claimed := strings.TrimSpace(c.value)
		if claimed == "" {
			continue
		}
		authenticated := scope.TenantID
		if c.dim == tenancyDimOrg {
			authenticated = scope.OrgID
		}
		if claimed == authenticated {
			continue
		}
		// Sanitized: both values are attacker-influenced strings reaching a
		// log line. Logged because a cross-tenant attempt is exactly the event
		// a SIEM wants; the RESPONSE names the offending body field but not
		// the authenticated tenancy, so it is not an enumeration oracle.
		log.Printf("[%s] REFUSED cross-tenant request: body %s=%s does not match the authenticated tenancy %s",
			endpoint, c.field, logutil.Sanitize(claimed), logutil.Sanitize(authenticated))
		return http.StatusForbidden, "Forbidden: " + c.field + " does not name the authenticated tenancy"
	}
	return 0, ""
}

// requireStampedRowKeys is the WRITE-side half of #3066 C3-6: it refuses to
// let a handler persist a row whose org_id or tenant_id is empty, whitespace
// or the migration core/156 "owned by nobody" sentinel.
//
// This is defense in depth and is unreachable on today's code paths — every
// call site runs resolveGovernedScope first, and tenantscope.Bind already
// guarantees both dimensions are present and usable. It is here because the
// values that reach a row are not always the ones Bind produced: planRequest-
// Handler re-extracts them from the req.Client map with a `.(string)` type
// assertion, which yields "" for any non-string JSON value, and that
// re-extraction is what CreatePlanRequest.OrgID is built from. Unstamped rows
// are the class #3065's fail-open predicates then made readable and writable
// by every tenant, so the invariant is asserted at the boundary that creates
// them rather than only at the one that authenticates the caller.
//
// TestRequireStampedRowKeys drives this directly, so it is not a dead branch
// that nothing exercises.
func requireStampedRowKeys(endpoint, orgID, tenantID string) (int, string) {
	if err := tenantscope.ValidateRowKeys(orgID, tenantID); err != nil {
		log.Printf("[%s] REFUSED write: refusing to persist a row with an unstamped tenancy (org=%q tenant=%q): %v",
			endpoint, logutil.Sanitize(orgID), logutil.Sanitize(tenantID), err)
		return http.StatusUnauthorized, "Unauthorized: refusing to persist a row without an authenticated org_id and tenant_id"
	}
	return 0, ""
}

// logDeploymentOrgDrift reports an authenticated org that differs from the
// deployment's own ORG_ID.
//
// This stays a LOG and is deliberately not escalated to a refusal, even though
// #3066 lists "an X-Org-ID mismatch merely logs" among the C3-5 evidence. The
// evidence was that nothing else enforced anything — which resolveGovernedScope
// now fixes. The comparison itself cannot become an authorization decision: on
// Community-SaaS every customer's org is its own cs_<uuid> (auth.go:467) while
// ORG_ID is the deployment's, so a mismatch is the NORMAL case there and a 403
// would take try.getaxonflow.com down. On a single-org enterprise stack a
// mismatch really does mean agent/orchestrator config drift, and that is what
// this line is for.
func logDeploymentOrgDrift(orgID string) {
	expectedOrgID := os.Getenv("ORG_ID")
	if expectedOrgID == "" {
		expectedOrgID = "local-dev-org"
	}
	if orgID != expectedOrgID {
		log.Printf("[SECURITY] X-Org-ID differs from the deployment ORG_ID: received %q, deployment is %q. "+
			"Expected on a multi-org deployment (Community-SaaS); on a single-org stack it indicates agent/orchestrator config drift.",
			logutil.Sanitize(orgID), logutil.Sanitize(expectedOrgID))
	}
}

// applyAuthoritativePrincipal binds the ACTOR half of a governed request —
// who is making it — to the request's authenticated channels, discarding
// whatever the body said. It is the actor sibling of resolveGovernedScope /
// authorizeBodyTenancy above, which bind the TENANCY half.
//
// # The defect (#3152)
//
// #3066 C3-5/C3-6 bound tenancy on /api/v1/process and /api/v1/workflows/execute
// and left every other field of the decoded UserContext verbatim from the body.
// That is worse than not binding at all, because the handler then LOOKS bound: a
// reader seeing resolveGovernedScope at the top would reasonably assume the whole
// User struct is trustworthy. It is not. executeWorkflowHandler's own comment even
// claimed the header re-read stopped a direct caller "claim[ing] a different
// identity than the agent authenticated" — true of the tenancy, false of the actor.
//
// The body is a channel the client controls on these routes. Both are registered
// on the agent's REVERSE PROXY (platform/agent/proxy.go RegisterProxyRoutes —
// /api/v1/process and the /api/v1/workflows prefix), which validates the caller's
// credential, stamps the tenancy headers and then forwards the caller's body
// BYTE FOR BYTE. So req.User.{Email,Role,ID,Region,Permissions} were chosen by
// the caller, and:
//
//   - req.User.Role is resolved as the policy-condition field "user.role" /
//     "user_role" by BOTH dynamic-policy engines (db_dynamic_policies.go
//     getFieldValue, dynamic_policy_engine.go). A tenant policy of the shape
//     {user.role not_equals "admin"} → block/redact — the shape shipped as a
//     built-in HIPAA template (migrations/enterprise/109) and offered in the
//     portal's policy builder (POLICY_FIELDS) — was therefore evadable by
//     asserting "user":{"role":"admin"} in the request body. That is access
//     control, not attribution.
//   - req.User.Email / .ID become audit_logs.user_email / user_id on every
//     verdict this plane records (audit_logger.go LogSuccessfulRequest,
//     LogBlockedRequest, LogBlockedResponse, LogBlockedMedia, LogFailedRequest).
//
// # Where each field now comes from
//
// Email — the trust-gated X-User-Email header, EXACTLY as applyAuthoritativeIdentity
// has bound it on the MAP planes since #2896 WS1c. The agent's proxy strips this
// header unless AXONFLOW_TRUST_IDENTITY_HEADERS is on, and re-sets it only from a
// cryptographically VALIDATED per-user token (proxy.go gateProxyIdentityHeaders,
// then the vid != nil branch), so what arrives here is never client-asserted.
// Absent header ⇒ empty actor, never a body-chosen one.
//
// Role — sharedidentity.HeaderUserRole (X-Axonflow-User-Role). This is the
// platform's ONLY authenticated role channel: the agent Del()s any inbound value
// unconditionally and re-Sets it solely from a validated per-user token's role
// claim, which is itself normalised to the known vocabulary or dropped
// (identity.NormalizeRole). Absent ⇒ empty.
//
// Deliberately NOT the trust-gated identity headers: the package contract in
// platform/shared/identity states that a trusted identity header may set audit
// ATTRIBUTION fields only and "must never influence a verdict, an authz decision,
// policy selection, or tenant/org resolution". user.role IS a verdict input, so it
// may only come from a validated token, never from a header a deployment merely
// declared trustworthy.
//
// ID, Region, Permissions — cleared. No authenticated source for any of them
// exists on this plane: the numeric id is whatever integer the body typed,
// user.region steers geo-routing policy conditions, and permissions ride into
// llm.RequestContext. Carrying a caller-chosen value forward under a name that
// reads as authenticated is the defect, so they are zeroed rather than kept.
//
// # What this function is NOT
//
// It is not an authorization check and it never refuses a request. Refusing here
// would break the plane it is meant to protect: the agent's own governed forward
// (platform/agent/run.go forwardToOrchestrator) reaches /api/v1/process carrying
// NO per-user identity headers at all — it builds a fresh request stamping only
// Content-Type, X-Axonflow-Proxy-Auth and the tenancy trio — and the same is true
// of every runtime-e2e harness and of the customer-portal proxy on routes where a
// session has no user email. A blanket 401 on "no actor" would take all of them
// down, the same reasoning that made a blanket refusal wrong on #3066 C3-4.
// An empty actor is a truthful answer. It is NOT unconditionally the
// fail-closed one, and an earlier version of this paragraph said it was: an
// empty role satisfies no ALLOWLIST, and it also fails every
// {user.role equals X} condition, one of which ships as a default in
// policy_defaults.go and ADDS risk when it matches. So an absent actor is
// fail-closed for allowlist-shaped conditions and fail-OPEN for the
// deny-or-escalate-on-role shape.
func applyAuthoritativePrincipal(r *http.Request, u *UserContext) {
	if u == nil {
		return
	}
	u.Email = r.Header.Get("X-User-Email")
	u.Role = r.Header.Get(sharedidentity.HeaderUserRole)
	u.ID = 0
	u.Region = ""
	u.Permissions = nil
}

func processRequestHandler(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()

	var req OrchestratorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	req.disableLLMFailover = llmFailoverDisabledFrom(r.Context())
	req.record = forwardedRecordPromptFrom(r.Context()).forQuery(req.Query)

	// Add request ID if not provided
	if req.RequestID == "" {
		req.RequestID = generateRequestID()
	}

	// #3066 C3-5: bind the tenancy this request is evaluated under BEFORE any
	// policy is loaded, any metric row is written or any policy name is echoed
	// back. Authorization precedes the rest of the handler on purpose: a
	// cross-tenant attempt must be refused identically whether or not the rest
	// of the body is well formed, so downstream 4xx/5xx cannot be used to
	// probe which shapes reach the evaluator.
	//
	// Pre-fix, the three header overlays here were each guarded by
	// `if header != ""` with no else, so a caller reaching the orchestrator
	// without them kept the body's client.tenant_id — and that value keys the
	// dynamic-policy set that EvaluateDynamicPolicies loads, the
	// applied_policies_detail[] array returned to the caller, and the org_id
	// on the policy_metrics row the evaluation writes. Bisecting a victim's
	// policy conditions was a matter of varying the query and watching which
	// of the victim's policies appeared.
	//
	// #3152: bind the ACTOR before the tenancy work below, and before anything
	// reads req.User. Both binders must run on every exit path of this handler,
	// so the actor is bound first — a refusal further down cannot then leave a
	// body-chosen principal in the struct for an audit writer to pick up.
	applyAuthoritativePrincipal(r, &req.User)

	scope, status, msg := resolveGovernedScope(r, "process")
	if status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}
	if status, msg := authorizeBodyTenancy(scope, "process",
		bodyTenancyClaim{field: "user.tenant_id", dim: tenancyDimTenant, value: req.User.TenantID},
		bodyTenancyClaim{field: "client.tenant_id", dim: tenancyDimTenant, value: req.Client.TenantID},
		bodyTenancyClaim{field: "client.org_id", dim: tenancyDimOrg, value: req.Client.OrgID},
	); status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}

	// Overwrite unconditionally — including user.org_id, which is not
	// authorized above (see authorizeBodyTenancy) but is still bound here so a
	// JWT-derived org can never outrank the licensed one. req.Client.ID has
	// carried the tenant since long before this change; it is preserved
	// verbatim so audit client_id attribution does not shift.
	req.User.TenantID = scope.TenantID
	req.Client.TenantID = scope.TenantID
	req.Client.ID = scope.TenantID
	req.User.OrgID = scope.OrgID
	req.Client.OrgID = scope.OrgID

	logDeploymentOrgDrift(scope.OrgID)

	// Create processing context
	ctx := context.WithValue(r.Context(), ctxKeyRequestID, req.RequestID)
	ctx = context.WithValue(ctx, ctxKeyUser, req.User)
	ctx = context.WithValue(ctx, ctxKeyClient, req.Client)

	// Audio is refused before media governance, whether or not it is enabled,
	// and never dropped silently (ADR-077 section 6, phase C0, #4976).
	if code, msg := mediaAudioRefusal(ctx, req.Media, mediaPipeline != nil && isMediaGovernanceEnabled(&req)); code != "" {
		log.Printf("[MEDIA] Refused request %s: %s", logutil.Sanitize(req.RequestID), code)
		if auditLogger != nil {
			_ = auditLogger.LogBlockedMedia(ctx, req, errors.New(code+": "+msg))
		}
		sendErrorResponse(w, code+": "+msg, http.StatusForbidden)
		return
	}

	// 0. Run media governance analysis (before policy evaluation so media.* fields are available)
	var mediaAnalysisResp *MediaAnalysisResponse
	// The governed audio items, recorded after the decision (ADR-077 section 8).
	var governedAudio []*media.AggregatedMediaResult
	if len(req.Media) > 0 && mediaPipeline != nil && isMediaGovernanceEnabled(&req) {
		// Check per-tenant analyzer restrictions (enforcement pending pipeline support)
		if allowed := getAllowedAnalyzers(&req); allowed != nil {
			log.Printf("[MEDIA] Tenant analyzer restriction in effect: %v (pipeline filtering pending)", logutil.Sanitize(fmt.Sprintf("%v", allowed)))
		}
		mediaItems := convertMediaRequestsToMediaContent(req.Media)
		mediaStart := time.Now()
		// The organization extracted text is PII-scanned under (#4300): the
		// licensed scope bound above, never a caller's claim. A scan with no
		// organization does not run.
		analysisCtx := media.WithScanScope(ctx, media.ScanScope{OrgID: scope.OrgID, TenantID: scope.TenantID, UserID: req.User.Email})
		results, mediaErr := mediaPipeline.AnalyzeMedia(analysisCtx, req.RequestID, mediaItems)
		if mediaErr != nil {
			log.Printf("[MEDIA] Analysis failed for request %s: %v", logutil.Sanitize(req.RequestID), mediaErr)
			// Over the per-process transcription bound: retryable, so 503
			// with Retry-After rather than a policy refusal (ADR-077 section 7).
			if media.IsTranscriberBusy(mediaErr) {
				w.Header().Set("Retry-After", "1")
				sendErrorResponse(w, media.ReasonTranscriberBusy+": too many audio items are being transcribed; retry shortly", http.StatusServiceUnavailable)
				return
			}
			// Audio is fail-closed in every tier (ADR-077 section 6).
			if mediaPipeline.GetEnforcementStrategy(ctx) == media.EnforcementFailClosed || mediaCarriesAudio(req.Media) {
				// #2680: this fail-closed media deny is a terminal block; record a
				// canonical audit_logs row (plane=media, verdict=blocked) before the
				// 403 so the auditor sees it like every other plane's deny.
				if auditLogger != nil {
					_ = auditLogger.LogBlockedMedia(ctx, req, mediaErr)
				}
				sendErrorResponse(w, fmt.Sprintf("media analysis failed: %v", mediaErr), http.StatusForbidden)
				return
			}
		} else if len(results) > 0 {
			governedAudio = audioResults(results)
			mediaAnalysisResp = buildMediaAnalysisResponse(results)
			if mediaAnalysisResp != nil {
				mediaAnalysisResp.AnalysisTimeMs = time.Since(mediaStart).Milliseconds()
			}

			// Inject media analysis into request context for dynamic policy engine
			// This enables media.* policy conditions (e.g., media.has_faces, media.nsfw_score)
			if req.Context == nil {
				req.Context = make(map[string]interface{})
			}
			// Each signal is stated only when the capability producing it ran
			// on every item; otherwise it is omitted and reads UNKNOWN
			// (mediaSignalsFromResults, #4249 row 5705208432).
			mediaCtx := mediaSignalsFromResults(results)
			req.Context["media_analysis"] = mediaCtx
			req.mediaAnalysis = mediaCtx
			log.Printf("[MEDIA] Analysis complete for request %s: %d item(s) analyzed", logutil.Sanitize(req.RequestID), len(results))
		}
	}

	// The audio has been governed (or the request refused): its raw base64
	// goes no further, not to the model, an adapter or a log of the request
	// (ADR-077 sections 7 and 8).
	req.mediaAttached = len(req.Media) > 0
	req.Media = withoutAudio(req.Media)

	// 1. The anchored engine decides the request, and the rows that apply
	// carry its routing hints (route_request_enforcing_seam.go, #4254).
	// Policy routing effects are platform-owned. Remove any values supplied in
	// caller JSON before the anchored decision; only that decision may mint them.
	clearCallerPolicyRoutingEffects(&req)
	policyStartTime := time.Now()
	decision := decideRouteRequest(ctx, r.Header, req, processRouteAction)
	policyResult := decision.result
	policyEvalTime := time.Since(policyStartTime)

	// Record policy evaluation metric
	promPolicyEvaluations.Inc()
	promRequestDuration.WithLabelValues("dynamic_policy").Observe(float64(policyEvalTime.Milliseconds()))

	// Record per-stage dynamic policy timing
	if orchestratorMetrics != nil {
		orchestratorMetrics.mu.Lock()
		policyMs := policyEvalTime.Milliseconds()
		if len(orchestratorMetrics.dynamicPolicyTimings) >= 1000 {
			orchestratorMetrics.dynamicPolicyTimings = orchestratorMetrics.dynamicPolicyTimings[1:]
		}
		orchestratorMetrics.dynamicPolicyTimings = append(orchestratorMetrics.dynamicPolicyTimings, policyMs)
		orchestratorMetrics.mu.Unlock()
	}

	// Inject policy routing hints into request context for LLM router (Issue #883)
	// This ensures dynamic policies can enforce strict provider compliance
	if policyResult.PreferredProvider != "" || len(policyResult.AllowedProviders) > 0 {
		if req.Context == nil {
			req.Context = make(map[string]interface{})
		}
		if policyResult.PreferredProvider != "" {
			req.Context["policy_preferred_provider"] = policyResult.PreferredProvider
		}
		if len(policyResult.AllowedProviders) > 0 {
			req.Context["policy_allowed_providers"] = policyResult.AllowedProviders
		}
		if policyResult.RoutingReason != "" {
			req.Context["policy_routing_reason"] = policyResult.RoutingReason
		}
		log.Printf("[POLICY_ROUTING] Injected routing hints: preferred=%s, allowed=%v, reason=%s",
			logutil.Sanitize(policyResult.PreferredProvider), policyResult.AllowedProviders, logutil.Sanitize(policyResult.RoutingReason))
	}

	// The transcript record of every governed audio item, written after the
	// decision and before the request is answered or proceeds; one that
	// cannot be written refuses the request (ADR-077 section 8).
	if len(governedAudio) > 0 {
		recs, recErr := mediaTranscriptRecords(scope.OrgID, scope.TenantID, req.RequestID, decision.decisionID, governedAudio, media.AudioTranscriptOutputs())
		if recErr == nil {
			recErr = recordMediaTranscripts(ctx, scope.OrgID, recs)
		}
		if recErr != nil {
			log.Printf("[MEDIA] Transcript record failed for request %s: %v", logutil.Sanitize(req.RequestID), recErr)
			if auditLogger != nil {
				_ = auditLogger.LogBlockedMedia(ctx, req, errors.New(mediaTranscriptRecordFailed))
			}
			sendErrorResponse(w, mediaTranscriptRecordFailed+": the audio transcript could not be recorded; this request was not processed", http.StatusServiceUnavailable)
			return
		}
	}

	if !policyResult.Allowed {
		// Log blocked request
		auditLogger.LogBlockedRequest(ctx, req, policyResult, decision.anchoredDecision())

		// Record blocked request metrics
		promRequestsTotal.WithLabelValues("blocked").Inc()
		promBlockedRequests.Inc()
		latencyMs := time.Since(startTime).Milliseconds()
		promRequestDuration.WithLabelValues("blocked").Observe(float64(latencyMs))

		// Record comprehensive metrics
		if orchestratorMetrics != nil {
			orchestratorMetrics.recordRequest(req.RequestType, "", latencyMs, false, true, 0, 0)
		}

		response := OrchestratorResponse{
			RequestID:      req.RequestID,
			Success:        false,
			Error:          "Request blocked by policy",
			PolicyInfo:     policyResult,
			ProcessingTime: time.Since(startTime).String(),
			Engine:         routeRequestEngine,
			SubjectType:    decision.subjectType,
			PolicyBundle:   decision.policyBundle,
			Verdict:        routeRequestVerdictBlocked,
			// The media analysis the decision read, so a caller can tell a
			// refusal on a finding (has_pii true) from one on a signal nothing
			// measured (the capability absent from scanned). It carries no
			// extracted text, only its length (#4300).
			MediaAnalysis: mediaAnalysisResp,
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("Error encoding response: %v", err)
		}
		return
	}

	// 2. Route based on request type
	// MCP queries should go to agent MCP handler, not LLM
	if req.RequestType == "mcp-query" {
		// The query's LENGTH, never its text (#4710).
		log.Printf("[Orchestrator] Routing MCP query to agent - connector: %v, query_length: %d",
			logutil.Sanitize(fmt.Sprintf("%v", req.Context["connector"])), len(req.Query))

		response, err := mcpQueryRouter.RouteToAgent(ctx, req)
		latencyMs := time.Since(startTime).Milliseconds()
		if err != nil {
			log.Printf("[Orchestrator] MCP query routing failed: %v", err)
			auditLogger.LogFailedRequest(ctx, req, err)
			promRequestsTotal.WithLabelValues("error").Inc()
			promRequestDuration.WithLabelValues("mcp_error").Observe(float64(latencyMs))
			// Record comprehensive metrics
			if orchestratorMetrics != nil {
				orchestratorMetrics.recordRequest(req.RequestType, "mcp", latencyMs, false, false, 0, 0)
			}
			sendErrorResponse(w, fmt.Sprintf("MCP query failed: %v", err), http.StatusInternalServerError)
			return
		}

		// Record successful MCP query
		promRequestsTotal.WithLabelValues("success").Inc()
		promRequestDuration.WithLabelValues("mcp").Observe(float64(latencyMs))
		// Record comprehensive metrics
		if orchestratorMetrics != nil {
			orchestratorMetrics.recordRequest(req.RequestType, "mcp", latencyMs, true, false, 0, 0)
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("Error encoding response: %v", err)
		}
		return
	}

	// 3. Route to appropriate LLM provider (skip if requested for hourly tests)
	var llmResponse *LLMResponse
	var providerInfo *ProviderInfo
	var err error

	// Diagnostic logging for skip_llm troubleshooting. The prompt's LENGTH,
	// never its text (#4710): the log is a copy of the prompt nobody masks.
	log.Printf("[LLM] Request received: skip_llm=%v, query_length=%d", req.SkipLLM, len(req.Query))

	if req.SkipLLM {
		log.Printf("[LLM] SKIPPING: Using mock response (skip_llm=true)")
		// Mock response for hourly tests (no LLM cost)
		llmResponse = &LLMResponse{
			Content: "test_response_hourly_validation",
			Metadata: map[string]interface{}{
				"skipped_llm": true,
			},
		}
		providerInfo = &ProviderInfo{
			Provider: "mock",
			Model:    "test",
		}
	} else {
		llmStartTime := time.Now()
		if llmRouterWrapper == nil {
			err = fmt.Errorf("LLM router not initialized")
			log.Printf("[LLM] ERROR: Router not available")
		} else {
			log.Printf("[LLM] CALLING: Routing to LLM provider (skip_llm=false)")
			llmResponse, providerInfo, err = llmRouterWrapper.RouteRequest(ctx, req)
		}
		llmTime := time.Since(llmStartTime)
		providerName := "unknown"
		if providerInfo != nil {
			providerName = providerInfo.Provider
		}
		log.Printf("[LLM] COMPLETED: provider=%s, latency=%v, err=%v", providerName, llmTime, err)

		// Record per-stage LLM timing
		if orchestratorMetrics != nil && err == nil {
			orchestratorMetrics.mu.Lock()
			llmMs := llmTime.Milliseconds()
			if len(orchestratorMetrics.llmTimings) >= 1000 {
				orchestratorMetrics.llmTimings = orchestratorMetrics.llmTimings[1:]
			}
			orchestratorMetrics.llmTimings = append(orchestratorMetrics.llmTimings, llmMs)
			orchestratorMetrics.mu.Unlock()
		}

		if err != nil {
			auditLogger.LogFailedRequest(ctx, req, err)
			latencyMsErr := time.Since(startTime).Milliseconds()
			failedProvider := "unknown"
			if providerInfo != nil && providerInfo.Provider != "" {
				failedProvider = providerInfo.Provider
			}

			// Record failed LLM call
			promLLMCalls.WithLabelValues(failedProvider, "error").Inc()
			promRequestsTotal.WithLabelValues("error").Inc()
			promRequestDuration.WithLabelValues("error").Observe(float64(latencyMsErr))

			// Record comprehensive metrics
			if orchestratorMetrics != nil {
				orchestratorMetrics.recordRequest(req.RequestType, failedProvider, latencyMsErr, false, false, 0, 0)
			}

			if providerInfo != nil {
				// A provider was selected and reached, but it failed to return a
				// usable completion (including provider-response parse failures).
				// Preserve zero-token attempt metadata so the Agent can synchronously
				// commit the canonical attempt instead of losing paid-call evidence.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				if encodeErr := json.NewEncoder(w).Encode(OrchestratorResponse{
					RequestID: req.RequestID, Success: false, Error: "LLM routing failed",
					ProviderInfo: providerInfo, ProcessingTime: time.Since(startTime).String(),
				}); encodeErr != nil {
					log.Printf("Error encoding failed-provider response: %v", encodeErr)
				}
				return
			}
			sendErrorResponse(w, "LLM routing failed", http.StatusInternalServerError)
			return
		}
	}

	// Record successful LLM call
	promLLMCalls.WithLabelValues(providerInfo.Provider, "success").Inc()

	// 3. The response plane: the anchored engine decides the LLM response for
	// the client credential the agent forwarded (response_enforcing_seam.go).
	ctx = withResponsePlaneSeam(ctx, req.RequestID, headerCredentialSubject(r.Header))
	processedResponse, redactionInfo := responseProcessor.ProcessResponse(ctx, req.User, llmResponse)

	// Canonical response-plane audit (#2626). The verdict carried by
	// redactionInfo drives BOTH the audit row and the HTTP outcome. correlation_id
	// ties this response row to the request-plane decision (W3C trace_id when the
	// caller propagates traceparent; else the request id); plane=llm + decision_id
	// make the row canonical (#2597/#2611) so the portal feed + lineage exporters
	// pick it up like every other plane.
	correlationID := correlationIDFromRequest(r, req.RequestID)
	ctx = context.WithValue(ctx, ctxKeyCorrelationID, correlationID)
	ctx = context.WithValue(ctx, ctxKeyRedactionInfo, redactionInfo)

	if redactionInfo != nil && redactionInfo.Verdict == responseVerdictBlocked {
		// The response plane WITHHELD the LLM response (validation/governance
		// deny). It is NEVER recorded as "allowed": write the canonical blocked
		// row and return a forbidden response instead of the mislabeled success
		// the old path sent. Audit-write failure cannot fail-open governance here
		// (the response was already withheld) — the row is enqueued fail-safe.
		_ = auditLogger.LogBlockedResponse(ctx, req, policyResult, redactionInfo, providerInfo)

		latencyMs := time.Since(startTime).Milliseconds()
		promRequestsTotal.WithLabelValues("blocked").Inc()
		promBlockedRequests.Inc()
		promRequestDuration.WithLabelValues("blocked").Observe(float64(latencyMs))
		if orchestratorMetrics != nil {
			orchestratorMetrics.recordRequest(req.RequestType, providerInfo.Provider, latencyMs, false, true, 0, 0)
		}

		response := OrchestratorResponse{
			RequestID:  req.RequestID,
			Success:    false,
			Error:      "Response blocked by response-plane governance",
			Data:       processedResponse,
			PolicyInfo: policyResult,
			// A provider was reached before response governance withheld the
			// result. Preserve the attempt metadata so the Agent can synchronously
			// commit canonical usage and the caller can distinguish a pre-call
			// refusal from a paid, post-provider refusal.
			ProviderInfo:   providerInfo,
			ProcessingTime: time.Since(startTime).String(),
			Engine:         redactionInfo.Engine,
			SubjectType:    redactionInfo.SubjectType,
			PolicyBundle:   redactionInfo.PolicyBundle,
			Verdict:        redactionInfo.Verdict,
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("Error encoding response: %v", err)
		}
		return
	}

	// 4. Log successful request (verdict "allowed"/"redacted" carried in ctx)
	_ = auditLogger.LogSuccessfulRequest(ctx, req, processedResponse, policyResult, providerInfo)

	// 5. Collect metrics
	finalLatencyMs := time.Since(startTime).Milliseconds()
	metricsCollector.RecordRequest(req.RequestType, providerInfo.Provider, time.Since(startTime))

	// Record Prometheus metrics
	promRequestsTotal.WithLabelValues("success").Inc()
	promRequestDuration.WithLabelValues("llm").Observe(float64(finalLatencyMs))

	// Record comprehensive metrics with provider info
	if orchestratorMetrics != nil {
		orchestratorMetrics.recordRequest(
			req.RequestType,
			providerInfo.Provider,
			finalLatencyMs,
			true,
			false,
			providerInfo.TokensUsed,
			providerInfo.Cost,
		)
	}

	// 6. Return response
	response := OrchestratorResponse{
		RequestID:      req.RequestID,
		Success:        true,
		Data:           processedResponse,
		Redacted:       redactionInfo.HasRedactions,
		RedactedFields: redactionInfo.RedactedFields,
		PolicyInfo:     policyResult,
		ProviderInfo:   providerInfo,
		MediaAnalysis:  mediaAnalysisResp,
		ProcessingTime: time.Since(startTime).String(),
		Engine:         redactionInfo.Engine,
		SubjectType:    redactionInfo.SubjectType,
		PolicyBundle:   redactionInfo.PolicyBundle,
		Verdict:        redactionInfo.Verdict,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func clearCallerPolicyRoutingEffects(req *OrchestratorRequest) {
	if req == nil || req.Context == nil {
		return
	}
	delete(req.Context, "policy_preferred_provider")
	delete(req.Context, "policy_allowed_providers")
	delete(req.Context, "policy_routing_reason")
	delete(req.Context, "_axonflow_disable_llm_failover")
}

func providerStatusHandler(w http.ResponseWriter, r *http.Request) {
	var status map[string]ProviderStatus
	if llmRouterWrapper != nil {
		status = llmRouterWrapper.GetProviderStatus()
	} else {
		status = make(map[string]ProviderStatus)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(status); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func updateProviderWeightsHandler(w http.ResponseWriter, r *http.Request) {
	var weights map[string]float64
	if err := json.NewDecoder(r.Body).Decode(&weights); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Validate weights before passing to router
	if err := validateProviderWeights(weights); err != nil {
		sendErrorResponse(w, err.Error(), http.StatusBadRequest)
		return
	}

	if llmRouterWrapper == nil {
		sendErrorResponse(w, "LLM router not initialized", http.StatusServiceUnavailable)
		return
	}

	if err := llmRouterWrapper.UpdateProviderWeights(weights); err != nil {
		sendErrorResponse(w, "Failed to update weights: "+err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": "Provider weights updated",
	}); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// validateProviderWeights validates provider weight configuration.
func validateProviderWeights(weights map[string]float64) error {
	var totalWeight float64
	for provider, weight := range weights {
		if weight < 0 {
			return fmt.Errorf("invalid weight for provider %s: weight cannot be negative", provider)
		}
		if weight > 1 {
			return fmt.Errorf("invalid weight for provider %s: weight cannot exceed 1.0", provider)
		}
		totalWeight += weight
	}
	if totalWeight > 1.0 {
		return fmt.Errorf("invalid weights: total weight (%.2f) exceeds 1.0", totalWeight)
	}
	return nil
}

func listDynamicPoliciesHandler(w http.ResponseWriter, r *http.Request) {
	// TENANT-SCOPED, FAIL CLOSED. This handler used to dump the raw
	// deployment-wide policy cache (ListActivePolicies) to any authenticated
	// tenant — every tenant's policy names, regex conditions, actions and
	// owning tenant_id, cross-tenant information disclosure. It now serves
	// only what the resolved tenant is allowed to see, and returns 401
	// rather than falling back to the unscoped list when no tenant resolves.
	//
	// SCOPE OF THE GUARANTEE — read before relying on this. When the request
	// arrives through the Agent, X-Tenant-ID is Set (not Add) from the
	// VALIDATED credential, overwriting anything the client sent
	// (proxyAuthMiddleware, platform/agent/proxy.go — the route is registered
	// with that wrapper; apiAuthMiddleware does the same on the agent's own
	// API surface). On that path the caller cannot choose the scope.
	//
	// STALE-COMMENT CORRECTION (#3152). This block used to read "The
	// orchestrator itself installs NO authentication middleware on this route
	// … Tracked as #3064 / #3068". That has been FALSE since #3068 shipped:
	// buildOrchestratorHandler wraps the WHOLE mux in requireInternalProxyAuth
	// (authn_middleware.go), inside the CORS handler and ahead of routing, with
	// no mode or environment carve-out and only /health, /metrics and
	// /prometheus exempt. Every route in this file, including this one, is
	// behind that gate; an unauthenticated caller gets a 403 before the handler
	// runs. The stale text was not harmless — it fed the automated principal
	// sweep for #3135, which reported roughly fifteen handlers as unguarded on
	// the strength of a comment rather than the code.
	//
	// What still holds: reaching this handler proves the caller holds the
	// internal-service HMAC secret, not that it is a particular tenant, so the
	// tenant-scoping below is still the boundary that matters. What this
	// handler removed was the far worse primitive: one request returning EVERY
	// tenant's policies. The blast radius is one named tenant per request.
	// Decision 5 (#3490): the disclosure is scoped by the caller's ORG, so it
	// resolves X-Org-ID rather than X-Tenant-ID. The paragraph above about
	// the agent Setting (not Adding) the header from the validated credential
	// holds for X-Org-ID with MORE force than it did for X-Tenant-ID: the
	// tenant header carries the Basic-auth username, which the caller
	// chooses, while the org header carries the licence org, which it cannot.
	// resolveOrgOrFail writes the 401 itself, exactly as resolveTenantOrFail
	// did, so an unbound caller still gets a refusal rather than an unscoped
	// list.
	orgID := resolveOrgOrFail(w, r, "policies/dynamic")
	if orgID == "" {
		return // resolveOrgOrFail already wrote a 401
	}

	// ADR-060 (#2989 P3b): this handler resolves only org scope
	// (resolveOrgOrFail, X-Org-ID) - no verified per-user email is
	// available to resolve real segments from without re-deriving identity
	// from an unverified header, which the #3099/#3108 fail-open defect
	// class and this ADR's #3065 rule both forbid. nil conservatively
	// excludes segment-scoped policies from this list (a strict subset of
	// pre-P3b disclosure, never an over-disclosure).
	policies := dynamicPolicyEngine.ListActivePoliciesForTenant(orgID, nil)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policies); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func testPolicyHandler(w http.ResponseWriter, r *http.Request) {
	var testReq struct {
		Query       string      `json:"query"`
		User        UserContext `json:"user"`
		RequestType string      `json:"request_type"`
	}

	if err := json.NewDecoder(r.Body).Decode(&testReq); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// TENANT SCOPE COMES FROM THE AUTHENTICATED REQUEST, NEVER THE BODY.
	//
	// This is a dry-run, but it is not side-effect free: EvaluateDynamicPolicies
	// records a policy_metrics analytics row, and that row's org_id — which is
	// also the app.current_org_id RLS binding the INSERT is checked against —
	// is taken from the evaluated request's tenant. Sourced from the body, an
	// authenticated caller in org A could write metrics rows attributed to org
	// B (the WITH CHECK passes by construction, because the same value binds
	// the GUC), and repeat it without bound.
	//
	// So the body's user.tenant_id is DISCARDED and replaced with the tenant
	// the gateway stamped. /impact-report and /conflicts already resolved their
	// scope this way; /policies/simulate did NOT — it filled the tenant only
	// when the body left it empty, so the body won — and was corrected in the
	// same change. Everything else about the sample request stays
	// caller-supplied; that is the point of a dry-run.
	//
	// #3152 DELIBERATE EXEMPTION — this handler does NOT call
	// applyAuthoritativePrincipal, and that is the intended behaviour, not an
	// oversight. A policy simulator whose job is "what would happen for a user
	// with role X" must be able to take a hypothetical actor. The exemption is
	// safe because the verdict is advisory: it is returned to the caller and
	// governs nothing, no request is allowed or blocked by it, and no actor
	// column is persisted from it. The one side effect — the policy_metrics row
	// — is scoped by the tenant resolved above, not by the sample actor. If a
	// future change makes this verdict authoritative for anything, the actor
	// must be bound here first.
	//
	// user.OrgID is likewise forced from the gateway-stamped X-Org-ID header,
	// never the body — it is not part of the "hypothetical actor" the
	// exemption above grants. After P3b (ADR-060), EvaluateDynamicPolicies
	// feeds User.OrgID and User.Email straight into resolveUserSegments,
	// which resolves against the LIVE SCIM directory of whichever org it is
	// given (identityAttributeResolver.Resolve org-scopes both the RLS GUC and
	// the query's WHERE clause on that exact argument). A body-sourced OrgID
	// paired with a body-sourced Email would let a caller probe an arbitrary
	// org's SCIM group membership one hypothetical email at a time and read
	// the answer back out of Allowed/AppliedPolicies — a cross-org
	// information-disclosure oracle. Email stays caller-supplied; that is the
	// intended degree of freedom. OrgID does not get to travel with it.
	scopedTenant := resolveTenantOrFail(w, r, "policy/test")
	if scopedTenant == "" {
		return
	}
	user := testReq.User
	user.TenantID = scopedTenant
	user.OrgID = r.Header.Get("X-Org-ID")

	// Create test request
	req := OrchestratorRequest{
		RequestID:   "test-" + generateRequestID(),
		Query:       testReq.Query,
		RequestType: testReq.RequestType,
		User:        user,
		Timestamp:   time.Now(),
	}

	// Evaluate policies
	result := dynamicPolicyEngine.EvaluateDynamicPolicies(r.Context(), req)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func metricsHandler(w http.ResponseWriter, r *http.Request) {
	metrics := metricsCollector.GetMetrics()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(metrics); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// Helper functions for per-stage metrics calculation
func calculatePercentileOrchestrator(timings []int64, percentile float64) float64 {
	if len(timings) == 0 {
		return 0
	}

	sorted := make([]int64, len(timings))
	copy(sorted, timings)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	index := int(float64(len(sorted)) * percentile)
	if index >= len(sorted) {
		index = len(sorted) - 1
	}

	return float64(sorted[index])
}

func calculateP50Orchestrator(timings []int64) float64 {
	return calculatePercentileOrchestrator(timings, 0.50)
}

func calculateP95Orchestrator(timings []int64) float64 {
	return calculatePercentileOrchestrator(timings, 0.95)
}

func calculateP99Orchestrator(timings []int64) float64 {
	return calculatePercentileOrchestrator(timings, 0.99)
}

func calculateAverageOrchestrator(timings []int64) float64 {
	if len(timings) == 0 {
		return 0
	}

	sum := int64(0)
	for _, t := range timings {
		sum += t
	}

	return float64(sum) / float64(len(timings))
}

// calculateErrorRateOrchestrator calculates errors per second over the last 60 seconds
func calculateErrorRateOrchestrator(errorTimestamps []time.Time) float64 {
	cutoff := time.Now().Add(-60 * time.Second)
	count := 0
	for _, ts := range errorTimestamps {
		if ts.After(cutoff) {
			count++
		}
	}
	return float64(count) / 60.0
}

// recordOrchestratorRequest records a request with all its metrics
func (m *OrchestratorMetrics) recordRequest(requestType string, provider string, latencyMs int64, success bool, blocked bool, tokens int, cost float64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.totalRequests++
	if blocked {
		m.blockedRequests++
	} else if success {
		m.successRequests++
		m.consecutiveErrors = 0
		m.healthCheckPassed = true
	} else {
		m.failedRequests++
		m.consecutiveErrors++
		m.errorTimestamps = append(m.errorTimestamps, time.Now())
		// Trim old error timestamps (keep last 1000)
		if len(m.errorTimestamps) > 1000 {
			m.errorTimestamps = m.errorTimestamps[1:]
		}
		// Mark unhealthy after 5 consecutive errors
		if m.consecutiveErrors >= 5 {
			m.healthCheckPassed = false
		}
	}

	// Record per-request-type metrics
	if requestType != "" {
		rtm, exists := m.requestTypeMetrics[requestType]
		if !exists {
			rtm = &RequestTypeOrchestratorMetrics{
				Latencies: make([]int64, 0, 1000),
			}
			m.requestTypeMetrics[requestType] = rtm
		}
		rtm.TotalRequests++
		if blocked {
			rtm.BlockedRequests++
		} else if success {
			rtm.SuccessRequests++
		} else {
			rtm.FailedRequests++
		}
		rtm.Latencies = append(rtm.Latencies, latencyMs)
		if len(rtm.Latencies) > 1000 {
			rtm.Latencies = rtm.Latencies[1:]
		}
	}

	// Record per-provider metrics
	if provider != "" && !blocked {
		pm, exists := m.providerMetrics[provider]
		if !exists {
			pm = &LLMProviderMetrics{
				ProviderName: provider,
				Latencies:    make([]int64, 0, 1000),
			}
			m.providerMetrics[provider] = pm
		}
		pm.TotalCalls++
		if success {
			pm.SuccessCalls++
		} else {
			pm.FailedCalls++
		}
		pm.TotalTokens += int64(tokens)
		pm.TotalCost += cost
		pm.Latencies = append(pm.Latencies, latencyMs)
		if len(pm.Latencies) > 1000 {
			pm.Latencies = pm.Latencies[1:]
		}
	}
}

// simpleMetricsHandler returns simplified metrics for easy consumption
func simpleMetricsHandler(w http.ResponseWriter, r *http.Request) {
	metrics := metricsCollector.GetMetrics()

	// Calculate totals from MetricsCollector
	collectorTotalRequests := int64(0)
	collectorSuccessRequests := int64(0)
	collectorBlockedRequests := int64(0)
	var dynamicP99 time.Duration

	for _, rtMetrics := range metrics.RequestMetrics {
		collectorTotalRequests += rtMetrics.TotalRequests
		collectorSuccessRequests += rtMetrics.SuccessCount
		collectorBlockedRequests += rtMetrics.BlockedCount
		if rtMetrics.P99ResponseTime > dynamicP99 {
			dynamicP99 = rtMetrics.P99ResponseTime
		}
	}

	// Use comprehensive metrics from orchestratorMetrics if available
	var totalRequests, successRequests, failedRequests, blockedRequests int64
	var errorRate float64
	var healthUp int
	var consecutiveErrors int64
	var dynamicPolicyP50, dynamicPolicyP95, dynamicPolicyP99, dynamicPolicyAvg float64
	var llmP50, llmP95, llmP99, llmAvg float64
	requestTypes := make(map[string]interface{})
	providers := make(map[string]interface{})

	if orchestratorMetrics != nil {
		orchestratorMetrics.mu.RLock()
		totalRequests = orchestratorMetrics.totalRequests
		successRequests = orchestratorMetrics.successRequests
		failedRequests = orchestratorMetrics.failedRequests
		blockedRequests = orchestratorMetrics.blockedRequests
		errorRate = calculateErrorRateOrchestrator(orchestratorMetrics.errorTimestamps)
		if orchestratorMetrics.healthCheckPassed {
			healthUp = 1
		}
		consecutiveErrors = orchestratorMetrics.consecutiveErrors

		// Percentiles for dynamic policy
		dynamicPolicyP50 = calculateP50Orchestrator(orchestratorMetrics.dynamicPolicyTimings)
		dynamicPolicyP95 = calculateP95Orchestrator(orchestratorMetrics.dynamicPolicyTimings)
		dynamicPolicyP99 = calculateP99Orchestrator(orchestratorMetrics.dynamicPolicyTimings)
		dynamicPolicyAvg = calculateAverageOrchestrator(orchestratorMetrics.dynamicPolicyTimings)

		// Percentiles for LLM
		llmP50 = calculateP50Orchestrator(orchestratorMetrics.llmTimings)
		llmP95 = calculateP95Orchestrator(orchestratorMetrics.llmTimings)
		llmP99 = calculateP99Orchestrator(orchestratorMetrics.llmTimings)
		llmAvg = calculateAverageOrchestrator(orchestratorMetrics.llmTimings)

		// Per-request-type metrics
		for reqType, rtm := range orchestratorMetrics.requestTypeMetrics {
			requestTypes[reqType] = map[string]interface{}{
				"total_requests":   rtm.TotalRequests,
				"success_requests": rtm.SuccessRequests,
				"failed_requests":  rtm.FailedRequests,
				"blocked_requests": rtm.BlockedRequests,
				"p50_ms":           calculateP50Orchestrator(rtm.Latencies),
				"p95_ms":           calculateP95Orchestrator(rtm.Latencies),
				"p99_ms":           calculateP99Orchestrator(rtm.Latencies),
			}
		}

		// Per-provider metrics
		for provider, pm := range orchestratorMetrics.providerMetrics {
			providers[provider] = map[string]interface{}{
				"total_calls":   pm.TotalCalls,
				"success_calls": pm.SuccessCalls,
				"failed_calls":  pm.FailedCalls,
				"total_tokens":  pm.TotalTokens,
				"total_cost":    pm.TotalCost,
				"p50_ms":        calculateP50Orchestrator(pm.Latencies),
				"p95_ms":        calculateP95Orchestrator(pm.Latencies),
				"p99_ms":        calculateP99Orchestrator(pm.Latencies),
			}
		}
		orchestratorMetrics.mu.RUnlock()
	} else {
		// Fallback to MetricsCollector data
		totalRequests = collectorTotalRequests
		successRequests = collectorSuccessRequests
		blockedRequests = collectorBlockedRequests
		healthUp = 1
	}

	// Calculate RPS
	uptime := time.Since(metrics.CollectionStarted).Seconds()
	rps := float64(totalRequests) / uptime

	// Success rate
	successRate := float64(100.0)
	if totalRequests > 0 {
		successRate = float64(successRequests) * 100.0 / float64(totalRequests)
	}

	// Comprehensive metrics output
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"orchestrator_metrics": map[string]interface{}{
			"uptime_seconds":   uptime,
			"total_requests":   totalRequests,
			"success_requests": successRequests,
			"failed_requests":  failedRequests,
			"blocked_requests": blockedRequests,
			"success_rate":     successRate,
			"rps":              rps,

			// Error rate (NEW)
			"error_rate_per_sec": errorRate,

			// Legacy metric name for compatibility
			"dynamic_policy_p99_ms":  float64(dynamicP99.Milliseconds()),
			"policy_evaluations":     metrics.PolicyMetrics.TotalEvaluations,
			"avg_evaluation_time_ms": float64(metrics.PolicyMetrics.AvgEvaluationTime.Milliseconds()),

			// Per-stage dynamic policy metrics (enhanced with P50/P95)
			"dynamic_policy_eval_p50_ms": dynamicPolicyP50,
			"dynamic_policy_eval_p95_ms": dynamicPolicyP95,
			"dynamic_policy_eval_p99_ms": dynamicPolicyP99,
			"dynamic_policy_eval_avg_ms": dynamicPolicyAvg,

			// Per-stage LLM routing metrics (enhanced with P50/P95)
			"llm_routing_p50_ms": llmP50,
			"llm_routing_p95_ms": llmP95,
			"llm_routing_p99_ms": llmP99,
			"llm_routing_avg_ms": llmAvg,
		},
		"health": map[string]interface{}{
			"up":                 healthUp,
			"consecutive_errors": consecutiveErrors,
		},
		"request_types": requestTypes,
		"providers":     providers,
		"timestamp":     time.Now().UTC(),
	}); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func auditSearchHandler(w http.ResponseWriter, r *http.Request) {
	var searchReq struct {
		UserEmail      string    `json:"user_email,omitempty"`
		ClientID       string    `json:"client_id,omitempty"`
		TenantID       string    `json:"-"` // force-set from X-Tenant-ID; never client-controlled
		ScopeUserEmail string    `json:"-"` // #2922: force-set from resolveCallerReadScope; never client-controlled
		StartTime      time.Time `json:"start_time"`
		EndTime        time.Time `json:"end_time"`
		DecisionID     string    `json:"decision_id,omitempty"` // ADR-043: filter by decision_id in policy_details JSONB
		PolicyName     string    `json:"policy_name,omitempty"` // ADR-043: filter by policy_name
		OverrideID     string    `json:"override_id,omitempty"` // ADR-044: filter by override_id in policy_details JSONB
		Action         string    `json:"action,omitempty"`      // filter by policy_decision (e.g. "blocked", "approved")
		SessionID      string    `json:"session_id,omitempty"`  // #2759: session-summary bucket drill-down against the first-class column
		Limit          int       `json:"limit,omitempty"`
		Offset         int       `json:"offset,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&searchReq); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Force tenant scoping from the proxy-injected header. Anyone reaching this
	// handler over the customer-portal proxy carries the session's tenant_id;
	// without this filter the query returned every tenant's audit logs to any
	// caller. The header is JSON-tag-ignored on the decoder so a malicious
	// payload can't override it.
	searchReq.TenantID = r.Header.Get("X-Tenant-ID")
	if searchReq.TenantID == "" {
		log.Printf("[audit/search] BLOCKED: missing X-Tenant-ID header from %s", r.RemoteAddr)
		sendErrorResponse(w, "tenant scoping required", http.StatusUnauthorized)
		return
	}

	// #2922 role-scoped reads: a non-tenant-wide caller reads only their own
	// user_email rows. The scope is enforced in the SQL WHERE (exact canonical
	// match), and the caller's optional user_email ILIKE filter is AND'ed with
	// it — so a body filter can narrow a non-admin's view but never widen it.
	// A caller with no per-user identity gets an empty result set (fail-closed;
	// see callerReadScope.UserEmail for why matching the empty string instead
	// would re-open the leak).
	if searchReq.Limit == 0 {
		searchReq.Limit = 100
	}

	scope := resolveCallerReadScope(r)
	applyReadScopeHeader(w, r, scope)
	if !scope.TenantWide {
		if scope.UserEmail == "" {
			writeEmptyAuditSearchResponse(w, searchReq.Limit, searchReq.Offset)
			return
		}
		searchReq.ScopeUserEmail = scope.UserEmail
	}

	// Enforce tier-based retention window on search start time
	if auditCleanupService != nil {
		cutoff := auditCleanupService.RetentionCutoffFor(r.Context(), searchReq.TenantID)
		if !cutoff.IsZero() && (searchReq.StartTime.IsZero() || searchReq.StartTime.Before(cutoff)) {
			searchReq.StartTime = cutoff
		}
	}

	results, totalCount, err := auditLogger.SearchAuditLogs(searchReq)
	if err != nil {
		sendErrorResponse(w, "Audit search failed", http.StatusInternalServerError)
		return
	}

	// Empty result must serialize as `[]`, not `null`. SearchAuditLogs returns
	// a nil slice when there are no rows, and json.Marshal turns that into
	// `null`, which breaks every client that does `for entry of entries`
	// or `entries.length`.
	if results == nil {
		results = []*AuditEntry{}
	}

	// Return response in SDK-expected format
	response := struct {
		Entries []*AuditEntry `json:"entries"`
		Total   int           `json:"total"`
		Limit   int           `json:"limit"`
		Offset  int           `json:"offset"`
	}{
		Entries: results,
		Total:   totalCount,
		Limit:   searchReq.Limit,
		Offset:  searchReq.Offset,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// writeEmptyAuditSearchResponse emits the standard audit-search response shape
// with zero entries. Used for the #2922 fail-closed path: a non-tenant-wide
// caller with no per-user identity gets an empty page (HTTP 200, `entries: []`)
// rather than an unscoped query or an error — identical to "you have no rows."
func writeEmptyAuditSearchResponse(w http.ResponseWriter, limit, offset int) {
	response := struct {
		Entries []*AuditEntry `json:"entries"`
		Total   int           `json:"total"`
		Limit   int           `json:"limit"`
		Offset  int           `json:"offset"`
	}{
		Entries: []*AuditEntry{},
		Total:   0,
		Limit:   limit,
		Offset:  offset,
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

var auditSummaryHandler *AuditSummaryHandler

func auditSummaryRequestHandler(w http.ResponseWriter, r *http.Request) {
	if auditSummaryHandler == nil {
		var db *sql.DB
		if auditLogger != nil {
			db = auditLogger.db
		}
		auditSummaryHandler = NewAuditSummaryHandler(db)
	}
	auditSummaryHandler.HandleSummary(w, r)
}

func tenantAuditLogsHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	tenantID := vars["tenant_id"]

	if tenantID == "" {
		sendErrorResponse(w, "Tenant ID is required", http.StatusBadRequest)
		return
	}

	// Reject any URL-supplied tenant that doesn't match the proxy-injected
	// session tenant. Without this check a portal user for tenant A could
	// read tenant B's audit logs by browsing to /api/v1/audit/tenant/B.
	//
	// Fail-closed on missing session tenant too (#1623 retro): the previous
	// `sessionTenant != ""` gate let callers bypass the cross-check by
	// omitting the X-Tenant-ID header — the AxonFlow Agent gateway always
	// sets it after authentication, so a missing header means an unauthenticated
	// request reached the orchestrator directly.
	sessionTenant := r.Header.Get("X-Tenant-ID")
	if sessionTenant == "" {
		log.Printf("[audit/tenant] BLOCKED: missing X-Tenant-ID header for URL tenant %q from %s",
			logutil.Sanitize(tenantID), r.RemoteAddr)
		sendErrorResponse(w, "X-Tenant-ID header is required", http.StatusUnauthorized)
		return
	}
	if sessionTenant != tenantID {
		log.Printf("[audit/tenant] BLOCKED: URL tenant %q does not match session tenant %q from %s",
			logutil.Sanitize(tenantID), logutil.Sanitize(sessionTenant), r.RemoteAddr)
		sendErrorResponse(w, "tenant scope mismatch", http.StatusForbidden)
		return
	}

	// Accept both limit (preferred) and page_size (deprecated) for backward compatibility
	limit := 50 // default
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
			limit = l
		}
	} else if pageSizeStr := r.URL.Query().Get("page_size"); pageSizeStr != "" {
		if ps, err := strconv.Atoi(pageSizeStr); err == nil && ps > 0 && ps <= 1000 {
			limit = ps
		}
	}

	// Search audit logs for specific tenant with retention window
	var startTime time.Time
	if auditCleanupService != nil {
		cutoff := auditCleanupService.RetentionCutoffFor(r.Context(), tenantID)
		if !cutoff.IsZero() {
			startTime = cutoff
		}
	}

	searchReq := struct {
		TenantID       string    `json:"tenant_id"`
		ScopeUserEmail string    `json:"-"`
		Limit          int       `json:"limit"`
		StartTime      time.Time `json:"start_time"`
	}{
		TenantID:  tenantID,
		Limit:     limit,
		StartTime: startTime,
	}

	// #2922 role-scoped reads — same enforcement as auditSearchHandler: this
	// GET endpoint returns raw tenant rows, so a non-tenant-wide caller is
	// scoped to their own user_email (empty identity ⇒ empty page).
	//
	// #3060 (#2991 coverage gap): auditSearchHandler already stamps the scope
	// header; this sibling — same data, same fail-closed empty page — did not.
	scope := resolveCallerReadScope(r)
	applyReadScopeHeader(w, r, scope)
	if !scope.TenantWide {
		if scope.UserEmail == "" {
			writeEmptyAuditSearchResponse(w, limit, 0)
			return
		}
		searchReq.ScopeUserEmail = scope.UserEmail
	}

	results, _, err := auditLogger.SearchAuditLogs(searchReq)
	if err != nil {
		sendErrorResponse(w, "Failed to fetch tenant audit logs", http.StatusInternalServerError)
		return
	}

	// Return response in SDK-expected format
	response := struct {
		Entries []*AuditEntry `json:"entries"`
		Total   int           `json:"total"`
		Limit   int           `json:"limit"`
		Offset  int           `json:"offset"`
	}{
		Entries: results,
		Total:   len(results),
		Limit:   searchReq.Limit,
		Offset:  0,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func auditToolCallHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit

	// Verify request came through the Agent gateway (not direct access).
	// The Agent proxy injects X-Axonflow-Proxy-Auth with an HMAC-signed token.
	// When AXONFLOW_INTERNAL_SERVICE_SECRET is configured, reject unverified requests.
	//
	// In Community mode the secret is optional, so an unset validator is
	// expected and the proxy-auth check is skipped. In any non-Community mode
	// (Enterprise, Community-SaaS) an unset validator means the deployment is
	// misconfigured — fail closed rather than silently accepting unauthenticated
	// requests that could spoof X-Tenant-ID / X-Org-ID for cross-tenant audit
	// attribution.
	proxyToken := r.Header.Get("X-Axonflow-Proxy-Auth")
	if proxyTokenValidator == nil && !isCommunityMode() {
		log.Printf("[AuditToolCall] BLOCKED: %s not configured in non-Community deployment — proxy-auth validation cannot run", serviceauth.SecretEnvVar)
		sendErrorResponse(w, "Unauthorized: internal-service auth not configured", http.StatusForbidden)
		return
	}
	if proxyTokenValidator != nil {
		if proxyToken == "" {
			log.Printf("[AuditToolCall] BLOCKED: missing proxy auth header (direct access attempt)")
			sendErrorResponse(w, "Unauthorized: request must be routed through AxonFlow Agent", http.StatusForbidden)
			return
		}
		valid, _, err := proxyTokenValidator.ValidateToken(proxyToken)
		if !valid {
			log.Printf("[AuditToolCall] BLOCKED: invalid proxy auth token: %v", err)
			sendErrorResponse(w, "Unauthorized: invalid proxy authentication", http.StatusForbidden)
			return
		}
	}

	// Extract client identity: prefer Basic auth, fall back to proxy-injected
	// headers ONLY if proxy auth was validated (proxyTokenValidator != nil and
	// token was valid). Without validated proxy auth, require Basic auth to
	// prevent spoofing of X-Tenant-ID headers.
	proxyAuthValidated := proxyTokenValidator != nil && proxyToken != ""
	clientID, err := extractBasicAuthClientID(r)
	if err != nil {
		if proxyAuthValidated {
			// Request came through validated agent proxy — trust injected headers
			clientID = r.Header.Get("X-Tenant-ID")
			if clientID == "" {
				clientID = r.Header.Get("X-Tenant-ID")
			}
		}
		if clientID == "" {
			sendErrorResponse(w, "Missing authentication", http.StatusUnauthorized)
			return
		}
	}

	var req ToolCallAuditEntry
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if strings.TrimSpace(req.ToolName) == "" {
		sendErrorResponse(w, "tool_name is required", http.StatusBadRequest)
		return
	}

	// Derive tenant scope for audit attribution.
	// Priority: X-Tenant-ID header (proxy-injected) > clientID (from Basic auth).
	// SDKs send Basic auth only — tenant is derived from clientID.
	// Agent proxy sets X-Tenant-ID from authenticated client, so it's trusted
	// when proxy auth is validated.
	tenantID := r.Header.Get("X-Tenant-ID")
	if tenantID == "" {
		// No header — derive from authenticated clientID (SDK direct calls)
		tenantID = clientID
	}
	if tenantID == "" {
		sendErrorResponse(w, "Missing authentication: tenant could not be determined", http.StatusUnauthorized)
		return
	}

	proxyVerified := proxyTokenValidator != nil && r.Header.Get("X-Axonflow-Proxy-Auth") != ""
	if !proxyVerified && clientID != tenantID {
		log.Printf("[AuditToolCall] BLOCKED: clientID %q does not match X-Tenant-ID %q (no proxy auth)", logutil.Sanitize(clientID), logutil.Sanitize(tenantID))
		sendErrorResponse(w, "Client ID does not match tenant scope", http.StatusForbidden)
		return
	}

	req.ClientID = clientID
	req.TenantID = tenantID
	req.OrgID = r.Header.Get("X-Org-ID")
	// #2754: per-developer identity forwarded by the Agent proxy
	// (mcpProxyToOrchestrator sets X-User-Email from the authenticated MCP
	// session). Read it into the entry so the post-tool audit_tool_call row
	// carries the real developer in audit_logs.user_email instead of NULL.
	// Header-sourced only (like X-Org-ID above) — never trusted from the body.
	// Empty when no identity is configured; LogToolCallAudit degrades to an
	// empty user_email (portal shows the tenant on the secondary line) rather
	// than the previous copy-paste NULL.
	// #2922: canonicalized (lower+trim) so the tool-call audit row carries the
	// same identity key the role-scoped read path filters on.
	req.UserEmail = sharedidentity.CanonicalEmail(r.Header.Get("X-User-Email"))
	// #2753: per-session identity forwarded by the Agent proxy → audit_logs.session_id.
	// Header-sourced only (never from the body); empty → NULL column.
	req.SessionID = strings.TrimSpace(r.Header.Get("X-Session-Id"))

	// Idempotency scope key. The agent-proxy path stamps X-Org-ID from
	// the authenticated client; SDK direct callers (the majority) do
	// NOT — for them, tenantID IS the org scope, mirroring the tenant
	// derivation convention this same handler uses for audit attribution
	// (clientID==tenantID for non-proxy paths). Without this fallback the
	// dedup would log a "lookup error: orgID empty" per retry and skip
	// the cache, defeating #2420 for the majority of callers.
	idempOrgID := req.OrgID
	if idempOrgID == "" {
		idempOrgID = tenantID
	}

	// Wrap the side-effecting LogToolCallAudit + response write in the
	// idempotency dedup helper. Pass-through when no Idempotency-Key
	// header is set or no store is wired. A retry within TTL returns the
	// original audit_id byte-for-byte — no double-counted metrics, no
	// duplicate audit row (#2420).
	idempotency.Wrap(w, r, orchIdempStore, idempOrgID, tenantID, "audit.tool-call", func(w http.ResponseWriter, r *http.Request) {
		// #4932: the row is written before the answer. A 201 with an
		// audit_id means the row is stored; when it is not, the answer is
		// 503 with no audit_id (5xx is not cached, so a retry with the same
		// Idempotency-Key writes again), or 422 when the record's own
		// content is what Postgres refused. Until #4932 this acknowledged a
		// queued row that Hosted's RLS then refused.
		var auditID string
		var ts time.Time
		if auditLogger == nil {
			// Not reached in a running orchestrator: NewAuditLogger never
			// returns nil (with no database it returns a logger with no
			// writer, and RecordToolCallAudit then answers 503 below). Only a
			// test that sets no logger takes this branch; it keeps the answer
			// those tests have always had.
			auditID, ts = generateAuditID(), time.Now().UTC()
		} else {
			auditEntry, recErr := auditLogger.RecordToolCallAudit(r.Context(), &req)
			if errors.Is(recErr, errAuditRowRejected) {
				// The record's own content cannot be stored: the same request
				// fails the same way, so this is not a 503 and carries no
				// Retry-After.
				sendErrorResponse(w, "The tool-call audit record was not stored: its content cannot be stored as sent", http.StatusUnprocessableEntity)
				return
			}
			if recErr != nil {
				w.Header().Set("Retry-After", "5")
				sendErrorResponse(w, "The tool-call audit record could not be stored; retry", http.StatusServiceUnavailable)
				return
			}
			auditID, ts = auditEntry.ID, auditEntry.Timestamp
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"audit_id":  auditID,
			"status":    "recorded",
			"timestamp": ts,
		}); err != nil {
			log.Printf("Error encoding response: %v", err)
		}
	}) // end idempotency.Wrap closure
}

// extractBasicAuthClientID extracts the client ID from an OAuth2 Basic auth header.
// Format: Authorization: Basic base64(clientId:clientSecret)
// Returns the clientID and nil on success, or an error if the header is missing/invalid.
func extractBasicAuthClientID(r *http.Request) (string, error) {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Basic ") {
		return "", fmt.Errorf("missing or invalid Authorization header")
	}

	encoded := strings.TrimPrefix(authHeader, "Basic ")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("invalid base64 in Authorization header")
	}

	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("invalid Basic auth format: expected clientId:clientSecret")
	}

	return parts[0], nil
}

func tenantWorkflowExecutionsHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	tenantID := vars["tenant_id"]

	if tenantID == "" {
		sendErrorResponse(w, "Tenant ID is required", http.StatusBadRequest)
		return
	}

	// #2934: the path tenant_id is client-controlled. Even a caller that
	// cleared the tenant-wide read gate (admin) must not read another
	// tenant's execution Input/Output by naming it in the URL — bind the
	// query to the authenticated tenant identity the agent's auth chain
	// stamped (X-Tenant-ID / X-Org-ID from the validated license).
	//
	// GetExecutionsByTenant filters on the tenant_id argument ALONE, so the
	// binding must be fail-closed on the tenant dimension: an org-only
	// credential (X-Org-ID set, X-Tenant-ID empty) cannot scope a
	// tenant-keyed read and is DENIED rather than served the URL tenant's
	// rows (the R3-found fail-open). A mismatch is 404, not 403, so the route
	// does not oracle which tenant ids exist. As defense in depth the results
	// are additionally filtered to the caller's org when present.
	callerTenant := r.Header.Get("X-Tenant-ID")
	callerOrg := r.Header.Get("X-Org-ID")
	if callerTenant == "" && callerOrg == "" {
		sendErrorResponse(w, "Missing tenant identity", http.StatusUnauthorized)
		return
	}
	if callerTenant == "" || tenantID != callerTenant {
		sendErrorResponse(w, "Execution not found", http.StatusNotFound)
		return
	}

	// Get workflow executions for specific tenant
	executions, err := workflowEngine.GetExecutionsByTenant(tenantID)
	if err != nil {
		sendErrorResponse(w, "Failed to fetch tenant workflow executions: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Defense in depth: drop any row whose org disagrees with the caller's
	// authenticated org (tenant and org should agree, but never return a row
	// the caller's org does not own).
	if callerOrg != "" {
		filtered := executions[:0]
		for _, ex := range executions {
			if ex.UserContext.OrgID == "" || ex.UserContext.OrgID == callerOrg {
				filtered = append(filtered, ex)
			}
		}
		executions = filtered
	}

	response := map[string]interface{}{
		"tenant_id":  tenantID,
		"count":      len(executions),
		"executions": executions,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// Utility functions
// convertMediaRequestsToMediaContent converts API media requests to pipeline media types.
func convertMediaRequestsToMediaContent(requests []MediaContentRequest) []media.MediaContent {
	items := make([]media.MediaContent, len(requests))
	for i, r := range requests {
		items[i] = media.MediaContent{
			Source:     media.MediaSourceType(r.Source),
			Base64Data: r.Base64Data,
			URL:        r.URL,
			MIMEType:   r.MIMEType,
		}
	}
	return items
}

// buildMediaAnalysisResponse converts pipeline results to API response format.
func buildMediaAnalysisResponse(results []*media.AggregatedMediaResult) *MediaAnalysisResponse {
	if len(results) == 0 {
		return nil
	}

	resp := &MediaAnalysisResponse{}
	var totalCost float64

	for _, r := range results {
		item := MediaAnalysisItemResponse{
			MediaIndex:          r.MediaIndex,
			SHA256Hash:          r.SHA256Hash,
			HasFaces:            r.HasFaces,
			FaceCount:           r.FaceCount,
			HasBiometricData:    r.HasBiometricData,
			NSFWScore:           r.NSFWScore,
			ViolenceScore:       r.ViolenceScore,
			ContentSafe:         r.ContentSafe,
			DocumentType:        r.DocumentType,
			IsSensitiveDocument: r.IsSensitiveDocument,
			HasPII:              r.HasPII,
			PIITypes:            r.PIITypes,
			HasExtractedText:    r.ExtractedText != "",
			ExtractedTextLength: len(r.ExtractedText),
			Scanned:             append([]string{}, r.Scanned...),
			EstimatedCostUSD:    r.EstimatedCostUSD,
			Warnings:            r.Warnings,
			StructuredWarnings:  r.StructuredWarnings,
			Modality:            r.Modality,
			AudioRef:            r.AudioRef,
		}
		if r.Transcript != nil {
			t := *r.Transcript
			item.Transcript = &t
		}
		resp.Results = append(resp.Results, item)
		totalCost += r.EstimatedCostUSD
	}

	resp.TotalCostUSD = totalCost
	return resp
}

func sendErrorResponse(w http.ResponseWriter, message string, statusCode int) {
	response := OrchestratorResponse{
		Success: false,
		Error:   message,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// planWorkflowTimeout is a plan execution's timeout for its workflow: sized by
// the steps it can run, a conditional's branch steps included (#4249 row
// 5665091860), not by its top-level steps alone.
func planWorkflowTimeout(workflow Workflow) time.Duration {
	return planExecutionTimeout((*ConditionalProcessor)(nil).runnableStepCount(workflow.Spec.Steps))
}

// planExecutionTimeout returns the context timeout for MAP plan execution.
// Scales to 30s per step (matching single-step resume timeout), minimum 60s.
// Balanced mode groups steps but each LLM call can take 10-20s.
//
// The cap defaults to 300s to stay within the front-door ALB's default
// idle_timeout (configured at 300s in the marketplace and community-saas
// CFN templates). Going above the ALB timeout would let the orchestrator
// keep computing after the client connection was already killed — the
// caller sees a 504 mid-stream and the work is wasted. 300s covers a
// 10-step plan at the scaling rate above.
//
// Operators running long plans (high-step-count MAP workflows) can raise
// the cap by setting AXONFLOW_MAP_MAX_TIMEOUT_SECONDS. The cap is clamped
// to [60s, 1800s] — below 60s would shorten non-plan code paths that
// don't need the env var, above 30 minutes crosses into WCP/human-in-
// the-loop territory where a synchronous HTTP round-trip is the wrong
// model. When bumping the cap, also raise `AlbIdleTimeoutSeconds` on
// the CFN stack (default 300) so the front-door doesn't cut off first.
func planExecutionTimeout(stepCount int) time.Duration {
	timeout := time.Duration(stepCount) * 30 * time.Second
	if timeout < 60*time.Second {
		timeout = 60 * time.Second
	}
	maxTimeout := mapMaxTimeoutFromEnv()
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	return timeout
}

// mapMaxTimeoutFromEnv reads AXONFLOW_MAP_MAX_TIMEOUT_SECONDS, clamps
// it to [60s, 1800s], and falls back to 300s when unset/invalid. Logs
// once-per-process at startup when a non-default value is chosen.
var (
	mapMaxTimeoutOnce   sync.Once
	mapMaxTimeoutCached time.Duration
)

func mapMaxTimeoutFromEnv() time.Duration {
	mapMaxTimeoutOnce.Do(func() {
		const defaultTimeout = 300 * time.Second
		const minTimeout = 60 * time.Second
		const maxTimeout = 1800 * time.Second
		raw := os.Getenv("AXONFLOW_MAP_MAX_TIMEOUT_SECONDS")
		if raw == "" {
			mapMaxTimeoutCached = defaultTimeout
			return
		}
		secs, err := strconv.Atoi(raw)
		if err != nil || secs <= 0 {
			log.Printf("[MAP] AXONFLOW_MAP_MAX_TIMEOUT_SECONDS=%q is not a positive integer — using default %s", raw, defaultTimeout)
			mapMaxTimeoutCached = defaultTimeout
			return
		}
		chosen := time.Duration(secs) * time.Second
		if chosen < minTimeout {
			log.Printf("[MAP] AXONFLOW_MAP_MAX_TIMEOUT_SECONDS=%d below 60s floor — clamping to 60s", secs)
			chosen = minTimeout
		}
		if chosen > maxTimeout {
			log.Printf("[MAP] AXONFLOW_MAP_MAX_TIMEOUT_SECONDS=%d above 1800s ceiling — clamping to 1800s. Also raise AlbIdleTimeoutSeconds on the CFN stack or the front-door will 504 first.", secs)
			chosen = maxTimeout
		}
		if chosen != defaultTimeout {
			log.Printf("[MAP] planExecutionTimeout cap set to %s via AXONFLOW_MAP_MAX_TIMEOUT_SECONDS", chosen)
		}
		mapMaxTimeoutCached = chosen
	})
	return mapMaxTimeoutCached
}

// isCommunityMode reports whether this process runs the Community posture.
//
// This gates feature access (enterprise-only routes, execution modes) AND, more
// importantly, authority: resolveCallerReadScope (read_scope.go:192) returns
// {TenantWide: true, AdminAuthority: true} for community mode BEFORE any token
// or role check, and verifyAgentProxyAuth (agent_proxy_guard.go:32) lets a
// request through when no proxy-token validator is configured.
//
// #3096: `mode == ""` used to be in the true set, so an orchestrator that
// simply never had DEPLOYMENT_MODE set granted tenant-wide read authority to
// every caller — the fail-open-on-unset shape #2287/#3068 fixed in the portal's
// isAdminAuthRequired, whose default now denies. The permissive posture must
// now be asked for by name.
//
//	| DEPLOYMENT_MODE        | Community posture? |
//	|------------------------|--------------------|
//	| "community"            | YES                |
//	| "" (unset)             | no  (was YES)      |
//	| any other known mode   | no                 |
//	| unrecognised / typo    | no                 |
//
// Evaluation tier elevates resource limits via LicenseChecker, not feature access —
// evaluation users run the community binary with higher limits, not enterprise features.
//
// The DEFINITION lives in platform/shared/deploymode (#3713), which carries
// the contract above, its #3096 history and the reason the accepting set is
// exactly one token. platform/agent/run.go names the same shared answer. This
// is a local name, not a second decision.
func isCommunityMode() bool {
	return deploymode.CurrentIsCommunityPosture()
}

// isCommunitySaasMode returns true when running as the shared community SaaS
// server. It no longer MIRRORS platform/agent/run.go's helper of the same
// name - since #3713 both name deploymode.IsCommunitySaasPosture, so the two
// can no longer drift apart. Used by
// the startup-telemetry path to suppress self-pings on AxonFlow-operated
// stacks (try.getaxonflow.com) — the canonical wiring sets
// DEPLOYMENT_MODE=community-saas via docker-compose.community-saas.yml.
//
// Intentionally NOT a member of isCommunityMode's true set: a csaas
// deployment is its own mode (no license, has registration creds, rate-
// limited differently). Treating them as the same gate would re-enable
// feature surfaces csaas explicitly disables.
func isCommunitySaasMode() bool {
	return deploymode.CurrentIsCommunitySaasPosture()
}

// isMediaGovernanceEnabled resolves whether media governance is active for a request.
// Resolution order: per-tenant override (Enterprise) → tier default → env var.
func isMediaGovernanceEnabled(req *OrchestratorRequest) bool {
	// 1. Per-tenant override (Enterprise only)
	tenantID := req.Client.TenantID
	if tenantID == "" {
		tenantID = req.User.TenantID
	}
	if mediaGovConfigStore != nil && tenantID != "" {
		if cfg := mediaGovConfigStore.Get(tenantID); cfg != nil {
			return cfg.Enabled
		}
	}

	// 2. Tier default from license checker
	if tierChecker != nil && tierChecker.MediaGovernanceEnabled() {
		return true
	}

	// 3. Env var opt-in (Community)
	envVal := os.Getenv("MEDIA_GOVERNANCE_ENABLED")
	return envVal == "true" || envVal == "1"
}

// getAllowedAnalyzers returns the per-tenant allowed analyzer list from config.
// Returns nil if no per-tenant config exists (meaning all analyzers are allowed).
func getAllowedAnalyzers(req *OrchestratorRequest) []string {
	tenantID := req.Client.TenantID
	if tenantID == "" {
		tenantID = req.User.TenantID
	}
	if mediaGovConfigStore != nil && tenantID != "" {
		if cfg := mediaGovConfigStore.Get(tenantID); cfg != nil && len(cfg.AllowedAnalyzers) > 0 {
			return cfg.AllowedAnalyzers
		}
	}
	return nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func generateRequestID() string {
	return fmt.Sprintf("req_%d_%s", time.Now().Unix(), generateRandomString(8))
}

// correlationIDFromRequest derives the W3C correlation_id (#2611) for a response
// row. It prefers the trace_id from an inbound `traceparent` header (so the
// response-plane row shares a correlation key with the request-plane decision
// when the caller propagates W3C trace context), falling back to the request id
// so the value is never empty.
func correlationIDFromRequest(r *http.Request, fallback string) string {
	if r != nil {
		if tid := traceIDFromTraceparent(r.Header.Get("traceparent")); tid != "" {
			return tid
		}
	}
	return fallback
}

// traceIDFromTraceparent extracts the 32-hex trace_id field from a W3C
// `traceparent` header (version-format `00-<trace_id>-<span_id>-<flags>`).
// Returns "" when the header is absent or malformed.
func traceIDFromTraceparent(h string) string {
	if h == "" {
		return ""
	}
	parts := strings.Split(h, "-")
	if len(parts) < 4 {
		return ""
	}
	traceID := parts[1]
	if len(traceID) != 32 {
		return ""
	}
	for _, c := range traceID {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return ""
		}
	}
	return traceID
}

func generateRandomString(length int) string {
	// Cryptographically secure random string generation
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, length)

	// Use crypto/rand for true randomness
	randomBytes := make([]byte, length)
	if _, err := rand.Read(randomBytes); err != nil {
		// Fallback to math/rand if crypto/rand fails (shouldn't happen)
		for i := range b {
			b[i] = charset[mathRand.Intn(len(charset))]
		}
		return string(b)
	}

	for i := range b {
		b[i] = charset[int(randomBytes[i])%len(charset)]
	}
	return string(b)
}

// encodePostgreSQLPassword manually parses a PostgreSQL URL and encodes the password
// This is needed because CloudFormation passes passwords unencoded in connection strings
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

// Workflow API Handlers

func executeWorkflowHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Workflow Workflow               `json:"workflow"`
		Input    map[string]interface{} `json:"input"`
		User     UserContext            `json:"user"`
	}

	if !boundStepRequestBody(w, r, mapSeamScope) {
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// #3066 C3-6: the identity every row this handler creates is stamped with.
	//
	// Pre-fix these two overlays were guarded by `if header != ""` with no
	// else, so a caller that reached the orchestrator without them kept the
	// body's user.tenant_id / user.org_id — and req.User is what the workflow
	// engine's replay recorder writes onto execution rows, what
	// executionTenantID (mcp_connector_processor.go) resolves connectors
	// under, and what normalizeHITLScope keyed the retired in-memory store on
	// (#4249 row 5774060413). A body-chosen identity therefore produced either a
	// row attributed to another tenant or, when the body was silent too, the
	// unstamped rows #3065's fail-open predicates exposed to everyone.
	//
	// Both of those files carry comments describing the old conditional
	// overlay and explicitly declining to rely on it. They are now stricter
	// than those comments claim — the overlay is unconditional and the
	// header-less caller is refused — which is the safe direction of drift.
	//
	// #3152: the comment this handler used to carry said the header re-read
	// existed "so direct-orchestrator callers can't claim a different identity
	// than the agent authenticated". That was true of the tenancy and false of
	// the ACTOR — req.User.Email/.Role/.ID stayed exactly as the body typed
	// them, and req.User is what the workflow engine stamps onto every
	// execution and step-gate audit row (map_step_gate.go auditStepGate, via
	// stepGateEntry: UserEmail: user.Email, UserRole: user.Role). Bound below.
	applyAuthoritativePrincipal(r, &req.User)

	scope, status, msg := resolveGovernedScope(r, "workflows/execute")
	if status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}
	if status, msg := authorizeBodyTenancy(scope, "workflows/execute",
		bodyTenancyClaim{field: "user.tenant_id", dim: tenancyDimTenant, value: req.User.TenantID},
	); status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}
	req.User.TenantID = scope.TenantID
	req.User.OrgID = scope.OrgID

	// Validate workflow definition
	if req.Workflow.Metadata.Name == "" {
		sendErrorResponse(w, "Workflow name is required", http.StatusBadRequest)
		return
	}

	if len(req.Workflow.Spec.Steps) == 0 {
		sendErrorResponse(w, "Workflow must have at least one step", http.StatusBadRequest)
		return
	}

	// #4249 row 5665091860: a conditional's branch steps are presented, one by
	// one before each runs, by an engine that presents every step: since #4382,
	// the declarative engine with the step gate the orchestrator wires on every
	// deployment.
	presentsBranches := workflowEngine.PresentsSteps()

	// #4254: every step this workflow runs is presented to the anchored engine.
	// Where a conditional step's branch steps are not, the workflow is refused
	// here, before any step executes, rather than letting the branches run
	// undecided.
	if err := refuseUnpresentableSteps(req.Workflow.Spec.Steps); err != nil && !presentsBranches {
		recordUngovernablePlan(r.Context(), OrchestratorRequest{
			RequestID:   req.Workflow.Metadata.Name,
			RequestType: "workflow_execute",
			User:        req.User,
			Client:      ClientContext{ID: r.Header.Get("X-Client-ID"), OrgID: req.User.OrgID, TenantID: req.User.TenantID},
		}, err)
		sendErrorResponse(w, "Workflow cannot be governed: "+err.Error(), http.StatusBadRequest)
		return
	}
	// #4382: the engine decides every step before it runs, on every deployment
	// and posture. An engine that does not (a boot that did not wire the step
	// gate) runs nothing.
	if !presentsBranches {
		sendErrorResponse(w, "Workflow execution unavailable: the multi-agent step gate is not wired", http.StatusServiceUnavailable)
		return
	}

	// #3066 C3-6 write-side guard. req.User is about to become the tenancy on
	// every execution / workflow_step / checkpoint row this call creates, so
	// assert at the boundary that creates them, not only at the one that
	// authenticated the caller.
	if status, msg := requireStampedRowKeys("workflows/execute", req.User.OrgID, req.User.TenantID); status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}

	// #4254, #4382: every step of this execution is decided for the credential
	// the agent authenticated (map_enforcing_seam.go), whatever
	// AXONFLOW_HITL_ENABLED says.
	mapCtx := withMAPPlaneSubject(r.Context(), headerCredentialSubject(r.Header))
	execution, err := workflowEngine.ExecuteWorkflow(mapCtx, req.Workflow, req.Input, req.User)
	if err != nil {
		// A step the plane refused is a governance refusal, not a server error.
		var refusal *mapStepRefusal
		if errors.As(err, &refusal) {
			sendStepRefusal(w, refusal)
			return
		}
		sendErrorResponse(w, "Workflow execution failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(execution); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// getHITLExecutionStatusHandler answers GET
// /api/v1/workflows/executions/{id}/hitl-status (Issue #1082). The in-memory
// HITL engine whose store it read is retired (#4249 row 5774060413), so no
// execution id has a status here: it answers 404 "Execution not found" for
// every id, the body its not-found arm always answered. The route stays
// until v12.0.0's removal of it (a #4249 row), because it is public, documented,
// portal-proxied and tier-gated.
func getHITLExecutionStatusHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	executionID := vars["id"]

	if executionID == "" {
		sendErrorResponse(w, "Execution ID is required", http.StatusBadRequest)
		return
	}

	sendErrorResponse(w, "Execution not found", http.StatusNotFound)
}

func getWorkflowExecutionHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	executionID := vars["id"]

	if executionID == "" {
		sendErrorResponse(w, "Execution ID is required", http.StatusBadRequest)
		return
	}

	execution, err := workflowEngine.GetExecution(executionID)
	if err != nil {
		sendErrorResponse(w, "Execution not found", http.StatusNotFound)
		return
	}

	// #2934: by-id fetch is the IDOR variant — bind the returned execution to
	// the authenticated tenant so a caller (even one past the tenant-wide read
	// gate) cannot read another tenant's Input/Output by guessing the id. An
	// execution with no tenant stamp is treated as owned-by-no-one (404),
	// mirroring the unified handler's checkTenantOwnership.
	//
	// #3065 (R3 round 1): the precondition required only ONE dimension
	// (`callerTenant == "" && callerOrg == ""`), and each comparison was then
	// skipped when its own value was blank. Sending X-Org-ID alone therefore
	// skipped the TENANT compare entirely — and under a single enterprise
	// license every tenant shares one org_id (#3071), so that was a
	// cross-tenant read of another tenant's execution Input/Output by id.
	// Both dimensions are now mandatory, on both sides.
	scope, scopeErr := tenantscope.Bind(r)
	if scopeErr != nil {
		sendErrorResponse(w, "Missing tenant identity", http.StatusUnauthorized)
		return
	}
	if err := scope.Authorize(execution.UserContext.OrgID, execution.UserContext.TenantID); err != nil {
		sendErrorResponse(w, "Execution not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(execution); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

func listWorkflowExecutionsHandler(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 10 // default

	if limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	executions, err := workflowEngine.ListRecentExecutions(limit)
	if err != nil {
		sendErrorResponse(w, "Failed to list executions: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"executions": executions,
		"count":      len(executions),
	}); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// === Multi-Agent Planning Handler (v0.1) ===

// PlanRequest represents a multi-agent planning request
type PlanRequest struct {
	Query         string                 `json:"query"`
	Domain        string                 `json:"domain"`             // Optional: travel, healthcare, finance, generic
	ExecutionMode string                 `json:"execution_mode"`     // auto, parallel, sequential
	SkipLLM       bool                   `json:"skip_llm,omitempty"` // Synthetic probes use the deterministic fallback path.
	User          UserContext            `json:"user"`
	Client        map[string]interface{} `json:"client,omitempty"` // Client info from Agent (for audit)
	Context       map[string]interface{} `json:"context"`
}

// applyAuthoritativeIdentity binds a PlanRequest's User and Client surfaces to
// the caller's authenticated tenancy, or returns an HTTP status plus message
// the calling handler must write and early-return on. (0, "") means bound.
//
// Why both surfaces: the same handler reads identity from req.User.{OrgID,
// TenantID} for some downstream consumers (replay tracking, plan storage) and
// from req.Client["org_id"] / ["tenant_id"] for others (policy evaluation,
// audit logging, and the GetPlanForExecution authorization key). Leaving them
// out of sync would let a caller execute under one org for tracking purposes
// and have policies evaluated under another.
//
// # The defect (#3066 C3-6)
//
// This function used to overlay the headers CONDITIONALLY — `if orgID == "" &&
// tenantID == "" { return }`, then `if orgID != ""`, then `if tenantID != ""`.
// A caller that reached the orchestrator with neither header kept the body's
// client.org_id and client.tenant_id verbatim, and planRequestHandler builds
// CreatePlanRequest.{OrgID,TenantID} out of exactly those map entries. So the
// body chose the tenancy the `plans` row was stamped with — including choosing
// nothing at all, which is how the unstamped rows that #3065's fail-open
// `a != "" && b != "" && a != b` predicates then exposed to every tenant came
// to exist. The half-stamped forms were worse: one header present and the
// other absent produced a row with one dimension from the credential and the
// other from the body.
//
// Now: no bindable scope is a 401 (see resolveGovernedScope for the caller
// census behind that being safe here), a body value naming a different tenancy
// is a 403 rather than a silent coercion, and both surfaces are overwritten
// unconditionally.
//
// The ACTOR is handled before any of that (#2896 WS1c, widened to the whole
// principal surface by #3152): it is overwritten UNCONDITIONALLY from the
// request's authenticated channels — empty when they are absent — because it
// becomes a resumable checkpoint's actor identity that keys an override apply,
// and the request body is a forgeable channel the identity gate does not cover.
// It is deliberately applied even on the refusal paths so that a partially
// initialised PlanRequest can never carry a body-supplied actor forward.
func applyAuthoritativeIdentity(r *http.Request, req *PlanRequest, endpoint string) (int, string) {
	// #2896 WS1c: the actor EMAIL is authoritative from the trust-gated
	// X-User-Email header, NEVER the request body. The MAP confirm-mode
	// execute path (executePlanHandler → ExecuteWithConfirm) persists this
	// email as a resumable checkpoint's actor identity, which a later
	// checkpoint resume uses to apply an ADR-044 override (a deny→allow
	// flip). The body is a channel the agent's identity gate does NOT cover,
	// so a body-supplied req.User.Email would let a caller seed a victim's
	// identity into the checkpoint. The agent trust-gates this header
	// (stripped when untrusted → empty here → no override lookup); overwrite
	// unconditionally so the forgeable body value can never become the actor.
	//
	// #3152 routes that line through the shared actor binder so the MAP planes
	// and the /api/v1/process + /api/v1/workflows/execute planes cannot drift:
	// the email was already bound here, but req.User.{Role,ID,Region,
	// Permissions} were not, and plans.user_id was built out of that body
	// integer (CreatePlanRequest.UserID below).
	applyAuthoritativePrincipal(r, &req.User)

	scope, status, msg := resolveGovernedScope(r, endpoint)
	if status != 0 {
		return status, msg
	}

	bodyOrg, bodyTenant := "", ""
	if req.Client != nil {
		if v, ok := req.Client["org_id"].(string); ok {
			bodyOrg = v
		}
		if v, ok := req.Client["tenant_id"].(string); ok {
			bodyTenant = v
		}
	}
	if status, msg := authorizeBodyTenancy(scope, endpoint,
		bodyTenancyClaim{field: "user.tenant_id", dim: tenancyDimTenant, value: req.User.TenantID},
		bodyTenancyClaim{field: "client.tenant_id", dim: tenancyDimTenant, value: bodyTenant},
		bodyTenancyClaim{field: "client.org_id", dim: tenancyDimOrg, value: bodyOrg},
	); status != 0 {
		return status, msg
	}

	if req.Client == nil {
		req.Client = map[string]interface{}{}
	}
	// Overwrite unconditionally. user.org_id is not authorized above (see
	// authorizeBodyTenancy) but is bound here all the same, so a JWT-derived
	// org can never outrank the licensed one on the plan-storage surface.
	req.User.OrgID = scope.OrgID
	req.User.TenantID = scope.TenantID
	req.Client["org_id"] = scope.OrgID
	req.Client["tenant_id"] = scope.TenantID
	return 0, ""
}

// ResponsePlanStep represents a step in the generated plan (matches SDK PlanStep)
type ResponsePlanStep struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Description string                 `json:"description,omitempty"`
	DependsOn   []string               `json:"depends_on,omitempty"`
	Agent       string                 `json:"agent,omitempty"`
	Parameters  map[string]interface{} `json:"parameters,omitempty"`
}

// PlanResponse represents the response from a planning request
type PlanResponse struct {
	Success             bool                    `json:"success"`
	PlanID              string                  `json:"plan_id"`
	Steps               []ResponsePlanStep      `json:"steps"`
	WorkflowExecutionID string                  `json:"workflow_execution_id"`
	Result              interface{}             `json:"result"`
	Metadata            PlanMetadata            `json:"metadata"`
	Error               string                  `json:"error,omitempty"`
	PolicyInfo          *PolicyEvaluationResult `json:"policy_info,omitempty"` // Policy evaluation result (Issue #1020)
	// Engine, SubjectType, PolicyBundle and Verdict name how a refused plan was
	// decided, the members OrchestratorResponse carries on /api/v1/process (PRD
	// v11 §5.7). Set on the policy refusal only.
	Engine       string `json:"engine,omitempty"`
	SubjectType  string `json:"subject_type,omitempty"`
	PolicyBundle string `json:"policy_bundle,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
}

// PlanMetadata holds metadata about plan execution
type PlanMetadata struct {
	TasksExecuted   int            `json:"tasks_executed"`
	ExecutionMode   string         `json:"execution_mode"`
	ExecutionTimeMs int64          `json:"execution_time_ms"`
	Tasks           []TaskMetadata `json:"tasks"`
}

// TaskMetadata holds metadata about individual task
type TaskMetadata struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	TimeMs int64  `json:"time_ms"`
}

// planRequestHandler handles GeneratePlan requests - generates and stores plan WITHOUT executing
// This is step 1 of MAP two-step execution: GeneratePlan → ExecutePlan
func planRequestHandler(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()

	log.Println("[GeneratePlan] Received multi-agent planning request")

	// Check if planning engine is available
	if planningEngine == nil {
		sendErrorResponse(w, "Multi-Agent Planning not available - Planning Engine not initialized", http.StatusServiceUnavailable)
		return
	}

	// Check if plan service is available for storing plans
	if planService == nil {
		sendErrorResponse(w, "Plan storage not available - database connection required", http.StatusServiceUnavailable)
		return
	}

	if !boundStepRequestBody(w, r, mapSeamScope) {
		return
	}
	// Parse request
	var req PlanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, "Invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// === GOVERNANCE: Validate Authentication (from Agent) ===
	// All planning requests MUST come through AxonFlow Agent
	// Direct access to /api/v1/plan is not supported for governance compliance
	//
	// #3066 C3-6: the TENANCY binding runs first, ahead of the body-borne
	// user.id check and ahead of every input validation below. Authorization
	// precedes input validation so a cross-tenant attempt is refused
	// identically whether or not the rest of the body is well formed —
	// otherwise the 400s become a probe for which request shapes reach the
	// planner.
	//
	// #3152: the body-borne `user.id != 0` gate that used to follow this call
	// is GONE. Its comment claimed it proved "a distinct property (an
	// agent-resolved user was present)" — it proved nothing of the sort. The
	// field is a plain JSON integer on a route the agent reverse-proxies
	// byte-for-byte, so `"user":{"id":1}` satisfied it, and the same integer
	// then became plans.user_id. applyAuthoritativeIdentity is the gate that
	// actually authenticates (401 with no bindable scope, 403 on a body value
	// naming another tenancy) and it now zeroes user.id, so keeping the check
	// would 401 every request. Removing it removes a null check, not a
	// control: nothing that could satisfy it can no longer reach the planner
	// except a caller who omitted a field the SDKs all send.
	if status, msg := applyAuthoritativeIdentity(r, &req, "GeneratePlan"); status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}

	// Extract client info for audit logging and multi-tenant logging
	clientName := "unknown"
	clientID := "unknown"
	orgID := ""
	tenantID := ""
	if req.Client != nil {
		if name, ok := req.Client["name"].(string); ok {
			clientName = name
		}
		if id, ok := req.Client["id"].(string); ok {
			clientID = id
			if clientName == "unknown" {
				clientName = id
			}
		}
		if org, ok := req.Client["org_id"].(string); ok {
			orgID = org
		}
		if tenant, ok := req.Client["tenant_id"].(string); ok {
			tenantID = tenant
		}
	}

	log.Printf("[GeneratePlan] Authenticated request - User: %s (ID: %d), Client: %s",
		logutil.Sanitize(req.User.Email), req.User.ID, logutil.Sanitize(clientName))

	// Validate request
	if req.Query == "" {
		sendErrorResponse(w, "Query is required", http.StatusBadRequest)
		return
	}

	// Set defaults
	if req.Domain == "" {
		// Try to extract domain from context (for clients that send it there)
		if domain, ok := req.Context["domain"].(string); ok && domain != "" {
			req.Domain = domain
			log.Printf("[GeneratePlan] Domain extracted from context: %s", domain)
		} else {
			req.Domain = "generic"
		}
	}
	if req.ExecutionMode == "" {
		if execMode, ok := req.Context["execution_mode"].(string); ok && execMode != "" {
			req.ExecutionMode = execMode
			log.Printf("[GeneratePlan] ExecutionMode extracted from context: %s", logutil.Sanitize(execMode))
		} else {
			req.ExecutionMode = "auto"
		}
	}

	// Validate execution mode (MAP v1.0)
	isEnterprise := !isCommunityMode()
	if !IsValidExecutionMode(req.ExecutionMode, isEnterprise) {
		sendErrorResponse(w, fmt.Sprintf("Invalid execution mode: %s", req.ExecutionMode), http.StatusBadRequest)
		return
	}

	// Generate plan ID
	planID := fmt.Sprintf("plan_%d_%s", time.Now().Unix(), generateRandomString(8))

	// The query's LENGTH, never its text (#4710).
	log.Printf("[GeneratePlan] QueryLength: %d, Domain: %s, Mode: %s, PlanID: %s", len(req.Query), logutil.Sanitize(req.Domain), logutil.Sanitize(req.ExecutionMode), planID)

	// Step 1: Generate execution plan (without executing)
	planGenReq := PlanGenerationRequest{
		Query:         req.Query,
		Domain:        req.Domain,
		ExecutionMode: req.ExecutionMode,
		SkipLLM:       req.SkipLLM,
		ClientID:      clientID,
		RequestID:     planID,
		Context:       req.Context,
		// #4249 row 5774077156: the requester's route rows bind the planner's
		// LLM calls.
		User:   req.User,
		Client: ClientContext{OrgID: orgID, TenantID: tenantID},
	}

	workflow, err := planningEngine.GeneratePlan(r.Context(), planGenReq)
	var routeRefusal *llmCallRouteRefusal
	if errors.As(err, &routeRefusal) {
		// Refused as /api/v1/process refuses the same route: 403, naming the
		// reason. No provider was called.
		log.Printf("[GeneratePlan] Plan generation refused by the organization's route rows: %v", err)
		sendErrorResponse(w, "Planning refused: "+routeRefusal.Error(), http.StatusForbidden)
		return
	}
	if err != nil {
		log.Printf("[GeneratePlan] Plan generation failed: %v", err)
		sendErrorResponse(w, "Planning failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("[GeneratePlan] Plan generated: %d steps", len(workflow.Spec.Steps))

	// Step 2: Store the plan in database for later execution
	workflowJSON, err := json.Marshal(workflow)
	if err != nil {
		log.Printf("[GeneratePlan] Failed to marshal workflow: %v", err)
		sendErrorResponse(w, "Failed to store plan", http.StatusInternalServerError)
		return
	}

	// #3066 C3-6 write-side guard. orgID/tenantID above were re-extracted from
	// the req.Client map with `.(string)` assertions, a separate code path
	// from the bind that authenticated the caller — assert the row keys at the
	// boundary that stamps the `plans` row.
	if status, msg := requireStampedRowKeys("GeneratePlan", orgID, tenantID); status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}

	createReq := &planning.CreatePlanRequest{
		PlanID:             planID,
		Query:              req.Query,
		Domain:             req.Domain,
		ExecutionMode:      req.ExecutionMode,
		WorkflowDefinition: workflowJSON,
		Complexity:         len(workflow.Spec.Steps),
		Parallel:           req.ExecutionMode == "auto" || req.ExecutionMode == "parallel",
		StepCount:          len(workflow.Spec.Steps),
		OrgID:              orgID,
		TenantID:           tenantID,
		UserID:             fmt.Sprintf("%d", req.User.ID),
		ClientID:           clientID,
	}

	storedPlan, err := planService.StorePlan(r.Context(), createReq)
	if err != nil {
		log.Printf("[GeneratePlan] Failed to store plan: %v", err)
		sendErrorResponse(w, "Failed to store plan: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Step 3: Build response (plan info only, no execution result)
	executionTimeMs := time.Since(startTime).Milliseconds()

	// Convert workflow steps to SDK-compatible format
	planSteps := convertWorkflowStepsToResponse(workflow.Spec.Steps)

	response := PlanResponse{
		Success: true,
		PlanID:  storedPlan.PlanID,
		Steps:   planSteps,
		// No WorkflowExecutionID - plan not executed yet
		// No Result - plan not executed yet
		Metadata: PlanMetadata{
			TasksExecuted:   0, // Not executed yet
			ExecutionMode:   req.ExecutionMode,
			ExecutionTimeMs: executionTimeMs,
			Tasks:           []TaskMetadata{}, // Empty - not executed
		},
	}

	log.Printf("[GeneratePlan] Plan stored successfully in %dms: PlanID=%s, Steps=%d, Expires=%v",
		executionTimeMs, storedPlan.PlanID, len(planSteps), storedPlan.ExpiresAt)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// executePlanHandler handles ExecutePlan requests - retrieves and executes a stored plan
// This is step 2 of MAP two-step execution: GeneratePlan → ExecutePlan
func executePlanHandler(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()

	log.Println("[ExecutePlan] Received execute plan request")

	// #2896 WS1c: confirm-mode execute persists a resumable checkpoint whose
	// actor identity keys a later override apply (a deny→allow flip). Require
	// the Agent gateway's proxy token so a direct caller cannot reach the
	// checkpoint-write path — complementing applyAuthoritativeIdentity below,
	// which sources the actor email from the trust-gated header, not the body.
	// Mirrors the resume ingresses; Community mode (no secret) is exempt.
	if ok, msg := verifyAgentProxyAuth(r, "ExecutePlan"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}

	// Check if workflow engine is available
	if workflowEngine == nil {
		sendErrorResponse(w, "Multi-Agent Planning not available - Workflow Engine not initialized", http.StatusServiceUnavailable)
		return
	}

	// Check if plan service is available
	if planService == nil {
		sendErrorResponse(w, "Plan storage not available - database connection required", http.StatusServiceUnavailable)
		return
	}

	if !boundStepRequestBody(w, r, orchestratorRequestSeamScope) {
		return
	}
	// Parse request
	var req PlanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, "Invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// === GOVERNANCE: Validate Authentication (from Agent) ===
	//
	// #3152: the `user.id != 0` check that used to sit here is GONE, for the
	// reason spelled out at the GeneratePlan call site — it authenticated a
	// body-typed integer on a reverse-proxied route. The real gate is
	// applyAuthoritativeIdentity below; nothing between here and that call
	// reads the actor.
	//
	// Extract plan_id from context (SDK sends it here)
	planID := ""
	if req.Context != nil {
		if id, ok := req.Context["plan_id"].(string); ok {
			planID = id
		}
	}

	if planID == "" {
		log.Printf("[ExecutePlan] BLOCKED: Missing plan_id in request context")
		sendErrorResponse(w, "plan_id is required in context", http.StatusBadRequest)
		return
	}

	// Header-derived identity from the agent's auth chain is the ONLY source
	// for org/tenant on both User and Client surfaces. Downstream consumers in
	// this handler read from both — replay tracking uses req.User.OrgID;
	// policy evaluation builds policyClient from req.Client["org_id"] further
	// down; GetPlanForExecution authorizes on the extracted orgID — so leaving
	// them out of sync would let a caller execute under one org for tracking
	// purposes and have policies evaluated under another.
	//
	// #3066 C3-6: this is the same shared binder planRequestHandler uses, and
	// it now fails closed. /api/v1/plan/execute was not named in the issue,
	// but it shares the helper AND the two ingress hops, so it is bound by
	// construction; leaving it on the old conditional overlay would have left
	// the body choosing the tenancy the checkpoint rows are stamped with.
	if status, msg := applyAuthoritativeIdentity(r, &req, "ExecutePlan"); status != 0 {
		sendErrorResponse(w, msg, status)
		return
	}

	// Extract orgID for plan retrieval (GetPlanForExecution authz check).
	// Read from req.Client now that headers have overlaid it.
	orgID := ""
	if req.Client != nil {
		if org, ok := req.Client["org_id"].(string); ok {
			orgID = org
		}
	}

	log.Printf("[ExecutePlan] Authenticated request - User: %s (ID: %d), OrgID: %s, PlanID: %s",
		logutil.Sanitize(req.User.Email), req.User.ID, logutil.Sanitize(orgID), logutil.Sanitize(planID))

	// Step 1: Retrieve plan from database (with authorization check)
	plan, err := planService.GetPlanForExecution(r.Context(), planID, orgID)
	if err != nil {
		log.Printf("[ExecutePlan] Failed to retrieve plan %s: %v", logutil.Sanitize(planID), err)
		if errors.Is(err, planning.ErrPlanNotFound) {
			sendErrorResponse(w, "Plan not found: "+planID, http.StatusNotFound)
		} else if errors.Is(err, planning.ErrPlanExpired) {
			sendErrorResponse(w, "Plan has expired: "+planID, http.StatusGone)
		} else if errors.Is(err, planning.ErrPlanAlreadyRun) {
			sendErrorResponse(w, "Plan has already been executed: "+planID, http.StatusConflict)
		} else if errors.Is(err, planning.ErrPlanCancelled) {
			sendErrorResponse(w, "Plan has been cancelled: "+planID, http.StatusConflict)
		} else {
			sendErrorResponse(w, "Failed to retrieve plan: "+err.Error(), http.StatusInternalServerError)
		}
		return
	}

	log.Printf("[ExecutePlan] Retrieved plan %s (domain: %s, steps: %d)", logutil.Sanitize(planID), logutil.Sanitize(plan.Domain), plan.StepCount)

	// Start unified execution tracking (#1075)
	var unifiedExecID string
	if mapExecutionTracker != nil {
		execStatus, err := mapExecutionTracker.StartPlanExecution(r.Context(), plan)
		if err != nil {
			if errors.Is(err, execution.ErrConcurrentExecutionLimit) {
				limit := 5 // Community default
				upgradeURL := "https://getaxonflow.com/evaluation-license"
				if tierChecker != nil {
					limit = tierChecker.MaxConcurrentExecutions()
					if license.IsEvaluationOrHigher(tierChecker.Tier()) {
						upgradeURL = "https://getaxonflow.com/enterprise"
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{
						"code":    "CONCURRENT_EXECUTION_LIMIT",
						"message": fmt.Sprintf("Maximum concurrent executions (%d) reached. Upgrade your license for higher limits: %s", limit, upgradeURL),
					},
				})
				return
			}
			log.Printf("[ExecutePlan] Warning: failed to start unified tracking for %s: %v", logutil.Sanitize(planID), err)
		} else {
			unifiedExecID = execStatus.ExecutionID
			log.Printf("[ExecutePlan] Started unified execution tracking: %s", unifiedExecID)

			// Add 80% tier warning header if approaching concurrent execution limit
			if tierChecker != nil && execStatus.TenantID != "" {
				if activeCount, err := executionRepo.CountActive(r.Context(), execStatus.TenantID); err == nil {
					addTierWarningIfNeeded(w, "concurrent_executions", activeCount, tierChecker.MaxConcurrentExecutions())
				}
			}
		}
	}

	// === GOVERNANCE: Policy Evaluation Before Execution (Issue #1020) ===
	// Build OrchestratorRequest from plan for policy evaluation
	// Convert map-based client to ClientContext for policy engine
	policyClient := ClientContext{}
	if req.Client != nil {
		if id, ok := req.Client["id"].(string); ok {
			policyClient.ID = id
		}
		if name, ok := req.Client["name"].(string); ok {
			policyClient.Name = name
		}
		if orgID, ok := req.Client["org_id"].(string); ok {
			policyClient.OrgID = orgID
		}
		if tid, ok := req.Client["tenant_id"].(string); ok {
			policyClient.TenantID = tid
		}
	}

	policyReq := OrchestratorRequest{
		RequestID:   planID,
		Query:       plan.Query,
		RequestType: "map_execution",
		User:        req.User,
		Client:      policyClient,
		Context: map[string]interface{}{
			"plan_id":    plan.PlanID,
			"domain":     plan.Domain,
			"step_count": plan.StepCount,
		},
	}

	policyStartTime := time.Now()
	// The anchored engine decides the plan (route_request_enforcing_seam.go,
	// #4254). The 403 below keeps its text and carries the engine envelope
	// /api/v1/process carries (PRD v11 §5.7).
	planDecision := decideRouteRequest(r.Context(), r.Header, policyReq, planExecuteRouteAction)
	policyResult := planDecision.result
	policyEvalTime := time.Since(policyStartTime)

	log.Printf("[ExecutePlan] Policy evaluation completed in %v: allowed=%t, policies=%v",
		policyEvalTime, policyResult.Allowed, policyResult.AppliedPolicies)

	// Record policy evaluation metric
	promPolicyEvaluations.Inc()
	promRequestDuration.WithLabelValues("map_policy").Observe(float64(policyEvalTime.Milliseconds()))

	if !policyResult.Allowed {
		// Log blocked request
		log.Printf("[ExecutePlan] BLOCKED: Plan %s blocked by policy: %v", logutil.Sanitize(planID), policyResult.AppliedPolicies)
		auditLogger.LogBlockedRequest(r.Context(), policyReq, policyResult, planDecision.anchoredDecision())

		// Mark plan as failed due to policy block
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "Blocked by policy: "+strings.Join(policyResult.AppliedPolicies, ", "))
		// Sync unified tracking on policy block (#1075)
		if mapExecutionTracker != nil && unifiedExecID != "" {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, "Blocked by policy")
		}

		// Record blocked request metrics
		promRequestsTotal.WithLabelValues("blocked").Inc()
		promBlockedRequests.Inc()
		latencyMs := time.Since(startTime).Milliseconds()
		promRequestDuration.WithLabelValues("map_blocked").Observe(float64(latencyMs))

		// Return 403 Forbidden with policy details
		response := PlanResponse{
			Success:      false,
			PlanID:       planID,
			Error:        "Policy blocked MAP execution",
			PolicyInfo:   policyResult,
			Engine:       routeRequestEngine,
			SubjectType:  planDecision.subjectType,
			PolicyBundle: planDecision.policyBundle,
			Verdict:      routeRequestVerdictBlocked,
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("Error encoding blocked response: %v", err)
		}
		return
	}

	// Step 2: Unmarshal workflow definition
	var workflow Workflow
	if err := json.Unmarshal(plan.WorkflowDefinition, &workflow); err != nil {
		log.Printf("[ExecutePlan] Failed to unmarshal workflow: %v", err)
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "Invalid workflow definition")
		// Sync unified tracking on workflow error (#1075)
		if mapExecutionTracker != nil && unifiedExecID != "" {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, "Invalid workflow definition")
		}
		sendErrorResponse(w, "Invalid workflow definition", http.StatusInternalServerError)
		return
	}

	// Confirm and step mode run their own workflow-control flow, which decides
	// each step at its gate. Every other mode runs on the declarative engine,
	// which decides every step before it runs on every deployment (#4382); an
	// engine that does not (a boot that did not wire the step gate) runs nothing.
	confirmOrStep := plan.ExecutionMode == "confirm" || plan.ExecutionMode == "step"
	// #4249 row 5665091860: a conditional's branch steps are presented, one by
	// one before each runs, only by the declarative engine's step gate; that is
	// the only execution a conditional carrying branch steps is admitted to.
	presentsBranches := !confirmOrStep && workflowEngine.PresentsSteps()

	// #4254: every step this plan runs is presented to the anchored engine.
	// Where a conditional step's branch steps are not (every other execution
	// mode this handler dispatches to), the plan is refused here, before any
	// step executes.
	if err := refuseUnpresentableSteps(workflow.Spec.Steps); err != nil && !presentsBranches {
		log.Printf("[ExecutePlan] Plan %s cannot be governed: %v", logutil.Sanitize(planID), err)
		recordUngovernablePlan(r.Context(), policyReq, err)
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "Plan cannot be governed: "+err.Error())
		if mapExecutionTracker != nil && unifiedExecID != "" {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, "Plan cannot be governed")
		}
		sendErrorResponse(w, "Plan cannot be governed: "+err.Error(), http.StatusBadRequest)
		return
	}
	// #4382: outside confirm and step mode, an engine that does not decide every
	// step (a boot that did not wire the step gate) runs nothing.
	if !confirmOrStep && !workflowEngine.PresentsSteps() {
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "the multi-agent step gate is not wired")
		if mapExecutionTracker != nil && unifiedExecID != "" {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, "the multi-agent step gate is not wired")
		}
		sendErrorResponse(w, "Plan execution unavailable: the multi-agent step gate is not wired", http.StatusServiceUnavailable)
		return
	}

	// Step 3: Execute workflow (with parallel support)
	ctx, cancel := context.WithTimeout(r.Context(), planWorkflowTimeout(workflow))
	defer cancel()

	// Merge stored context with request context (request context takes precedence)
	execContext := req.Context
	if execContext == nil {
		execContext = make(map[string]interface{})
	}

	// Add policy result to execution context for step snapshots (Issue #1020)
	execContext["_policy_result"] = policyResult

	// #4254, #4382: every step of this plan is decided for the credential the
	// agent authenticated (map_enforcing_seam.go).
	ctx = withMAPPlaneSubject(ctx, headerCredentialSubject(r.Header))

	var execution *WorkflowExecution
	switch plan.ExecutionMode {
	case "sequential":
		execution, err = workflowEngine.ExecuteWorkflowWithParallelSupport(ctx, workflow, execContext, req.User, false)
	case "parallel":
		execution, err = workflowEngine.ExecuteWorkflowWithParallelSupport(ctx, workflow, execContext, req.User, true)
	case "balanced":
		execution, err = workflowEngine.ExecuteWorkflowBalanced(ctx, workflow, execContext, req.User)
	case "confirm", "step":
		// Enterprise-only: WCP-gated execution (Phase 3a)
		if isCommunityMode() {
			_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "confirm/step mode requires Enterprise license")
			sendErrorResponse(w, "confirm/step execution mode requires Enterprise license", http.StatusForbidden)
			return
		}
		if mapWCPExecutor == nil {
			_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "WCP executor not available")
			sendErrorResponse(w, "WCP executor not initialized", http.StatusServiceUnavailable)
			return
		}
		// Dispatch to WCP-gated execution — returns immediately with awaiting_approval status
		// #4779: the gate decides the first held step for the caller that
		// executes the plan, as the resume decides each run for its caller.
		ctx = withResumePrincipal(ctx, req.User)
		// The plan's requester for every step is its executor (#4816 R3).
		ctx = withPlanRequester(ctx, workflow_control.GateRequester(r.Context(), req.User.Email, r.Header.Get("X-Client-ID")))
		var wcpResult *MAPWCPExecutionResult
		if plan.ExecutionMode == "confirm" {
			wcpResult, err = mapWCPExecutor.ExecuteWithConfirm(ctx, plan, &workflow,
				r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"), req.User.Email, r.Header.Get("X-Tenant-ID"))
		} else {
			wcpResult, err = mapWCPExecutor.ExecuteWithStep(ctx, plan, &workflow,
				r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"), req.User.Email, r.Header.Get("X-Tenant-ID"))
		}
		if err != nil {
			log.Printf("[ExecutePlan] WCP execution setup failed for plan %s: %v", logutil.Sanitize(planID), err)
			_ = planService.MarkPlanFailed(r.Context(), planID, orgID, err.Error())
			// A first step the multi-agent plane withheld at its gate (#4779)
			// is a governance refusal, answered as the resume answers one.
			var withheld *mapStepWithheldError
			if errors.As(err, &withheld) {
				sendErrorResponse(w, "Step withheld by policy: "+err.Error(), http.StatusForbidden)
				return
			}
			sendErrorResponse(w, "WCP execution setup failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// #4249 (row 5699811991): bind the workflow the executor created to the
		// plan, so resume and the plan-level approve/reject act on THIS workflow
		// and never on one selected by a name or metadata a caller can write. A
		// plan whose binding cannot be recorded does not run in confirm/step
		// mode: its workflow is aborted and the plan fails.
		// The bind and its compensations run on a context the client cannot
		// cancel: a client that goes away after the workflow exists must not
		// leave the plan marked with an empty binding and the workflow's hold
		// in the approval queue.
		bindCtx := context.WithoutCancel(r.Context())
		if bindErr := planService.BindExecutionWorkflow(bindCtx, planID, wcpResult.WorkflowID, orgID); bindErr != nil {
			log.Printf("[ExecutePlan] Plan %s: binding workflow %s failed: %v", logutil.Sanitize(planID), wcpResult.WorkflowID, bindErr)
			_ = workflowControlService.AbortWorkflow(bindCtx, wcpResult.WorkflowID, "the plan's workflow could not be bound", r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
			_ = planService.MarkPlanFailed(bindCtx, planID, orgID, "the plan's workflow could not be bound")
			sendErrorResponse(w, "WCP execution setup failed: the plan's workflow could not be bound", http.StatusInternalServerError)
			return
		}
		// Return immediately — client must call POST /plan/{id}/resume to advance steps
		log.Printf("[ExecutePlan] Plan %s entering %s mode (workflow=%s)", logutil.Sanitize(planID), logutil.Sanitize(plan.ExecutionMode), wcpResult.WorkflowID)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"plan_id":       wcpResult.PlanID,
			"workflow_id":   wcpResult.WorkflowID,
			"status":        wcpResult.Status,
			"current_step":  wcpResult.CurrentStep,
			"total_steps":   wcpResult.TotalSteps,
			"step_name":     wcpResult.StepName,
			"approval_info": wcpResult.ApprovalInfo,
		})
		return
	default:
		// "auto" or empty — backwards compatible with plan.Parallel boolean
		execution, err = workflowEngine.ExecuteWorkflowWithParallelSupport(ctx, workflow, execContext, req.User, plan.Parallel)
	}
	if err != nil {
		log.Printf("[ExecutePlan] Execution failed for plan %s: %v", logutil.Sanitize(planID), err)
		var refusal *mapStepRefusal
		refused := errors.As(err, &refusal)
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, err.Error())
		// Sync partial step results on failure (steps may have partial data)
		if mapExecutionTracker != nil && unifiedExecID != "" && execution != nil {
			if syncErr := mapExecutionTracker.SyncStepResults(r.Context(), planID, execution.Steps, workflowEngine.GetCostEstimator()); syncErr != nil {
				log.Printf("[ExecutePlan] Warning: failed to sync partial step results: %v", logutil.Sanitize(syncErr.Error()))
			}
		}
		// Sync unified tracking on failure (#1075)
		if mapExecutionTracker != nil && unifiedExecID != "" {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, err.Error())
		}
		// A step the plane refused is a governance refusal, not a server error
		// (#4382).
		if refused {
			sendStepRefusal(w, refusal)
			return
		}
		sendErrorResponse(w, "Execution failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("[ExecutePlan] Execution completed for plan %s: ExecutionID=%s", logutil.Sanitize(planID), execution.ID)

	// Step 4: Extract final result
	var finalResult interface{}
	if execution.Output != nil {
		if result, ok := execution.Output["final_result"]; ok {
			log.Printf("[ExecutePlan] Found final_result, type: %T, length: %d", result, getResultLength(result))
			finalResult = result
		} else {
			log.Printf("[ExecutePlan] WARNING: final_result key not found, using entire output map")
			finalResult = execution.Output
		}
	} else {
		log.Printf("[ExecutePlan] WARNING: execution.Output is nil")
		finalResult = "Plan executed successfully (no output generated)"
	}

	// Step 5: Mark plan as completed
	if err := planService.MarkPlanCompleted(r.Context(), planID, orgID, finalResult); err != nil {
		log.Printf("[ExecutePlan] Warning: failed to mark plan %s as completed: %v", logutil.Sanitize(planID), err)
	}

	// Sync step-level results to unified tracker (provider, model, tokens, cost, status)
	if mapExecutionTracker != nil && unifiedExecID != "" {
		if err := mapExecutionTracker.SyncStepResults(r.Context(), planID, execution.Steps, workflowEngine.GetCostEstimator()); err != nil {
			log.Printf("[ExecutePlan] Warning: failed to sync step results: %v", logutil.Sanitize(err.Error()))
		}
	}

	// Sync unified tracking on success (#1075)
	if mapExecutionTracker != nil && unifiedExecID != "" {
		if err := mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusCompleted, ""); err != nil {
			log.Printf("[ExecutePlan] Warning: failed to sync unified tracking: %v", logutil.Sanitize(err.Error()))
		}
	}

	// Step 6: Build response
	executionTimeMs := time.Since(startTime).Milliseconds()

	// Build task metadata
	tasks := make([]TaskMetadata, len(execution.Steps))
	for i, step := range execution.Steps {
		timeMs := int64(0)
		if duration, err := time.ParseDuration(step.ProcessTime); err == nil {
			timeMs = duration.Milliseconds()
		}
		tasks[i] = TaskMetadata{
			Name:   step.Name,
			Status: step.Status,
			TimeMs: timeMs,
		}
	}

	// Convert workflow steps to SDK-compatible format
	planSteps := convertWorkflowStepsToResponse(workflow.Spec.Steps)

	response := PlanResponse{
		Success:             true,
		PlanID:              planID,
		Steps:               planSteps,
		WorkflowExecutionID: execution.ID,
		Result:              finalResult,
		Metadata: PlanMetadata{
			TasksExecuted:   len(execution.Steps),
			ExecutionMode:   plan.ExecutionMode,
			ExecutionTimeMs: executionTimeMs,
			Tasks:           tasks,
		},
		PolicyInfo: policyResult, // Include policy evaluation result (Issue #1020)
	}

	log.Printf("[ExecutePlan] Success in %dms: PlanID=%s, TasksExecuted=%d", executionTimeMs, logutil.Sanitize(planID), len(execution.Steps))

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// getPlanStatusHandler retrieves a stored plan by ID for status checking
// SDK calls: GET /api/v1/plan/{id}
// Updated in #1075 to use unified execution tracking with step-level details
func getPlanStatusHandler(w http.ResponseWriter, r *http.Request) {

	// #3065 (F2/F3): every plan route addressed by id now runs the same
	// proxy-auth gate ExecutePlan and ResumePlan already carried, so the
	// X-Org-ID the authorization keys on was set by an authenticating hop
	// rather than typed by the caller.
	if ok, msg := verifyAgentProxyAuth(r, "GetPlanStatus"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}
	log.Println("[GetPlanStatus] Received get plan status request")

	// Check if plan service is available
	if planService == nil {
		sendErrorResponse(w, "Plan storage not available - database connection required", http.StatusServiceUnavailable)
		return
	}

	// Extract plan ID from URL path
	vars := mux.Vars(r)
	planID := vars["id"]
	if planID == "" {
		sendErrorResponse(w, "Plan ID is required", http.StatusBadRequest)
		return
	}

	// #3065 (F3): tenant ownership is verified inside GetPlan, which fails
	// closed when the caller org or the plan's org is empty. The post-fetch
	// compare that used to live here (`orgID != "" && plan.OrgID != "" &&
	// plan.OrgID != orgID`) let a caller who simply omitted X-Org-ID read any
	// tenant's plan status — query text, workflow definition and execution
	// result included.
	plan, err := planService.GetPlan(r.Context(), planID, r.Header.Get("X-Org-ID"))
	if err != nil {
		log.Printf("[GetPlanStatus] Failed to get plan %s: %v", logutil.Sanitize(planID), err)
		sendErrorResponse(w, "Plan not found", http.StatusNotFound)
		return
	}

	// Use unified execution tracker if available (#1075)
	if mapExecutionTracker != nil {
		execStatus, err := mapExecutionTracker.GetPlanStatus(r.Context(), planID)
		if err == nil {
			// Return unified execution status with step-level details
			response := buildUnifiedStatusResponse(execStatus)
			log.Printf("[GetPlanStatus] Returning unified status for plan %s: %s (%.1f%% complete)",
				logutil.Sanitize(planID), logutil.Sanitize(string(execStatus.Status)), execStatus.ProgressPercent)

			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(response); err != nil {
				log.Printf("Error encoding response: %v", err)
			}
			return
		}
		// Fall through to legacy handler if unified tracking fails
		log.Printf("[GetPlanStatus] Unified tracking not available for %s, using legacy: %v", logutil.Sanitize(planID), err)
	}

	// Convert plan to unified ExecutionStatus, then to API response.
	// This ensures legacy and tracker paths return the same fields:
	// progress_percent, steps[], execution_id, duration, started_at, version,
	// execution_result, workflow_definition (all additive, backward-compatible).
	execStatus := planToExecutionStatus(plan)
	response := buildUnifiedStatusResponse(execStatus)

	log.Printf("[GetPlanStatus] Returning plan %s with status %s (legacy path, %.1f%% complete)",
		logutil.Sanitize(planID), logutil.Sanitize(string(plan.Status)), execStatus.ProgressPercent)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error encoding response: %v", err)
	}
}

// buildUnifiedStatusResponse converts ExecutionStatus to API response format
// This provides step-level details that the legacy handler doesn't have
func buildUnifiedStatusResponse(exec *execution.ExecutionStatus) map[string]interface{} {
	// Calculate completed steps from the steps array if populated,
	// otherwise use CurrentStepIndex (set by planToExecutionStatus based on plan status)
	completedSteps := 0
	if len(exec.Steps) > 0 {
		for _, step := range exec.Steps {
			if step.Status == execution.StepStatusCompleted {
				completedSteps++
			}
		}
	} else {
		completedSteps = exec.CurrentStepIndex
	}

	response := map[string]interface{}{
		"plan_id":          exec.ExecutionID,
		"execution_id":     exec.ExecutionID,
		"status":           string(exec.Status),
		"org_id":           exec.OrgID,
		"tenant_id":        exec.TenantID,
		"query":            exec.Name,
		"domain":           exec.Source,
		"total_steps":      exec.TotalSteps,
		"completed_steps":  completedSteps,
		"progress_percent": exec.ProgressPercent,
		"duration":         exec.Duration,
		"created_at":       exec.CreatedAt,
		"started_at":       exec.StartedAt,
	}

	// Include metadata fields if available
	if exec.Metadata != nil {
		if complexity, ok := exec.Metadata["complexity"]; ok {
			response["complexity"] = complexity
		}
		if expiresAt, ok := exec.Metadata["expires_at"]; ok {
			response["expires_at"] = expiresAt
		}
		if executionMode, ok := exec.Metadata["execution_mode"]; ok {
			response["execution_mode"] = executionMode
		}
		if version, ok := exec.Metadata["version"]; ok {
			response["version"] = version
		}
		if execResult, ok := exec.Metadata["execution_result"]; ok {
			response["execution_result"] = execResult
		}
		if workflowDef, ok := exec.Metadata["workflow_definition"]; ok {
			response["workflow_definition"] = workflowDef
		}
	}

	// Include completed_at if execution is finished
	if exec.CompletedAt != nil {
		response["completed_at"] = exec.CompletedAt
	}

	// Include error if present
	if exec.Error != "" {
		response["error"] = exec.Error
	}

	// Include cost tracking if available
	if exec.EstimatedCostUSD != nil {
		response["estimated_cost_usd"] = *exec.EstimatedCostUSD
	}
	if exec.ActualCostUSD != nil {
		response["actual_cost_usd"] = *exec.ActualCostUSD
	}

	// Include step details for granular progress tracking
	if len(exec.Steps) > 0 {
		steps := make([]map[string]interface{}, len(exec.Steps))
		for i, step := range exec.Steps {
			stepData := map[string]interface{}{
				"step_id":    step.StepID,
				"step_index": step.StepIndex,
				"step_name":  step.StepName,
				"step_type":  string(step.StepType),
				"status":     string(step.Status),
			}
			if step.StartedAt != nil {
				stepData["started_at"] = step.StartedAt
			}
			if step.EndedAt != nil {
				stepData["ended_at"] = step.EndedAt
			}
			if step.Duration != "" {
				stepData["duration"] = step.Duration
			}
			if step.Error != "" {
				stepData["error"] = step.Error
			}
			if step.CostUSD != nil {
				stepData["cost_usd"] = *step.CostUSD
			}
			if step.Model != "" {
				stepData["model"] = step.Model
			}
			if step.Provider != "" {
				stepData["provider"] = step.Provider
			}
			if step.TokensIn != nil {
				stepData["tokens_in"] = *step.TokensIn
			}
			if step.TokensOut != nil {
				stepData["tokens_out"] = *step.TokensOut
			}
			steps[i] = stepData
		}
		response["steps"] = steps
	}

	return response
}

// cancelPlanHandler cancels a pending or executing plan
// SDK calls: POST /api/v1/plan/{id}/cancel
func cancelPlanHandler(w http.ResponseWriter, r *http.Request) {
	log.Println("[CancelPlan] Received cancel plan request")

	// #3065 (F2): cancel is a cross-tenant WRITE — it terminates a plan by id
	// — yet it was the only plan mutation without the proxy-auth gate its
	// siblings ExecutePlan and ResumePlan already carried. Without it the org
	// the cancel authorizes against is whatever the caller typed into
	// X-Org-ID, or nothing at all.
	if ok, msg := verifyAgentProxyAuth(r, "CancelPlan"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}

	if planService == nil {
		sendErrorResponse(w, "Plan storage not available", http.StatusServiceUnavailable)
		return
	}

	vars := mux.Vars(r)
	planID := vars["id"]
	if planID == "" {
		sendErrorResponse(w, "Plan ID is required", http.StatusBadRequest)
		return
	}

	// Parse optional reason from body
	var req planning.CancelPlanRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if req.Reason == "" {
		req.Reason = "cancelled via API"
	}

	// Extract orgID from headers (set by agent auth)
	orgID := r.Header.Get("X-Org-ID")

	if err := planService.CancelPlan(r.Context(), planID, orgID, req.Reason); err != nil {
		log.Printf("[CancelPlan] Failed to cancel plan %s: %v", logutil.Sanitize(planID), err)
		if errors.Is(err, planning.ErrPlanNotFound) {
			sendErrorResponse(w, "Plan not found", http.StatusNotFound)
			return
		}
		sendErrorResponse(w, "Failed to cancel plan: "+err.Error(), http.StatusConflict)
		return
	}

	// Sync unified tracking
	if mapExecutionTracker != nil {
		_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusCancelled, req.Reason)
	}

	log.Printf("[CancelPlan] Plan %s cancelled: %s", logutil.Sanitize(planID), logutil.Sanitize(req.Reason))

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"plan_id": planID,
		"status":  "cancelled",
		"reason":  req.Reason,
		"message": req.Reason,
	})
}

// updatePlanHandler updates a plan with optimistic locking (version conflict detection)
// SDK calls: PUT /api/v1/plan/{id}
func updatePlanHandler(w http.ResponseWriter, r *http.Request) {

	// #3065 (F2/F3): every plan route addressed by id now runs the same
	// proxy-auth gate ExecutePlan and ResumePlan already carried, so the
	// X-Org-ID the authorization keys on was set by an authenticating hop
	// rather than typed by the caller.
	if ok, msg := verifyAgentProxyAuth(r, "UpdatePlan"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}
	log.Println("[UpdatePlan] Received update plan request")

	if planService == nil {
		sendErrorResponse(w, "Plan storage not available", http.StatusServiceUnavailable)
		return
	}

	vars := mux.Vars(r)
	planID := vars["id"]
	if planID == "" {
		sendErrorResponse(w, "Plan ID is required", http.StatusBadRequest)
		return
	}

	if !boundStepRequestBody(w, r, mapSeamScope) {
		return
	}
	var req planning.UpdatePlanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendErrorResponse(w, "Invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.PlanID = planID
	req.OrgID = r.Header.Get("X-Org-ID")
	req.ChangedBy = r.Header.Get("X-User-ID")

	// Validate execution mode if provided
	if req.ExecutionMode != "" {
		isEnterprise := !isCommunityMode()
		if !IsValidExecutionMode(req.ExecutionMode, isEnterprise) {
			sendErrorResponse(w, "Invalid execution mode: "+req.ExecutionMode, http.StatusBadRequest)
			return
		}
	}

	plan, err := planService.UpdatePlan(r.Context(), &req)
	if err != nil {
		log.Printf("[UpdatePlan] Failed to update plan %s: %v", logutil.Sanitize(planID), err)
		if errors.Is(err, planning.ErrVersionConflict) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error":   "version_conflict",
				"message": err.Error(),
				"plan_id": planID,
			})
			return
		}
		if errors.Is(err, planning.ErrPlanNotFound) {
			sendErrorResponse(w, "Plan not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, planning.ErrMaxPlans) || errors.Is(err, planning.ErrMaxVersions) {
			sendErrorResponse(w, err.Error(), http.StatusForbidden)
			return
		}
		sendErrorResponse(w, "Failed to update plan: "+err.Error(), http.StatusBadRequest)
		return
	}

	log.Printf("[UpdatePlan] Plan %s updated to version %d", logutil.Sanitize(planID), plan.Version)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"plan_id": plan.PlanID,
		"version": plan.Version,
		"status":  string(plan.Status),
	})
}

// getPlanVersionsHandler retrieves version history for a plan
// SDK calls: GET /api/v1/plan/{id}/versions
func getPlanVersionsHandler(w http.ResponseWriter, r *http.Request) {

	// #3065 (F2/F3): every plan route addressed by id now runs the same
	// proxy-auth gate ExecutePlan and ResumePlan already carried, so the
	// X-Org-ID the authorization keys on was set by an authenticating hop
	// rather than typed by the caller.
	if ok, msg := verifyAgentProxyAuth(r, "GetPlanVersions"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}
	log.Println("[GetPlanVersions] Received get plan versions request")

	if planService == nil {
		sendErrorResponse(w, "Plan storage not available", http.StatusServiceUnavailable)
		return
	}

	vars := mux.Vars(r)
	planID := vars["id"]
	if planID == "" {
		sendErrorResponse(w, "Plan ID is required", http.StatusBadRequest)
		return
	}

	orgID := r.Header.Get("X-Org-ID")

	versions, err := planService.GetPlanVersions(r.Context(), planID, orgID)
	if err != nil {
		log.Printf("[GetPlanVersions] Failed to get versions for plan %s: %v", logutil.Sanitize(planID), err)
		if errors.Is(err, planning.ErrPlanNotFound) {
			sendErrorResponse(w, "Plan not found", http.StatusNotFound)
			return
		}
		sendErrorResponse(w, "Failed to get plan versions: "+err.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("[GetPlanVersions] Returning %d versions for plan %s", len(versions), logutil.Sanitize(planID))

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"plan_id":  planID,
		"versions": versions,
	})
}

// resumePlanHandler resumes a paused plan (confirm/step mode, Enterprise only)
// SDK calls: POST /api/v1/plan/{id}/resume
func resumePlanHandler(w http.ResponseWriter, r *http.Request) {
	log.Println("[ResumePlan] Received resume plan request")

	// Enterprise only
	if isCommunityMode() {
		sendErrorResponse(w, "Resume plan requires Enterprise license (confirm/step mode)", http.StatusForbidden)
		return
	}

	// #2896 WS1c: this handler forwards the request's X-User-ID as the actor
	// identity into ExecuteSingleStep + the WCP step-gate, which persists it
	// into a resumable checkpoint (checkpoint.UserID). A later checkpoint
	// resume re-evaluates that step and applies any ADR-044 override keyed on
	// that identity (a deny→allow flip). Require the Agent gateway's proxy
	// token so a direct caller cannot seed a forged actor identity into the
	// checkpoint. Enterprise-only handler, so Community exemption is moot.
	if ok, msg := verifyAgentProxyAuth(r, "ResumePlan"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}

	if planService == nil {
		sendErrorResponse(w, "Plan storage not available", http.StatusServiceUnavailable)
		return
	}

	vars := mux.Vars(r)
	planID := vars["id"]
	if planID == "" {
		sendErrorResponse(w, "Plan ID is required", http.StatusBadRequest)
		return
	}

	if !boundStepRequestBody(w, r, mapSeamScope) {
		return
	}
	// Parse resume request
	var req struct {
		Approved *bool `json:"approved"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	// Default approved to true
	approved := true
	if req.Approved != nil {
		approved = *req.Approved
	}

	if mapWCPExecutor == nil || workflowControlService == nil {
		sendErrorResponse(w, "WCP executor not initialized", http.StatusServiceUnavailable)
		return
	}

	// Get the plan — must be in "executing" status (set during ExecutePlan).
	// #3065 (F2): this lookup had NO org check whatsoever, so a caller could
	// drive another tenant's executing plan through resume/reject. GetPlan is
	// now org-scoped and fails closed on an empty value either side.
	plan, err := planService.GetPlan(r.Context(), planID, r.Header.Get("X-Org-ID"))
	if err != nil {
		log.Printf("[ResumePlan] Plan %s not found: %v", logutil.Sanitize(planID), err)
		sendErrorResponse(w, "Plan not found", http.StatusNotFound)
		return
	}
	if plan.Status != planning.PlanStatusExecuting {
		sendErrorResponse(w, fmt.Sprintf("Plan is in %s status, must be executing to resume", plan.Status), http.StatusBadRequest)
		return
	}

	// #4249 (rows 5699811399, 5699811991): the workflow the resume acts on is
	// the one bound to the plan when it entered confirm/step mode; a plan
	// executing from before the binding falls back to the executor's name for
	// its mode, under its tenant (resolvePlanWorkflow). The mode is the plan's,
	// never read from a workflow's name.
	orgID := r.Header.Get("X-Org-ID")
	target, refusal, err := resolvePlanWorkflow(r.Context(), workflowControlService, plan, r.Header.Get("X-Tenant-ID"), orgID)
	if err != nil {
		sendErrorResponse(w, "Failed to read the plan's workflow: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if refusal != nil {
		// The plan's workflow has ended (a rejection or an expiry aborted it) and
		// the caller asks to reject: nothing is left to run or approve, so the
		// plan is failed, as the reject arm fails it, and nothing runs.
		if !approved && refusal.Ended {
			log.Printf("[ResumePlan] Plan %s rejected after its workflow ended: %s", logutil.Sanitize(planID), refusal.Message)
			_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "Step rejected by user")
			if mapExecutionTracker != nil {
				_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, "Step rejected by user")
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"plan_id": planID,
				"status":  "rejected",
				"message": "The plan's workflow had already ended; plan failed",
			})
			return
		}
		log.Printf("[ResumePlan] Plan %s refused: %s", logutil.Sanitize(planID), refusal.Message)
		sendErrorResponse(w, refusal.Message, refusal.Status)
		return
	}
	targetWorkflowID := target.WorkflowID
	stepModeWorkflow := plan.ExecutionMode == "step"

	// #4254 (R3 B-M4): the plan's definition is parsed, and a conditional
	// carrying branch steps refused, BEFORE the pending step is approved or
	// rejected. A plan that cannot be governed leaves no approval, mirror
	// resolution, audit row or webhook behind, and its workflow is aborted. A
	// conditional carrying no branch steps is then left out of the governed steps
	// (R3 B-H1), numbered as the confirm and step executors number them.
	var workflow Workflow
	if err := json.Unmarshal(plan.WorkflowDefinition, &workflow); err != nil {
		sendErrorResponse(w, "Invalid workflow definition", http.StatusInternalServerError)
		return
	}
	if err := refuseUnpresentableSteps(workflow.Spec.Steps); err != nil {
		log.Printf("[ResumePlan] Plan %s cannot be governed: %v", logutil.Sanitize(planID), err)
		recordUngovernablePlan(r.Context(), ungovernableResumeRequest(planID, orgID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Client-ID")), err)
		_ = workflowControlService.AbortWorkflow(r.Context(), targetWorkflowID, "Plan cannot be governed: "+err.Error(), r.Header.Get("X-Tenant-ID"), orgID)
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "Plan cannot be governed: "+err.Error())
		if mapExecutionTracker != nil {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, "Plan cannot be governed")
		}
		sendErrorResponse(w, "Plan cannot be governed: "+err.Error(), http.StatusBadRequest)
		return
	}
	workflow.Spec.Steps = presentedSteps(workflow.Spec.Steps)

	// #4249 row 5701284807: THE PLAN'S STEPS RUN IN ORDER. The resume acts on the
	// plan's NEXT step (planNextStep), the lowest of its own steps that has not
	// run (#4249 row 5713229791: only the plan's own step gates): it approves or
	// rejects that step's pending gate and no other, so a later step's gate that
	// another caller of the gate route wrote first is read only at its turn. The
	// gate rows carry each step's completion, which the status list above does
	// not. A read that fails acts on nothing.
	before, readErr := workflowControlService.GetWorkflow(r.Context(), targetWorkflowID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
	if readErr != nil {
		log.Printf("[ResumePlan] Plan %s: the workflow's gate rows could not be read: %v", logutil.Sanitize(planID), readErr)
		sendErrorResponse(w, "The workflow's gate rows could not be read, so no step is approved, rejected or run", http.StatusInternalServerError)
		return
	}
	// A step-mode plan in flight at the upgrade ran its first step before that
	// step left a record; its record is written before the order rule reads the
	// rows, or the resume would run the first step again. While the upgrade's
	// cut-over is not recorded that state cannot be decided, and it is refused.
	if stepModeWorkflow {
		wrote, backfillErr := stepModeFirstStepOnResume(r.Context(), workflowControlService, workflow.Spec.Steps, before)
		if errors.Is(backfillErr, errStepModeCutoverNotRecorded) {
			sendErrorResponse(w, backfillErr.Error(), http.StatusConflict)
			return
		}
		if backfillErr != nil {
			log.Printf("[ResumePlan] Plan %s: the first-step backfill failed: %v", logutil.Sanitize(planID), backfillErr)
			sendErrorResponse(w, "Whether the plan's first step ran could not be recorded, so no step is run", http.StatusInternalServerError)
			return
		}
		if wrote {
			if before, readErr = workflowControlService.GetWorkflow(r.Context(), targetWorkflowID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID")); readErr != nil {
				sendErrorResponse(w, "The workflow's gate rows could not be read, so no step is approved, rejected or run", http.StatusInternalServerError)
				return
			}
		}
	}
	nextPendingStepID := ""
	if _, row, ok := planNextStep(workflow.Spec.Steps, before.Steps); ok && row != nil &&
		row.ApprovalStatus != nil && *row.ApprovalStatus == workflow_control.ApprovalStatusPending {
		nextPendingStepID = row.StepID
	}

	// Handle rejection: reject the pending step (which aborts the workflow and
	// resolves the decide-plane mirror), then fail the plan.
	if !approved {
		log.Printf("[ResumePlan] Plan %s step rejected, aborting workflow %s", logutil.Sanitize(planID), targetWorkflowID)

		// #3408: this arm went straight to AbortWorkflow, which touches
		// neither workflow_steps.approval_status nor the mirror. So a human
		// rejecting here left the decide-plane row `pending` until a 24h
		// sweeper - and on a community/app-role deployment expireEvalApprovals
		// matches nothing, so effectively for ever. That is verbatim the
		// condition RejectStep's own comment calls the worse half of the
		// defect: the queue advertising an outstanding decision for a workflow
		// that has already been aborted.
		//
		// RejectStep does everything AbortWorkflow did and the rest of it: it
		// sets approval_status=rejected, aborts the workflow itself, writes
		// the step_rejected audit row, and resolves the mirror. AbortWorkflow
		// remains the fallback for a plan with no pending require_approval
		// step, which is the only shape this arm used to handle correctly.
		rejectStepID := nextPendingStepID
		rejected := false
		if rejectStepID != "" {
			// #4724: the reviewer a clause-bearing step is checked against,
			// from a verified identity only, as on the step routes.
			reviewCtx := workflow_control.WithStepReviewer(r.Context(), workflow_control.ReviewerFromRequest(r))
			if err := workflowControlService.RejectStep(reviewCtx, targetWorkflowID, rejectStepID,
				r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"),
				resumePlanActorIdentity(r), "Step rejected by user via plan resume"); err != nil {
				// A refused review and an unreadable approval are answers, not
				// "no pending step": the AbortWorkflow fallback would abort the
				// plan a reviewer was refused on, leaving its step pending.
				if errors.Is(err, queue.ErrReviewerNotEligible) {
					sendErrorResponse(w, stepDecisionErrorMessage(err), http.StatusForbidden)
					return
				}
				if errors.Is(err, workflow_control.ErrApprovalStateUnreadable) {
					sendErrorResponse(w, err.Error(), http.StatusServiceUnavailable)
					return
				}
				log.Printf("[ResumePlan] RejectStep failed for %s/%s, falling back to AbortWorkflow: %v",
					targetWorkflowID, rejectStepID, err)
			} else {
				rejected = true
			}
		}
		if !rejected {
			_ = workflowControlService.AbortWorkflow(r.Context(), targetWorkflowID, "Step rejected by user", r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
		}
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, "Step rejected by user")

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"plan_id":     planID,
			"workflow_id": targetWorkflowID,
			"status":      "rejected",
			"message":     "Step rejected, plan aborted",
		})
		return
	}

	// Handle approval: find pending step, approve it, execute it
	log.Printf("[ResumePlan] Plan %s step approved, executing next step in workflow %s", logutil.Sanitize(planID), targetWorkflowID)

	// The next step's pending gate is the only one the resume approves.
	pendingStepID := nextPendingStepID

	if pendingStepID != "" {
		// Approve the pending step in WCP. The actor is resolved by
		// resumePlanActorIdentity, which mirrors the sibling planes and never
		// returns empty - see its doc for why an empty value here left the
		// #3408 mirror pending.
		reviewCtx := workflow_control.WithStepReviewer(r.Context(), workflow_control.ReviewerFromRequest(r))
		if err := workflowControlService.ApproveStep(reviewCtx, targetWorkflowID, pendingStepID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"), resumePlanActorIdentity(r), "Approved by user via plan resume"); err != nil {
			log.Printf("[ResumePlan] Failed to approve step %s: %v", pendingStepID, err)
			// #4249: a refusal is a conflict, not a server error - the step is
			// no longer pending (a concurrent decision landed) or the workflow
			// has ended. An approval whose state cannot be read is 503, as the
			// workflow step approve answers it (#4249 row 5674231306).
			status := approveErrorStatus(err, http.StatusInternalServerError)
			if msg := err.Error(); strings.Contains(msg, "not pending approval") || strings.Contains(msg, "terminal state") {
				status = http.StatusConflict
			}
			sendErrorResponse(w, "Failed to approve step: "+stepDecisionErrorMessage(err), status)
			return
		}
	}

	// #4249 (rows 5698298886, 5699398978): the step to run is decided from the
	// gate rows as they stand after the approve above, keyed on the approved
	// row's step_id and never on the workflow's current_step_index, and no step
	// runs past a gate row that is not approved (planResumeStepIndex). A read
	// that fails runs nothing.
	// The rows are read again only when the resume approved a row: otherwise
	// the read above is the state the step is decided from.
	gated := before
	if pendingStepID != "" {
		var err error
		gated, err = workflowControlService.GetWorkflow(r.Context(), targetWorkflowID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
		if err != nil {
			log.Printf("[ResumePlan] Plan %s: the workflow's gate rows could not be read: %v", logutil.Sanitize(planID), err)
			sendErrorResponse(w, "The workflow's gate rows could not be read, so no step is run", http.StatusInternalServerError)
			return
		}
	}
	// Gate rows under step ids that are not the plan's own are not read by the
	// resume; how many there were is logged and answered.
	ignoredForeignGateRows := foreignGateRowCount(workflow.Spec.Steps, gated.Steps)
	if ignoredForeignGateRows > 0 {
		log.Printf("[ResumePlan] Plan %s: ignored %d gate row(s) under step ids that are not the plan's step gates", logutil.Sanitize(planID), ignoredForeignGateRows)
	}
	stepIndex, refusal := planResumeStepIndex(workflow.Spec.Steps, gated, pendingStepID, stepModeWorkflow)
	if refusal != nil {
		log.Printf("[ResumePlan] Plan %s refused: %s", logutil.Sanitize(planID), refusal.Message)
		sendErrorResponse(w, refusal.Message, refusal.Status)
		return
	}

	// Execute the step through the engine; the workflow was parsed and refused or
	// admitted above, before any approval.
	if stepIndex >= len(workflow.Spec.Steps) {
		// All steps completed — mark plan as completed
		_ = workflowControlService.CompleteWorkflow(r.Context(), targetWorkflowID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
		_ = planService.MarkPlanCompleted(r.Context(), planID, orgID, map[string]interface{}{"status": "all_steps_completed"})
		// Sync unified execution tracker so GetPlanStatus returns correct status
		if mapExecutionTracker != nil {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusCompleted, "All steps completed via confirm mode")
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"plan_id":     planID,
			"workflow_id": targetWorkflowID,
			"status":      "completed",
			"message":     "All steps completed",

			"ignored_foreign_gate_rows": ignoredForeignGateRows,
		})
		return
	}

	// Execute the current step
	// A STEP-MODE PLAN'S FIRST STEP RUNS UNGATED, AND LEAVES A RECORD before it
	// runs (#4249 row 5701284807): with no row for it, "ran" and "never ran" are
	// the same state, and the order rule above could not tell them apart. The
	// record is written once; a second write (a doubled resume) is refused and
	// runs nothing.
	if _, nextRow, _ := planNextStep(workflow.Spec.Steps, gated.Steps); stepModeWorkflow && stepIndex == 0 && nextRow == nil {
		first := workflow.Spec.Steps[0]
		firstType, typeErr := mapStepTypeToWCP(first.Type)
		if typeErr != nil {
			sendErrorResponse(w, "The first step cannot be recorded: "+typeErr.Error(), http.StatusBadRequest)
			return
		}
		if err := workflowControlService.RecordStepRun(r.Context(), workflow_control.StepRunRecord{
			WorkflowID: targetWorkflowID,
			StepID:     mapStepGateID(0, first),
			StepIndex:  1,
			StepName:   first.Name,
			StepType:   firstType,
			StepInput:  mapHeldStepInput(first),
			Reason:     workflow_control.StepRunReasonStepModeFirstStep,
			TenantID:   r.Header.Get("X-Tenant-ID"),
			OrgID:      r.Header.Get("X-Org-ID"),
			UserID:     resumePlanActorIdentity(r),
			ClientID:   r.Header.Get("X-Client-ID"),
		}); err != nil {
			log.Printf("[ResumePlan] Plan %s: the first step's record was not written: %v", logutil.Sanitize(planID), err)
			if errors.Is(err, workflow_control.ErrStepAlreadyRecorded) {
				sendErrorResponse(w, "The plan's first step is already recorded, so this resume does not run it: "+err.Error(), http.StatusConflict)
				return
			}
			sendErrorResponse(w, "The plan's first step could not be recorded, so it is not run", http.StatusInternalServerError)
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	// The step is decided for the credential that resumed it (#4249 row
	// 5666236540), in the plan's organization and tenant: the plan was read under
	// this request's organization, and credentials of one organization are peers,
	// so one may resume a plan another submitted.
	ctx = withMAPPlaneSubject(ctx, headerCredentialSubject(r.Header))
	// #4249 row 5701303521: the step's user is the caller that resumed it, bound
	// as every plan route binds its caller.
	var resumer UserContext
	applyAuthoritativePrincipal(r, &resumer)
	ctx = withResumePrincipal(ctx, resumer)
	// #4779: the step's holds are named under the plan's bound workflow, and
	// it runs with the input its gate decided it over.
	ctx = withPlanStepWorkflow(ctx, targetWorkflowID)
	// The plan's requester is its executor, as recorded on its workflow.
	ctx = withPlanRequester(ctx, planRequesterOf(gated.Metadata))
	execContext := planStepExecContext()
	stepResult, err := mapWCPExecutor.ExecuteSingleStep(ctx, plan, &workflow, stepIndex, execContext, r.Header.Get("X-User-ID"), workflowEngine)
	// A step whose processor failed comes back as a failed result with no
	// error. It is the resume's failure too: the step is not marked completed
	// and the plan does not advance (#4249, found by row 5701284807's census).
	// Read as a success, it gated the next step or completed the plan over it.
	if err == nil && stepResult != nil && stepResult.Status == StepResultFailed {
		err = fmt.Errorf("step %s failed: %s", stepResult.StepName, stepResult.Error)
	}
	if err != nil {
		log.Printf("[ResumePlan] Step execution failed: %v", err)
		_ = workflowControlService.AbortWorkflow(r.Context(), targetWorkflowID, err.Error(), r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, err.Error())
		// R3: the unified tracker hears of the failure, as it does on every
		// sibling refusal.
		if mapExecutionTracker != nil {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, err.Error())
		}
		var withheld *mapStepWithheldError
		if errors.As(err, &withheld) {
			sendErrorResponse(w, "Step withheld by policy: "+err.Error(), http.StatusForbidden)
			return
		}
		sendErrorResponse(w, "Step execution failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Mark step as completed in WCP
	stepID := mapStepGateID(stepIndex, workflow.Spec.Steps[stepIndex])
	// A lost completion is answered, not discarded (R3 round 2 MEDIUM-1): the
	// step ran, and with its row still at completion 0 the next resume runs it
	// again, so the caller is told that is what will happen.
	if err := workflowControlService.MarkStepCompleted(r.Context(), targetWorkflowID, stepID, nil, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID")); err != nil {
		log.Printf("[ResumePlan] Plan %s: step %s ran, but its completion was not recorded: %v", logutil.Sanitize(planID), stepID, err)
		sendErrorResponse(w, fmt.Sprintf("Step %s ran, but its completion could not be recorded; the next resume runs it again", stepID), http.StatusInternalServerError)
		return
	}

	// Check if there are more steps
	nextStepIndex := stepIndex + 1
	if nextStepIndex >= len(workflow.Spec.Steps) {
		// All steps done
		_ = workflowControlService.CompleteWorkflow(r.Context(), targetWorkflowID, r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
		_ = planService.MarkPlanCompleted(r.Context(), planID, orgID, stepResult.Output)
		if mapExecutionTracker != nil {
			_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusCompleted, "All steps completed via confirm mode")
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"plan_id":     planID,
			"workflow_id": targetWorkflowID,
			"status":      "completed",
			"step_result": stepResult,
			"message":     "All steps completed",

			"ignored_foreign_gate_rows": ignoredForeignGateRows,
		})
		return
	}

	// Gate the next step for approval (confirm/step mode: all subsequent steps need approval)
	nextStep := workflow.Spec.Steps[nextStepIndex]
	// #4254: a step type the multi-agent map does not name is not gated under a
	// borrowed one. The plan stops here rather than advancing to a step this
	// plane cannot govern.
	if _, err := mapStepTypeToWCP(nextStep.Type); err != nil {
		log.Printf("[ResumePlan] Plan %s: %v", logutil.Sanitize(planID), err)
		_ = planService.MarkPlanFailed(r.Context(), planID, orgID, err.Error())
		sendErrorResponse(w, "Next step cannot be gated: "+err.Error(), http.StatusBadRequest)
		return
	}
	// #4779: the next step is decided at its gate, AFTER this step's completion
	// is recorded above, by the builder its run decides it with: an allow holds
	// it by the mode's floor, a challenge by its requirement's approval row,
	// and anything else withholds it and fails the plan. The gate's answer used
	// to be discarded, so a gate that failed left the plan "awaiting approval"
	// of a step nothing held.
	// A next step the plane WITHHOLDS at its gate fails the plan (403). A gate
	// that could not be written for another reason (the next step is already
	// held by a row written first, or another step's pending row stops the
	// workflow) is answered as before, and now named on the response: the plan
	// awaits, and its step is decided when it runs.
	nextGateError := ""
	if _, gateErr := mapWCPExecutor.gatePlanStep(ctx, plan, &workflow, targetWorkflowID, nextStepIndex, nextStep, workflowEngine,
		r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"), r.Header.Get("X-User-ID"), r.Header.Get("X-Tenant-ID")); gateErr != nil {
		var withheld *mapStepWithheldError
		if errors.As(gateErr, &withheld) {
			log.Printf("[ResumePlan] Plan %s: the next step %s was withheld at its gate: %v", logutil.Sanitize(planID), nextStep.Name, gateErr)
			_ = workflowControlService.AbortWorkflow(r.Context(), targetWorkflowID, "the next step was withheld at its gate: "+gateErr.Error(), r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Org-ID"))
			_ = planService.MarkPlanFailed(r.Context(), planID, orgID, gateErr.Error())
			if mapExecutionTracker != nil {
				_ = mapExecutionTracker.SyncPlanStatus(r.Context(), planID, planning.PlanStatusFailed, gateErr.Error())
			}
			sendErrorResponse(w, "Next step withheld by policy: "+gateErr.Error(), http.StatusForbidden)
			return
		}
		log.Printf("[ResumePlan] Plan %s: the next step %s was not gated: %v", logutil.Sanitize(planID), nextStep.Name, gateErr)
		nextGateError = gateErr.Error()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"plan_id":        planID,
		"workflow_id":    targetWorkflowID,
		"status":         "awaiting_approval",
		"step_result":    stepResult,
		"next_step":      nextStepIndex,
		"next_step_name": nextStep.Name,
		"total_steps":    len(workflow.Spec.Steps),

		"ignored_foreign_gate_rows": ignoredForeignGateRows,
		"next_step_gate_error":      nextGateError,
	})
}

// rollbackPlanHandler rolls back a plan to a previous version.
// Community edition is subject to plan/version limits enforced by the planning service.
// SDK calls: POST /api/v1/plan/{id}/rollback/{version}
func rollbackPlanHandler(w http.ResponseWriter, r *http.Request) {

	// #3065 (F2/F3): every plan route addressed by id now runs the same
	// proxy-auth gate ExecutePlan and ResumePlan already carried, so the
	// X-Org-ID the authorization keys on was set by an authenticating hop
	// rather than typed by the caller.
	if ok, msg := verifyAgentProxyAuth(r, "RollbackPlan"); !ok {
		sendErrorResponse(w, msg, http.StatusForbidden)
		return
	}
	log.Println("[RollbackPlan] Received rollback plan request")

	// Enterprise only — rollback requires version history which is an Enterprise feature
	if isCommunityMode() {
		sendErrorResponse(w, "Rollback plan requires Enterprise license", http.StatusForbidden)
		return
	}

	if planService == nil {
		sendErrorResponse(w, "Plan storage not available", http.StatusServiceUnavailable)
		return
	}

	vars := mux.Vars(r)
	planID := vars["id"]
	if planID == "" {
		sendErrorResponse(w, "Plan ID is required", http.StatusBadRequest)
		return
	}

	versionStr := vars["version"]
	targetVersion, err := strconv.Atoi(versionStr)
	if err != nil || targetVersion < 1 {
		sendErrorResponse(w, "Invalid target version", http.StatusBadRequest)
		return
	}

	req := &planning.RollbackPlanRequest{
		PlanID:        planID,
		TargetVersion: targetVersion,
		OrgID:         r.Header.Get("X-Org-ID"),
		RolledBackBy:  r.Header.Get("X-User-ID"),
	}

	plan, err := planService.RollbackPlan(r.Context(), req)
	if err != nil {
		log.Printf("[RollbackPlan] Failed to rollback plan %s: %v", logutil.Sanitize(planID), logutil.Sanitize(err.Error()))
		if errors.Is(err, planning.ErrVersionConflict) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error":   "version_conflict",
				"message": err.Error(),
				"plan_id": planID,
			})
			return
		}
		if errors.Is(err, planning.ErrVersionNotFound) {
			sendErrorResponse(w, fmt.Sprintf("Version %d not found for plan %s", targetVersion, planID), http.StatusNotFound)
			return
		}
		if errors.Is(err, planning.ErrPlanNotFound) {
			sendErrorResponse(w, "Plan not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, planning.ErrMaxPlans) || errors.Is(err, planning.ErrMaxVersions) {
			sendErrorResponse(w, err.Error(), http.StatusForbidden)
			return
		}
		sendErrorResponse(w, "Failed to rollback plan: "+err.Error(), http.StatusBadRequest)
		return
	}

	log.Printf("[RollbackPlan] Plan %s rolled back to version %d (now v%d)", logutil.Sanitize(planID), targetVersion, plan.Version)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":          true,
		"plan_id":          plan.PlanID,
		"version":          plan.Version,
		"previous_version": plan.Version - 1,
		"status":           string(plan.Status),
		"rolled_back_to":   targetVersion,
	})
}

// convertWorkflowStepsToResponse converts workflow steps to SDK-compatible response format
func convertWorkflowStepsToResponse(steps []WorkflowStep) []ResponsePlanStep {
	if steps == nil {
		return []ResponsePlanStep{}
	}
	result := make([]ResponsePlanStep, len(steps))
	for i, step := range steps {
		// Generate a unique ID for each step (use index for uniqueness, name for readability)
		stepID := fmt.Sprintf("step_%d_%s", i+1, step.Name)

		// Build description from available fields
		description := ""
		if step.Prompt != "" {
			// Truncate long prompts
			if len(step.Prompt) > 100 {
				description = step.Prompt[:100] + "..."
			} else {
				description = step.Prompt
			}
		} else if step.Connector != "" {
			description = fmt.Sprintf("Call %s connector: %s", step.Connector, step.Statement)
		}

		result[i] = ResponsePlanStep{
			ID:          stepID,
			Name:        step.Name,
			Type:        step.Type,
			Description: description,
			DependsOn:   []string{}, // Workflow steps don't have explicit dependencies in current model
			Agent:       step.Connector,
			Parameters:  step.Parameters,
		}
	}
	return result
}

func getOutputKeys(output map[string]interface{}) []string {
	if output == nil {
		return []string{}
	}
	keys := make([]string, 0, len(output))
	for k := range output {
		keys = append(keys, k)
	}
	return keys
}

func getResultLength(result interface{}) int {
	if result == nil {
		return 0
	}
	if str, ok := result.(string); ok {
		return len(str)
	}
	return -1 // Not a string
}

// === Policy CRUD API Handlers (gorilla/mux wrappers) ===
// These wrap PolicyAPIHandler methods for gorilla/mux routing

// policyAPIListCreateHandler handles GET (list) and POST (create) for /api/v1/policies
func policyAPIListCreateHandler(w http.ResponseWriter, r *http.Request) {
	if policyAPIHandler == nil {
		sendErrorResponse(w, "Policy API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	// Delegate to the handler which handles method dispatch
	policyAPIHandler.handlePolicies(w, r)
}

// policyAPIGetUpdateDeleteHandler handles GET/PUT/DELETE for /api/v1/policies/{id}
func policyAPIGetUpdateDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if policyAPIHandler == nil {
		sendErrorResponse(w, "Policy API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	// gorilla/mux extracts {id} into vars, but our handler expects URL path parsing
	// Rewrite the URL path to match the expected format
	vars := mux.Vars(r)
	policyID := vars["id"]
	r.URL.Path = policypath.Policies + "/" + policyID
	policyAPIHandler.handlePolicyByID(w, r)
}

// policyAPITestHandler handles POST /api/v1/policies/{id}/test
func policyAPITestHandler(w http.ResponseWriter, r *http.Request) {
	if policyAPIHandler == nil {
		sendErrorResponse(w, "Policy API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	vars := mux.Vars(r)
	policyID := vars["id"]
	r.URL.Path = policypath.Policies + "/" + policyID + "/test"
	policyAPIHandler.handlePolicyByID(w, r)
}

// policyAPIVersionsHandler handles GET /api/v1/policies/{id}/versions
func policyAPIVersionsHandler(w http.ResponseWriter, r *http.Request) {
	if policyAPIHandler == nil {
		sendErrorResponse(w, "Policy API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	vars := mux.Vars(r)
	policyID := vars["id"]
	r.URL.Path = policypath.Policies + "/" + policyID + "/versions"
	policyAPIHandler.handlePolicyByID(w, r)
}

// policyAPIImportHandler handles POST /api/v1/policies/import
func policyAPIImportHandler(w http.ResponseWriter, r *http.Request) {
	if policyAPIHandler == nil {
		sendErrorResponse(w, "Policy API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	policyAPIHandler.handleImport(w, r)
}

// policyAPIExportHandler handles GET /api/v1/policies/export
func policyAPIExportHandler(w http.ResponseWriter, r *http.Request) {
	if policyAPIHandler == nil {
		sendErrorResponse(w, "Policy API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	policyAPIHandler.handleExport(w, r)
}

// === Policy Templates API Handlers (gorilla/mux wrappers) ===
// These wrap TemplateAPIHandler methods for gorilla/mux routing

// templateAPIListHandler handles GET /api/v1/templates
func templateAPIListHandler(w http.ResponseWriter, r *http.Request) {
	if templateAPIHandler == nil {
		sendErrorResponse(w, "Templates API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	templateAPIHandler.HandleListTemplates(w, r)
}

// templateAPIGetHandler handles GET /api/v1/templates/{id}
func templateAPIGetHandler(w http.ResponseWriter, r *http.Request) {
	if templateAPIHandler == nil {
		sendErrorResponse(w, "Templates API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	vars := mux.Vars(r)
	templateID := vars["id"]
	templateAPIHandler.HandleGetTemplate(w, r, templateID)
}

// templateAPIApplyHandler handles POST /api/v1/templates/{id}/apply
func templateAPIApplyHandler(w http.ResponseWriter, r *http.Request) {
	if templateAPIHandler == nil {
		sendErrorResponse(w, "Templates API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	vars := mux.Vars(r)
	templateID := vars["id"]
	templateAPIHandler.HandleApplyTemplate(w, r, templateID)
}

// templateAPICategoriesHandler handles GET /api/v1/templates/categories
func templateAPICategoriesHandler(w http.ResponseWriter, r *http.Request) {
	if templateAPIHandler == nil {
		sendErrorResponse(w, "Templates API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	templateAPIHandler.HandleGetCategories(w, r)
}

// templateAPIStatsHandler handles GET /api/v1/templates/stats
func templateAPIStatsHandler(w http.ResponseWriter, r *http.Request) {
	if templateAPIHandler == nil {
		sendErrorResponse(w, "Templates API not initialized - database connection required", http.StatusServiceUnavailable)
		return
	}
	templateAPIHandler.HandleGetUsageStats(w, r)
}

// resumePlanActorIdentity resolves WHO approved or rejected on the plan-resume
// route.
//
// The header set and the precedence deliberately mirror
// workflow_control.Handler.getUserID and mapHITLActorIdentity, the guarded
// siblings of this operation, so the same human is stamped with the same
// identity string whichever plane they act on. This route used to read
// X-User-ID ONLY, so a caller presenting just X-User-Email - which both
// siblings honour - was recorded as "system" here and as themselves
// everywhere else.
//
// Falling back to "system" rather than to an empty value is what the four
// sibling call sites do (workflow_control/handlers.go:785 and :866,
// map_hitl_adapter.go:259 and :447), and it is load-bearing since #3408:
// mig core/025:77 requires a non-NULL reviewer_id on a terminal status, so an
// empty actor fails the decide-plane mirror's resolution and leaves the row
// pending - the exact defect #3408 closes. queue.ResolveMirror's caller
// carries the same substitution as a backstop.
func resumePlanActorIdentity(r *http.Request) string {
	if userID := strings.TrimSpace(r.Header.Get("X-User-ID")); userID != "" {
		return userID
	}
	if email := strings.TrimSpace(r.Header.Get("X-User-Email")); email != "" {
		return email
	}
	return "system"
}
