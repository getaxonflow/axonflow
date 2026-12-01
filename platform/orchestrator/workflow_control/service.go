// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package workflow_control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode/utf8"

	"axonflow/platform/decision/contract"
	logutil "axonflow/platform/shared/logger"
	"axonflow/platform/shared/tenantscope"
)

// PolicyEvaluator interface for evaluating step policies
// This is implemented by the dynamic policy engine
type PolicyEvaluator interface {
	// EvaluateStepGate checks if a workflow step should be allowed, blocked, or require approval
	EvaluateStepGate(ctx context.Context, step *StepGateContext) *StepGateEvaluation
}

// StepGateContext provides context for policy evaluation
type StepGateContext struct {
	WorkflowID   string
	WorkflowName string
	Source       WorkflowSource
	StepID       string
	StepName     string
	StepType     StepType
	StepInput    map[string]interface{}
	Model        string
	Provider     string
	StepIndex    int
	TenantID     string
	OrgID        string
	UserID       string
	// Email is the trust-gated caller identity (X-User-Email), threaded from
	// StepGateRequest.Email (#3281, ADR-060 #2989 P3b) so the policy adapter
	// can resolve the caller's governance-segment set the same way
	// /api/v1/process does. Distinct from UserID, which is attribution only
	// and may hold a numeric ID or an email depending on caller - segment
	// resolution must NEVER read UserID. Empty means no verified identity was
	// presented on this call (org-only enforcement, not a failure).
	Email       string
	ClientID    string
	ToolContext *ToolContext
	// Requester is the party a hold of this gate is raised for
	// (StepGateRequest.Requester).
	Requester string

	// Retry-aware policy fields (Issue #1673 Phase 1).
	// Populated by the service layer from the existing workflow_steps row
	// BEFORE policy evaluation runs, so policies can condition on retry state.
	// Semantics match response retry_context with one exception: LastDecision
	// here is empty on first call (no prior decision to report) rather than
	// equal to the current decision — policies need "was there a prior?" not
	// response's first-call invariant.
	//
	//   - GateCount: projected post-bump (1 on first call, existing+1 on retry)
	//   - CompletionCount: existing.CompletionCount (0 if no prior /complete)
	//   - PriorCompletionStatus: derived from counters
	//   - PriorOutputAvailable: CompletionCount >= 1
	//   - LastDecision: existing.Decision (empty string on first call)
	//   - FirstAttemptAgeSeconds: now - first_attempt_at (0 on first call)
	//   - IdempotencyKey: effective key (existing's, else caller-supplied)
	GateCount              int
	CompletionCount        int
	PriorCompletionStatus  PriorCompletionStatus
	PriorOutputAvailable   bool
	LastDecision           GateDecision
	FirstAttemptAgeSeconds int
	IdempotencyKey         string
}

// StepGateEvaluation is the result of policy evaluation
type StepGateEvaluation struct {
	Decision          GateDecision
	Reason            string
	PolicyIDs         []string
	PoliciesEvaluated []PolicyMatch
	PoliciesMatched   []PolicyMatch
	ApprovalID        string // HITL approval ID when Decision is GateDecisionRequireApproval (Issue #1082)
	// ApprovalEnqueue classifies what the HITL enqueue did for THIS gate:
	// "created", "reused", "cap_reached", "tier_disabled" or "error".
	//
	// It exists because a require_approval decision with an empty ApprovalID
	// used to be indistinguishable from one whose queue write failed. The
	// caller was held either way, and the only record of the difference was a
	// log line (wcp_policy_adapter.go's `log.Printf` + `return uuid.Nil`) -
	// the same invisible dead end #3509 documented on the FinCrime seam.
	// Empty means no enqueue was attempted, which is the ordinary case for an
	// allow/block decision and for a deployment with no HITL adapter wired.
	ApprovalEnqueue string
	// Plane, Engine, SubjectType, PolicyBundle and EngineDecisionID are the
	// anchored decision (PRD v11 §5.7): the plane's own label, the engine, the
	// type of principal the step was decided for, the digest of the policy set
	// and the engine's decision id. The answer carries the engine, the subject
	// type and the bundle; the audit row carries all five. Empty from an
	// evaluator that is not an anchored seam.
	Plane            string
	Engine           string
	SubjectType      string
	PolicyBundle     string
	EngineDecisionID string
}

// OverrideEvaluation is the evaluation a gate override records: the execution
// mode's own hold, which asks no policy. MAP confirm/step modes hold a step the
// multi-agent plane allows with it (their floor, #4779), so the floor a
// GateEvaluator writes is this one, byte for byte.
func OverrideEvaluation(d GateDecision) *StepGateEvaluation {
	return &StepGateEvaluation{
		Decision:  d,
		Reason:    "Gate override: execution mode requires " + string(d),
		PolicyIDs: []string{"execution-mode-override"},
	}
}

// unwiredPolicyEvaluator is the evaluator a Service gets when none is wired.
//
// IT WITHHOLDS EVERY STEP (#4254). It used to allow every step ("No policies
// configured"), so a service built without an evaluator admitted every gated
// step as a governance decision nobody made. A serving orchestrator always
// builds the service with the step gate's adapter, which decides on the
// anchored engine; a service that reaches this fallback has no enforcer to
// decide with, so it fails closed and names that cause in the terms the step
// gate's seam uses.
type unwiredPolicyEvaluator struct{}

// EvaluateStepGate withholds the step, naming why.
func (unwiredPolicyEvaluator) EvaluateStepGate(ctx context.Context, step *StepGateContext) *StepGateEvaluation {
	// "<message> (<cause>)", the shape the step gate's seam names a cause in (R3 B-L3).
	const reason = "no policy evaluator is wired to this service, so the step is withheld (enforcer_not_wired)"
	decision := GateDecisionBlock // fail closed: nothing is wired to decide
	ids := []string{"decision_enforcement_unavailable"}
	matches := []PolicyMatch{{PolicyID: ids[0], PolicyName: ids[0], Action: string(decision), Reason: reason}}
	return &StepGateEvaluation{
		Decision:          decision,
		Reason:            reason,
		PolicyIDs:         ids,
		PoliciesEvaluated: matches,
		PoliciesMatched:   matches,
	}
}

// WorkflowAuditLogger interface for audit logging workflow operations
// This avoids a circular dependency with the orchestrator package
type WorkflowAuditLogger interface {
	LogWorkflowOperation(ctx context.Context, entry *WorkflowAuditEntry)
}

// HITLMirrorResolver resolves the decide-plane `hitl_approval_queue` row that
// this plane's require_approval step gate wrote, when the WORKFLOW-plane step
// reaches a terminal approval state.
//
// #3408: the step gate writes that row (it is the EU AI Act Article 14
// oversight record, and the Evaluation-tier auto-expiry loop drives workflow
// abortion from it), but nothing ever resolved it. Approving the workflow step
// left the mirror `pending` - forever, past the re-gate's allow, past the
// workflow completing - so the portal's Approvals badge counted a decision
// that had already been made, and the compliance record said a review never
// concluded.
//
// Injected as an interface for the same reason WorkflowExecutionTracker is:
// the implementation lives in platform/orchestrator and this package must not
// import it. A nil resolver is the ordinary state for a deployment with no
// HITL adapter wired, and every call site treats it as a no-op.
type HITLMirrorResolver interface {
	// ResolveStepMirror is best-effort by contract: an absent mirror (no
	// adapter was wired when the gate fired) and an already-terminal mirror
	// are both normal, and neither may fail the approval the operator just
	// performed on the workflow plane.
	ResolveStepMirror(ctx context.Context, orgID, tenantID, workflowID, stepID, status, reviewerID, comment string)

	// StepMirrorExpiry reads that row's expiry (#4254): when the approval it
	// records stops being grantable, and whether the queue has already expired
	// it. found is false when no row exists - no adapter was wired when the
	// gate fired, or the enqueue was refused - which declares no expiry. An
	// error is a read that failed, and ApproveStep refuses on it rather than
	// approving blind.
	StepMirrorExpiry(ctx context.Context, orgID, tenantID, workflowID, stepID string) (expiresAt time.Time, expired bool, found bool, err error)

	// CurrentHoldID reads the queue request id of the step's current hold: its
	// pending row, else its newest (#4249 row 5700138809). A step held again
	// after a decision has a row per hold, so the first hold's derived id is
	// not the row ResolveStepMirror and StepMirrorExpiry act on; the
	// approve/reject responses project this id as `approval_id`. found is false
	// when the step has no row.
	CurrentHoldID(ctx context.Context, orgID, tenantID, workflowID, stepID string) (approvalID string, found bool, err error)
}

// WorkflowExecutionTracker interface for unified execution tracking
// This allows the orchestrator package to inject unified tracking without circular dependencies
type WorkflowExecutionTracker interface {
	// OnWorkflowCreated is called when a new workflow is registered
	OnWorkflowCreated(ctx context.Context, workflow *Workflow) error
	// OnStepGate is called when a step gate check is performed
	OnStepGate(ctx context.Context, workflowID string, step *WorkflowStep) error
	// OnStepApproval is called after ApproveStep / RejectStep lands on
	// workflow_steps — the tracker is expected to UPDATE IN PLACE so the
	// unified execution record reflects the terminal approval_status +
	// reviewer identity. Implementations that can't update in place may
	// fall back to OnStepGate (which appends) but will then duplicate the
	// step on the read path. v7.4.1+.
	OnStepApproval(ctx context.Context, workflowID string, step *WorkflowStep) error
	// OnStepCompleted is called when a step execution completes
	OnStepCompleted(ctx context.Context, workflowID string, stepID string, metrics *StepCompleteRequest) error
	// OnWorkflowCompleted is called when a workflow completes successfully
	OnWorkflowCompleted(ctx context.Context, workflowID string) error
	// OnWorkflowFailed is called when a workflow fails
	OnWorkflowFailed(ctx context.Context, workflowID string, reason string) error
	// OnWorkflowAborted is called when a workflow is aborted
	OnWorkflowAborted(ctx context.Context, workflowID string, reason string) error
}

// WorkflowAuditEntry represents an audit entry for workflow operations
type WorkflowAuditEntry struct {
	WorkflowID   string
	WorkflowName string
	StepID       string
	StepName     string
	Operation    string // created, step_gate, step_completed, step_approved, step_rejected, completed, aborted
	Decision     string // allow, block, require_approval (for step_gate)
	Reason       string
	TenantID     string
	OrgID        string
	ClientID     string
	UserID       string
	// UserEmail / UserRole (v7.4.1+): reviewer identity for step_approved /
	// step_rejected. Populated from the HTTP caller's X-User-Email / user
	// context; surfaces in audit_logs.user_email so the portal audit page
	// shows the reviewer instead of "N/A".
	//
	// #3281: step_gate populates UserEmail too. That verdict became
	// identity-dependent once segment resolution keys on the caller email, so
	// a row without it cannot say which caller the decision was made for.
	UserEmail string
	UserRole  string
	Metadata  map[string]interface{}
	// Plane, Engine, SubjectType, PolicyBundle and EngineDecisionID carry a
	// step_gate's anchored decision to the row (PRD v11 §5.7).
	Plane            string
	Engine           string
	SubjectType      string
	PolicyBundle     string
	EngineDecisionID string
}

// WebhookNotifier fires webhook notifications for WCP events.
type WebhookNotifier interface {
	// Fire sends a webhook event to all matching subscriptions (best-effort, async).
	Fire(ctx context.Context, eventType string, data map[string]interface{}, tenantID, orgID string)
}

// Service handles workflow control plane business logic
type Service struct {
	repo             Repository
	policyEvaluator  PolicyEvaluator
	auditLogger      WorkflowAuditLogger
	executionTracker WorkflowExecutionTracker
	hitlMirror       HITLMirrorResolver
	webhookNotifier  WebhookNotifier
	logger           *log.Logger
	baseURL          string // Base URL for approval URLs
}

// ServiceConfig configures the workflow control service
type ServiceConfig struct {
	BaseURL string // Base URL for generating approval URLs (e.g., https://portal.getaxonflow.com)
}

// NewService creates a new workflow control service
func NewService(repo Repository, policyEvaluator PolicyEvaluator, config *ServiceConfig) *Service {
	if policyEvaluator == nil {
		policyEvaluator = unwiredPolicyEvaluator{}
	}
	baseURL := ""
	if config != nil {
		baseURL = config.BaseURL
	}
	return &Service{
		repo:            repo,
		policyEvaluator: policyEvaluator,
		logger:          log.Default(),
		baseURL:         baseURL,
	}
}

// NewServiceWithLogger creates a new workflow control service with a custom logger
func NewServiceWithLogger(repo Repository, policyEvaluator PolicyEvaluator, config *ServiceConfig, logger *log.Logger) *Service {
	svc := NewService(repo, policyEvaluator, config)
	if logger != nil {
		svc.logger = logger
	}
	return svc
}

// SetAuditLogger sets the audit logger for the service
func (s *Service) SetAuditLogger(auditLogger WorkflowAuditLogger) {
	s.auditLogger = auditLogger
}

// SetExecutionTracker sets the unified execution tracker for the service
func (s *Service) SetExecutionTracker(tracker WorkflowExecutionTracker) {
	s.executionTracker = tracker
}

// SetHITLMirrorResolver wires the decide-plane mirror resolver (#3408).
// Optional: a deployment with no HITL adapter never wrote a mirror, and a nil
// resolver simply skips the resolution.
func (s *Service) SetHITLMirrorResolver(r HITLMirrorResolver) {
	s.hitlMirror = r
}

// SetWebhookNotifier sets the webhook notifier for the service
func (s *Service) SetWebhookNotifier(notifier WebhookNotifier) {
	s.webhookNotifier = notifier
}

// fireWebhook sends a webhook notification if a notifier is configured (best-effort)
func (s *Service) fireWebhook(ctx context.Context, eventType string, data map[string]interface{}, tenantID, orgID string) {
	if s.webhookNotifier == nil {
		return
	}
	s.webhookNotifier.Fire(ctx, eventType, data, tenantID, orgID)
}

// logAudit logs a workflow audit entry if an audit logger is configured
func (s *Service) logAudit(ctx context.Context, entry *WorkflowAuditEntry) {
	if s.auditLogger != nil {
		s.auditLogger.LogWorkflowOperation(ctx, entry)
	}
}

func bindWorkflowScope(ctx context.Context, tenantID, orgID string) (context.Context, error) {
	return tenantscope.WithContext(ctx, orgID, tenantID)
}

// trackExecution calls the unified execution tracker if configured
// Errors are logged but don't fail the operation (best-effort tracking)
func (s *Service) trackExecution(ctx context.Context, op string, fn func() error) {
	if s.executionTracker == nil {
		return
	}
	if err := fn(); err != nil {
		s.logger.Printf("[WorkflowControl] Execution tracking error (%s): %v", logutil.Sanitize(op), err)
	}
}

// CreateWorkflow registers a new workflow from an external orchestrator
func (s *Service) CreateWorkflow(ctx context.Context, req *CreateWorkflowRequest, tenantID, orgID, userID, clientID string) (*Workflow, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, scopeErr
	}
	if req.WorkflowName == "" {
		return nil, fmt.Errorf("workflow_name is required")
	}

	// Validate trace_id length (character count, not bytes, to match VARCHAR(255))
	if utf8.RuneCountInString(req.TraceID) > 255 {
		return nil, fmt.Errorf("trace_id exceeds maximum length of 255 characters")
	}

	// #3065: make the empty state unrepresentable. A workflow persisted with
	// no org/tenant key is owned by nobody and can never be authorized again
	// (workflowBelongsTo denies an empty row key), so accepting the write
	// would only manufacture orphans — and, pre-fix, rows any tenant could
	// reach. Migration core/156 enforces the same invariant in the database.
	if err := tenantscope.ValidateRowKeys(orgID, tenantID); err != nil {
		return nil, fmt.Errorf("cannot create workflow without an authenticated org and tenant: %w", err)
	}

	// Determine source
	source := req.Source
	if source == "" {
		source = WorkflowSourceExternal
	}

	// Convert metadata to JSON
	var metadataJSON json.RawMessage
	if req.Metadata != nil {
		data, err := json.Marshal(req.Metadata)
		if err != nil {
			return nil, fmt.Errorf("invalid metadata: %w", err)
		}
		metadataJSON = data
	} else {
		metadataJSON = json.RawMessage("{}")
	}

	workflow := &Workflow{
		WorkflowID:       NewWorkflowID(),
		WorkflowName:     req.WorkflowName,
		Source:           source,
		Status:           WorkflowStatusInProgress,
		CurrentStepIndex: 0,
		TotalSteps:       req.TotalSteps,
		TenantID:         tenantID,
		OrgID:            orgID,
		UserID:           userID,
		ClientID:         clientID,
		TraceID:          req.TraceID,
		Metadata:         metadataJSON,
	}

	if err := s.repo.Create(ctx, workflow); err != nil {
		return nil, fmt.Errorf("failed to create workflow: %w", err)
	}

	s.logger.Printf("[WorkflowControl] Created workflow %s (%s) source=%s",
		logutil.Sanitize(workflow.WorkflowID), logutil.Sanitize(workflow.WorkflowName), logutil.Sanitize(string(workflow.Source)))

	// Audit log: workflow created
	auditMeta := map[string]interface{}{
		"source": workflow.Source,
	}
	if workflow.TraceID != "" {
		auditMeta["trace_id"] = workflow.TraceID
	}
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflow.WorkflowID,
		WorkflowName: workflow.WorkflowName,
		Operation:    "created",
		TenantID:     tenantID,
		// #4312: the org validated above and written to the workflow row;
		// omitted here, every workflow_created row's org_id landed ''.
		OrgID:    orgID,
		ClientID: clientID,
		UserID:   userID,
		Metadata: auditMeta,
	})

	// Unified execution tracking — propagate concurrent limit errors
	if s.executionTracker != nil {
		if err := s.executionTracker.OnWorkflowCreated(ctx, workflow); err != nil {
			if isConcurrentLimitError(err) {
				// Roll back the workflow creation
				_ = s.repo.Delete(ctx, workflow.WorkflowID)
				return nil, fmt.Errorf("concurrent execution limit reached: %w", err)
			}
			s.logger.Printf("[WorkflowControl] Execution tracking error (workflow_created): %v", err)
		}
	}

	return workflow, nil
}

// isConcurrentLimitError checks if the error is a concurrent execution limit error.
func isConcurrentLimitError(err error) bool {
	return err != nil && err.Error() == "concurrent execution limit reached"
}

// GetWorkflow retrieves a workflow by ID, scoped to the caller's tenant and org.
// Returns ErrWorkflowNotFound if the workflow exists but belongs to a different
// tenant or org — 404-style response prevents tenant-existence side-channel leaks.
func (s *Service) GetWorkflow(ctx context.Context, workflowID, tenantID, orgID string) (*Workflow, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return nil, err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	return workflow, nil
}

// GetWorkflowUnscoped fetches a workflow WITHOUT any tenancy authorization.
//
// #3065: this is the named replacement for the old
// `GetWorkflow(ctx, id, "", "")` empty-string bypass. It exists for exactly
// one class of caller — in-process reconciliation that holds no request scope
// and whose result is authorized downstream by the HTTP layer before any byte
// reaches a client (WCPExecutionTracker.GetStatus, whose output passes through
// UnifiedExecutionHandler.checkTenantOwnership).
//
// Never call this from a request handler. The name is the guard: an unscoped
// read that must look like one.
func (s *Service) GetWorkflowUnscoped(ctx context.Context, workflowID string) (*Workflow, error) {
	type unscopedRepository interface {
		GetByIDUnscoped(context.Context, string) (*Workflow, error)
	}
	repo, ok := s.repo.(unscopedRepository)
	if !ok {
		return nil, fmt.Errorf("unscoped workflow reconciliation repository is not configured")
	}
	return repo.GetByIDUnscoped(ctx, workflowID)
}

// workflowBelongsTo returns true if the workflow is owned by the given
// tenant+org. Multi-tenant isolation: a workflow created under
// (tenant_id=A, org_id=X) must not be returned to a caller authenticated as
// any other (tenant_id, org_id) pair.
//
// #3065 (F1): this used to return TRUE when tenantID and orgID were both
// empty ("bypass — trusted caller"), and to skip whichever dimension the
// caller left blank. Nine of the fourteen WCP routes had no proxy-auth gate,
// so the caller chose those values by simply omitting X-Tenant-ID / X-Org-ID
// — which made every workflow lifecycle transition (abort / complete / fail /
// resume / step-complete) and every step approve/reject reachable across
// tenants by anyone who knew a workflow id. It now delegates to the single
// fail-closed choke point: empty on EITHER side, on EITHER dimension, denies.
//
// There is no trusted-caller bypass left. In-process callers that legitimately
// hold no request scope use GetWorkflowUnscoped, which names what it does.
func workflowBelongsTo(workflow *Workflow, tenantID, orgID string) bool {
	if workflow == nil {
		return false
	}
	scope := tenantscope.Scope{OrgID: orgID, TenantID: tenantID}
	return scope.Authorize(workflow.OrgID, workflow.TenantID) == nil
}

// buildRetryContext computes the retry_context response block from a persisted
// step row (Issue #1673 Phase 1). The step argument must reflect post-write
// state — i.e. after AddStep or BumpGateCountCached has run — so counters,
// timestamps, and last_decision are fresh.
//
// includePriorOutput controls whether prior_output is populated. Even when
// true, prior_output is only populated if a prior /complete actually landed
// (PriorCompletionStatus == completed). Otherwise nil, which JSON-marshals as
// null — matching the contract at technical-docs/WCP_RETRY_IDEMPOTENCY_WIRE_CONTRACT.md §3.
func buildRetryContext(step *WorkflowStep, includePriorOutput bool) RetryContext {
	// Derive prior_completion_status from counter state.
	// After any successful AddStep or BumpGateCountCached, GateCount >= 1.
	// On a first-call fresh INSERT, GateCount == 1 and CompletionCount == 0,
	// which we map to "none" because there were no *prior* gate calls before
	// this one.
	var priorStatus PriorCompletionStatus
	switch {
	case step.GateCount <= 1:
		priorStatus = PriorCompletionStatusNone
	case step.CompletionCount >= 1:
		priorStatus = PriorCompletionStatusCompleted
	default:
		priorStatus = PriorCompletionStatusGatedNotCompleted
	}

	// Always present fields
	rc := RetryContext{
		GateCount:             step.GateCount,
		CompletionCount:       step.CompletionCount,
		PriorCompletionStatus: priorStatus,
		PriorOutputAvailable:  priorStatus == PriorCompletionStatusCompleted,
		PriorOutput:           nil,
		PriorCompletionAt:     step.StepCompletedAt,
		LastAttemptAt:         step.GateCheckedAt,
		LastDecision:          step.LastDecision,
	}
	if step.FirstAttemptAt != nil {
		rc.FirstAttemptAt = *step.FirstAttemptAt
	} else {
		// Backstop: if somehow the column is null (shouldn't happen post-migration),
		// fall back to gate_checked_at so the field is always populated.
		rc.FirstAttemptAt = step.GateCheckedAt
	}
	if step.IdempotencyKey != nil {
		rc.IdempotencyKey = *step.IdempotencyKey
	}
	// Opt-in prior_output inclusion (contract §3): only populate if caller
	// asked AND a completed prior exists.
	if includePriorOutput && rc.PriorOutputAvailable && step.StepOutput != nil {
		var out map[string]interface{}
		if err := json.Unmarshal(step.StepOutput, &out); err == nil {
			rc.PriorOutput = out
		}
	}
	return rc
}

// applyRetryContextToGate populates the retry-context fields on a
// StepGateContext from the existing workflow_steps row (may be nil) so policy
// conditions see projected post-bump state at evaluation time. Called on the
// fresh-eval path only — the cached path never runs policy.
//
// "Projected" means: the values reflect what the row will look like after the
// upcoming AddStep bumps the counters, so a policy condition like
// `step.gate_count > 1` correctly matches on the second gate call, not the
// third.
func applyRetryContextToGate(gateCtx *StepGateContext, existing *WorkflowStep, suppliedKey string) {
	if existing == nil {
		// First call — counters start at 1 (this call) / 0 (no prior complete),
		// prior_completion_status is "none", last_decision is empty (policy
		// semantics: "no prior decision to report"), age is 0.
		gateCtx.GateCount = 1
		gateCtx.CompletionCount = 0
		gateCtx.PriorCompletionStatus = PriorCompletionStatusNone
		gateCtx.PriorOutputAvailable = false
		gateCtx.LastDecision = ""
		gateCtx.FirstAttemptAgeSeconds = 0
		gateCtx.IdempotencyKey = suppliedKey
		return
	}
	gateCtx.GateCount = existing.GateCount + 1
	gateCtx.CompletionCount = existing.CompletionCount
	// Mirror buildRetryContext's derivation for consistency.
	switch {
	case gateCtx.GateCount <= 1:
		gateCtx.PriorCompletionStatus = PriorCompletionStatusNone
	case gateCtx.CompletionCount >= 1:
		gateCtx.PriorCompletionStatus = PriorCompletionStatusCompleted
	default:
		gateCtx.PriorCompletionStatus = PriorCompletionStatusGatedNotCompleted
	}
	gateCtx.PriorOutputAvailable = gateCtx.CompletionCount >= 1
	gateCtx.LastDecision = existing.Decision
	if existing.FirstAttemptAt != nil {
		age := time.Since(*existing.FirstAttemptAt)
		if age < 0 {
			age = 0
		}
		gateCtx.FirstAttemptAgeSeconds = int(age.Seconds())
	}
	// Effective key: caller-supplied value wins if existing has none
	// (COALESCE semantics at the repo level — immutability enforced by the
	// repo's UPSERT on subsequent writes).
	if existing.IdempotencyKey != nil && *existing.IdempotencyKey != "" {
		gateCtx.IdempotencyKey = *existing.IdempotencyKey
	} else {
		gateCtx.IdempotencyKey = suppliedKey
	}
}

// IdempotencyKeyMismatchError is returned by the service when a /gate or
// /complete request supplies an idempotency_key that does not match the key
// recorded on the step's earlier /gate call (Issue #1673 Phase 2). Handler
// layer maps this to HTTP 409 with APIError.Code == ErrorCodeIdempotencyKeyMismatch.
type IdempotencyKeyMismatchError struct {
	WorkflowID  string
	StepID      string
	ExpectedKey string // "" if the step had no prior key
	ReceivedKey string // "" if the caller didn't supply one
}

func (e *IdempotencyKeyMismatchError) Error() string {
	return fmt.Sprintf("idempotency_key mismatch on %s/%s: expected %q, received %q",
		e.WorkflowID, e.StepID, e.ExpectedKey, e.ReceivedKey)
}

// ApprovalHoldError refuses a re-evaluation of a step whose approval hold is
// pending, rejected or expired (#4249, ADR-067 Decision 5). A re-evaluation (a
// step gate that does not return the cached decision, a checkpoint resume) has
// no approver, so it can never clear, overwrite or reset a hold, nor reopen
// the workflow a rejection or an expiry aborted. The handlers map it to HTTP
// 409 with APIError.Code == ErrorCodeApprovalHold.
type ApprovalHoldError struct {
	WorkflowID string
	StepID     string
	Status     ApprovalStatus
}

func (e *ApprovalHoldError) Error() string {
	return fmt.Sprintf("step %s holds approval %s; a re-evaluation cannot clear it", e.StepID, e.Status)
}

// holdsApproval reports whether an approval status is a hold a re-evaluation
// must not clear: pending (nobody has decided), rejected and expired (both
// abort the workflow and are terminal not-approved). Approved is not a hold,
// and a step with no approval status has none.
func holdsApproval(status *ApprovalStatus) bool {
	if status == nil {
		return false
	}
	switch *status {
	case ApprovalStatusPending, ApprovalStatusRejected, ApprovalStatusExpired:
		return true
	}
	return false
}

// refuseHeldStep returns an *ApprovalHoldError when the step's existing row
// holds an approval, nil otherwise (including when there is no row yet).
func refuseHeldStep(existing *WorkflowStep, workflowID, stepID string) error {
	if existing == nil || !holdsApproval(existing.ApprovalStatus) {
		return nil
	}
	return &ApprovalHoldError{WorkflowID: workflowID, StepID: stepID, Status: *existing.ApprovalStatus}
}

// validateIdempotencyKeyMatch implements the strict rules in technical-docs/
// WCP_RETRY_IDEMPOTENCY_WIRE_CONTRACT.md §5. existing is the row loaded via
// GetStepDecision (may be nil = no prior gate). suppliedKey is the key the
// caller passed on this /gate or /complete (empty string = omitted).
//
// Returns a non-nil *IdempotencyKeyMismatchError when the strict rules would
// reject, nil otherwise. No existing row ⇒ always OK (first gate call).
func validateIdempotencyKeyMatch(existing *WorkflowStep, suppliedKey, workflowID, stepID string) error {
	if existing == nil {
		return nil
	}
	var storedKey string
	if existing.IdempotencyKey != nil {
		storedKey = *existing.IdempotencyKey
	}
	// Both absent → match.
	if storedKey == "" && suppliedKey == "" {
		return nil
	}
	// Both present and equal → match.
	if storedKey != "" && storedKey == suppliedKey {
		return nil
	}
	// Any other combination: mismatch (prior had, now absent; prior absent, now has; different values).
	return &IdempotencyKeyMismatchError{
		WorkflowID:  workflowID,
		StepID:      stepID,
		ExpectedKey: storedKey,
		ReceivedKey: suppliedKey,
	}
}

// StepInputMismatchError is returned when an idempotent repeat /gate, or a
// first /gate whose read-back found another call's decision, presents a
// step_input or tool_context other than the one that decision was made over. The
// handler maps it to HTTP 409 with APIError.Code == ErrorCodeStepInputMismatch.
type StepInputMismatchError struct {
	WorkflowID     string
	StepID         string
	IdempotencyKey string
}

func (e *StepInputMismatchError) Error() string {
	return fmt.Sprintf("step content mismatch on %s/%s: the request presents step_input or tool_context other than the content the step's decision was made over", e.WorkflowID, e.StepID)
}

// validateStepInputMatch compares the stored step input with the one presented,
// as values: both are encoded by contract.ExactJSON, an absent or null input
// being {}. Input that cannot be compared is a mismatch.
func validateStepInputMatch(existing *WorkflowStep, presented map[string]interface{}, workflowID, stepID string) error {
	stored := map[string]interface{}{}
	if raw := bytes.TrimSpace(existing.StepInput); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		if err := json.Unmarshal(raw, &stored); err != nil {
			stored = nil
		}
	}
	if presented == nil {
		presented = map[string]interface{}{}
	}
	a, errA := contract.ExactJSON(stored)
	b, errB := contract.ExactJSON(presented)
	if stored != nil && errA == nil && errB == nil && bytes.Equal(a, b) {
		return nil
	}
	key := ""
	if existing.IdempotencyKey != nil {
		key = *existing.IdempotencyKey
	}
	return &StepInputMismatchError{WorkflowID: workflowID, StepID: stepID, IdempotencyKey: key}
}

// validateStepContentMatch compares everything a step presents as content with
// what the stored decision was made over: the step input on the step row
// (validateStepInputMatch) and the tool context on the step's gate checkpoint,
// which every fresh gate upserts with the request's tool context. The tool
// context is compared as values (contract.ExactJSON of its decoded form); an
// absent tool context matches only an absent one, and a stored tool context
// that cannot be decoded is a mismatch. A step whose gate checkpoint is missing
// (its write is best-effort) matches only a request with no tool context, so a
// tool step whose checkpoint was not written is refused rather than served:
// fail-closed, and `retry_policy: reevaluate` decides it afresh (#4249 row
// 5706152777).
//
// ON THE READ-BACK ARM (readBack) AN ABSENT STORED TOOL CONTEXT IS A MISMATCH
// whatever the request presents. There the persisted decision is another
// call's, and that call writes its checkpoint only after its own read-back, so
// an absent checkpoint says nothing about the tool context the decision was made
// over: a racer with no tool context must not read back a decision whose
// checkpoint has not landed yet. The idempotent arm reads a step whose gate
// finished, so there absent matches absent.
func (s *Service) validateStepContentMatch(ctx context.Context, existing *WorkflowStep, req *StepGateRequest, workflowID, stepID string, readBack bool) error {
	if err := validateStepInputMatch(existing, req.StepInput, workflowID, stepID); err != nil {
		return err
	}
	checkpoints, err := s.repo.ListCheckpoints(ctx, workflowID)
	if err != nil {
		return fmt.Errorf("failed to read the step's gate checkpoint to compare its tool context: %w", err)
	}
	var stored json.RawMessage
	for i := range checkpoints {
		if checkpoints[i].StepID == stepID {
			stored = checkpoints[i].ToolContext
			break
		}
	}
	raw := bytes.TrimSpace(stored)
	absentOnReadBack := readBack && (len(raw) == 0 || bytes.Equal(raw, []byte("null")))
	if !absentOnReadBack && toolContextMatches(stored, req.ToolContext) {
		return nil
	}
	key := ""
	if existing.IdempotencyKey != nil {
		key = *existing.IdempotencyKey
	}
	return &StepInputMismatchError{WorkflowID: workflowID, StepID: stepID, IdempotencyKey: key}
}

// toolContextMatches reports whether a stored tool context and a presented one
// are the same value.
func toolContextMatches(stored json.RawMessage, presented *ToolContext) bool {
	raw := bytes.TrimSpace(stored)
	storedAbsent := len(raw) == 0 || bytes.Equal(raw, []byte("null"))
	if presented == nil || storedAbsent {
		return presented == nil && storedAbsent
	}
	var storedValue, presentedValue any
	if err := json.Unmarshal(raw, &storedValue); err != nil {
		return false
	}
	encoded, err := json.Marshal(presented)
	if err != nil {
		return false
	}
	if err := json.Unmarshal(encoded, &presentedValue); err != nil {
		return false
	}
	a, errA := contract.ExactJSON(storedValue)
	b, errB := contract.ExactJSON(presentedValue)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// buildCachedResponse constructs a StepGateResponse from a previously persisted step decision.
// This supports idempotent retry semantics (#1414): same (workflow_id, step_id) returns the
// same decision without re-running the policy evaluator.
//
// Special case: if the original decision was require_approval but the step has since been
// approved, we return "allow" — the approval resolved the gate and the step can proceed.
// If rejected, we return "block" since the workflow was aborted.
//
// step must be the post-bump row (after BumpGateCountCached) so retry_context
// reflects the just-bumped counters. includePriorOutput is the caller's opt-in
// query param for Issue #1673 Phase 1.
func buildCachedResponse(step *WorkflowStep, workflowID, baseURL string, includePriorOutput bool) *StepGateResponse {
	decision := step.Decision
	reason := step.DecisionReason

	// Resolve approval state: approved require_approval → allow, rejected/expired → block
	if step.Decision == GateDecisionRequireApproval && step.ApprovalStatus != nil {
		switch *step.ApprovalStatus {
		case ApprovalStatusApproved:
			decision = GateDecisionAllow
			reason = "Previously approved: " + step.DecisionReason
		case ApprovalStatusRejected:
			decision = GateDecisionBlock
			reason = "Previously rejected: " + step.DecisionReason
		case ApprovalStatusExpired:
			// Auto-timeout — terminal not-approved, blocked like a reject but
			// distinct so it is never reported as a human rejection (#2654).
			decision = GateDecisionBlock
			reason = "Previously expired (approval timed out): " + step.DecisionReason
		}
	}

	// Reconstruct policy match details from stored JSON
	var policiesEvaluated, policiesMatched []PolicyMatch
	if step.PoliciesEvaluated != nil {
		_ = json.Unmarshal(step.PoliciesEvaluated, &policiesEvaluated)
	}
	if step.PoliciesMatched != nil {
		_ = json.Unmarshal(step.PoliciesMatched, &policiesMatched)
	}

	// Extract policy IDs from matched policies
	var policyIDs []string
	for _, pm := range policiesMatched {
		policyIDs = append(policyIDs, pm.PolicyID)
	}

	resp := &StepGateResponse{
		Decision:          decision,
		StepID:            step.StepID,
		DecisionID:        fmt.Sprintf("dec_%s_%s", workflowID, step.StepID),
		PolicyIDs:         policyIDs,
		Reason:            reason,
		PoliciesEvaluated: policiesEvaluated,
		PoliciesMatched:   policiesMatched,
		Cached:            true,
		DecisionSource:    "cached",
		RetryContext:      buildRetryContext(step, includePriorOutput),
	}

	// Include approval URL for pending require_approval decisions
	if step.Decision == GateDecisionRequireApproval &&
		step.ApprovalStatus != nil &&
		*step.ApprovalStatus == ApprovalStatusPending &&
		baseURL != "" {
		resp.ApprovalURL = fmt.Sprintf("%s/workflows/%s/steps/%s/approve",
			baseURL, workflowID, step.StepID)
	}

	return resp
}

// StepGate checks if a workflow step is allowed to proceed
// This is the core governance function - called before each step in an external workflow
func (s *Service) StepGate(ctx context.Context, workflowID string, stepID string, req *StepGateRequest, tenantID, orgID, userID, clientID string) (*StepGateResponse, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	// Get the workflow
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return nil, err
	}

	// Multi-tenant isolation: reject gate calls for workflows that don't
	// belong to the caller's tenant/org. Return 404-style error to avoid
	// leaking existence of other tenants' workflows.
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	// Check if workflow is in a terminal state
	if workflow.IsTerminal() {
		return nil, fmt.Errorf("workflow is in terminal state: %s", workflow.Status)
	}

	// Execution boundary semantics (#1414): default to idempotent retry behavior.
	// Same (workflow_id, step_id) returns the same decision unless the caller
	// explicitly requests a fresh evaluation via retry_policy=reevaluate.
	retryPolicy := req.RetryPolicy
	if retryPolicy == "" {
		retryPolicy = RetryPolicyIdempotent
	}

	// Always load existing step row up front (Issue #1673) so we can:
	//   1. Validate idempotency_key match before doing any work.
	//   2. Decide whether this is a first-call fresh eval or a retry.
	// Legacy behavior under retry_policy=idempotent called GetStepDecision
	// conditionally; with first-class retry_context we need the row anyway.
	existing, err := s.repo.GetStepDecision(ctx, workflowID, stepID)
	if err != nil {
		return nil, fmt.Errorf("failed to check cached decision: %w", err)
	}

	// Phase 2: idempotency_key validation. Strict rules per contract §5 —
	// supplied key must equal stored key (or both be absent). Handler maps
	// *IdempotencyKeyMismatchError to HTTP 409.
	if err := validateIdempotencyKeyMatch(existing, req.IdempotencyKey, workflowID, stepID); err != nil {
		return nil, err
	}

	// Idempotent cache lookup: return prior decision if step was already evaluated.
	// This MUST run before the pending-approval guard so that retrying the same
	// step that has a pending approval returns the cached require_approval decision
	// instead of an error. GateOverride (MAP confirm/step modes) bypasses the cache
	// because those modes have their own evaluator-level caching via sync.Map.
	if req.GateOverride != nil && req.GateEvaluator != nil {
		return nil, fmt.Errorf("a step gate takes a gate override or a gate evaluator, not both")
	}
	if retryPolicy == RetryPolicyIdempotent && req.GateOverride == nil && req.GateEvaluator == nil && existing != nil {
		// The cached decision was made over the step input it was gated with.
		// A retry presenting other input is refused, never served that decision
		// (#4249 row 5666236540), and neither is a retry with another tool
		// context (row 5706152777).
		if err := s.validateStepContentMatch(ctx, existing, req, workflowID, stepID, false); err != nil {
			return nil, err
		}
		// Bump gate_count + snapshot last_decision before returning the cached
		// response so retry_context reflects this call (Issue #1673 Phase 1).
		bumped, bumpErr := s.repo.BumpGateCountCached(ctx, workflowID, stepID)
		if bumpErr != nil {
			return nil, fmt.Errorf("failed to bump gate_count on cached retry: %w", bumpErr)
		}
		return buildCachedResponse(bumped, workflowID, s.baseURL, req.IncludePriorOutput), nil
	}

	// Every call past this point evaluates afresh and upserts the step row,
	// which would write a new decision and approval status over the hold
	// (#4249). ADR-067 Decision 5: a re-evaluation has no approver, so it
	// never clears a hold; it refuses, naming the hold. The refusal keys on the
	// EXISTING row, not on the request, so a GateOverride (the MAP confirm and
	// step holds are override-created) refuses exactly as reevaluate does.
	// This is wider than the ADR's requirement-bearing holds: it covers every
	// hold, typed requirement or policy or override.
	if err := refuseHeldStep(existing, workflowID, stepID); err != nil {
		return nil, err
	}

	// Check for pending approval on a DIFFERENT step.
	// If ANY step of the workflow holds a pending approval and the caller is
	// requesting a gate for a different step, block it: the workflow can't
	// advance past a pending approval boundary. Same-step retries were handled
	// above via the cache lookup and the hold refusal.
	//
	// #4249: this read only the LAST row by step_index. A step's row keeps its
	// index when it is re-gated, and an approved step can be held again by a
	// re-evaluation (it is not a hold, so the refusal above lets it through), so
	// an earlier step could be pending while a later row was last, and a gate
	// for a new step then advanced past it.
	for i := range workflow.Steps {
		other := workflow.Steps[i]
		if other.StepID != stepID && other.ApprovalStatus != nil && *other.ApprovalStatus == ApprovalStatusPending {
			return nil, fmt.Errorf("workflow has pending approval for step %s", other.StepID)
		}
	}

	// Build policy evaluation context
	stepInput := make(map[string]interface{})
	if req.StepInput != nil {
		stepInput = req.StepInput
	}

	gateCtx := &StepGateContext{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		Source:       workflow.Source,
		StepID:       stepID,
		StepName:     req.StepName,
		StepType:     req.StepType,
		StepInput:    stepInput,
		Model:        req.Model,
		Provider:     req.Provider,
		StepIndex:    workflow.CurrentStepIndex + 1,
		TenantID:     tenantID,
		OrgID:        orgID,
		UserID:       userID,
		// #3281 (ADR-060 #2989 P3b): the trust-gated caller email, threaded
		// through from StepGateRequest.Email (the handler populates it from
		// X-User-Email - see StepGateRequest.Email's doc). This is the ONLY
		// production construction site for StepGateContext; every other
		// StepGateContext{...} literal in the package is a test.
		Email:       req.Email,
		ClientID:    clientID,
		ToolContext: req.ToolContext,
		Requester:   req.Requester,
	}
	// Issue #1673 Phase 1: populate retry-context fields on the gate context
	// so policy conditions like step.gate_count > 1 work correctly on the
	// FRESH-eval path (including retry_policy=reevaluate and first-call).
	applyRetryContextToGate(gateCtx, existing, req.IdempotencyKey)

	// Evaluate policies (or use override for MAP confirm/step modes)
	var evaluation *StepGateEvaluation
	if req.GateOverride != nil {
		evaluation = OverrideEvaluation(*req.GateOverride)
	} else if req.GateEvaluator != nil {
		// The calling plane decides this gate (#4779): MAP confirm/step holds.
		evaluation = req.GateEvaluator.EvaluateStepGate(ctx, gateCtx)
	} else {
		evaluation = s.policyEvaluator.EvaluateStepGate(ctx, gateCtx)
	}
	if evaluation == nil {
		// An evaluator that answers nothing decided nothing: withheld.
		evaluation = unwiredPolicyEvaluator{}.EvaluateStepGate(ctx, gateCtx)
	}

	// Convert step input to JSON for storage
	stepInputJSON, _ := json.Marshal(stepInput)
	policiesEvaluatedJSON, _ := json.Marshal(evaluation.PoliciesEvaluated)
	policiesMatchedJSON, _ := json.Marshal(evaluation.PoliciesMatched)

	// Determine approval status for require_approval decisions
	var approvalStatus *ApprovalStatus
	if evaluation.Decision == GateDecisionRequireApproval {
		pending := ApprovalStatusPending
		approvalStatus = &pending
	}

	// Record the step decision. AddStep atomically bumps gate_count and
	// snapshots last_decision (Issue #1673), returning the post-write counter
	// state via its RETURNING clause so we can populate retry_context without
	// a follow-up read.
	var idempotencyKeyPtr *string
	if req.IdempotencyKey != "" {
		k := req.IdempotencyKey
		idempotencyKeyPtr = &k
	}
	step := &WorkflowStep{
		WorkflowID:        workflowID,
		StepID:            stepID,
		StepIndex:         gateCtx.StepIndex,
		StepName:          req.StepName,
		StepType:          req.StepType,
		Decision:          evaluation.Decision,
		DecisionReason:    evaluation.Reason,
		PoliciesEvaluated: policiesEvaluatedJSON,
		PoliciesMatched:   policiesMatchedJSON,
		ApprovalStatus:    approvalStatus,
		StepInput:         stepInputJSON,
		Model:             req.Model,
		Provider:          req.Provider,
		TokensIn:          req.TokensIn,
		TokensOut:         req.TokensOut,
		CostUSD:           req.CostUSD,
		IdempotencyKey:    idempotencyKeyPtr,
	}

	if err := s.repo.AddStep(ctx, step); err != nil {
		return nil, fmt.Errorf("failed to record step decision: %w", err)
	}

	// Concurrent safety (#1414 P3): after upserting, read back the persisted step
	// to return what actually landed in the DB. If two concurrent first-time calls
	// race past the cache check, the upsert deduplicates at the storage layer, but
	// one caller's evaluation may have been overwritten. Reading back ensures both
	// callers return the same decision — the one that persisted.
	persisted, err := s.repo.GetStepDecision(ctx, workflowID, stepID)
	if err != nil {
		return nil, fmt.Errorf("failed to read back step decision: %w", err)
	}
	if persisted != nil && persisted.Decision != evaluation.Decision {
		// The persisted decision is another call's. Returning it is only sound
		// when it was made over this call's content: a racing call with other
		// input would otherwise be answered with a decision its own input never
		// got (#4249 row 5666236540). The step row records the other content,
		// so this call is refused rather than answered with its own evaluation.
		if err := s.validateStepContentMatch(ctx, persisted, req, workflowID, stepID, true); err != nil {
			s.logger.Printf("[WorkflowControl] Concurrent race with other step input: workflow=%s step=%s (refused)",
				logutil.Sanitize(workflowID), logutil.Sanitize(stepID))
			return nil, err
		}
		s.logger.Printf("[WorkflowControl] Concurrent race detected: workflow=%s step=%s evaluated=%s persisted=%s (returning persisted)",
			logutil.Sanitize(workflowID), logutil.Sanitize(stepID),
			logutil.Sanitize(string(evaluation.Decision)), logutil.Sanitize(string(persisted.Decision)))
		return buildCachedResponse(persisted, workflowID, s.baseURL, req.IncludePriorOutput), nil
	}

	// Create step-gate checkpoint for safe resume.
	// Best-effort: checkpoint creation failure must not fail the step gate itself.
	cpType := CheckpointStepGate
	if evaluation.Decision == GateDecisionRequireApproval {
		cpType = CheckpointApprovalBoundary
	}
	// Serialize tool context for checkpoint storage
	var toolContextJSON json.RawMessage
	if req.ToolContext != nil {
		toolContextJSON, _ = json.Marshal(req.ToolContext)
	}
	cp := &Checkpoint{
		WorkflowID:        workflowID,
		StepID:            stepID,
		StepIndex:         gateCtx.StepIndex,
		StepType:          req.StepType,
		StepName:          req.StepName,
		CheckpointType:    cpType,
		GateDecision:      string(evaluation.Decision),
		GateReason:        evaluation.Reason,
		PoliciesEvaluated: policiesEvaluatedJSON,
		PoliciesMatched:   policiesMatchedJSON,
		StepInput:         stepInputJSON,
		ToolContext:       toolContextJSON,
		Model:             req.Model,
		Provider:          req.Provider,
		IsResumable:       evaluation.Decision != GateDecisionBlock,
		OrgID:             orgID,
		TenantID:          tenantID,
		UserID:            userID,
		ClientID:          clientID,
	}
	if cpErr := s.repo.CreateCheckpoint(ctx, cp); cpErr != nil {
		s.logger.Printf("[WorkflowControl] Warning: checkpoint creation failed for %s/%s: %v",
			workflowID, stepID, cpErr)
	}

	// Build response (Issue #1021: Include policy info in response;
	// Issue #1673 Phase 1: include retry_context from post-write state).
	//
	// Prefer `persisted` over `step` for retry_context so counters reflect
	// the actual DB state under concurrent-race conditions. `persisted` is
	// loaded after AddStep via GetStepDecision (above) and will include any
	// counter increments that landed from a racing call. In the common
	// non-race case `persisted` and `step` are equivalent. Falls back to
	// `step` defensively if `persisted` is nil (shouldn't happen — we just
	// wrote the row — but guards against transient read failure).
	rcStep := step
	if persisted != nil {
		rcStep = persisted
	}
	response := &StepGateResponse{
		Decision:          evaluation.Decision,
		StepID:            stepID,
		DecisionID:        fmt.Sprintf("dec_%s_%s", workflowID, stepID),
		PolicyIDs:         evaluation.PolicyIDs,
		Reason:            evaluation.Reason,
		ApprovalID:        evaluation.ApprovalID,
		ApprovalEnqueue:   evaluation.ApprovalEnqueue,
		PoliciesEvaluated: evaluation.PoliciesEvaluated,
		PoliciesMatched:   evaluation.PoliciesMatched,
		Engine:            evaluation.Engine,
		SubjectType:       evaluation.SubjectType,
		PolicyBundle:      evaluation.PolicyBundle,
		Cached:            false,
		DecisionSource:    "fresh",
		RetryContext:      buildRetryContext(rcStep, req.IncludePriorOutput),
	}

	// Add approval URL for require_approval decisions
	if evaluation.Decision == GateDecisionRequireApproval && s.baseURL != "" {
		response.ApprovalURL = fmt.Sprintf("%s/workflows/%s/steps/%s/approve",
			s.baseURL, workflowID, stepID)
	}

	s.logger.Printf("[WorkflowControl] Step gate: workflow=%s step=%s decision=%s reason=%s",
		logutil.Sanitize(workflowID), logutil.Sanitize(stepID), logutil.Sanitize(string(evaluation.Decision)), logutil.Sanitize(evaluation.Reason))

	// Audit log: step gate decision
	auditMeta := map[string]interface{}{
		"step_type":          req.StepType,
		"model":              req.Model,
		"provider":           req.Provider,
		"policies_evaluated": len(evaluation.PoliciesEvaluated),
		"policies_matched":   len(evaluation.PoliciesMatched),
		// Issue #1673: retry_context fields on audit trail.
		"gate_count":       step.GateCount,
		"completion_count": step.CompletionCount,
	}
	// #3281: the audit row previously recorded only the COUNTS above, so a
	// named refusal never reached it -- a fail-closed segment-resolution deny
	// carries PolicyIDs == ["segment_resolution_failed"] and
	// len(PoliciesMatched) == 0, which landed as "policies_matched": 0 and no
	// identifier at all. An operator (or an e2e assertion) could then only
	// string-match the human-readable reason, which is exactly what naming the
	// refusal was meant to avoid. Record the identifiers themselves, keyed
	// "policy_ids" to match the canonical decide/gateway audit detail builders
	// (agent/decision_handler.go buildDecisionAuditDetails). Omitted when
	// empty so an ordinary uneventful allow does not grow a null column.
	if len(evaluation.PolicyIDs) > 0 {
		auditMeta["policy_ids"] = evaluation.PolicyIDs
	}
	// #3408 sibling: the enqueue outcome belongs on the audit row for the same
	// reason policy_ids does. A `require_approval` row with
	// approval_enqueue="cap_reached" is a governed request that was held with
	// no reviewer surface; without this key that row is byte-identical to a
	// healthy hold and the only evidence is a log line on one pod. Key name
	// matches the `policy_details.approval_enqueue` #3514 stamps for the
	// policy-authored plane, so one query answers the question across planes.
	// Omitted when empty (no enqueue was attempted) so an ordinary allow does
	// not grow a null column.
	if evaluation.ApprovalEnqueue != "" {
		auditMeta["approval_enqueue"] = evaluation.ApprovalEnqueue
	}
	if req.ToolContext != nil {
		auditMeta["tool_name"] = req.ToolContext.ToolName
		auditMeta["tool_type"] = req.ToolContext.ToolType
	}
	// Issue #1673 Phase 2: record idempotency_key on every gate audit event.
	if step.IdempotencyKey != nil && *step.IdempotencyKey != "" {
		auditMeta["idempotency_key"] = *step.IdempotencyKey
	}
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		StepID:       stepID,
		StepName:     req.StepName,
		Operation:    "step_gate",
		Decision:     string(evaluation.Decision),
		Reason:       evaluation.Reason,
		TenantID:     tenantID,
		// #3281: OrgID was left unset here (unlike step_approved/
		// step_rejected below, which already populate it from
		// workflow.OrgID) - every step_gate audit row's org_id landed NULL,
		// including the fail-closed segment-resolution-failure deny this
		// issue adds, making it unfindable by the org-scoped query an
		// operator/e2e-suite would naturally write. Populated from the SAME
		// orgID parameter already bound above (#3065) - not re-derived.
		OrgID:    orgID,
		ClientID: clientID,
		UserID:   userID,
		// #3281: the step_gate verdict is now identity-DEPENDENT (segment
		// resolution keys on this email), so an audit row that omits it cannot
		// answer "which caller was this decided for" -- the same question
		// step_approved/step_rejected already answer by populating UserEmail.
		// req.Email is the trust-gated X-User-Email the handler read; empty
		// stays empty (the identity-absent org-only path), never defaulted
		// from the attribution-only userID.
		UserEmail: req.Email,
		Metadata:  auditMeta,
		// The anchored decision, under the plane's own label (PRD v11 §5.7).
		Plane:            evaluation.Plane,
		Engine:           evaluation.Engine,
		SubjectType:      evaluation.SubjectType,
		PolicyBundle:     evaluation.PolicyBundle,
		EngineDecisionID: evaluation.EngineDecisionID,
	})

	// Unified execution tracking
	s.trackExecution(ctx, "step_gate", func() error {
		return s.executionTracker.OnStepGate(ctx, workflowID, step)
	})

	// Webhook notification for require_approval decisions
	if evaluation.Decision == GateDecisionRequireApproval {
		s.fireWebhook(ctx, "step.approval_required", map[string]interface{}{
			"workflow_id":   workflowID,
			"workflow_name": workflow.WorkflowName,
			"step_id":       stepID,
			"step_name":     req.StepName,
			"step_type":     string(req.StepType),
			"approval_url":  response.ApprovalURL,
		}, tenantID, orgID)
	}

	return response, nil
}

// GetStep fetches a workflow_steps row with tenant-isolation enforced. Returns
// ErrWorkflowNotFound when the workflow exists but belongs to a different
// tenant / org — preventing existence side-channel leaks. Used by the approve
// handlers after a mutation to build a rich StepGateHTTPResponse (Issue #1677).
func (s *Service) GetStep(ctx context.Context, workflowID, stepID, tenantID, orgID string) (*WorkflowStep, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return nil, err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	return s.repo.GetStep(ctx, workflowID, stepID)
}

// GetWorkflowByPlanID resolves the WCP workflow backing a MAP plan. MAP confirm /
// step execution stores plan_id in workflow metadata so the plan-level HITL
// endpoints (/api/v1/plans/{id}/steps/{step_id}/approve|reject) can find the
// underlying WCP workflow and project rich responses (Issue #1677 Phase 1).
// Returns ErrWorkflowNotFound when no WCP workflow matches: no paused step
// exists for the plan (the in-memory MAP HITL flow callers once fell back to is
// retired, #4249 row 5774060413).
func (s *Service) GetWorkflowByPlanID(ctx context.Context, planID, tenantID, orgID string) (*Workflow, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", planID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByPlanID(ctx, planID)
	if err != nil {
		return nil, err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", planID, ErrWorkflowNotFound)
	}
	return workflow, nil
}

// ApproveStep approves a step that requires approval (Enterprise feature)
func (s *Service) ApproveStep(ctx context.Context, workflowID, stepID, tenantID, orgID, approvedBy, comment string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	// Multi-tenant isolation: verify the workflow belongs to the caller
	// before allowing approval. Without this check, any authenticated
	// client could approve any other tenant's pending step.
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	// #4249: an approval never lands on a workflow that has ended. A rejection
	// or an expiry aborts the workflow; approving a step of it afterwards would
	// leave nothing rejected for a resume to see.
	if workflow.IsTerminal() {
		return fmt.Errorf("cannot approve a step of a workflow in terminal state: %s", workflow.Status)
	}

	step, err := s.repo.GetStep(ctx, workflowID, stepID)
	if err != nil {
		return err
	}

	if step.Decision != GateDecisionRequireApproval {
		return fmt.Errorf("step does not require approval")
	}

	if step.ApprovalStatus == nil || *step.ApprovalStatus != ApprovalStatusPending {
		return fmt.Errorf("step is not pending approval")
	}

	// #4254: a timed-out approval is a deny. The step's queue row records when
	// its approval stops being grantable, so an approval after that is refused
	// on every edition, before anything is written.
	if err := s.refuseLapsedApproval(ctx, workflow, stepID); err != nil {
		return err
	}

	// #4724: a step whose approval names a reviewer clause is approved only by
	// a verified reviewer the clause admits, and is recorded under that
	// reviewer's email, never a caller-chosen id or "system".
	if gated, err := s.checkStepReviewer(ctx, workflow, stepID, "approve"); err != nil {
		return err
	} else if gated {
		approvedBy = stepReviewerFrom(ctx).Email
	}

	if err := s.repo.UpdateStepApproval(ctx, workflowID, stepID, ApprovalStatusApproved, approvedBy, comment); err != nil {
		return fmt.Errorf("failed to approve step: %w", err)
	}

	s.logger.Printf("[WorkflowControl] Step approved: workflow=%s step=%s by=%s",
		logutil.Sanitize(workflowID), logutil.Sanitize(stepID), logutil.Sanitize(approvedBy))

	// #3408: resolve the decide-plane mirror this step's gate wrote, so the
	// portal's Approvals badge stops counting a decision that has been made
	// and the Article 14 record shows the review concluding. Placed
	// immediately after the workflow_steps write and BEFORE the tracker /
	// audit / webhook side effects, so the two rows describing one decision
	// cannot be observed disagreeing for longer than one statement.
	s.resolveHITLMirror(ctx, workflow, stepID, string(ApprovalStatusApproved), approvedBy, comment)

	// v7.4.1 (Bug 1): re-sync the step to the unified execution tracker so
	// `/api/v1/unified/executions/{id}` reflects the terminal approval_status
	// + approved_by instead of the stale "pending" state that was recorded
	// when /gate first fired. Reads workflow_steps fresh via OnStepGate —
	// the tracker's AddStep is upsert on (execution_id, step_id).
	if s.executionTracker != nil {
		if freshStep, serr := s.repo.GetStep(ctx, workflowID, stepID); serr == nil {
			if terr := s.executionTracker.OnStepApproval(ctx, workflowID, freshStep); terr != nil {
				s.logger.Printf("[WorkflowControl] Warning: sync step approval to execution tracker failed: %v", terr)
			}
		}
	}

	// v7.4.1 (Bug 3): emit a workflow_step_approved row to audit_logs so the
	// portal audit page can surface the approver and the Compliance Summary
	// card counts the approval as allowed traffic. Prior releases only
	// logged to stdout + fired a webhook, which left the audit trail silent
	// on approve/reject decisions. Best-effort — a logger failure must not
	// fail the approval.
	// audit_logger maps UserEmail + UserRole into audit_logs columns and
	// pins UserID to 0 (workflow ops have no numeric user context). Don't
	// duplicate approvedBy into UserID — the email is the only identity.
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		StepID:       stepID,
		StepName:     step.StepName,
		Operation:    "step_approved",
		Decision:     "allow",
		Reason:       comment,
		TenantID:     workflow.TenantID,
		OrgID:        workflow.OrgID,
		ClientID:     workflow.ClientID,
		UserEmail:    approvedBy,
	})

	// Webhook notification (best-effort — get workflow for tenant context)
	if wf, wfErr := s.repo.GetByID(ctx, workflowID); wfErr == nil {
		s.fireWebhook(ctx, "step.approved", map[string]interface{}{
			"workflow_id": workflowID,
			"step_id":     stepID,
			"step_name":   step.StepName,
			"approved_by": approvedBy,
		}, wf.TenantID, wf.OrgID)
	}

	return nil
}

// RejectStep rejects a step that requires approval (Enterprise feature)
func (s *Service) RejectStep(ctx context.Context, workflowID, stepID, tenantID, orgID, rejectedBy, reason string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	// Multi-tenant isolation: verify ownership before allowing rejection.
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	step, err := s.repo.GetStep(ctx, workflowID, stepID)
	if err != nil {
		return err
	}

	if step.Decision != GateDecisionRequireApproval {
		return fmt.Errorf("step does not require approval")
	}

	if step.ApprovalStatus == nil || *step.ApprovalStatus != ApprovalStatusPending {
		return fmt.Errorf("step is not pending approval")
	}

	// #4724: a reject is a review too; the same clause decides who may give it.
	if gated, err := s.checkStepReviewer(ctx, workflow, stepID, "reject"); err != nil {
		return err
	} else if gated {
		rejectedBy = stepReviewerFrom(ctx).Email
	}

	if err := s.repo.UpdateStepApproval(ctx, workflowID, stepID, ApprovalStatusRejected, rejectedBy, reason); err != nil {
		return fmt.Errorf("failed to reject step: %w", err)
	}

	// When a step is rejected, abort the workflow
	abortErr := s.repo.Abort(ctx, workflowID, fmt.Sprintf("Step %s rejected by %s", stepID, rejectedBy))
	if abortErr != nil {
		s.logger.Printf("[WorkflowControl] Warning: failed to abort workflow after rejection: %v", abortErr)
	}

	s.logger.Printf("[WorkflowControl] Step rejected: workflow=%s step=%s by=%s",
		logutil.Sanitize(workflowID), logutil.Sanitize(stepID), logutil.Sanitize(rejectedBy))

	// #3408: same resolution on the reject path. A rejected workflow step
	// whose mirror stayed `pending` was the worse half of the defect - the
	// queue advertised an outstanding decision for a workflow that had
	// already been aborted.
	s.resolveHITLMirror(ctx, workflow, stepID, string(ApprovalStatusRejected), rejectedBy, reason)

	// v7.4.1 (Bug 1): re-sync to unified execution tracker — same rationale as
	// the approve path. workflow_steps now has approval_status=rejected and
	// the (shared) approved_by column holds the rejector identity that
	// projectApproverIdentity will route into rejected_by on read.
	if s.executionTracker != nil {
		if freshStep, serr := s.repo.GetStep(ctx, workflowID, stepID); serr == nil {
			if terr := s.executionTracker.OnStepApproval(ctx, workflowID, freshStep); terr != nil {
				s.logger.Printf("[WorkflowControl] Warning: sync step rejection to execution tracker failed: %v", terr)
			}
		}
		// v7.4.1 code-review fix: the step-level snapshot is now correct, but
		// `GetWorkflowStatus()` prefers the cached unified execution when one
		// exists, so the portal would still see the overall execution as
		// running/pending even though `repo.Abort(...)` just flipped the
		// workflow to aborted. Notify the tracker so execution_history /
		// execution_summaries catch up with the workflow-level status. Only
		// when the abort actually succeeded — otherwise we'd lie about the
		// workflow state in the unified view.
		if abortErr == nil {
			if terr := s.executionTracker.OnWorkflowAborted(ctx, workflowID,
				fmt.Sprintf("Step %s rejected by %s", stepID, rejectedBy)); terr != nil {
				s.logger.Printf("[WorkflowControl] Warning: sync workflow abort to execution tracker failed: %v", terr)
			}
		}
	}

	// v7.4.1 (Bug 3): emit a workflow_step_rejected row to audit_logs with
	// policy_decision=blocked so the portal audit log surfaces the rejector
	// identity and the row shows as Blocked traffic. See ApproveStep comment
	// above for the full rationale.
	// See ApproveStep comment above — UserID stays empty, identity lives in
	// UserEmail so audit_logs.user_email carries it.
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		StepID:       stepID,
		StepName:     step.StepName,
		Operation:    "step_rejected",
		Decision:     "block",
		Reason:       reason,
		TenantID:     workflow.TenantID,
		OrgID:        workflow.OrgID,
		ClientID:     workflow.ClientID,
		UserEmail:    rejectedBy,
	})

	// Webhook notification (best-effort)
	if wf, wfErr := s.repo.GetByID(ctx, workflowID); wfErr == nil {
		s.fireWebhook(ctx, "step.rejected", map[string]interface{}{
			"workflow_id": workflowID,
			"step_id":     stepID,
			"step_name":   step.StepName,
			"rejected_by": rejectedBy,
		}, wf.TenantID, wf.OrgID)
	}

	return nil
}

// ResumeWorkflow attempts to resume a workflow that was waiting for approval
func (s *Service) ResumeWorkflow(ctx context.Context, workflowID, tenantID, orgID string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return err
	}

	// Multi-tenant isolation: reject resume on workflows owned by another tenant.
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	if workflow.IsTerminal() {
		return fmt.Errorf("cannot resume workflow in terminal state: %s", workflow.Status)
	}

	// Check if there's a pending approval blocking the workflow.
	//
	// #4249: this read only the LAST row by step_index. A re-gated row keeps its
	// index and an approved step can be held again, so ANY step's hold blocks a
	// resume, as it blocks a gate for another step in StepGate.
	for i := range workflow.Steps {
		step := workflow.Steps[i]
		if step.ApprovalStatus == nil {
			continue
		}
		switch *step.ApprovalStatus {
		case ApprovalStatusPending:
			return fmt.Errorf("workflow has pending approval for step %s", step.StepID)
		case ApprovalStatusRejected:
			return fmt.Errorf("workflow step %s was rejected", step.StepID)
		case ApprovalStatusExpired:
			return fmt.Errorf("workflow step %s expired (approval timed out)", step.StepID)
		}
	}
	// A require_approval row with no approval status is not written by any gate
	// (it writes pending); it is refused as pending, as it was.
	for i := range workflow.Steps {
		if workflow.Steps[i].Decision == GateDecisionRequireApproval && workflow.Steps[i].ApprovalStatus == nil {
			return fmt.Errorf("workflow has pending approval for step %s", workflow.Steps[i].StepID)
		}
	}

	s.logger.Printf("[WorkflowControl] Workflow resumed: %s", logutil.Sanitize(workflowID))
	return nil
}

// AbortWorkflow aborts a workflow, scoped to the caller's tenant and org.
func (s *Service) AbortWorkflow(ctx context.Context, workflowID, reason, tenantID, orgID string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return err
	}

	// Multi-tenant isolation: reject abort on workflows owned by another tenant.
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	if workflow.IsTerminal() {
		return fmt.Errorf("workflow is already in terminal state: %s", workflow.Status)
	}

	if err := s.repo.Abort(ctx, workflowID, reason); err != nil {
		return fmt.Errorf("failed to abort workflow: %w", err)
	}

	s.logger.Printf("[WorkflowControl] Workflow aborted: %s reason=%s", logutil.Sanitize(workflowID), logutil.Sanitize(reason))

	// Audit log: workflow aborted
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		Operation:    "aborted",
		Reason:       reason,
		TenantID:     workflow.TenantID,
		OrgID:        workflow.OrgID, // #4312
		ClientID:     workflow.ClientID,
		UserID:       workflow.UserID,
	})

	// Unified execution tracking
	s.trackExecution(ctx, "workflow_aborted", func() error {
		return s.executionTracker.OnWorkflowAborted(ctx, workflowID, reason)
	})

	// Webhook notification
	s.fireWebhook(ctx, "workflow.aborted", map[string]interface{}{
		"workflow_id":   workflowID,
		"workflow_name": workflow.WorkflowName,
		"reason":        reason,
	}, workflow.TenantID, workflow.OrgID)

	return nil
}

// CompleteWorkflow marks a workflow as completed, scoped to the caller's tenant and org.
func (s *Service) CompleteWorkflow(ctx context.Context, workflowID, tenantID, orgID string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return err
	}

	// Multi-tenant isolation: reject complete on workflows owned by another tenant.
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	if workflow.IsTerminal() {
		return fmt.Errorf("workflow is already in terminal state: %s", workflow.Status)
	}

	// Check for pending approvals
	for _, step := range workflow.Steps {
		if step.Decision == GateDecisionRequireApproval &&
			step.ApprovalStatus != nil &&
			*step.ApprovalStatus == ApprovalStatusPending {
			return fmt.Errorf("cannot complete workflow with pending approval for step %s", step.StepID)
		}
	}

	if err := s.repo.Complete(ctx, workflowID); err != nil {
		return fmt.Errorf("failed to complete workflow: %w", err)
	}

	s.logger.Printf("[WorkflowControl] Workflow completed: %s", logutil.Sanitize(workflowID))

	// Audit log: workflow completed
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		Operation:    "completed",
		TenantID:     workflow.TenantID,
		OrgID:        workflow.OrgID, // #4312
		ClientID:     workflow.ClientID,
		UserID:       workflow.UserID,
		Metadata: map[string]interface{}{
			"steps_executed": len(workflow.Steps),
		},
	})

	// Unified execution tracking
	s.trackExecution(ctx, "workflow_completed", func() error {
		return s.executionTracker.OnWorkflowCompleted(ctx, workflowID)
	})

	// Webhook notification
	s.fireWebhook(ctx, "workflow.completed", map[string]interface{}{
		"workflow_id":    workflowID,
		"workflow_name":  workflow.WorkflowName,
		"steps_executed": len(workflow.Steps),
	}, workflow.TenantID, workflow.OrgID)

	return nil
}

// FailWorkflow marks a workflow as failed
func (s *Service) FailWorkflow(ctx context.Context, workflowID, reason, tenantID, orgID string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return err
	}

	// Multi-tenant isolation: reject fail on workflows owned by another tenant.
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	if workflow.IsTerminal() {
		return fmt.Errorf("workflow is already in terminal state: %s", workflow.Status)
	}

	if err := s.repo.Fail(ctx, workflowID, reason); err != nil {
		return fmt.Errorf("failed to fail workflow: %w", err)
	}

	s.logger.Printf("[WorkflowControl] Workflow failed: %s reason=%s", logutil.Sanitize(workflowID), logutil.Sanitize(reason))

	// Audit log: workflow failed
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		Operation:    "failed",
		Reason:       reason,
		TenantID:     workflow.TenantID,
		OrgID:        workflow.OrgID, // #4312
		ClientID:     workflow.ClientID,
		UserID:       workflow.UserID,
	})

	// Unified execution tracking
	s.trackExecution(ctx, "workflow_failed", func() error {
		return s.executionTracker.OnWorkflowFailed(ctx, workflowID, reason)
	})

	// Webhook notification
	s.fireWebhook(ctx, "workflow.failed", map[string]interface{}{
		"workflow_id":   workflowID,
		"workflow_name": workflow.WorkflowName,
		"reason":        reason,
	}, workflow.TenantID, workflow.OrgID)

	return nil
}

// ListWorkflows lists workflows with optional filters.
//
// #3065: the tenancy filters are NOT optional. Both the Postgres repository
// (repository.go List — `if opts.TenantID != "" { conditions = append(...) }`)
// and the mock (mock_repository.go List) omit the predicate entirely when the
// value is empty, so an unscoped call returned every tenant's workflows. The
// same fail-open shape as the by-id compare, one layer down. Refuse the call
// instead of narrowing it silently: a caller with no tenancy has no listing.
func (s *Service) ListWorkflows(ctx context.Context, opts ListWorkflowsOptions) (*ListWorkflowsResponse, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, opts.TenantID, opts.OrgID)
	if scopeErr != nil {
		return nil, scopeErr
	}
	if err := tenantscope.ValidateRowKeys(opts.OrgID, opts.TenantID); err != nil {
		return nil, fmt.Errorf("cannot list workflows without an authenticated org and tenant: %w", err)
	}

	workflows, total, err := s.repo.List(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to list workflows: %w", err)
	}

	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}

	// Convert to response format
	responses := make([]WorkflowStatusResponse, len(workflows))
	for i, w := range workflows {
		responses[i] = w.ToStatusResponse()
	}

	hasMore := opts.Offset+len(workflows) < total

	return &ListWorkflowsResponse{
		Workflows: responses,
		Total:     total,
		Limit:     limit,
		Offset:    opts.Offset,
		HasMore:   hasMore,
	}, nil
}

// GetPendingApprovals returns steps awaiting approval for a tenant.
// #3065: an empty tenant is a denial, never a tenant-wide listing.
func (s *Service) GetPendingApprovals(ctx context.Context, tenantID, orgID string, limit int) ([]PendingApprovalResponse, error) {
	if err := requireTenant(tenantID); err != nil {
		return nil, err
	}
	ctx, err := bindWorkflowScope(ctx, tenantID, orgID)
	if err != nil {
		return nil, err
	}
	return s.repo.GetPendingApprovals(ctx, tenantID, limit)
}

// CountPendingApprovals returns the total number of pending approvals for a tenant
func (s *Service) CountPendingApprovals(ctx context.Context, tenantID, orgID string) (int, error) {
	if err := requireTenant(tenantID); err != nil {
		return 0, err
	}
	ctx, err := bindWorkflowScope(ctx, tenantID, orgID)
	if err != nil {
		return 0, err
	}
	return s.repo.CountPendingApprovals(ctx, tenantID)
}

// requireTenant is the fail-closed guard for the tenant-scoped listing
// surfaces in this package (#3065). They take a bare tenant id rather than a
// full scope because their SQL keys on tenant_id alone; the empty value used
// to disable the predicate and return every tenant's rows.
func requireTenant(tenantID string) error {
	trimmed := strings.TrimSpace(tenantID)
	if trimmed == "" || trimmed == tenantscope.UnownedOrgSentinel {
		return fmt.Errorf("cannot list approvals without an authenticated tenant: %w", tenantscope.ErrNoCallerScope)
	}
	return nil
}

// GetPendingPlanApprovals returns MAP-backed pending approvals for a tenant,
// optionally scoped to a specific plan_id. Each entry has PlanID populated.
// Issue #1680 — the MAP-plane counterpart to GetPendingApprovals.
func (s *Service) GetPendingPlanApprovals(ctx context.Context, tenantID, orgID, planIDFilter string, limit int) ([]PendingApprovalResponse, error) {
	if err := requireTenant(tenantID); err != nil {
		return nil, err
	}
	ctx, err := bindWorkflowScope(ctx, tenantID, orgID)
	if err != nil {
		return nil, err
	}
	return s.repo.GetPendingPlanApprovals(ctx, tenantID, planIDFilter, limit)
}

// CountPendingPlanApprovals returns the count of MAP-backed pending approvals
// for a tenant, optionally scoped to a specific plan_id.
func (s *Service) CountPendingPlanApprovals(ctx context.Context, tenantID, orgID, planIDFilter string) (int, error) {
	if err := requireTenant(tenantID); err != nil {
		return 0, err
	}
	ctx, err := bindWorkflowScope(ctx, tenantID, orgID)
	if err != nil {
		return 0, err
	}
	return s.repo.CountPendingPlanApprovals(ctx, tenantID, planIDFilter)
}

// MarkStepCompleted marks a step as completed after the external orchestrator executes it.
// The optional req carries post-execution metrics (tokens, cost, output) from the SDK.
// Validates idempotency_key match before writing (Issue #1673 Phase 2); mismatch returns
// *IdempotencyKeyMismatchError which handlers map to HTTP 409.
func (s *Service) MarkStepCompleted(ctx context.Context, workflowID, stepID string, req *StepCompleteRequest, tenantID, orgID string) error {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	// Get workflow for audit logging and ownership check
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return fmt.Errorf("failed to get workflow: %w", err)
	}

	// Multi-tenant isolation: reject step completion on workflows owned
	// by another tenant. Without this check, any authenticated client
	// could mark any other tenant's steps as completed (including injecting
	// fake cost/token metrics into audit logs).
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	// Issue #1673 Phase 2: idempotency_key validation. Strict rules per
	// contract §5 — key on complete must match key recorded on gate, or
	// both must be absent.
	suppliedKey := ""
	if req != nil {
		suppliedKey = req.IdempotencyKey
	}
	existing, err := s.repo.GetStepDecision(ctx, workflowID, stepID)
	if err != nil {
		return fmt.Errorf("failed to load step for idempotency check: %w", err)
	}
	if err := validateIdempotencyKeyMatch(existing, suppliedKey, workflowID, stepID); err != nil {
		return err
	}

	if err := s.repo.MarkStepCompleted(ctx, workflowID, stepID, req); err != nil {
		return fmt.Errorf("failed to mark step completed: %w", err)
	}

	// Find step name for audit log
	stepName := ""
	for _, step := range workflow.Steps {
		if step.StepID == stepID {
			stepName = step.StepName
			break
		}
	}

	// Audit log: step completed (Issue #1673 Phase 2: include idempotency_key).
	// If we got past validateIdempotencyKeyMatch with a non-empty key, it
	// matches the stored key by construction — we just need to record it.
	auditMeta := map[string]interface{}{}
	if suppliedKey != "" {
		auditMeta["idempotency_key"] = suppliedKey
	}
	s.logAudit(ctx, &WorkflowAuditEntry{
		WorkflowID:   workflowID,
		WorkflowName: workflow.WorkflowName,
		StepID:       stepID,
		StepName:     stepName,
		Operation:    "step_completed",
		TenantID:     workflow.TenantID,
		OrgID:        workflow.OrgID, // #4312
		ClientID:     workflow.ClientID,
		UserID:       workflow.UserID,
		Metadata:     auditMeta,
	})

	// Unified execution tracking
	s.trackExecution(ctx, "step_completed", func() error {
		return s.executionTracker.OnStepCompleted(ctx, workflowID, stepID, req)
	})

	return nil
}

// CleanupStaleWorkflows marks workflows as failed if they've been inactive too long
func (s *Service) CleanupStaleWorkflows(ctx context.Context, inactiveDuration time.Duration) (int, error) {
	// This is a placeholder for future implementation
	// Would query for workflows where updated_at < now - inactiveDuration
	// and status = in_progress, then mark them as failed
	return 0, nil
}

// --- Checkpoint operations ---

// GetCheckpoints returns all checkpoints for a workflow, ordered by step_index.
// Available to all tiers (Community can see checkpoints but not resume from them).
func (s *Service) GetCheckpoints(ctx context.Context, workflowID, tenantID, orgID string) (*CheckpointListResponse, error) {
	// #4773: every repository read is org-scoped from the context; without the
	// bound scope the read answered "workflow not found" for every workflow.
	ctx, scopeErr := bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return nil, err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	checkpoints, err := s.repo.ListCheckpoints(ctx, workflowID)
	if err != nil {
		return nil, fmt.Errorf("failed to list checkpoints: %w", err)
	}

	return &CheckpointListResponse{
		Checkpoints: checkpoints,
		WorkflowID:  workflowID,
	}, nil
}

// ResumeFromLastCheckpoint re-evaluates the workflow from its last resumable checkpoint.
// The step gate is called with retry_policy=reevaluate to get a fresh policy decision,
// reflecting any policy changes since the checkpoint was created.
// Available to Evaluation+ tiers.
//
// email is the trust-gated X-User-Email carried by THIS resume request (see
// resumeFromCheckpointInternal for why it is the live header and not the
// checkpoint's stored actor).
func (s *Service) ResumeFromLastCheckpoint(ctx context.Context, workflowID, tenantID, orgID, email string) (*ResumeFromCheckpointResponse, error) {
	// #4773: bound as ResumeFromCheckpoint binds it (see GetCheckpoints).
	ctx, scopeErr := bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return nil, err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	cp, err := s.repo.GetLastResumableCheckpoint(ctx, workflowID)
	if err != nil {
		return nil, fmt.Errorf("failed to get last checkpoint: %w", err)
	}
	if cp == nil {
		return nil, fmt.Errorf("no resumable checkpoint found for workflow %s", workflowID)
	}

	return s.resumeFromCheckpointInternal(ctx, workflow, cp, tenantID, orgID, email)
}

// ResumeFromCheckpoint re-evaluates a workflow from a specific checkpoint.
// Available to Enterprise tier only.
//
// email is the trust-gated X-User-Email carried by THIS resume request (see
// resumeFromCheckpointInternal).
func (s *Service) ResumeFromCheckpoint(ctx context.Context, workflowID string, checkpointID int64, tenantID, orgID, email string) (*ResumeFromCheckpointResponse, error) {
	var scopeErr error
	ctx, scopeErr = bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil {
		return nil, err
	}
	if !workflowBelongsTo(workflow, tenantID, orgID) {
		return nil, fmt.Errorf("%s: %w", workflowID, ErrWorkflowNotFound)
	}

	cp, err := s.repo.GetCheckpointByID(ctx, checkpointID)
	if err != nil {
		return nil, fmt.Errorf("failed to get checkpoint: %w", err)
	}
	if cp == nil {
		return nil, fmt.Errorf("checkpoint %d not found", checkpointID)
	}
	if cp.WorkflowID != workflowID {
		return nil, fmt.Errorf("checkpoint %d does not belong to workflow %s", checkpointID, workflowID)
	}
	// #3065 (F9): GetCheckpointByID is a bare `WHERE id = $1` on a SEQUENTIAL
	// int64 — there is no unguessability margin, and the row carries its own
	// org/tenant keys. Authorize the checkpoint row itself rather than relying
	// solely on the workflow_id cross-check above, so the by-id read is safe
	// on its own terms if a second caller is ever added.
	if err := (tenantscope.Scope{OrgID: orgID, TenantID: tenantID}).Authorize(cp.OrgID, cp.TenantID); err != nil {
		return nil, fmt.Errorf("checkpoint %d not found", checkpointID)
	}
	if !cp.IsResumable {
		return nil, fmt.Errorf("checkpoint %d is not resumable (step was blocked)", checkpointID)
	}

	return s.resumeFromCheckpointInternal(ctx, workflow, cp, tenantID, orgID, email)
}

// resumeFromCheckpointInternal handles the shared logic for resuming from any checkpoint.
//
// #3281 (ADR-060 #2989 P3b): a resume re-enters the SAME Service.StepGate
// evaluation as POST .../steps/{step_id}/gate, with retry_policy=reevaluate --
// i.e. it deliberately bypasses the decision cache to get a FRESH verdict
// "reflecting any policy changes since the checkpoint was created". If the
// caller identity is dropped on the way in, that fresh verdict is computed on
// the org-only path and every segment-scoped policy silently stops applying,
// so a step that /gate denies for this very caller is allowed through here.
// That is the identical bypass shape #3281 closes on the gate route, one route
// over, and it was measured live before this fix.
//
// email is therefore threaded from the LIVE resume request's trust-gated
// X-User-Email header, exactly as the gate handler reads it. It is deliberately
// NOT read back from the checkpoint's stored actor (cp.UserID): replaying the
// ORIGINAL caller's identity would evaluate user B's resume under user A's
// segment memberships, which is a fresh privilege-escalation surface rather
// than a fix. Empty stays the safe no-verified-identity input: org-only
// resolution, non-segment-scoped policies still enforce, never a bypass.
func (s *Service) resumeFromCheckpointInternal(ctx context.Context, workflow *Workflow, cp *Checkpoint, tenantID, orgID, email string) (*ResumeFromCheckpointResponse, error) {
	// If workflow is in a terminal state that's not aborted, we can't resume
	if workflow.Status == WorkflowStatusCompleted || workflow.Status == WorkflowStatusFailed {
		return nil, fmt.Errorf("cannot resume workflow in %s state", workflow.Status)
	}

	// #4249 (ADR-067 Decision 5): a resume re-evaluates, so it never reopens a
	// workflow a rejection or an expiry aborted, and never clears the hold on the
	// step it resumes. Both refusals come BEFORE the status reset below: a
	// refusal after it would leave an aborted workflow in_progress. The rejected
	// or expired step is looked for on the WHOLE workflow, not only the
	// checkpoint's step, because Enterprise resumes from any earlier checkpoint.
	// A workflow aborted for any other reason (a failure) has no such step and
	// resumes as before.
	if err := refuseResumeOverHold(workflow, cp); err != nil {
		return nil, err
	}

	// If workflow was aborted (e.g. after a failure), reset to in_progress for resume
	reset := false
	if workflow.Status == WorkflowStatusAborted {
		if err := s.repo.UpdateStatus(ctx, workflow.WorkflowID, WorkflowStatusInProgress); err != nil {
			return nil, fmt.Errorf("failed to reset workflow status: %w", err)
		}
		reset = true
	}

	// Reconstruct the full gate request from checkpoint context.
	// All fields must be restored because policies may match on any of them
	// (model, provider, tool_context, step_name, etc.).
	var stepInput map[string]interface{}
	if cp.StepInput != nil {
		_ = json.Unmarshal(cp.StepInput, &stepInput)
	}
	var toolContext *ToolContext
	if cp.ToolContext != nil {
		toolContext = &ToolContext{}
		_ = json.Unmarshal(cp.ToolContext, toolContext)
	}
	stepType := cp.StepType
	if stepType == "" {
		stepType = StepTypeToolCall // Fallback for checkpoints created before step_type was added
	}

	// Use the checkpoint's original user_id and client_id for actor attribution,
	// falling back to empty strings if the checkpoint predates those fields.
	resumeUserID := cp.UserID
	resumeClientID := cp.ClientID

	gateResp, err := s.StepGate(ctx, workflow.WorkflowID, cp.StepID, &StepGateRequest{
		StepName:    cp.StepName,
		StepType:    stepType,
		StepInput:   stepInput,
		Model:       cp.Model,
		Provider:    cp.Provider,
		ToolContext: toolContext,
		RetryPolicy: RetryPolicyReevaluate,
		// #3281: the resume request's own trust-gated identity, so the fresh
		// re-evaluation resolves segments the same way the gate route does.
		Email: email,
	}, tenantID, cp.OrgID, resumeUserID, resumeClientID)
	if err != nil {
		// #4249: a resume that is refused leaves the workflow as it found it.
		// A reset above is undone, so a refusal never leaves an aborted
		// workflow in_progress.
		if reset {
			if restoreErr := s.repo.UpdateStatus(ctx, workflow.WorkflowID, WorkflowStatusAborted); restoreErr != nil {
				s.logger.Printf("[WorkflowControl] Warning: resume of %s refused, and restoring its aborted status failed: %v",
					logutil.Sanitize(workflow.WorkflowID), restoreErr)
			}
		}
		return nil, fmt.Errorf("failed to re-evaluate step gate at checkpoint: %w", err)
	}

	// Increment resume count
	if err := s.repo.IncrementResumeCount(ctx, cp.ID); err != nil {
		s.logger.Printf("[WorkflowControl] Warning: failed to increment resume count for checkpoint %d: %v", cp.ID, err)
	}

	s.logger.Printf("[WorkflowControl] Resumed workflow %s from checkpoint step=%s (index=%d), new decision=%s",
		workflow.WorkflowID, cp.StepID, cp.StepIndex, gateResp.Decision)

	return &ResumeFromCheckpointResponse{
		WorkflowID:            workflow.WorkflowID,
		ResumedFromCheckpoint: cp.StepID,
		ResumedFromIndex:      cp.StepIndex,
		NewDecision:           string(gateResp.Decision),
		DecisionSource:        "fresh",
		ResumeCount:           cp.ResumeCount + 1,
		Message:               fmt.Sprintf("Workflow resumed from checkpoint at step %s (index %d)", cp.StepID, cp.StepIndex),
	}, nil
}

// refuseResumeOverHold returns an *ApprovalHoldError naming the first step of
// the workflow whose approval was rejected or expired, else the checkpoint's
// own step when it holds any approval, else nil. workflow.Steps is the row set
// GetByID loaded.
func refuseResumeOverHold(workflow *Workflow, cp *Checkpoint) error {
	for i := range workflow.Steps {
		status := workflow.Steps[i].ApprovalStatus
		if status != nil && (*status == ApprovalStatusRejected || *status == ApprovalStatusExpired) {
			return &ApprovalHoldError{WorkflowID: workflow.WorkflowID, StepID: workflow.Steps[i].StepID, Status: *status}
		}
	}
	// An aborted workflow is reset before the re-evaluation, so ANY held step
	// refuses here, not only the checkpoint's: the pending guard would refuse a
	// resume from an earlier checkpoint only after the reset.
	if workflow.Status == WorkflowStatusAborted {
		for i := range workflow.Steps {
			if holdsApproval(workflow.Steps[i].ApprovalStatus) {
				return &ApprovalHoldError{WorkflowID: workflow.WorkflowID, StepID: workflow.Steps[i].StepID, Status: *workflow.Steps[i].ApprovalStatus}
			}
		}
	}
	for i := range workflow.Steps {
		if workflow.Steps[i].StepID == cp.StepID {
			return refuseHeldStep(&workflow.Steps[i], workflow.WorkflowID, cp.StepID)
		}
	}
	return nil
}

// ErrApprovalExpired refuses an approval after its queue row's expiry. A
// timed-out approval is a deny (ADR-065), and the queue row is the record of
// when the approval times out (#4254).
var ErrApprovalExpired = errors.New("approval_expired")

// ErrApprovalHoldDecided is what a HITLMirrorResolver's StepMirrorExpiry wraps
// when the step has queue holds but none is pending and the newest is decided
// (#4249 row 5700138809). The step is held again on the workflow plane, but its
// new hold was never queued - the gate's approval_enqueue reported why (a cap,
// a database error, a refusal) - so there is no live hold an approval could
// decide. The approval is refused as not pending (409 NOT_PENDING); it is never
// judged by the decided hold's window. Until a hold is queued the step can only
// be rejected: a re-evaluation of a pending step queues one only where the gate
// admits it, and once #4349 refuses a pending step's re-evaluation nothing does
// (recovery path: #4249 row 5704136803).
var ErrApprovalHoldDecided = errors.New("the step's current approval hold was not queued (see the gate's approval_enqueue); its previous hold is already decided")

// ErrApprovalStateUnreadable refuses an approval whose queue row's expiry could
// not be read: approving without it could grant an approval that has already
// timed out (#4254).
var ErrApprovalStateUnreadable = errors.New("approval_state_unreadable")

// refuseLapsedApproval refuses an approval the step's queue row says has timed
// out, on every edition, before anything is written (#4254). The row is the
// source: the expiry is never recomputed from the policy. No resolver, or no
// row, declares no expiry, and the approval proceeds as it always has. A read
// that fails refuses, naming ErrApprovalStateUnreadable; the read's own error is
// logged and never returned, because it can carry driver detail.
func (s *Service) refuseLapsedApproval(ctx context.Context, workflow *Workflow, stepID string) error {
	if s.hitlMirror == nil {
		return nil
	}
	expiresAt, expired, found, err := s.hitlMirror.StepMirrorExpiry(ctx, workflow.OrgID, workflow.TenantID, workflow.WorkflowID, stepID)
	if errors.Is(err, ErrApprovalHoldDecided) {
		return fmt.Errorf("step is not pending approval on the approval queue: %w", err)
	}
	if err != nil {
		s.logger.Printf("[WorkflowControl] Step approval refused: workflow=%s step=%s: the approval's expiry could not be read: %v",
			logutil.Sanitize(workflow.WorkflowID), logutil.Sanitize(stepID), err)
		return fmt.Errorf("%w: the approval's expiry could not be read, so the step is not approved (fail-closed)", ErrApprovalStateUnreadable)
	}
	if !found {
		return nil
	}
	if expired || !expiresAt.After(time.Now()) {
		return fmt.Errorf("%w: the approval for step %s timed out at %s, and a timed-out approval is a deny",
			ErrApprovalExpired, stepID, expiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// CurrentApprovalID is the `approval_id` an approve/reject response projects
// for a step: the queue request id of the step's CURRENT hold (#4249 row
// 5700138809). A step held again after a decision has a row per hold, so the
// first hold's derived id would name a row the decision did not resolve.
//
// With no resolver, or no row for the step, it is the hold-1 id, which is what
// every response projected before a step could be held twice. A lookup that
// fails projects NO id rather than one that may name the wrong hold; the
// decision itself has already landed and is not affected. The lookup is scoped
// by the workflow row's organization and tenant.
func (s *Service) CurrentApprovalID(ctx context.Context, workflowID, stepID, tenantID, orgID string) string {
	if s.hitlMirror == nil {
		return DeriveHITLApprovalID(workflowID, stepID)
	}
	// The queue's RLS scope comes from the workflow row, as the mirror's
	// resolve does (resolveHITLMirror), never from the caller's headers: a
	// header that authorizes after trimming would scope the lookup to no row.
	// The workflow row itself is read under the caller's bound scope (#4773:
	// unbound, every read failed and no approval id was ever projected).
	ctx, scopeErr := bindWorkflowScope(ctx, tenantID, orgID)
	if scopeErr != nil {
		return ""
	}
	workflow, err := s.repo.GetByID(ctx, workflowID)
	if err != nil || !workflowBelongsTo(workflow, tenantID, orgID) {
		s.logger.Printf("[WorkflowControl] approval id for workflow=%s step=%s not projected: the workflow could not be read for its scope",
			logutil.Sanitize(workflowID), logutil.Sanitize(stepID))
		return ""
	}
	id, found, err := s.hitlMirror.CurrentHoldID(ctx, workflow.OrgID, workflow.TenantID, workflowID, stepID)
	if err != nil {
		s.logger.Printf("[WorkflowControl] approval id for workflow=%s step=%s not projected: the current hold could not be read: %v",
			logutil.Sanitize(workflowID), logutil.Sanitize(stepID), err)
		return ""
	}
	if !found {
		return DeriveHITLApprovalID(workflowID, stepID)
	}
	return id
}

// resolveHITLMirror is the single call site shape for the #3408 mirror
// resolution, shared by ApproveStep and RejectStep.
//
// Best-effort by design and by contract (see HITLMirrorResolver): the
// workflow-plane approval has ALREADY landed in workflow_steps when this runs,
// and failing the operator's request afterwards would leave the two rows
// disagreeing in the OTHER direction while telling the operator their approval
// did not happen. The resolver logs and counts its own failures - that is the
// #3509 lesson applied, not an exception to it: the refusal is recorded where
// an operator can see it, it just does not roll back a decision the operator
// already made.
//
// workflow is the ownership-verified record the caller already fetched, so the
// org/tenant scope the mirror's RLS wrap needs comes from the workflow row
// rather than from the caller's headers.
func (s *Service) resolveHITLMirror(ctx context.Context, workflow *Workflow, stepID, status, reviewerID, comment string) {
	if s.hitlMirror == nil || workflow == nil {
		return
	}
	s.hitlMirror.ResolveStepMirror(ctx, workflow.OrgID, workflow.TenantID,
		workflow.WorkflowID, stepID, status, reviewerID, comment)
}
