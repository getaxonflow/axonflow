// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"strings"
)

// THE HOSTED ROUTE CENSUS (#4835) is the single source of truth for what the
// Hosted paid gate meters. Before it, metering was decided by a seven-path
// switch, so the orchestrator routes the agent reverse-proxies (process, plan
// generate/execute/resume, workflow execute, provider test) and the agent's
// own OpenAI-compatible gateway ran model calls for a paid tenant with no
// governed event reserved: no monthly allowance, no per-minute check.
//
// Every route a Hosted tenant can reach is classed here, by method and path:
//
//   - execution: the route performs a governed operation carrying the
//     tenant's content or intent - a model call on their prompt, a tool or
//     connector action on their behalf, or continuing their workflow or plan.
//     Metered; an exact replay is refused (hostedReplayRefused); the
//     reservation is releasable only before the request was forwarded, and a
//     route with no forward marker keeps its row whatever happens.
//   - evaluation: deterministic policy evaluation. Metered; an exact replay is
//     answered again (hostedReplayIdempotent).
//   - handler_metered: evaluation whose handler reserves its own events,
//     because one request can carry several evaluations: AuthZEN's plural
//     envelope is N events for N entries, reserved in one transaction, all or
//     none (reserveHostedGovernanceEventBatch). Authentication does not
//     reserve for it; it hands the handler the paid-gate decision
//     (Client.hostedHandlerMeter). An exact replay is answered again.
//   - admin: CRUD, reads, and probes, listings, health checks and
//     integration setup, even when they make an outbound call: they are not
//     what the allowance sells. Not metered; bounded by the per-tenant admin
//     rate limit (#4839).
//   - exempt: not tenant-metered at all (health, billing, pre-auth, internal
//     service only, connector discovery, routes that meter inside the handler).
//
// Patterns are exact segments, `{x}` for any one segment, and a trailing `/**`
// for any suffix (including none). The FIRST matching entry wins, so specific
// entries come before the family default that follows them. A request no
// entry matches is not metered: TestHostedRouteCensusCoversEveryRoute walks
// every registration of the agent and the proxied orchestrator routes and
// fails on one the census does not resolve, so a new route is classed on
// purpose rather than by default.

type hostedMeterClass string

const (
	hostedClassUnclassified   hostedMeterClass = ""
	hostedClassExecution      hostedMeterClass = "execution"
	hostedClassEvaluation     hostedMeterClass = "evaluation"
	hostedClassHandlerMetered hostedMeterClass = "handler_metered"
	hostedClassAdmin          hostedMeterClass = "admin"
	hostedClassExempt         hostedMeterClass = "exempt"
)

// metered reports whether AUTHENTICATION reserves an event for the class. A
// handler_metered route is metered too, by its handler, so it is not here:
// reserving in authentication as well would count its request twice.
func (c hostedMeterClass) metered() bool {
	return c == hostedClassExecution || c == hostedClassEvaluation
}

// handlerMetered reports whether the route's handler reserves its own events.
func (c hostedMeterClass) handlerMetered() bool {
	return c == hostedClassHandlerMetered
}

type hostedRouteEntry struct {
	methods []string // empty = any method
	pattern string
	class   hostedMeterClass
	reason  string
}

var (
	hostedAnyMethod = []string(nil)
	hostedPostOnly  = []string{"POST"}
	hostedGetOnly   = []string{"GET"}
	hostedPutOnly   = []string{"PUT"}
)

// hostedEvaluationReason is the reason the evaluation routes metered in PR-B
// of #4835 carry: before it they evaluated policy with no event reserved.
const hostedEvaluationReason = "deterministic policy evaluation, metered (#4835 PR-B); an exact replay is answered again, and the row is kept"

var hostedRouteCensus = []hostedRouteEntry{
	// --- Preflight -------------------------------------------------------
	{[]string{"OPTIONS"}, "/**", hostedClassExempt, "CORS preflight is terminated before authentication (#3092); nothing runs"},

	// --- Health, metrics -------------------------------------------------
	{hostedAnyMethod, "/health/**", hostedClassExempt, "agent health"},
	{hostedGetOnly, "/metrics", hostedClassExempt, "agent metrics"},
	{hostedGetOnly, "/prometheus", hostedClassExempt, "Prometheus scrape"},
	{hostedGetOnly, "/mcp/health", hostedClassExempt, "MCP subsystem health; no connector call"},

	// --- Execution on the agent itself -----------------------------------
	{hostedPostOnly, "/api/request", hostedClassExecution, ""},
	{hostedPostOnly, "/mcp/resources/query", hostedClassExecution, ""},
	{hostedPostOnly, "/mcp/tools/execute", hostedClassExecution, ""},
	{hostedPostOnly, "/v1/chat/completions", hostedClassExecution, ""},
	{hostedGetOnly, "/mcp/connectors", hostedClassAdmin, "mcpListConnectorsHandler -> mcpRegistry.HealthCheck (mcp_handler.go:640, :654) health-checks every connector of the tenant, a connector call; admin under the refined rule (#4835), because a listing that health-checks connectors: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedGetOnly, "/mcp/connectors/{x}/health", hostedClassAdmin, "mcpConnectorHealthHandler -> mcpRegistry.HealthCheckSingle (mcp_handler.go:690-707), a connector call; admin under the refined rule (#4835), because a connector health probe: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},

	// --- Evaluation on the agent itself (metered) ------------------------
	{hostedPostOnly, "/api/policy/pre-check", hostedClassEvaluation, "policy evaluation, metered; it forwards nothing, so it has no forward marker and its row is kept (an evaluation reservation is never released)"},
	{hostedPostOnly, "/api/v1/decide/voice", hostedClassExempt, "the mode A voice intake (ADR-075 section 2, voice_intake_route_enterprise.go): never registered on Hosted. RegisterVoiceIntakeHandlers registers it only on a self-hosted Enterprise mode by allowlist, and refuses the Hosted public URL and a hosted-* backend profile (TestTheVoiceIntakeRouteRegistersOnlyOnSelfHostedEnterprise); Community registers nothing"},
	{hostedPostOnly, "/api/v1/decide", hostedClassEvaluation, "policy evaluation, metered; it forwards nothing, so it has no forward marker and its row is kept (an evaluation reservation is never released)"},
	{hostedPostOnly, "/api/v1/mcp/check-input", hostedClassEvaluation, "policy evaluation, metered; it forwards nothing, so it has no forward marker and its row is kept (an evaluation reservation is never released)"},
	{hostedPostOnly, "/api/v1/mcp/check-output", hostedClassEvaluation, "policy evaluation, metered; it forwards nothing, so it has no forward marker and its row is kept (an evaluation reservation is never released)"},

	// --- Evaluation metered in PR-B of #4835 -----------------------------
	{hostedPostOnly, "/api/v1/access/evaluation", hostedClassHandlerMetered, "AuthZEN evaluation (authzen_handler.go): handleAuthZENEvaluation reserves one event per entry (a singular envelope is one event) in one transaction, all or none, after the envelope is validated and before any entry is evaluated (reserveHostedGovernanceEventBatch); each entry delegates to handleDecide in-process, which does not re-enter authentication"},
	{hostedPostOnly, "/api/policies/test", hostedClassEvaluation, "policyTestHandler (run.go); " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/static-policies/test", hostedClassEvaluation, "HandleTestPattern (static_policy_api_handlers.go); " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/system-policies/test", hostedClassEvaluation, "HandleTestPattern (static_policy_api_handlers.go); " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/simulate", hostedClassEvaluation, "PolicySimulationHandler.SimulatePolicies (orchestrator policy_simulation_handler.go:90) evaluates the tenant's policies against sample input; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/impact-report", hostedClassEvaluation, "PolicySimulationHandler.ImpactReport (policy_simulation_handler.go:260) evaluates a policy against sample inputs; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/conflicts", hostedClassEvaluation, "PolicySimulationHandler.DetectConflicts (policy_simulation_handler.go:383) compares the tenant's policies; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/simulate/**", hostedClassEvaluation, "orchestrator policy simulation; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/impact-report/**", hostedClassEvaluation, "orchestrator impact report; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/conflicts/**", hostedClassEvaluation, "orchestrator conflict analysis; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/test", hostedClassEvaluation, "testPolicyHandler (orchestrator run.go:3188, legacy_policy_routes.go:51) -> dynamicPolicyEngine.EvaluateDynamicPolicies on a sample query, a dry run; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/policies/{x}/test", hostedClassEvaluation, "policyAPITestHandler (run.go:6491) -> the policy API's test of one stored policy against sample input; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/dynamic-policies/{x}/test", hostedClassEvaluation, "DynamicPolicyAPIHandler.handleTest (orchestrator dynamic_policy_handlers.go:420) -> service.TestPolicy evaluates one tenant policy against sample input; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/tenant-policies/{x}/test", hostedClassEvaluation, "DynamicPolicyAPIHandler.handleTest (dynamic_policy_handlers.go:420), as /dynamic-policies/{id}/test; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/budgets/check", hostedClassAdmin, "cost.Handler.CheckBudget (orchestrator cost/handlers.go:650) -> Service.CheckBudget (cost/service.go:469) reads the tenant's own budgets and spend and answers allow/deny; it runs no model. RULED 2026-11-29 by master on #4861: admin, not metered. It is a read of the tenant's own spend, not a governance decision over tenant content, and an SDK calls it before each model call, so metering it would charge a second event for every governed call. Bounded by the per-tenant admin rate limit (#4839)"},
	{hostedPostOnly, "/api/v1/workflows/{x}/steps/{x}/gate", hostedClassEvaluation, "WCP step gate: Service.StepGate evaluates the step through the PolicyEvaluator (WCPPolicyAdapter.EvaluateStepGate, wcp_policy_adapter.go:47) and runs no step; " + hostedEvaluationReason + "; the meter keys on the event id header, not the body's idempotency_key: an unchanged retry under the same event id is a meter replay (and retry_policy idempotent answers the gate's cached decision), while a retry that changes the body (retry_policy reevaluate, or new step_input) needs a new event id, else 409 hosted_event_id_conflict, and is a new metered evaluation"},
	{hostedPostOnly, "/api/v1/workflows/{x}/checkpoints/resume", hostedClassEvaluation, "WCP resume from the last checkpoint: Service.ResumeFromLastCheckpoint -> resumeFromCheckpointInternal (workflow_control/service.go:2046, :2134) re-runs Service.StepGate on the checkpoint's step, a policy evaluation; it runs no step and calls no model, tool or connector; " + hostedEvaluationReason},
	{hostedPostOnly, "/api/v1/workflows/{x}/checkpoints/{x}/resume", hostedClassEvaluation, "WCP resume from a checkpoint: Service.ResumeFromCheckpoint -> resumeFromCheckpointInternal (workflow_control/service.go:2076, :2134) re-runs Service.StepGate, as above; " + hostedEvaluationReason},

	// --- MAP (proxied to the orchestrator) -------------------------------
	{hostedPostOnly, "/api/v1/plan", hostedClassExecution, "planRequestHandler (orchestrator run.go:4738) -> PlanningEngine.GeneratePlan, whose query analysis calls the model"},
	{hostedPostOnly, "/api/v1/plan/execute", hostedClassExecution, "executePlanHandler (orchestrator run.go:4958) runs the plan: ExecuteWorkflow*, or mapWCPExecutor.ExecuteWithConfirm/ExecuteWithStep"},
	{hostedPostOnly, "/api/v1/plan/{x}/resume", hostedClassExecution, "resumePlanHandler (orchestrator run.go:5835) runs the next step: mapWCPExecutor.ExecuteSingleStep (run.go:6201)"},
	{hostedGetOnly, "/api/v1/plan/{x}", hostedClassAdmin, "getPlanStatusHandler reads a stored plan"},
	{[]string{"PUT"}, "/api/v1/plan/{x}", hostedClassAdmin, "updatePlanHandler -> planning.Service.UpdatePlan (planning/service.go:455): repository writes only"},
	{hostedPostOnly, "/api/v1/plan/{x}/cancel", hostedClassAdmin, "cancelPlanHandler -> planning.Service.CancelPlan (planning/service.go:346): a status write"},
	{hostedGetOnly, "/api/v1/plan/{x}/versions", hostedClassAdmin, "getPlanVersionsHandler reads stored versions"},
	{hostedPostOnly, "/api/v1/plan/{x}/rollback/{x}", hostedClassAdmin, "rollbackPlanHandler -> planning.Service.RollbackPlan (planning/service.go:595): restores a stored snapshot; runs nothing"},
	{hostedAnyMethod, "/api/v1/plan/**", hostedClassAdmin, "MAP plan family default; every orchestrator route here has its own entry above (census test)"},
	{hostedPostOnly, "/api/v1/plans/{x}/steps/{x}/approve", hostedClassAdmin, "mapStepApproveHandler -> tryApproveViaWCP -> workflow_control Service.ApproveStep (map_hitl_adapter.go:104, :240; workflow_control/service.go:1355): records the approval (UpdateStepApproval, audit row, step.approved webhook) and returns; it runs no step - execution continues only through POST /api/v1/plan/{id}/resume"},
	{hostedPostOnly, "/api/v1/plans/{x}/steps/{x}/reject", hostedClassAdmin, "mapStepRejectHandler -> tryRejectViaWCP -> Service.RejectStep (map_hitl_adapter.go:294, :495; workflow_control/service.go:1473): records the rejection; runs no step"},
	{hostedGetOnly, "/api/v1/plans/approvals/pending", hostedClassAdmin, "mapPendingApprovalsHandler lists pending approvals"},
	{hostedPostOnly, "/api/v1/plans/estimate", hostedClassAdmin, "estimatePlanCostHandler -> PlanningEngine.EstimatePlanCost (planning_engine.go:1218): a token-count estimate from the request's steps and provider status; no model call"},
	{hostedGetOnly, "/api/v1/plans/{x}/cost", hostedClassAdmin, "getPlanCostHandler estimates a stored plan's cost; no model call"},
	{hostedAnyMethod, "/api/v1/plans/**", hostedClassAdmin, "MAP plans family default; every orchestrator route here has its own entry above (census test)"},

	// --- Process (proxied) -----------------------------------------------
	{hostedPostOnly, "/api/v1/process", hostedClassExecution, "processRequestHandler runs the request (model, or an mcp-query connector call); a skip_llm body is classed by its route, not its body"},
	{hostedPostOnly, "/api/v1/process/**", hostedClassExecution, "the agent proxies the whole /api/v1/process prefix"},

	// --- Workflows (proxied) ---------------------------------------------
	{hostedPostOnly, "/api/v1/workflows/execute", hostedClassExecution, "executeWorkflowHandler (orchestrator run.go:4374) -> workflowEngine.ExecuteWorkflow"},
	{hostedGetOnly, "/api/v1/workflows/executions", hostedClassAdmin, "listWorkflowExecutionsHandler reads executions"},
	{hostedGetOnly, "/api/v1/workflows/executions/{x}", hostedClassAdmin, "getWorkflowExecutionHandler reads an execution"},
	{hostedGetOnly, "/api/v1/workflows/executions/{x}/hitl-status", hostedClassAdmin, "getHITLExecutionStatusHandler reads approval status"},
	{hostedGetOnly, "/api/v1/workflows/executions/tenant/{x}", hostedClassAdmin, "tenantWorkflowExecutionsHandler reads executions"},
	{hostedGetOnly, "/api/v1/workflows/approvals/pending", hostedClassAdmin, "WCP GetPendingApprovals lists pending approvals"},
	{hostedPostOnly, "/api/v1/workflows", hostedClassAdmin, "WCP CreateWorkflow registers a workflow an external orchestrator runs; it runs no step"},
	{hostedGetOnly, "/api/v1/workflows", hostedClassAdmin, "WCP ListWorkflows"},
	{hostedGetOnly, "/api/v1/workflows/{x}", hostedClassAdmin, "WCP GetWorkflow"},
	{hostedPostOnly, "/api/v1/workflows/{x}/complete", hostedClassAdmin, "WCP CompleteWorkflow: a status write"},
	{hostedPostOnly, "/api/v1/workflows/{x}/fail", hostedClassAdmin, "WCP FailWorkflow: a status write"},
	{hostedPostOnly, "/api/v1/workflows/{x}/abort", hostedClassAdmin, "WCP AbortWorkflow: a status write"},
	{hostedPostOnly, "/api/v1/workflows/{x}/resume", hostedClassAdmin, "WCP ResumeWorkflow -> Service.ResumeWorkflow (workflow_control/service.go:1587): checks no step is pending, rejected or expired and logs; no write of a step, no model, tool or connector call - the caller's own orchestrator runs the next step"},
	{hostedPostOnly, "/api/v1/workflows/{x}/steps/{x}/complete", hostedClassAdmin, "WCP MarkStepCompleted: records a step the caller ran"},
	{hostedPostOnly, "/api/v1/workflows/{x}/steps/{x}/approve", hostedClassAdmin, "WCP ApproveStep -> Service.ApproveStep (workflow_control/service.go:1355): UpdateStepApproval, HITL mirror, audit row, step.approved webhook; runs no step"},
	{hostedPostOnly, "/api/v1/workflows/{x}/steps/{x}/reject", hostedClassAdmin, "WCP RejectStep -> Service.RejectStep (workflow_control/service.go:1473): records the rejection and aborts; runs no step"},
	{hostedGetOnly, "/api/v1/workflows/{x}/checkpoints", hostedClassAdmin, "WCP GetCheckpoints reads checkpoints"},
	{hostedAnyMethod, "/api/v1/workflows/**", hostedClassAdmin, "workflow family default; every orchestrator route here has its own entry above (census test)"},

	// --- LLM providers (proxied) -----------------------------------------
	{hostedPostOnly, "/api/v1/llm-providers/{x}/test", hostedClassExecution, "handleTestProvider runs provider.Complete (llm_provider_api_handlers.go:532)"},
	{hostedGetOnly, "/api/v1/llm-providers/{x}/health", hostedClassAdmin, "handleProviderHealthMux -> Registry.HealthCheckSingle -> provider.HealthCheck (llm/registry.go:781); for a Bedrock provider (llmadapters/bedrock_adapter.go:237) and an SDK custom provider (llm/sdk/sdk.go:240) the health check runs a completion, a model call; admin under the refined rule (#4835), because a provider health probe; the orchestrator caches its result per tenant per provider for 60s (llmProviderHealthCache), so polling runs the completion at most once a minute: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedGetOnly, "/api/v1/llm-providers/status", hostedClassAdmin, "handleAllProvidersStatusMux -> Registry.HealthCheck (llm/registry.go:728) runs every owned provider's HealthCheck, a completion for Bedrock and SDK custom providers, as /health above; admin under the refined rule (#4835), because a provider status probe; each provider's result is cached per tenant for 60s as for /health: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{[]string{"GET", "POST"}, "/api/v1/llm-providers", hostedClassAdmin, "handleListOrCreate: provider CRUD"},
	{[]string{"GET", "PUT"}, "/api/v1/llm-providers/routing", hostedClassAdmin, "handleRoutingMux: routing config read/write"},
	{[]string{"GET", "PUT", "DELETE"}, "/api/v1/llm-providers/{x}", hostedClassAdmin, "handleGetUpdateDelete: provider CRUD"},
	{hostedAnyMethod, "/api/v1/llm-providers/**", hostedClassAdmin, "provider family default; every orchestrator route here has its own entry above (census test)"},

	// --- Exempt: billing, pre-auth, discovery ----------------------------
	{hostedPostOnly, "/api/v1/billing/checkout", hostedClassExempt, "billing management: a tenant must be able to pay"},
	{hostedPostOnly, "/api/v1/billing/status", hostedClassExempt, "billing management"},
	{hostedPostOnly, "/api/v1/billing/portal", hostedClassExempt, "billing management (Portal service credential)"},
	{hostedPostOnly, "/api/v1/billing/connector-packs", hostedClassExempt, "connector pack add-on billing (#4843): list, behind hostedPortalBillingAuth (Portal service credential), hosted_connector_pack_billing_enterprise.go"},
	{hostedPostOnly, "/api/v1/billing/connector-packs/{x}/add", hostedClassExempt, "connector pack add-on billing (#4843): add a pack to the subscription, behind hostedPortalBillingAuth (Portal service credential)"},
	{hostedPostOnly, "/api/v1/billing/connector-packs/{x}/cancel", hostedClassExempt, "connector pack add-on billing (#4843): cancel a pack, behind hostedPortalBillingAuth (Portal service credential)"},
	{hostedAnyMethod, "/api/v1/billing/stripe-webhook", hostedClassExempt, "Stripe webhook, authenticated by its signature, not a tenant; its other methods answer 405 (billing/register.go:97)"},
	{hostedGetOnly, "/billing/success", hostedClassExempt, "static checkout result page"},
	{hostedGetOnly, "/billing/canceled", hostedClassExempt, "static checkout result page"},
	{hostedAnyMethod, "/api/v1/register", hostedClassExempt, "pre-auth tenant registration"},
	{hostedAnyMethod, "/api/v1/recover/**", hostedClassExempt, "pre-auth credential recovery"},
	{hostedAnyMethod, "/api/v1/tenant/{x}/delete-request", hostedClassExempt, "tenant deletion request (emailed confirmation), not governed work"},
	{hostedAnyMethod, "/api/v1/tenant/{x}/delete-confirm", hostedClassExempt, "tenant deletion confirmation, not governed work"},
	{hostedGetOnly, "/.well-known/**", hostedClassExempt, "OAuth discovery metadata (RFC 9728 / RFC 8414)"},
	{hostedAnyMethod, "/api/v1/auth/**", hostedClassExempt, "the Portal login/session proxy; unauthenticated by design"},
	{hostedAnyMethod, "/mcp", hostedClassExempt, "MCP connector route (#4766): meters its own tools/call (meterConnectorCall, mcp_connector_trial_enterprise.go); metering the HTTP request too would count discovery and double-count calls"},
	{hostedAnyMethod, "/api/v1/mcp-server", hostedClassExempt, "MCP server JSON-RPC route: meters check_policy/check_output per tools/call inside mcpServerHandler; per-request metering would count initialize and tools/list"},

	// --- Exempt: internal service only, non-production --------------------
	{hostedPostOnly, "/api/v1/governed/model", hostedClassExempt, "internal service only: governedModelRequestHandler refuses without subject-bound internal-service auth (governed_model_handler.go:164) before it reaches the model path; no tenant credential is metered here"},
	{hostedGetOnly, "/api/v1/governed/model/readiness", hostedClassExempt, "internal service readiness"},
	{hostedGetOnly, "/api/v1/governed/model/status", hostedClassExempt, "internal service status"},
	{hostedPostOnly, "/api/v1/internal/decision-chain/step-gate-events", hostedClassExempt, "internal service only: the orchestrator's decision-chain writer (step_gate_chain_enterprise.go)"},
	{hostedPostOnly, "/api/v1/internal/outcomes/**", hostedClassExempt, "internal service only: hostedSquareDelegation requires AuthKindInternalService plus a subject (ee/platform/agent/action_gateway_hosted_enterprise.go:133-144), so a tenant credential never reaches the Square calls behind it and no tenant event is reserved"},
	{hostedPostOnly, "/api/v1/admin/outcomes/support-refund/cases/{x}/square-sandbox/grant", hostedClassAdmin, "routes.issueGrant -> HostedSquareActionService.IssueOneRunGrant -> SellerVerifier.VerifySeller (ee/platform/actiongateway/hosted_square_service.go:385-431, square_refund_connector.go:113-126) calls Square; a tenant admin with a per-user token reaches it (registered only when the Square sandbox send mode is enabled); admin under the refined rule (#4835), because integration setup: it verifies the Square seller once to issue a one-run grant; the refund itself runs on the internal outcome routes: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedPostOnly, "/api/v1/admin/outcomes/support-refund/cases/{x}/square-sandbox/grant/revoke", hostedClassAdmin, "RevokeOneRunGrant (hosted_square_service.go:433-452): a database write only"},
	{hostedAnyMethod, "/api/v1/admin/outcomes/**", hostedClassAdmin, "Hosted outcome admin family default; each registered route has its own entry above"},
	{hostedPostOnly, "/api/v1/dev/token", hostedClassExempt, "development token minting; refused in production"},
	{hostedPostOnly, "/api/v1/identity/caep/events", hostedClassExempt, "CAEP push receiver: identity provider events, authenticated by the SET signature"},

	// --- Admin on the agent itself ---------------------------------------
	{hostedAnyMethod, "/api/clients", hostedClassAdmin, "client CRUD"},
	{hostedPostOnly, "/api/audit/llm-call", hostedClassAdmin, "records a model call the client already made; runs no model"},
	{hostedAnyMethod, "/api/v1/connectors/refresh/**", hostedClassAdmin, "connector cache refresh (connector_refresh_api.go; tenant_connector_registry.go:287-385): cache eviction and Disconnect, no query or health check"},
	{hostedGetOnly, "/api/v1/connectors/cache/stats", hostedClassAdmin, "connector cache statistics"},
	{hostedAnyMethod, "/api/v1/policy-packs/**", hostedClassAdmin, "policy pack summary, approval pools and approvers"},
	{hostedAnyMethod, "/api/v1/hitl/**", hostedClassAdmin, "HITL queue reads and resolutions: ApproveRequest (hitl/service.go:398; ee/platform/agent/hitl/service.go:389) writes the status, history and audit and enqueues the caller's notify webhook; it resumes and runs nothing"},
	{hostedAnyMethod, "/api/v1/circuit-breaker/**", hostedClassAdmin, "circuit breaker state and config"},
	{hostedAnyMethod, "/api/v1/emergency-stop/**", hostedClassAdmin, "emergency stop trip/release"},
	{hostedGetOnly, "/api/v1/audit/chains/{x}/verify", hostedClassAdmin, "decision-chain verification read"},
	{hostedGetOnly, "/api/v1/audit/records/{x}/verify", hostedClassAdmin, "audit record verification read"},
	{hostedGetOnly, "/api/v1/audit/signing-key", hostedClassAdmin, "audit signing key read"},
	{hostedAnyMethod, "/api/v1/static-policies/**", hostedClassAdmin, "system policy CRUD and reads"},
	{hostedAnyMethod, "/api/v1/system-policies/**", hostedClassAdmin, "system policy CRUD and reads"},
	{hostedAnyMethod, "/api/v1/policy-overrides/**", hostedClassAdmin, "policy override list"},
	{hostedAnyMethod, "/api/v1/capabilities/**", hostedClassAdmin, "capability plane: discovery, and POST /{id}/invoke, which is inert - agentCapabilityPlane = capabilityplane.New(nil) (agent_capabilities_enterprise.go:24) has no capability registered, so invoke runs no executor; reclass as execution when one is registered"},
	{hostedPostOnly, "/v1/logs", hostedClassAdmin, "OTLP log ingest: stores telemetry the client sends"},
	{hostedPostOnly, "/v1/metrics", hostedClassAdmin, "OTLP metrics ingest: stores telemetry the client sends"},

	// --- Explicit POST/PUT under the proxied admin families (#4835 R3) ---
	// The orchestrator walk (TestHostedRouteCensusClassesEveryOrchestratorRouteExplicitly)
	// requires an explicit entry for every POST and PUT under a proxied prefix.
	{hostedPostOnly, "/api/v1/audit/search", hostedClassAdmin, "auditSearchHandler (orchestrator run.go:3546) searches the tenant's audit rows; a read; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/audit/tool-call", hostedClassAdmin, "auditToolCallHandler (run.go:3782) records a tool call the client already made; it runs no tool; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/audit/export", hostedClassAdmin, "auditExportHandler (audit_read_handlers.go:396) exports the tenant's audit rows; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/audit/report", hostedClassAdmin, "auditReportHandler (audit_read_handlers.go:852) builds a report from the tenant's audit rows; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/audit/summary", hostedClassAdmin, "auditSummaryRequestHandler (run.go:3666) aggregates the tenant's audit rows; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/budgets", hostedClassAdmin, "cost.Handler.CreateBudget (cost/handlers.go:71): budget CRUD; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/budgets/{x}", hostedClassAdmin, "cost.Handler.UpdateBudget (cost/handlers.go:226): budget CRUD; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/compliance/reports", hostedClassAdmin, "compliancereport Module.handleCollection -> Handler.createReport (compliancereport/wire.go:111, :143) queues a report over the tenant's stored evidence; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/evidence/export", hostedClassAdmin, "EvidenceExportHandler.ExportEvidence (evidence_export_handler.go:138) exports stored evidence; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/dynamic-policies", hostedClassAdmin, "DynamicPolicyAPIHandler.handleDynamicPolicies (dynamic_policy_handlers.go:102): tenant policy create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/dynamic-policies/import", hostedClassAdmin, "DynamicPolicyAPIHandler.handleImport (dynamic_policy_handlers.go:517): tenant policy import; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/dynamic-policies/{x}", hostedClassAdmin, "DynamicPolicyAPIHandler.handleDynamicPolicyByID (dynamic_policy_handlers.go:241): tenant policy update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/tenant-policies", hostedClassAdmin, "handleDynamicPolicies (dynamic_policy_handlers.go:102): tenant policy create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/tenant-policies/import", hostedClassAdmin, "handleImport (dynamic_policy_handlers.go:517): tenant policy import; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/tenant-policies/{x}", hostedClassAdmin, "handleDynamicPolicyByID (dynamic_policy_handlers.go:241): tenant policy update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/policies", hostedClassAdmin, "policyAPIListCreateHandler (run.go:6467, legacy_policy_routes.go:54): legacy policy create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/policies/import", hostedClassAdmin, "policyAPIImportHandler (run.go:6515): legacy policy import; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/policies/{x}", hostedClassAdmin, "policyAPIGetUpdateDeleteHandler (run.go:6477): legacy policy update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/typed-policies/validate", hostedClassAdmin, "TypedAuthoringRouteHandler.handleValidate (typed_authoring_route.go:546) validates a policy document; it persists nothing and decides no request; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/typed-policies/publish", hostedClassAdmin, "handlePublish (typed_authoring_route.go:612): typed policy publish; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/typed-policies/activate", hostedClassAdmin, "handleActivate (typed_authoring_route.go:879): typed policy activation; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/overrides", hostedClassAdmin, "createOverrideHandler (overrides_handler.go:212) answers the v11 session-override freeze; it writes nothing; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/unified/executions/{x}/cancel", hostedClassAdmin, "UnifiedExecutionHandler.CancelExecution (unified_execution_handler.go:432): a status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/webhooks", hostedClassAdmin, "webhooks Handler.createWebhook (webhooks/handlers.go:35) -> service.Create stores a subscription (integration setup); no delivery is sent; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/webhooks/{x}", hostedClassAdmin, "webhooks Handler.updateWebhook (webhooks/handlers.go:82): subscription update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/media-governance/config", hostedClassAdmin, "MediaGovernanceHandler.handleUpdateConfig (media_governance_handlers.go:77): configuration write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/export", hostedClassAdmin, "euaiact ExportHandler.handleExport (euaiact/wire.go:112): queues an export of stored records; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/conformity", hostedClassAdmin, "ConformityHandler.handleConformity (euaiact/wire.go:123): conformity assessment create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/euaiact/conformity/{x}", hostedClassAdmin, "handleConformityByIDWithMux (euaiact/wire.go:127): assessment update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/conformity/{x}/submit", hostedClassAdmin, "handleConformityActionWithMux (euaiact/wire.go:130): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/conformity/{x}/approve", hostedClassAdmin, "handleConformityActionWithMux (euaiact/wire.go:133): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/conformity/{x}/reject", hostedClassAdmin, "handleConformityActionWithMux (euaiact/wire.go:136): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/accuracy/record", hostedClassAdmin, "AccuracyHandler.handleRecordMetric (euaiact/wire.go:143) stores an accuracy metric the client measured; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/accuracy/bias", hostedClassAdmin, "AccuracyHandler.handleRecordBias (euaiact/wire.go:146) stores a bias metric the client measured; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/accuracy/alerts/{x}/acknowledge", hostedClassAdmin, "handleAlertActionWithMux (euaiact/wire.go:186): an alert status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/euaiact/accuracy/alerts/{x}/resolve", hostedClassAdmin, "handleAlertActionWithMux (euaiact/wire.go:187): an alert status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/registry", hostedClassAdmin, "masfeat RegistryHandler.handleRegistry (masfeat/wire.go:104): AI system registry create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/masfeat/registry/{x}", hostedClassAdmin, "handleRegistryByIDWithMux (masfeat/wire.go:106): registry update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/assessments", hostedClassAdmin, "AssessmentHandler.handleAssessments (masfeat/wire.go:109): FEAT assessment create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPutOnly, "/api/v1/masfeat/assessments/{x}", hostedClassAdmin, "handleAssessmentByIDWithMux (masfeat/wire.go:110): assessment update; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/assessments/{x}/submit", hostedClassAdmin, "handleAssessmentActionWithMux (masfeat/wire.go:111): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/assessments/{x}/approve", hostedClassAdmin, "handleAssessmentActionWithMux (masfeat/wire.go:112): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/assessments/{x}/reject", hostedClassAdmin, "handleAssessmentActionWithMux (masfeat/wire.go:113): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/killswitch/{x}/configure", hostedClassAdmin, "handleKillSwitchConfigureWithMux (masfeat/wire.go:117): kill-switch configuration write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/killswitch/{x}/trigger", hostedClassAdmin, "handleKillSwitchTriggerWithMux (masfeat/wire.go:118): kill-switch state write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/masfeat/killswitch/{x}/restore", hostedClassAdmin, "handleKillSwitchRestoreWithMux (masfeat/wire.go:119): kill-switch state write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/ojk/audit/export", hostedClassAdmin, "ojk AuditHandler.handleExport (ojk/wire.go:61) -> ExportAuditData exports stored audit rows; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/ojk/breach/notify", hostedClassAdmin, "handleBreachNotify -> submitBreachNotification -> SubmitBreachNotification (ojk/ojk_audit_export_handlers.go:97, :233; ojk_audit_export_service.go:374) records the tenant's breach notification (an INSERT); it sends nothing; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/ojk/breach/acknowledge", hostedClassAdmin, "handleBreachAcknowledge -> acknowledgeBreach (ojk/wire.go:68): records authority receipt, a status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/ojk/breach/evaluate-deadlines", hostedClassAdmin, "handleBreachEvaluateDeadlines -> EvaluateBreachDeadlines (ojk/ojk_audit_export_handlers.go:288; ojk_audit_export_service.go:514): an UPDATE of overdue breach statuses; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/ai-systems", hostedClassAdmin, "rbi RegistryHandler.handleAISystems (rbi/wire.go:208): AI system registry create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/validations", hostedClassAdmin, "ValidationHandler.handleValidations (rbi/wire.go:225): model validation record create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/incidents", hostedClassAdmin, "IncidentHandler.handleIncidents (rbi/wire.go:233): incident record create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/incidents/{x}/resolve", hostedClassAdmin, "handleIncidentResolveWithMux (rbi/wire.go:235): a status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/killswitches", hostedClassAdmin, "KillSwitchHandler.handleKillSwitches (rbi/wire.go:238): kill-switch create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/killswitches/{x}/deactivate", hostedClassAdmin, "handleKillSwitchDeactivateWithMux (rbi/wire.go:240): kill-switch state write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/reports", hostedClassAdmin, "BoardHandler.handleReports (rbi/wire.go:249): board report create from stored records; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/reports/{x}/submit", hostedClassAdmin, "handleReportSubmitWithMux (rbi/wire.go:251): a workflow status write; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/audit-exports", hostedClassAdmin, "AuditHandler.handleExports (rbi/wire.go:254): audit export request create; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/rbi/audit-exports/{x}/process", hostedClassAdmin, "handleAuditExportProcessWithMux (rbi/wire.go:256, :334) -> AuditExportService.ProcessExport (rbi/auditexport_service.go:144): collects stored audit data and writes the export file; admin: it runs no model, tool or connector call (#4835 R3)"},
	{hostedPostOnly, "/api/v1/sebi/audit/export", hostedClassAdmin, "sebi AuditHandler.handleExport (sebi/wire.go:76): exports stored audit rows; admin: it runs no model, tool or connector call (#4835 R3)"},

	// --- Admin families proxied to the orchestrator ----------------------
	{hostedAnyMethod, "/api/v1/tenant-policies/**", hostedClassAdmin, "tenant policy CRUD"},
	{hostedAnyMethod, "/api/v1/dynamic-policies/**", hostedClassAdmin, "tenant policy CRUD (legacy prefix)"},
	{hostedAnyMethod, "/api/v1/typed-policies/**", hostedClassAdmin, "typed policy authoring"},
	{hostedGetOnly, "/api/v1/connectors", hostedClassAdmin, "listConnectorsHandler health-checks every installed connector: connectorRegistry.HealthCheckSingle -> connector.HealthCheck (orchestrator connector_marketplace_handlers.go:177-180), a connector call; admin under the refined rule (#4835), because a listing that health-checks connectors: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedGetOnly, "/api/v1/connectors/{x}", hostedClassAdmin, "getConnectorDetailsHandler -> HealthCheckSingle (connector_marketplace_handlers.go:229), a connector call; admin under the refined rule (#4835), because a connector detail read with a health probe: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedPostOnly, "/api/v1/connectors/{x}/install", hostedClassAdmin, "installConnectorHandler -> connectorRegistry.Register -> connector.Connect (connector_marketplace_handlers.go:325; connectors/registry/registry.go:364-367) opens a live connection; admin under the refined rule (#4835), because integration setup: it opens the connection the tenant configured: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{[]string{"DELETE"}, "/api/v1/connectors/{x}/uninstall", hostedClassAdmin, "uninstallConnectorHandler -> Unregister -> connector.Disconnect: closes a connection, makes no call"},
	{hostedGetOnly, "/api/v1/connectors/{x}/health", hostedClassAdmin, "connectorHealthCheckHandler -> HealthCheckSingle (connector_marketplace_handlers.go:619-631), a connector call; admin under the refined rule (#4835), because a connector health probe: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedAnyMethod, "/api/v1/connectors/**", hostedClassAdmin, "connector family default; each orchestrator connector route has its own entry above"},
	{hostedAnyMethod, "/api/v1/cost/**", hostedClassAdmin, "cost controls"},
	{hostedAnyMethod, "/api/v1/budgets/**", hostedClassAdmin, "budgets"},
	{hostedAnyMethod, "/api/v1/usage/**", hostedClassAdmin, "usage reads"},
	{hostedAnyMethod, "/api/v1/pricing/**", hostedClassAdmin, "pricing reads"},
	{hostedAnyMethod, "/api/v1/executions/**", hostedClassAdmin, "execution replay reads"},
	{hostedAnyMethod, "/ui/executions/**", hostedClassAdmin, "execution viewer UI"},
	{hostedAnyMethod, "/api/v1/unified/executions/**", hostedClassAdmin, "unified execution reads and cancel"},
	{hostedAnyMethod, "/api/v1/audit/**", hostedClassAdmin, "audit search, export, reports"},
	{hostedAnyMethod, "/api/v1/overrides/**", hostedClassAdmin, "session overrides"},
	{hostedAnyMethod, "/api/v1/decisions/**", hostedClassAdmin, "decision reads and explanations"},
	{hostedAnyMethod, "/api/v1/policies/**", hostedClassAdmin, "legacy policy CRUD (simulate, impact-report and conflicts are classed above)"},
	{hostedAnyMethod, "/api/v1/evidence/**", hostedClassAdmin, "evidence export"},
	{hostedAnyMethod, "/api/v1/rbi/**", hostedClassAdmin, "RBI compliance module"},
	{hostedAnyMethod, "/api/v1/sebi/**", hostedClassAdmin, "SEBI compliance module"},
	{hostedAnyMethod, "/api/v1/ojk/**", hostedClassAdmin, "OJK compliance module"},
	{hostedAnyMethod, "/api/v1/masfeat/**", hostedClassAdmin, "MAS FEAT compliance module"},
	{hostedAnyMethod, "/api/v1/euaiact/**", hostedClassAdmin, "EU AI Act compliance module"},
	{hostedAnyMethod, "/api/v1/compliance/**", hostedClassAdmin, "unified compliance reports"},
	{hostedAnyMethod, "/api/v1/webhooks/**", hostedClassAdmin, "webhook subscriptions"},
	{hostedAnyMethod, "/api/v1/media-governance/**", hostedClassAdmin, "media governance config"},

	// --- Admin families proxied to the Portal ----------------------------
	{hostedPostOnly, "/api/v1/code-governance/prs", hostedClassAdmin, "CreatePR -> CreatePRFromCode (ee/platform/code-governance/handlers.go:131) opens a pull request through the Git provider's API, an outbound tool call; admin under the refined rule (#4835), because integration management on the tenant's own Git credentials: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{[]string{"DELETE"}, "/api/v1/code-governance/prs/{x}", hostedClassAdmin, "ClosePR (handlers.go:185) closes the pull request through the Git provider's API; admin under the refined rule (#4835), because integration management on the tenant's own Git credentials: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedPostOnly, "/api/v1/code-governance/prs/{x}/sync", hostedClassAdmin, "SyncPRStatus (handlers.go:212) reads the pull request from the Git provider's API; admin under the refined rule (#4835), because integration management on the tenant's own Git credentials: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedPostOnly, "/api/v1/code-governance/git-providers", hostedClassAdmin, "ConfigureGitProvider -> provider.ValidateCredentials (handlers.go:308) calls the Git provider's API; admin under the refined rule (#4835), because integration setup: it validates the tenant's own Git credentials: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedPostOnly, "/api/v1/code-governance/git-providers/validate", hostedClassAdmin, "ValidateGitProvider -> provider.ValidateCredentials (handlers.go:360) calls the Git provider's API; admin under the refined rule (#4835), because integration setup: it validates the tenant's own Git credentials: a probe, listing, health check or integration setup, not a governed operation carrying the tenant's content or intent, so not what the allowance sells; bounded by the per-tenant admin rate limit, #4839"},
	{hostedAnyMethod, "/api/v1/code-governance/**", hostedClassAdmin, "Portal code governance reads, metrics, export, provider delete"},
	{hostedAnyMethod, "/api/v1/portal/**", hostedClassAdmin, "Portal management"},
	{hostedAnyMethod, "/api/v1/git-providers/**", hostedClassAdmin, "Portal git provider config"},
}

// hostedRouteEntryFor returns the first census entry matching the request.
func hostedRouteEntryFor(method, path string) (hostedRouteEntry, bool) {
	segments := splitHostedPath(path)
	for _, entry := range hostedRouteCensus {
		if entry.matches(method, segments) {
			return entry, true
		}
	}
	return hostedRouteEntry{}, false
}

// hostedMeterClassFor is the census class of a request, or
// hostedClassUnclassified when no entry matches.
func hostedMeterClassFor(method, path string) hostedMeterClass {
	entry, ok := hostedRouteEntryFor(method, path)
	if !ok {
		return hostedClassUnclassified
	}
	return entry.class
}

func (e hostedRouteEntry) matchesMethod(method string) bool {
	if len(e.methods) == 0 {
		return true
	}
	for _, m := range e.methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

func (e hostedRouteEntry) matches(method string, path []string) bool {
	if !e.matchesMethod(method) {
		return false
	}
	pattern := splitHostedPath(e.pattern)
	rest := false
	if n := len(pattern); n > 0 && pattern[n-1] == "**" {
		pattern, rest = pattern[:n-1], true
	}
	if len(path) < len(pattern) || (!rest && len(path) != len(pattern)) {
		return false
	}
	for i, seg := range pattern {
		if seg == "{x}" {
			if path[i] == "" {
				return false
			}
			continue
		}
		if seg != path[i] {
			return false
		}
	}
	return true
}

// splitHostedPath splits "/a/b" into ["a", "b"]; "/" and "" are no segments.
// A trailing slash keeps its empty segment, so "/api/request/" is not
// "/api/request" (gorilla/mux does not route it there either: no StrictSlash).
func splitHostedPath(path string) []string {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}
