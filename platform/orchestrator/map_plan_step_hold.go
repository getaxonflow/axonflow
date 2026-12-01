// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/decision/contract"
	"axonflow/platform/orchestrator/planning"
	"axonflow/platform/orchestrator/workflow_control"
	"axonflow/platform/shared/anchoredenforcer"
)

// A CONFIRM OR STEP MODE STEP IS HELD BY THE REQUIREMENT THAT CHALLENGES IT (#4779).
//
// Confirm and step mode hold a multi-agent plan's steps on the workflow control
// plane. Before #4779 every such hold was an override that asked no policy (the
// mode's FLOOR), and the step was decided only when it ran, after the hold was
// released, where a challenge could only be refused. So a typed requirement, or
// its reviewer clause, never applied to a plan step: the floor's approval was
// anyone's to give, and a requirement's challenge failed the plan.
//
// Now the multi-agent plane decides each step when it is GATED, over the
// content it will run with (mapPlanStepContent):
//   - allow: the step is held by the mode's floor, exactly as before
//     (workflow_control.OverrideEvaluation), with no approval row;
//   - challenge: the step is held by the REQUIREMENT. Its hold is the step's
//     WCP approval row, built as the workflow step gate builds one
//     (stepHoldApprovalRequest), recording the requirement's clauses, its
//     requirement ids, the plan's requester and a binding digest of the step
//     as it was decided (mapPlanStepBinding). The reviewer clause applies on
//     that row when the step is approved (workflow_control.checkStepReviewer).
//     ONE approval: the requirement's hold subsumes the floor;
//   - block, or a decision the plane could not reach: the step is withheld at
//     its gate, and the plan fails.
//
// When the step RUNS it is decided again (ExecuteSingleStep). An allow runs it.
// A challenge runs it only by spending its requirement hold, once
// (queue.SpendStepHoldGrant): the step's own newest hold, approved by a person
// who is not the plan's requester, carrying this run's binding digest and
// requirement set. Anything else refuses the step and names why.
//
// A step held by the floor before this change (no approval row) is released as
// before: its run decides it, and an allow runs it.
//
// THE CONTENT AT THE GATE IS THE CONTENT AT THE RUN. mapPlanStepContent and
// mapPlanStepExecution are the one builder both call, and mapPlanStepBinding
// the one digest. On this path a step receives no earlier step's output: the
// resume runs each step with an empty input and an execution that carries no
// step results, so the content is the step's own definition rendered over
// nothing, at the gate and at the run alike. Should outputs ever be carried,
// the gate (which runs after the previous step's completion is recorded) and
// the run must both render them through this builder (#4812).

// planStepWorkflowKey carries the workflow-control workflow a confirm or step
// mode step belongs to, so ExecuteSingleStep names the step's holds.
type planStepWorkflowKey struct{}

// withPlanStepWorkflow installs the plan's bound workflow for the step run.
func withPlanStepWorkflow(ctx context.Context, workflowID string) context.Context {
	return context.WithValue(ctx, planStepWorkflowKey{}, workflowID)
}

func planStepWorkflowFrom(ctx context.Context) string {
	id, _ := ctx.Value(planStepWorkflowKey{}).(string)
	return id
}

// planStepExecContext is the input a confirm or step mode step runs with, at
// its gate and at its run: the resume carries none (see the file comment).
func planStepExecContext() map[string]interface{} {
	return map[string]interface{}{}
}

// mapPlanStepExecution is the execution a confirm or step mode step is decided,
// rendered and run for: the plan's organization and tenant, and the email and
// role of the caller the route bound (withResumePrincipal).
func mapPlanStepExecution(ctx context.Context, plan *planning.Plan) *WorkflowExecution {
	user := UserContext{OrgID: plan.OrgID, TenantID: plan.TenantID}
	if principal, ok := resumePrincipalFrom(ctx); ok {
		user.Email, user.Role = principal.Email, principal.Role
	}
	return &WorkflowExecution{ID: plan.PlanID, Status: "running", UserContext: user}
}

// mapPlanStepContent is THE ONE builder of what a confirm or step mode step
// presents: a copy of its input and the processor that runs it.
func mapPlanStepContent(engine *WorkflowEngine, step WorkflowStep, execContext map[string]interface{}) StepContent {
	input := make(map[string]interface{}, len(execContext))
	for k, v := range execContext {
		input[k] = v
	}
	return stepContentFor(engine, step, input)
}

// mapPlanStepBinding is THE ONE digest of a confirm or step mode step as it is
// decided: the plan, its workflow, the step's gate id and type, and the content
// the plane decides (mapStepContent, the same projection the decision is made
// over). The gate records it on the requirement hold and the run spends the
// hold only with an equal digest, so an approval is spent on the step it was
// asked for and nothing else.
func mapPlanStepBinding(plan *planning.Plan, workflowID string, stepIndex int, step WorkflowStep, content StepContent, execution *WorkflowExecution) (string, error) {
	query, err := mapStepContent(step, content, execution)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(struct {
		Plane      string `json:"plane"`
		OrgID      string `json:"org_id"`
		TenantID   string `json:"tenant_id"`
		PlanID     string `json:"plan_id"`
		WorkflowID string `json:"workflow_id"`
		StepGateID string `json:"step_gate_id"`
		StepType   string `json:"step_type"`
		Content    string `json:"content"`
		// The whole definition (#4816 R3): its function, connector,
		// operation, action, provider, model, output bound, schema and
		// timeout bind the approval as its content does.
		Step WorkflowStep `json:"step"`
	}{"map", plan.OrgID, plan.TenantID, plan.PlanID, workflowID, mapStepGateID(stepIndex, step), step.Type, query, step})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "map-step:" + hex.EncodeToString(sum[:]), nil
}

// mapPlanStepDecision is one decision of a confirm or step mode step, with
// what it was decided over and the step's binding.
type mapPlanStepDecision struct {
	result    *PolicyCheckResult
	content   StepContent
	execution *WorkflowExecution
	binding   string
}

// decideMapPlanStep decides a confirm or step mode step, at its gate or at its
// run: the same builder, the same decision, the same digest.
func decideMapPlanStep(ctx context.Context, plan *planning.Plan, workflowID string, stepIndex int, step WorkflowStep, engine *WorkflowEngine, execContext map[string]interface{}) mapPlanStepDecision {
	d := mapPlanStepDecision{
		content:   mapPlanStepContent(engine, step, execContext),
		execution: mapPlanStepExecution(ctx, plan),
	}
	d.result = mapStepPolicyCheck(ctx, step, d.content, d.execution)
	if d.result == nil {
		d.result = mapStepBlocked(anchoredenforcer.CauseEvaluation, "the policy check returned no decision for the step, so it is refused")
	}
	// A content that cannot be presented has already failed the decision
	// closed (mapStepDecide); the binding is then empty and spends nothing.
	d.binding, _ = mapPlanStepBinding(plan, workflowID, stepIndex, step, d.content, d.execution)
	return d
}

// THE REQUESTER of a plan step's approval is the person the step was gated
// for: the caller that executed the plan (its first gate) or resumed it (each
// next step's gate), by the authoritative email the route bound
// (withResumePrincipal), recorded on the hold row as request_context.requester
// (stepHoldApprovalRequest). A plan's stored user id is no identity: the plan
// route stores the bound principal's numeric id, which is always 0. The reviewer
// gate refuses the recorded requester at approve time (queue.CheckReviewer),
// and the spend excludes it, and its subject, from the row itself
// (queue.SpendStepHoldGrant), so the two refuse the same person.

// planStepExcluded is what a plan step's spend excludes beside the row's own
// requester: the workflow plane's reviewer when it names none, and the plan's
// client.
func planStepExcluded(plan *planning.Plan) []string {
	excluded := []string{"system"}
	if c := strings.TrimSpace(plan.ClientID); c != "" {
		excluded = append(excluded, c)
	}
	return excluded
}

// THE PLAN'S REQUESTER is its EXECUTOR, for every step (#4816 R3 round 2):
// the verified email of the caller that executed the plan, else its calling
// credential (workflow_control.GateRequester), decided once at execute and
// recorded on the plan's workflow (metadata planRequesterKey, written only at
// creation). Each step's hold records it, so the executor never approves a
// step of their own plan; the resumer is not excluded, so a reviewer who
// approves step N-1 and resumes may approve step N too.
const planRequesterKey = "plan_requester"

type planRequesterCtxKey struct{}

// withPlanRequester installs the plan's requester for its gates.
func withPlanRequester(ctx context.Context, requester string) context.Context {
	return context.WithValue(ctx, planRequesterCtxKey{}, strings.TrimSpace(requester))
}

func planRequesterFrom(ctx context.Context) string {
	r, _ := ctx.Value(planRequesterCtxKey{}).(string)
	return r
}

// planRequesterOf is the requester the executor recorded on the plan's
// workflow, or "" for a workflow from before #4816 (whose holds then record
// none, as before).
func planRequesterOf(metadata []byte) string {
	var m map[string]interface{}
	if len(metadata) == 0 || json.Unmarshal(metadata, &m) != nil {
		return ""
	}
	r, _ := m[planRequesterKey].(string)
	return strings.TrimSpace(r)
}

// planStepGateEmail is the authoritative email a plan step is gated for.
func planStepGateEmail(ctx context.Context) string {
	if principal, ok := resumePrincipalFrom(ctx); ok {
		return strings.TrimSpace(principal.Email)
	}
	return ""
}

// mapPlanStepGate decides one confirm or step mode gate on the multi-agent
// plane (workflow_control.StepGateRequest.GateEvaluator).
type mapPlanStepGate struct {
	executor    *MAPWCPExecutor
	plan        *planning.Plan
	stepIndex   int
	step        WorkflowStep
	engine      *WorkflowEngine
	execContext map[string]interface{}
	// decided is set when EvaluateStepGate has run: the plane's decision.
	decided *PolicyCheckResult
}

// EvaluateStepGate implements workflow_control.PolicyEvaluator for one gate.
func (g *mapPlanStepGate) EvaluateStepGate(ctx context.Context, sc *workflow_control.StepGateContext) *workflow_control.StepGateEvaluation {
	d := decideMapPlanStep(ctx, g.plan, sc.WorkflowID, g.stepIndex, g.step, g.engine, g.execContext)
	g.decided = d.result
	pr := d.result
	switch {
	case pr.Action == "allow" && pr.Allowed:
		// The mode's floor, as before #4779.
		return workflow_control.OverrideEvaluation(workflow_control.GateDecisionRequireApproval)
	case pr.Action == "require_approval":
		return g.holdByRequirement(ctx, sc, d)
	}
	return withAnchored(stepGateBlocked(pr.Reason, []string{pr.PolicyID}), pr)
}

// holdByRequirement holds the step with its requirement's own approval row.
func (g *mapPlanStepGate) holdByRequirement(ctx context.Context, sc *workflow_control.StepGateContext, d mapPlanStepDecision) *workflow_control.StepGateEvaluation {
	pr := d.result
	withhold := func(reason string) *workflow_control.StepGateEvaluation {
		blocked := *pr
		blocked.Action, blocked.Allowed, blocked.hold, blocked.Reason = "block", false, nil, reason
		g.decided = &blocked
		return withAnchored(stepGateBlocked(reason, []string{pr.PolicyID}), pr)
	}
	hold := pr.hold
	if hold == nil || hold.approval == nil {
		return withhold(string(contract.ReasonApprovalRequired) + ": the challenge carries no approval requirement to hold the step with")
	}
	// ONE PERSON, ONE APPROVAL, as on the request planes (#4369): one approved
	// row admits the step, so a requirement asking for more is not held.
	if total, clauses := countRequiredApprovals(hold.approval); total != 1 || clauses != 1 {
		return withhold(fmt.Sprintf("%s: the requirement asks for %d approvals across %d clauses, which the approval queue cannot count (#4369)", contract.ReasonApprovalRequired, total, clauses))
	}
	if len(hold.requirements) == 0 {
		return withhold(string(contract.ReasonApprovalRequired) + ": the challenge names no requirement, so no approval of it could admit the step")
	}
	if d.binding == "" {
		return withhold(string(contract.ReasonApprovalRequired) + ": the step's content cannot be bound, so no approval could be spent on it")
	}
	if g.executor == nil || g.executor.hitl == nil {
		return withhold(mapApprovalRequiresDurableRecord + ": no approval queue is wired to hold the step's requirement")
	}
	// THE EXECUTOR NEVER APPROVES THEIR OWN STEP (#4816 R3 round 3): a hold
	// that names no requester would admit them. A plan whose workflow records
	// no requester (one executed before the upgrade, or with unreadable
	// metadata) is withheld rather than held; it is executed again.
	if planRequesterFrom(ctx) == "" {
		return withhold(string(contract.ReasonApprovalRequired) + ": the plan records no requester, so no approval of this step could exclude the person who executed it; execute the plan again")
	}
	result := heldPolicyResult(hold.requirements, pr.PolicyID)
	result.hold = hold
	req := stepHoldApprovalRequest(sc, result, mapSeamScope.String())
	req.RequestContext[queue.ContextBindingDigest] = d.binding
	req.RequestContext["plan_id"] = g.plan.PlanID
	resp, err := g.executor.hitl.CreateApproval(ctx, req)
	switch {
	case errors.Is(err, errApprovalExpiredBeforeQueue):
		return withhold(approvalExpiredReason(hold.decisionID, hold.approval.ExpiresAt))
	case err != nil:
		_, reason := classifyEnqueueFailure(err)
		return withhold(string(contract.ReasonApprovalRequired) + ": the step's approval could not be queued: " + reason)
	case resp == nil:
		return withhold(string(contract.ReasonApprovalRequired) + ": the step's approval could not be queued")
	}
	// #4771: the hold is the first record on the approval's chain, written
	// once, when the row is created (a reused row was chained when it was).
	if resp.Enqueue == string(queue.OutcomeCreated) {
		queue.RecordReviewEvent(ctx, queue.ReviewEvent{Action: queue.ReviewHeld, OrgID: sc.OrgID, TenantID: sc.TenantID, RequestID: resp.ApprovalID})
	}
	reason := fmt.Sprintf("%s: requirement %s holds the step for an approval", contract.ReasonApprovalRequired, strings.Join(hold.requirements, ", "))
	eval := &workflow_control.StepGateEvaluation{
		Decision:          workflow_control.GateDecisionRequireApproval,
		Reason:            reason,
		PolicyIDs:         append([]string(nil), hold.requirements...),
		PoliciesEvaluated: stepGatePolicyMatches(hold.requirements, workflow_control.GateDecisionRequireApproval, reason),
		PoliciesMatched:   stepGatePolicyMatches(hold.requirements, workflow_control.GateDecisionRequireApproval, reason),
		ApprovalID:        resp.ApprovalID.String(),
		ApprovalEnqueue:   resp.Enqueue,
	}
	return withAnchored(eval, pr)
}

// withAnchored stamps the plane's anchored decision on a gate evaluation (PRD
// v11 §5.7).
func withAnchored(e *workflow_control.StepGateEvaluation, pr *PolicyCheckResult) *workflow_control.StepGateEvaluation {
	if pr != nil && pr.decided != nil {
		e.Plane, e.Engine, e.SubjectType, e.PolicyBundle, e.EngineDecisionID =
			pr.decided.Plane, pr.decided.Engine, pr.decided.SubjectType, pr.decided.PolicyBundle, pr.decided.DecisionID
	}
	return e
}

// countRequiredApprovals is how many approvals a requirement asks for in all,
// and across how many clauses (the request planes' requiredApprovals).
func countRequiredApprovals(a *contract.ApprovalRequirement) (total, clauses int) {
	for _, c := range a.AllOf {
		total += c.Quorum
	}
	return total, len(a.AllOf)
}

// gatePlanStep gates a confirm or step mode step on the multi-agent plane. A
// withheld step is a *mapStepWithheldError; the gate's response is returned
// otherwise.
func (e *MAPWCPExecutor) gatePlanStep(ctx context.Context, plan *planning.Plan, workflow *Workflow, workflowID string, stepIndex int, step WorkflowStep, engine *WorkflowEngine, tenantID, orgID, userID, clientID string) (*workflow_control.StepGateResponse, error) {
	gateType, err := mapStepTypeToWCP(step.Type)
	if err != nil {
		return nil, err
	}
	gate := &mapPlanStepGate{executor: e, plan: plan, stepIndex: stepIndex, step: step, engine: engine, execContext: planStepExecContext()}
	resp, err := e.wcpService.StepGate(ctx, workflowID, mapStepGateID(stepIndex, step), &workflow_control.StepGateRequest{
		StepName: step.Name,
		StepType: gateType,
		// The step's parts as written, recorded for the approver.
		StepInput:     mapHeldStepInput(step),
		GateEvaluator: gate,
		// The caller the step is gated for (its segments), and the plan's
		// executor, recorded as its hold's requester.
		Email:     planStepGateEmail(ctx),
		Requester: planRequesterFrom(ctx),
	}, tenantID, orgID, userID, clientID)
	if err != nil {
		return nil, err
	}
	if resp.Decision == workflow_control.GateDecisionBlock {
		decided := gate.decided
		if decided == nil {
			decided = mapStepBlocked(anchoredenforcer.CauseEvaluation, resp.Reason)
		}
		auditStepModeDecision(ctx, plan, workflow, step, decided)
		return nil, &mapStepWithheldError{step: step.Name, result: decided}
	}
	return resp, nil
}

// spendPlanStepHold admits a challenged step by spending its requirement hold,
// or says why it cannot. reviewer names who approved it on a spend.
func (e *MAPWCPExecutor) spendPlanStepHold(ctx context.Context, plan *planning.Plan, stepIndex int, step WorkflowStep, d mapPlanStepDecision) (reviewer string, refusal string) {
	workflowID := planStepWorkflowFrom(ctx)
	hold := d.result.hold
	if e.spendStepHold == nil || workflowID == "" || d.binding == "" || hold == nil || len(hold.requirements) == 0 {
		return "", stepModeApprovalRequiredReason()
	}
	actor := planStepGateEmail(ctx)
	outcome, spent, err := e.spendStepHold(ctx, queue.StepHoldGrantSpend{
		Grant: queue.GrantSpend{
			OrgID:         plan.OrgID,
			BindingDigest: d.binding,
			Excluded:      planStepExcluded(plan),
			ActorID:       actor,
			Plane:         mapSeamScope.String(),
		},
		Hold:           wcpStepHold(workflowID, mapStepGateID(stepIndex, step)),
		RequirementIDs: hold.requirements,
	})
	if err != nil {
		return "", fmt.Sprintf("%s: the step's approval could not be spent: %v", contract.ReasonEvaluationError, err)
	}
	if outcome == queue.GrantSpent {
		// #4771: the spend is on the approval's chain BEFORE the step runs.
		// The forward waits at most stepGateChainForwardTimeout (2.5s), the
		// most this adds to a step run; a lost forward is counted and logged
		// and never refuses the run a person approved.
		spendDecision := ""
		if d.result.decided != nil {
			spendDecision = d.result.decided.DecisionID
		}
		queue.RecordReviewEvent(ctx, queue.ReviewEvent{Action: queue.ReviewConsumed, OrgID: plan.OrgID, TenantID: spent.TenantID,
			RequestID: spent.RequestID, SpendDecisionID: spendDecision})
		return spent.ReviewerID, ""
	}
	return "", planStepGrantRefusal(outcome)
}

// planStepGrantRefusal is the reason a challenged step whose hold could not be
// spent is refused with.
func planStepGrantRefusal(o queue.GrantOutcome) string {
	why := map[queue.GrantOutcome]string{
		queue.GrantPending:              "approval_pending: the step's approval has not been decided",
		queue.GrantRejected:             "approval_rejected: the step's approval was rejected",
		queue.GrantExpired:              "approval_expired: the step's approval expired",
		queue.GrantConsumed:             "approval_consumed: the step's approval was already spent on a run of this step",
		queue.GrantBindingMismatch:      "bound_input_changed: the step's approval was given for other content or another requirement than the step runs with now",
		queue.GrantReviewerUnattributed: "approval_reviewer_unattributed: the step's approval names no person",
		queue.GrantReviewerExcluded:     "approval_reviewer_excluded: the step's approval was given by the party it was raised for",
	}[o]
	if why == "" {
		why = "approval_not_found: the step holds no approval of the requirement that challenges it"
	}
	return string(contract.ReasonApprovalRequired) + ": " + why
}

// SetRequirementHolds wires the queue a confirm or step mode step's
// requirement is held on and spent from (#4779). Without it a challenged step
// is withheld at its gate and refused at its run, as before.
func (e *MAPWCPExecutor) SetRequirementHolds(hitl HITLApprovalCreator, db *sql.DB) {
	e.hitl = hitl
	if db == nil {
		e.spendStepHold = nil
		return
	}
	e.spendStepHold = func(ctx context.Context, p queue.StepHoldGrantSpend) (queue.GrantOutcome, *queue.Spent, error) {
		return queue.SpendStepHoldGrant(ctx, db, p)
	}
}
