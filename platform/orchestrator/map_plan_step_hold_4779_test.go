// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/decision/contract"
	"axonflow/platform/orchestrator/planning"
	"axonflow/platform/orchestrator/workflow_control"
	"axonflow/platform/shared/anchoredenforcer"
)

// #4779: a confirm or step mode step is decided at its gate; a challenge holds
// it by its requirement's own approval row, and its run is admitted only by
// spending that row.

// The plan's second step renders the first step's output. On this path no
// output is carried (map_plan_step_hold.go), so the placeholder is presented
// as written, at the gate and at the run alike.
const requirementHoldPlanDef = `{"apiVersion":"v1","kind":"Workflow","metadata":{"name":"hold-4779"},"spec":{"steps":[` +
	`{"name":"fetch","type":"connector-call","statement":"SELECT 1"},` +
	`{"name":"report","type":"llm-call","prompt":"summarise {{steps.fetch.output.ok}}"}]}}`

// planExecutor is the person who executes the plan: the email the execute
// route binds as its principal. The plan itself stores what the route stores,
// the principal's numeric id, which is always "0" (#4816 R3 HIGH).
const planExecutor = "exec@corp.example"

// executorContext is what the execute route installs: the credential subject,
// the bound principal and the plan's requester (its verified executor).
var executorContextFn = executorContext

func executorContext() context.Context {
	return withPlanRequester(withResumePrincipal(mapSubjectContext(), UserContext{Email: planExecutor}), planExecutor)
}

// spendRecorder is the executor's spend, recorded, answering outcome.
type spendRecorder struct {
	mu      sync.Mutex
	calls   []queue.StepHoldGrantSpend
	outcome queue.GrantOutcome
	err     error
}

func (s *spendRecorder) spend(_ context.Context, p queue.StepHoldGrantSpend) (queue.GrantOutcome, *queue.Spent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, p)
	if s.err != nil {
		return "", nil, s.err
	}
	if s.outcome == queue.GrantSpent {
		return s.outcome, &queue.Spent{ReviewerID: "reviewer@corp.example", TenantID: "tenant_1", RequestID: spentRowID}, nil
	}
	return s.outcome, nil, nil
}

// holdRecorder records every approval row the gate writes.
type holdRecorder struct {
	mu   sync.Mutex
	reqs []*HITLApprovalRequest
	err  error
}

func (h *holdRecorder) CreateApproval(_ context.Context, req *HITLApprovalRequest) (*HITLApprovalResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqs = append(h.reqs, req)
	if h.err != nil {
		return nil, h.err
	}
	return &HITLApprovalResponse{ApprovalID: uuid.New(), Status: "pending", Enqueue: "created"}, nil
}

func (h *holdRecorder) last(t *testing.T) *HITLApprovalRequest {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reqs) == 0 {
		t.Fatal("the gate wrote no approval row")
	}
	return h.reqs[len(h.reqs)-1]
}

type planHoldFixture struct {
	*realResumeFixture
	engine *stepGateEnforcerDouble
	holds  *holdRecorder
	spends *spendRecorder
	err    error
	result *MAPWCPExecutionResult
}

// executeHeldPlan executes the requirement-hold plan in mode with the engine
// answering verdict, the gate writing approval rows to holds and the run
// spending through spends.
func executeHeldPlan(t *testing.T, planID, mode string, verdict func() contractVerdict, wire bool) *planHoldFixture {
	t.Helper()
	oldPlans, oldExec, oldWCP, oldEngine := planService, mapWCPExecutor, workflowControlService, workflowEngine
	t.Cleanup(func() {
		planService, mapWCPExecutor, workflowControlService, workflowEngine = oldPlans, oldExec, oldWCP, oldEngine
	})
	t.Setenv("DEPLOYMENT_MODE", "enterprise")
	f := &planHoldFixture{engine: withMAPEngine(t, verdict()), holds: newHoldRecorder(), spends: &spendRecorder{outcome: queue.GrantSpent}}

	planRepo := planning.NewMockRepository()
	planService = planning.NewService(planRepo)
	plan := &planning.Plan{OrgID: "org_1", TenantID: "tenant_1", PlanID: planID, Query: "q", Domain: "generic", UserID: "0",
		ClientID: "client-4779", ExecutionMode: mode, Status: planning.PlanStatusPending, WorkflowDefinition: json.RawMessage(requirementHoldPlanDef), Version: 1}
	if err := planRepo.SavePlan(context.Background(), plan); err != nil {
		t.Fatalf("save plan: %v", err)
	}
	if err := planRepo.MarkExecutingWithPendingBinding(context.Background(), planID); err != nil {
		t.Fatalf("mark executing: %v", err)
	}
	mock := workflow_control.NewMockRepository()
	svc := workflow_control.NewService(mock, nil, nil)
	workflowControlService = svc
	mapWCPExecutor = NewMAPWCPExecutor(svc, planService)
	if wire {
		mapWCPExecutor.hitl = f.holds
		mapWCPExecutor.spendStepHold = f.spends.spend
	}
	var ran []string
	engine := NewWorkflowEngine()
	for _, stepType := range []string{"connector-call", "llm-call"} {
		engine.stepProcessors[stepType] = namingStepProcessor{&ran}
	}
	workflowEngine = engine

	var wf Workflow
	if err := json.Unmarshal([]byte(requirementHoldPlanDef), &wf); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if mode == "confirm" {
		f.result, f.err = mapWCPExecutor.ExecuteWithConfirm(executorContextFn(), plan, &wf, "tenant_1", "org_1", "u", "c")
	} else {
		f.result, f.err = mapWCPExecutor.ExecuteWithStep(executorContextFn(), plan, &wf, "tenant_1", "org_1", "u", "c")
	}
	f.realResumeFixture = &realResumeFixture{planID: planID, repo: mock, mock: mock, ran: &ran}
	if f.err == nil {
		f.workflowID = f.result.WorkflowID
		if err := planService.BindExecutionWorkflow(context.Background(), planID, f.result.WorkflowID, "org-1"); err != nil {
			t.Fatalf("bind: %v", err)
		}
	}
	return f
}

type contractVerdict = anchoredenforcer.Verdict

// sequencedEnforcer answers its verdicts in order, then the last one again.
type sequencedEnforcer struct {
	mu       sync.Mutex
	verdicts []contractVerdict
}

func (s *sequencedEnforcer) Evaluate(_ context.Context, _ anchoredenforcer.Call) anchoredenforcer.Verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.verdicts[0]
	if len(s.verdicts) > 1 {
		s.verdicts = s.verdicts[1:]
	}
	return v
}

// answerInOrder makes the process enforcer answer verdicts in order.
func answerInOrder(t *testing.T, verdicts ...contractVerdict) {
	t.Helper()
	previous := orchestratorEnforcerInstance.Load()
	orchestratorEnforcerInstance.Store(&orchestratorEnforcerSlot{enforcement: &sequencedEnforcer{verdicts: verdicts}})
	t.Cleanup(func() { orchestratorEnforcerInstance.Store(previous) })
}

func (f *planHoldFixture) setVerdict(v contractVerdict) {
	f.engine.mu.Lock()
	f.engine.verdict = v
	f.engine.mu.Unlock()
}

func (f *planHoldFixture) lastSpend(t *testing.T) queue.StepHoldGrantSpend {
	t.Helper()
	f.spends.mu.Lock()
	defer f.spends.mu.Unlock()
	if len(f.spends.calls) == 0 {
		t.Fatal("the run spent no approval")
	}
	return f.spends.calls[len(f.spends.calls)-1]
}

// twoApprovals is a challenge whose requirement asks for two approvals.
func twoApprovals() contractVerdict {
	v := heldStepVerdict()
	v.Decision.Approval.AllOf[0].Quorum = 2
	return v
}

func blockedVerdict() contractVerdict {
	return stepGateVerdict(contract.StateDeny, contract.ReasonExplicitConstraint, contract.Determining{MatchedConstraints: []string{"deny-the-step"}})
}

// ALLOW: the mode's floor, exactly as before #4779, and no approval row.
func TestAConfirmStepThePlaneAllowsIsHeldByTheModesFloorAsBefore(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_floor", "confirm", allowedStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	row := f.row(t, "step_0_fetch")
	floor := workflow_control.OverrideEvaluation(workflow_control.GateDecisionRequireApproval)
	if approvalOf(row) != "pending" || row.Decision != floor.Decision || row.DecisionReason != floor.Reason {
		t.Fatalf("step_0_fetch = %s %s %q; want the floor's pending %s %q", approvalOf(row), row.Decision, row.DecisionReason, floor.Decision, floor.Reason)
	}
	if n := len(f.holds.reqs); n != 0 {
		t.Fatalf("the floor wrote %d approval rows; want none", n)
	}
	if f.engine.callCount() != 1 {
		t.Errorf("the gate decided %d times; want once", f.engine.callCount())
	}
	// Its run is released as before: the run's allow runs it, spending nothing.
	if w := resumeThePlan(t, f.planID); w.Code != http.StatusOK || strings.Join(*f.ran, ",") != "fetch" {
		t.Fatalf("resume: status %d ran %v body %s", w.Code, *f.ran, w.Body.String())
	}
	if n := len(f.spends.calls); n != 0 {
		t.Errorf("an allowed run spent %d approvals; want none", n)
	}
}

// CHALLENGE: the requirement's own row, with its terms, its requirement ids,
// the plan's requester and the step's binding.
func TestAConfirmStepARequirementChallengesIsHeldByTheRequirementsOwnRow(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_held", "confirm", heldStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	req := f.holds.last(t)
	rc := req.RequestContext
	if rc["plane"] != "map" || rc["step_id"] != "step_0_fetch" || rc["workflow_id"] != f.workflowID || rc["plan_id"] != f.planID {
		t.Errorf("the row names plane %v step %v workflow %v plan %v", rc["plane"], rc["step_id"], rc["workflow_id"], rc["plan_id"])
	}
	if rc["requester"] != planExecutor {
		t.Errorf("requester = %v; want the executor's email %s, never the plan's stored id", rc["requester"], planExecutor)
	}
	if reqs, _ := rc["requirements"].([]string); strings.Join(reqs, ",") != "wsp-approval-policy" {
		t.Errorf("requirements = %v; want [wsp-approval-policy]", rc["requirements"])
	}
	if _, ok := rc["approval_clauses"]; !ok {
		t.Error("the row carries no approval_clauses: the reviewer clause could not apply")
	}
	binding, _ := rc[queue.ContextBindingDigest].(string)
	if !strings.HasPrefix(binding, "map-step:") {
		t.Fatalf("binding_digest = %q; want the step's binding", binding)
	}
	row := f.row(t, "step_0_fetch")
	if approvalOf(row) != "pending" || row.Decision != workflow_control.GateDecisionRequireApproval || !strings.Contains(row.DecisionReason, "requirement wsp-approval-policy holds the step") {
		t.Fatalf("step_0_fetch = %s %s %q; want held by the requirement", approvalOf(row), row.Decision, row.DecisionReason)
	}

	// THE RUN SPENDS THE ROW, by the binding the gate recorded (one builder).
	w := resumeThePlan(t, f.planID)
	if w.Code != http.StatusOK || strings.Join(*f.ran, ",") != "fetch" {
		t.Fatalf("resume: status %d ran %v body %s", w.Code, *f.ran, w.Body.String())
	}
	p := f.lastSpend(t)
	if p.Grant.BindingDigest != binding {
		t.Errorf("the run spent binding %q; the gate recorded %q", p.Grant.BindingDigest, binding)
	}
	if strings.Join(p.RequirementIDs, ",") != "wsp-approval-policy" || p.Hold.StepID != "step_0_fetch" || p.Hold.WorkflowID != f.workflowID || p.Grant.OrgID != "org_1" {
		t.Errorf("spend = %+v", p)
	}
	// The spend excludes the row's own requester from the row
	// (queue.SpendStepHoldGrant); the caller adds the plan's client and the
	// workflow plane's unattributed reviewer.
	excluded := strings.Join(p.Grant.Excluded, ",")
	for _, want := range []string{"client-4779", "system"} {
		if !strings.Contains(excluded, want) {
			t.Errorf("the spend excludes %q; want %s excluded", excluded, want)
		}
	}
}

// THE SECOND STEP IS GATED AFTER THE FIRST HAS RUN, OVER THE CONTENT IT RUNS
// WITH: its gate's binding is the one its run spends.
func TestTheNextStepIsHeldAfterTheFirstRanAndItsRunSpendsTheSameBinding(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_two", "confirm", heldStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	first := f.holds.last(t).RequestContext[queue.ContextBindingDigest]
	if w := resumeThePlan(t, f.planID); w.Code != http.StatusOK {
		t.Fatalf("first resume: %d %s", w.Code, w.Body.String())
	}
	if n := len(f.holds.reqs); n != 2 {
		t.Fatalf("%d approval rows after the first step ran; want the second step's too", n)
	}
	next := f.holds.last(t)
	if next.RequestContext["step_id"] != "step_1_report" {
		t.Fatalf("the second row holds %v; want step_1_report", next.RequestContext["step_id"])
	}
	second := next.RequestContext[queue.ContextBindingDigest]
	if second == first {
		t.Fatal("the two steps share a binding: an approval of one could be spent on the other")
	}
	if w := resumeThePlan(t, f.planID); w.Code != http.StatusOK || strings.Join(*f.ran, ",") != "fetch,report" {
		t.Fatalf("second resume: status %d ran %v body %s", w.Code, *f.ran, w.Body.String())
	}
	if got := f.lastSpend(t); got.Grant.BindingDigest != second || got.Hold.StepID != "step_1_report" {
		t.Errorf("step 1's run spent %q on %s; its gate recorded %q on step_1_report", got.Grant.BindingDigest, got.Hold.StepID, second)
	}
}

// Every outcome but a spend refuses the run, names why, runs nothing and fails
// the plan.
func TestARequirementHeldStepThatCannotSpendItsApprovalIsRefused(t *testing.T) {
	for _, c := range []struct {
		outcome queue.GrantOutcome
		err     error
		want    string
	}{
		{queue.GrantPending, nil, "approval_pending"},
		{queue.GrantRejected, nil, "approval_rejected"},
		{queue.GrantExpired, nil, "approval_expired"},
		{queue.GrantConsumed, nil, "approval_consumed"},
		{queue.GrantBindingMismatch, nil, "bound_input_changed"},
		{queue.GrantReviewerUnattributed, nil, "approval_reviewer_unattributed"},
		{queue.GrantReviewerExcluded, nil, "approval_reviewer_excluded"},
		{queue.GrantNotFound, nil, "approval_not_found"},
		{"", errors.New("db down"), "could not be spent"},
	} {
		t.Run(string(c.outcome)+c.want, func(t *testing.T) {
			f := executeHeldPlan(t, "plan_4779_refused", "confirm", heldStepVerdict, true)
			if f.err != nil {
				t.Fatalf("execute: %v", f.err)
			}
			f.spends.outcome, f.spends.err = c.outcome, c.err
			w := resumeThePlan(t, f.planID)
			if w.Code != http.StatusForbidden || len(*f.ran) != 0 || !strings.Contains(w.Body.String(), c.want) {
				t.Fatalf("status %d ran %v body %s; want 403 naming %s and nothing run", w.Code, *f.ran, w.Body.String(), c.want)
			}
		})
	}
}

// With no spend wired a challenge at the run is refused as before #4779.
func TestAChallengedRunWithNoSpendIsRefusedAsBefore(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_unwired", "confirm", allowedStepVerdict, false)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	f.setVerdict(heldStepVerdict())
	w := resumeThePlan(t, f.planID)
	if w.Code != http.StatusForbidden || len(*f.ran) != 0 || !strings.Contains(w.Body.String(), "decided when it runs, after its hold was released") {
		t.Fatalf("status %d ran %v body %s; want the pre-#4779 refusal", w.Code, *f.ran, w.Body.String())
	}
}

// A STEP HELD BY THE FLOOR BEFORE THE UPGRADE (no approval row) whose run is
// now challenged spends nothing it could find: refused, never run.
func TestAFloorHeldStepWhoseRunIsChallengedIsRefused(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_floor_challenged", "confirm", allowedStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	f.setVerdict(heldStepVerdict())
	f.spends.outcome = queue.GrantNotFound
	w := resumeThePlan(t, f.planID)
	if w.Code != http.StatusForbidden || len(*f.ran) != 0 || !strings.Contains(w.Body.String(), "approval_not_found") {
		t.Fatalf("status %d ran %v body %s; want refused approval_not_found", w.Code, *f.ran, w.Body.String())
	}
}

// Every challenge the gate cannot hold by its requirement is withheld, never
// held by the floor instead.
func TestAChallengeTheGateCannotHoldIsWithheldNotFloored(t *testing.T) {
	for _, c := range []struct {
		name    string
		verdict func() contractVerdict
		wire    bool
		hitlErr error
		want    string
	}{
		{"a blocked step", blockedVerdict, true, nil, "deny-the-step"},
		{"two approvals asked (#4369)", twoApprovals, true, nil, "asks for 2 approvals across 1 clauses"},
		{"no approval queue wired", heldStepVerdict, false, nil, mapApprovalRequiresDurableRecord},
		{"the queue refused the row", heldStepVerdict, true, queue.ErrPendingCapReached, "could not be queued"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := executeHeldPlanWithHITLErr(t, "plan_4779_withheld", c.verdict, c.wire, c.hitlErr)
			var withheld *mapStepWithheldError
			if !errors.As(f.err, &withheld) || !strings.Contains(f.err.Error(), c.want) {
				t.Fatalf("execute = %v; want withheld naming %q", f.err, c.want)
			}
		})
	}
}

func executeHeldPlanWithHITLErr(t *testing.T, planID string, verdict func() contractVerdict, wire bool, hitlErr error) *planHoldFixture {
	t.Helper()
	if hitlErr == nil {
		return executeHeldPlan(t, planID, "confirm", verdict, wire)
	}
	// The recorder must refuse BEFORE the executor's first gate.
	prev := newHoldRecorder
	newHoldRecorder = func() *holdRecorder { return &holdRecorder{err: hitlErr} }
	t.Cleanup(func() { newHoldRecorder = prev })
	return executeHeldPlan(t, planID, "confirm", verdict, wire)
}

var newHoldRecorder = func() *holdRecorder { return &holdRecorder{} }

// A next step the plane withholds at its gate fails the plan (403).
func TestANextStepWithheldAtItsGateFailsThePlan(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_next_withheld", "confirm", allowedStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	// The first step's run is allowed; the gate of the next one blocks.
	answerInOrder(t, allowedStepVerdict(), blockedVerdict())
	w := resumeThePlan(t, f.planID)
	if w.Code != http.StatusForbidden || strings.Join(*f.ran, ",") != "fetch" || !strings.Contains(w.Body.String(), "Next step withheld by policy") {
		t.Fatalf("status %d ran %v body %s; want fetch run, then 403 for the next step", w.Code, *f.ran, w.Body.String())
	}
}

// STEP MODE: a first step a requirement challenges is held by its row, and the
// resume approves and runs it by spending the row.
func TestAStepModeFirstStepARequirementChallengesIsHeld(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_step", "step", heldStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	if f.result.Status != "awaiting_approval" || f.result.CurrentStep != 0 {
		t.Fatalf("step mode answered %s at step %d; want awaiting approval of step 0", f.result.Status, f.result.CurrentStep)
	}
	if row := f.row(t, "step_0_fetch"); approvalOf(row) != "pending" {
		t.Fatalf("step_0_fetch = %s; want pending on its requirement", approvalOf(row))
	}
	binding := f.holds.last(t).RequestContext[queue.ContextBindingDigest]
	if w := resumeThePlan(t, f.planID); w.Code != http.StatusOK || strings.Join(*f.ran, ",") != "fetch" {
		t.Fatalf("resume: status %d ran %v body %s", w.Code, *f.ran, w.Body.String())
	}
	if f.lastSpend(t).Grant.BindingDigest != binding {
		t.Error("step mode's first run spent another binding than its gate recorded")
	}
}

// A step-mode first step the plane allows runs ungated, as before.
func TestAStepModeFirstStepThePlaneAllowsRunsUngatedAsBefore(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_step_allow", "step", allowedStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	if f.result.CurrentStep != 1 {
		t.Fatalf("step mode answered step %d; want 1 (the first runs ungated)", f.result.CurrentStep)
	}
	if row := f.row(t, "step_0_fetch"); row != nil {
		t.Fatalf("an allowed first step was gated: %+v", row)
	}
}

// THE BINDING is one function of the plan, its workflow, the step and its
// content: any of them changing changes it.
func TestThePlanStepBindingNamesThePlanWorkflowStepAndContent(t *testing.T) {
	plan := &planning.Plan{OrgID: "o", TenantID: "t", PlanID: "p"}
	step := WorkflowStep{Name: "report", Type: "llm-call", Prompt: "summarise"}
	exec := &WorkflowExecution{}
	content := mapPlanStepContent(nil, step, planStepExecContext())
	base, err := mapPlanStepBinding(plan, "wf", 1, step, content, exec)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := mapPlanStepBinding(plan, "wf", 1, step, mapPlanStepContent(nil, step, planStepExecContext()), exec)
	if again != base {
		t.Fatal("the binding is not deterministic")
	}
	other := step
	other.Prompt = "summarise and send"
	variants := map[string]func() (string, error){
		"another plan": func() (string, error) {
			return mapPlanStepBinding(&planning.Plan{OrgID: "o", TenantID: "t", PlanID: "q"}, "wf", 1, step, content, exec)
		},
		"another workflow": func() (string, error) { return mapPlanStepBinding(plan, "wf2", 1, step, content, exec) },
		"another position": func() (string, error) { return mapPlanStepBinding(plan, "wf", 2, step, content, exec) },
		"other content": func() (string, error) {
			return mapPlanStepBinding(plan, "wf", 1, other, mapPlanStepContent(nil, other, planStepExecContext()), exec)
		},
		// The definition binds the approval beyond its content (#4816 R3).
		"another model": func() (string, error) {
			m := step
			m.Model = "another-model"
			return mapPlanStepBinding(plan, "wf", 1, m, mapPlanStepContent(nil, m, planStepExecContext()), exec)
		},
		"another function": func() (string, error) {
			m := step
			m.Function = "risk-calculator"
			return mapPlanStepBinding(plan, "wf", 1, m, mapPlanStepContent(nil, m, planStepExecContext()), exec)
		},
		"another timeout": func() (string, error) {
			m := step
			m.Timeout = "99s"
			return mapPlanStepBinding(plan, "wf", 1, m, mapPlanStepContent(nil, m, planStepExecContext()), exec)
		},
		"another org": func() (string, error) {
			return mapPlanStepBinding(&planning.Plan{OrgID: "o2", TenantID: "t", PlanID: "p"}, "wf", 1, step, content, exec)
		},
	}
	for name, f := range variants {
		if b, _ := f(); b == base {
			t.Errorf("%s: the binding did not change", name)
		}
	}
}

// ROUTE-SHAPED (#4816 R3 HIGH, round 2): the plan stores user id "0", and the
// person is only in the bound principal. EVERY step's hold records the plan's
// executor - the resumer who gated step 1 is not its requester, so the
// executor cannot approve step 1 of their own plan, and the reviewer who
// resumed can - and no hold ever records the stored "0".
func TestEveryPlanStepHoldRecordsTheExecutorNeverTheResumerOrTheStoredID(t *testing.T) {
	f := executeHeldPlan(t, "plan_4779_requester", "confirm", heldStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	if got := f.holds.last(t).RequestContext["requester"]; got != planExecutor {
		t.Fatalf("step 0's requester = %v; want the executor %s", got, planExecutor)
	}
	// The resume is made by another person; the next step is gated for them.
	body := strings.NewReader(`{"approved":true}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plan/"+f.planID+"/resume", body)
	req.Header.Set("X-Org-ID", "org_1")
	req.Header.Set("X-Tenant-ID", "tenant_1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-ID", "0")
	req.Header.Set("X-User-Email", "resumer@corp.example")
	req = mux.SetURLVars(req, map[string]string{"id": f.planID})
	installProxyTokenValidator(t, proxyGuardTestSecret)
	req.Header.Set("X-Axonflow-Proxy-Auth", validProxyToken(t))
	w := httptest.NewRecorder()
	resumePlanHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("resume: %d %s", w.Code, w.Body.String())
	}
	if got := f.holds.last(t).RequestContext["requester"]; got != planExecutor {
		t.Fatalf("step 1's requester = %v; want the plan's executor %s (the resumer is not its requester)", got, planExecutor)
	}
	for _, r := range f.holds.reqs {
		if r.RequestContext["requester"] == "0" {
			t.Fatal("a hold recorded the plan's stored id as its requester")
		}
	}
}

// THE WORKFLOW PLANE TOO (#4816 R3, the #4777 path): a WCP step hold records
// the gate caller's authoritative email as its requester, so the reviewer gate
// refuses them as its reviewer; with no verified identity none is recorded.
func TestAStepHoldRecordsTheGateCallersEmailAsItsRequester(t *testing.T) {
	result := heldPolicyResult([]string{"r"}, "r")
	for _, c := range []struct{ email, want string }{
		{"Exec@Corp.Example", "exec@corp.example"},
		{"", ""},
	} {
		step := seamStepContext()
		step.Requester, step.UserID = c.want, "0"
		got, _ := stepHoldApprovalRequest(step, result, wcpSeamScope.String()).RequestContext["requester"].(string)
		if got != c.want {
			t.Errorf("email %q recorded requester %q; want %q", c.email, got, c.want)
		}
	}
}

// A SPOOFED X-User-Email never names the requester (#4816 R3 round 2): only a
// verified identity does; otherwise the calling credential is the requester,
// so a caller cannot name someone else and lock them out of reviewing.
func TestARawEmailHeaderNeverNamesTheRequester(t *testing.T) {
	unverified := workflow_control.WithReviewerIdentityVerified(context.Background(), false)
	verifiedCtx := workflow_control.WithReviewerIdentityVerified(context.Background(), true)
	if got := workflow_control.GateRequester(unverified, "victim@corp.example", "client-x"); got != "client-x" {
		t.Fatalf("an unverified email named the requester %q; want the credential client-x", got)
	}
	if got := workflow_control.GateRequester(context.Background(), "victim@corp.example", "client-x"); got != "client-x" {
		t.Fatalf("no verification marker named the requester %q; want the credential", got)
	}
	if got := workflow_control.GateRequester(verifiedCtx, "Exec@Corp.Example", "client-x"); got != "exec@corp.example" {
		t.Fatalf("a verified email named %q; want exec@corp.example", got)
	}
	// Through the execute route's own computation and the gate: an unverified
	// executor's header-asserted email is not the hold's requester.
	ctx := withPlanRequester(withResumePrincipal(mapSubjectContext(), UserContext{Email: "victim@corp.example"}),
		workflow_control.GateRequester(unverified, "victim@corp.example", "client-x"))
	if r := planRequesterFrom(ctx); r != "client-x" {
		t.Fatalf("the plan requester is %q; want the credential", r)
	}
}

// A PLAN THAT RECORDS NO REQUESTER (executed before the upgrade, or with
// unreadable workflow metadata) is never held by a requirement (#4816 R3
// round 3): the hold could not exclude its executor, so it is withheld.
func TestAChallengedStepOfAPlanWithNoRequesterIsWithheld(t *testing.T) {
	prev := executorContextFn
	executorContextFn = func() context.Context {
		return withResumePrincipal(mapSubjectContext(), UserContext{Email: planExecutor})
	}
	t.Cleanup(func() { executorContextFn = prev })
	f := executeHeldPlan(t, "plan_4779_no_requester", "confirm", heldStepVerdict, true)
	var withheld *mapStepWithheldError
	if !errors.As(f.err, &withheld) || !strings.Contains(f.err.Error(), "records no requester") {
		t.Fatalf("execute = %v; want withheld naming the missing requester", f.err)
	}
	if n := len(f.holds.reqs); n != 0 {
		t.Fatalf("%d approval rows written for a plan with no requester; want none", n)
	}
	// The same plan's resume after the upgrade: its workflow metadata names no requester.
	if got := planRequesterOf([]byte(`{"plan_id":"p"}`)); got != "" {
		t.Fatalf("a pre-upgrade workflow's requester = %q; want none", got)
	}
	if got := planRequesterOf([]byte(`not json`)); got != "" {
		t.Fatalf("corrupt metadata's requester = %q; want none", got)
	}
}

var spentRowID = uuid.MustParse("4771aaaa-0000-4000-8000-000000004771")

// #4771: a plan step's hold and its spend are records on the approval's
// chain: the hold once, when its row is created; the spend after it commits
// and before the step runs, naming the spent row.
func TestAPlanStepsHoldAndSpendAreChainEvents(t *testing.T) {
	var mu sync.Mutex
	var events []queue.ReviewEvent
	queue.SetReviewEventRecorder(func(_ context.Context, ev queue.ReviewEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, ev)
	})
	t.Cleanup(func() { queue.SetReviewEventRecorder(nil) })

	f := executeHeldPlan(t, "plan_4771_chain", "confirm", heldStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	mu.Lock()
	if len(events) != 1 || events[0].Action != queue.ReviewHeld || events[0].OrgID != "org_1" || events[0].TenantID != "tenant_1" {
		t.Fatalf("after the gate: %+v; want one held event on the plan's row", events)
	}
	mu.Unlock()
	if w := resumeThePlan(t, f.planID); w.Code != http.StatusOK {
		t.Fatalf("resume: %d %s", w.Code, w.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	var kinds []string
	for _, ev := range events {
		kinds = append(kinds, ev.Action)
	}
	// held (step 0), consumed (step 0's run), held (step 1, gated after it).
	if strings.Join(kinds, ",") != "held,consumed,held" {
		t.Fatalf("events %v; want held,consumed,held", kinds)
	}
	if c := events[1]; c.RequestID != spentRowID || c.TenantID != "tenant_1" || c.OrgID != "org_1" {
		t.Fatalf("the consumed event %+v does not name the spent row", c)
	}
}

// A refused spend is no chain event: only a committed spend is.
func TestARefusedSpendIsNoChainEvent(t *testing.T) {
	var events []queue.ReviewEvent
	queue.SetReviewEventRecorder(func(_ context.Context, ev queue.ReviewEvent) { events = append(events, ev) })
	t.Cleanup(func() { queue.SetReviewEventRecorder(nil) })
	f := executeHeldPlan(t, "plan_4771_refused", "confirm", heldStepVerdict, true)
	if f.err != nil {
		t.Fatalf("execute: %v", f.err)
	}
	f.spends.outcome = queue.GrantConsumed
	if w := resumeThePlan(t, f.planID); w.Code != http.StatusForbidden {
		t.Fatalf("resume: %d; want 403", w.Code)
	}
	for _, ev := range events {
		if ev.Action == queue.ReviewConsumed {
			t.Fatalf("a refused spend recorded %+v", ev)
		}
	}
}
