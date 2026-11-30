// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/orchestrator/workflow_control"
)

// #4724 on real Postgres, as the application role (non-superuser, no
// BYPASSRLS): the clause the step gate stamped on its queue row is read back
// through the orchestrator's own mirror resolver, and decides who may approve
// or reject the step. Gating: TEST_PG_INTEGRATION=1 + docker.

// gateWithClause holds a fresh workflow's step with a queue row carrying a
// reviewer clause naming srGroup, as stepGateHold.requestContext stamps it.
func (f *holdFixture) gateWithClause(name, step string) (string, string) {
	f.t.Helper()
	wf, err := f.svc.CreateWorkflow(f.ctx, &workflow_control.CreateWorkflowRequest{WorkflowName: name}, holdTenant, holdOrg, "user-1", "client-1")
	if err != nil {
		f.t.Fatalf("CreateWorkflow: %v", err)
	}
	requireApproval := workflow_control.GateDecisionRequireApproval
	if _, err := f.svc.StepGate(f.ctx, wf.WorkflowID, step,
		&workflow_control.StepGateRequest{StepName: step, StepType: workflow_control.StepTypeToolCall, GateOverride: &requireApproval},
		holdTenant, holdOrg, "user-1", "client-1"); err != nil {
		f.t.Fatalf("StepGate: %v", err)
	}
	rc := (&stepGateHold{decisionID: "dec-" + name, requirements: []string{"tenant:supervisor_review"}}).requestContext("wcp")
	rc["approval_clauses"] = []map[string]interface{}{{"quorum": 1, "eligible": []string{srGroup}}}
	rc["workflow_id"], rc["step_id"] = wf.WorkflowID, step
	resp, err := f.adapter.CreateApproval(f.ctx, &HITLApprovalRequest{
		OrgID: holdOrg, TenantID: holdTenant, ClientID: "client-1", UserID: "user-1",
		ExecutionID: wf.WorkflowID, StepName: step, StepType: "tool_call",
		PolicyID: "pol-1", PolicyName: "hold policy", TriggerReason: "requires approval", Severity: "high",
		RequestContext: rc, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		f.t.Fatalf("CreateApproval: %v", err)
	}
	return wf.WorkflowID, resp.ApprovalID.String()
}

func TestAStepGatesReviewerClauseIsReadFromItsQueueRowAndDecides_RealPostgres(t *testing.T) {
	f := newHoldFixture(t)
	srDirectory(t)
	mirror := &wcpHITLMirrorResolver{db: f.db}

	wfID, _ := f.gateWithClause("rg-read", "step-1")
	rc, found, err := mirror.StepHoldRequestContext(f.ctx, holdOrg, holdTenant, wfID, "step-1")
	if err != nil || !found {
		t.Fatalf("StepHoldRequestContext = %v, %v", found, err)
	}
	if _, ok := rc["approval_clauses"]; !ok {
		t.Fatalf("the read row carries no clause: %v", rc)
	}
	if got, ok := rc["requirements"].([]interface{}); !ok || len(got) != 1 || got[0] != "tenant:supervisor_review" {
		t.Fatalf("requirements = %#v; want the stamped requirement", rc["requirements"])
	}
	// RLS: another organization's scope reads no row.
	if _, found, err := mirror.StepHoldRequestContext(f.ctx, "another-org", holdTenant, wfID, "step-1"); err != nil || found {
		t.Fatalf("another organization read the hold: found=%v err=%v", found, err)
	}

	review := func(email string) context.Context {
		return workflow_control.WithStepReviewer(f.ctx, &queue.ReviewerIdentity{ID: email, Email: email, Role: "user", DirectoryKeyed: true})
	}

	// An outsider's approve and reject are refused; the row stays pending.
	wfOut, idOut := f.gateWithClause("rg-out", "step-1")
	if err := f.svc.ApproveStep(review(srOutsider), wfOut, "step-1", holdTenant, holdOrg, "x", "reviewed and approved"); !errors.Is(err, queue.ErrReviewerNotEligible) {
		t.Fatalf("an outsider's approve: %v; want a refusal", err)
	}
	if err := f.svc.RejectStep(review(srOutsider), wfOut, "step-1", holdTenant, holdOrg, "x", "rejected after review"); !errors.Is(err, queue.ErrReviewerNotEligible) {
		t.Fatalf("an outsider's reject: %v; want a refusal", err)
	}
	if err := f.svc.ApproveStep(f.ctx, wfOut, "step-1", holdTenant, holdOrg, "system", "reviewed and approved"); !errors.Is(err, queue.ErrReviewerNotEligible) {
		t.Fatalf("an approve with no verified reviewer: %v; want a refusal", err)
	}
	if st := f.statusOf(idOut); st != "pending" {
		t.Fatalf("after the refusals the queue row is %q; want pending", st)
	}

	// A member's approve lands, on the step and on its queue row.
	if err := f.svc.ApproveStep(review(srMember), wfOut, "step-1", holdTenant, holdOrg, "caller-chosen-id", "reviewed and approved"); err != nil {
		t.Fatalf("a member's approve: %v", err)
	}
	step, err := f.repo.GetStep(f.ctx, wfOut, "step-1")
	if err != nil || step.ApprovedBy != srMember {
		t.Fatalf("the step is approved by %q (%v); want %q", step.ApprovedBy, err, srMember)
	}
	if st := f.statusOf(idOut); st != "approved" {
		t.Fatalf("the queue row is %q after a member's approve; want approved", st)
	}

	// A member's reject lands too.
	wfRej, idRej := f.gateWithClause("rg-rej", "step-1")
	if err := f.svc.RejectStep(review(srMember), wfRej, "step-1", holdTenant, holdOrg, "caller-chosen-id", "rejected after review"); err != nil {
		t.Fatalf("a member's reject: %v", err)
	}
	if st := f.statusOf(idRej); st != "rejected" {
		t.Fatalf("the queue row is %q after a member's reject; want rejected", st)
	}
}

func (f *holdFixture) statusOf(id string) string {
	f.t.Helper()
	return f.status(uuid.MustParse(id))
}
