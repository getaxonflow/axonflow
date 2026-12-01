// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	"axonflow/platform/orchestrator/workflow_control"
	sharedidentity "axonflow/platform/shared/identity"
)

// #4724 ON POST /api/v1/plan/{id}/resume, the multi-agent resume the SDK uses.
//
// The resume approves or rejects the plan's pending step through the same
// workflow service, so the same reviewer clause decides it. Before this fix the
// resume passed no reviewer: a verified member could not approve a
// clause-bearing step at all, and an outsider's (or a header-only caller's)
// reject answered 200 "Step rejected, plan aborted" through the AbortWorkflow
// fallback, leaving the step and its queue row pending.

func resumeAs(t *testing.T, planID string, approved bool, email, source string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"approved": approved})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plan/"+planID+"/resume", bytes.NewReader(body))
	req.Header.Set("X-Org-ID", "org_1")
	req.Header.Set("X-Tenant-ID", "tenant_1")
	req.Header.Set("X-User-Email", email)
	if source != "" {
		req.Header.Set(sharedidentity.HeaderIdentitySource, source)
	}
	installProxyTokenValidator(t, proxyGuardTestSecret)
	req.Header.Set("X-Axonflow-Proxy-Auth", validProxyToken(t))
	r := mux.NewRouter()
	r.HandleFunc("/api/v1/plan/{id}/resume", resumePlanHandler).Methods("POST")
	w := httptest.NewRecorder()
	requireInternalProxyAuth(r).ServeHTTP(w, req)
	return w
}

func resumeFixture(t *testing.T, planID string) *realResumeFixture {
	t.Helper()
	srDirectory(t)
	f := executeRealPlan(t, planID, "confirm", nil)
	workflowControlService.SetHITLMirrorResolver(&srClauseMirror{rc: srClauseRow()})
	return f
}

func workflowStatusOf(t *testing.T, f *realResumeFixture) string {
	t.Helper()
	wf, err := f.repo.GetByID(context.Background(), f.workflowID)
	if err != nil {
		t.Fatal(err)
	}
	return string(wf.Status)
}

func TestAMembersResumeApproveAndRejectOfAClauseBearingStepSucceed(t *testing.T) {
	f := resumeFixture(t, "plan_rs_member_appr")
	if w := resumeAs(t, f.planID, true, srMember, sharedidentity.IdentitySourcePortalSession); w.Code != http.StatusOK {
		t.Fatalf("a member's resume approve: %d %s; want 200", w.Code, w.Body.String())
	}
	row := f.row(t, "step_0_fetch")
	if approvalOf(row) != string(workflow_control.ApprovalStatusApproved) || row.ApprovedBy != srMember {
		t.Fatalf("the step is %s by %q; want approved by %q", approvalOf(row), row.ApprovedBy, srMember)
	}

	g := resumeFixture(t, "plan_rs_member_rej")
	if w := resumeAs(t, g.planID, false, srMember, sharedidentity.IdentitySourceValidatedToken); w.Code != http.StatusOK {
		t.Fatalf("a member's resume reject: %d %s; want 200", w.Code, w.Body.String())
	}
	if got := approvalOf(g.row(t, "step_0_fetch")); got != string(workflow_control.ApprovalStatusRejected) {
		t.Fatalf("the step is %s; want rejected", got)
	}
}

func TestAnOutsidersResumeApproveAndRejectAreRefusedAndLeaveTheStepPending(t *testing.T) {
	for _, c := range []struct {
		name     string
		approved bool
		email    string
		source   string
		reason   string
	}{
		{"outsider approve", true, srOutsider, sharedidentity.IdentitySourcePortalSession, "not_eligible_for_any_clause"},
		{"outsider reject", false, srOutsider, sharedidentity.IdentitySourcePortalSession, "not_eligible_for_any_clause"},
		{"header-only reject", false, srMember, "", workflow_control.ReviewRefusedReasonUnverified},
		{"header-only approve", true, srMember, "", workflow_control.ReviewRefusedReasonUnverified},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := resumeFixture(t, "plan_rs_"+strings.ReplaceAll(c.name, " ", "_"))
			w := resumeAs(t, f.planID, c.approved, c.email, c.source)
			body := w.Body.String()
			if w.Code != http.StatusForbidden || !strings.Contains(body, c.reason) ||
				strings.Contains(body, "principals") || strings.Contains(body, "supervisors") || strings.Contains(body, srOutsider) {
				t.Fatalf("%d %s; want 403 naming %s only", w.Code, body, c.reason)
			}
			if got := approvalOf(f.row(t, "step_0_fetch")); got != string(workflow_control.ApprovalStatusPending) {
				t.Fatalf("the step is %s; want pending", got)
			}
			if st := workflowStatusOf(t, f); st == string(workflow_control.WorkflowStatusAborted) {
				t.Fatal("a refused reject aborted the workflow through the fallback")
			}
		})
	}
}
