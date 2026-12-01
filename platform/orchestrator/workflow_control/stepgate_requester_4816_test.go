// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package workflow_control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
)

// requesterCapture records the requester each gate is decided with.
type requesterCapture struct{ got []string }

func (c *requesterCapture) EvaluateStepGate(_ context.Context, step *StepGateContext) *StepGateEvaluation {
	c.got = append(c.got, step.Requester)
	return &StepGateEvaluation{Decision: GateDecisionAllow, Reason: "ok"}
}

// #4816 R3 round 2: the WCP step gate's requester is the VERIFIED email, or
// else the calling credential; a raw X-User-Email names no requester.
func TestTheStepGateRequesterIsOnlyAVerifiedEmail(t *testing.T) {
	capture := &requesterCapture{}
	handler, svc, _ := setupTestHandlerWith(capture)
	wf, _ := svc.CreateWorkflow(context.Background(), &CreateWorkflowRequest{WorkflowName: "wf"}, "tenant-1", "org-1", "user-1", "client-1")
	gate := func(step string, verified bool) {
		body, _ := json.Marshal(StepGateRequest{StepName: "s", StepType: StepTypeLLMCall})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+wf.WorkflowID+"/steps/"+step+"/gate", bytes.NewReader(body))
		req = mux.SetURLVars(req, map[string]string{"id": wf.WorkflowID, "step_id": step})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Org-ID", "org-1")
		req.Header.Set("X-Tenant-ID", "tenant-1")
		req.Header.Set("X-User-Email", "Victim@Corp.Example")
		req = req.WithContext(WithReviewerIdentityVerified(req.Context(), verified))
		rr := httptest.NewRecorder()
		handler.StepGate(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("gate %s: %d %s", step, rr.Code, rr.Body.String())
		}
	}
	gate("step-unverified", false)
	gate("step-verified", true)
	if len(capture.got) != 2 || capture.got[0] != "tenant-1" || capture.got[1] != "victim@corp.example" {
		t.Fatalf("requesters = %q; want the credential for the unverified header, the verified email otherwise", capture.got)
	}
}
