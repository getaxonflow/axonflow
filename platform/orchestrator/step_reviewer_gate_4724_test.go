// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/decision/contract"
	"axonflow/platform/orchestrator/workflow_control"
	sharedidentity "axonflow/platform/shared/identity"
)

// #4724 ON THE MULTI-AGENT ROUTES, THROUGH THE SERVED STACK.
//
// mapStepApproveHandler and mapStepRejectHandler delegate to the workflow
// service, behind requireInternalProxyAuth. The reviewer is verified only by
// the middleware's reading of X-Axonflow-Identity-Source (validated_token or
// portal_session) after the proxy token validated; caller identity headers
// alone name no reviewer. Red on main: an outsider's approve and reject succeed.

const (
	srMember   = "member@corp.example"
	srOutsider = "outsider@corp.example"
	srGroup    = "Group::axonflow-minted:supervisors"
)

// srClauseMirror records a step hold whose reviewer clause names srGroup.
type srClauseMirror struct{ rc map[string]interface{} }

func (m *srClauseMirror) ResolveStepMirror(context.Context, string, string, string, string, string, string, string) {
}
func (m *srClauseMirror) StepMirrorExpiry(context.Context, string, string, string, string) (time.Time, bool, bool, error) {
	return time.Time{}, false, false, nil
}
func (m *srClauseMirror) CurrentHoldID(context.Context, string, string, string, string) (string, bool, error) {
	return "", false, nil
}
func (m *srClauseMirror) StepHoldRequestContext(context.Context, string, string, string, string) (map[string]interface{}, bool, error) {
	return m.rc, true, nil
}

func srClauseRow() map[string]interface{} {
	return map[string]interface{}{
		"plane": "map", "decision_id": "dec-1",
		"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{srGroup}}},
		"requirements":     []interface{}{"tenant:supervisor_review"},
	}
}

func srDirectory(t *testing.T) {
	t.Helper()
	queue.SetReviewerMembership(func(_ context.Context, _, email string) ([]string, bool, string) {
		if email == srMember {
			return []string{srGroup}, true, ""
		}
		return []string{"Group::axonflow-minted:clerks"}, true, ""
	})
	t.Cleanup(func() { queue.SetReviewerMembership(nil) })
}

func srStack() http.Handler {
	r := mux.NewRouter()
	r.HandleFunc("/api/v1/plans/{id}/steps/{step_id}/approve", mapStepApproveHandler).Methods("POST")
	r.HandleFunc("/api/v1/plans/{id}/steps/{step_id}/reject", mapStepRejectHandler).Methods("POST")
	return requireInternalProxyAuth(r)
}

// srDecide sends one approve or reject through the served stack.
func srDecide(t *testing.T, caseName, verb string, headers map[string]string) (*httptest.ResponseRecorder, *mapApproverEnv) {
	t.Helper()
	srDirectory(t)
	env := setupMAPApproverEnv(t, caseName)
	t.Cleanup(env.cleanup)
	workflowControlService.SetHITLMirrorResolver(&srClauseMirror{rc: srClauseRow()})
	body := `{"comment":"Approved after full audit review"}`
	if verb == "reject" {
		body = `{"reason":"Rejected after full audit review"}`
	}
	req := mapHITLRequest(verb, env.planID, env.stepID, body, headers)
	routed := httptest.NewRequest(http.MethodPost, req.URL.String(), req.Body)
	routed.Header = req.Header
	rr := httptest.NewRecorder()
	srStack().ServeHTTP(rr, routed)
	return rr, env
}

func srStep(t *testing.T, env *mapApproverEnv) (string, string) {
	t.Helper()
	step, err := env.repo.GetStep(context.Background(), env.wfID, env.stepID)
	if err != nil {
		t.Fatal(err)
	}
	status := ""
	if step.ApprovalStatus != nil {
		status = string(*step.ApprovalStatus)
	}
	return status, step.ApprovedBy
}

func TestAnOutsidersMAPApproveAndRejectAreRefused(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		for _, source := range []string{sharedidentity.IdentitySourcePortalSession, sharedidentity.IdentitySourceValidatedToken} {
			rr, env := srDecide(t, "outsider_"+verb+"_"+source, verb, map[string]string{
				"X-User-Email": srOutsider, sharedidentity.HeaderIdentitySource: source})
			if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), queue.RefusalNotEligible) ||
				strings.Contains(rr.Body.String(), "supervisors") || strings.Contains(rr.Body.String(), "principals") || strings.Contains(rr.Body.String(), srOutsider) {
				t.Fatalf("%s via %s: %d %s; want 403 naming the reason only", verb, source, rr.Code, rr.Body.String())
			}
			if st, _ := srStep(t, env); st != string(workflow_control.ApprovalStatusPending) {
				t.Fatalf("%s via %s: the step is %q; want pending", verb, source, st)
			}
		}
	}
}

func TestAMembersMAPApproveAndRejectSucceed(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		for _, source := range []string{sharedidentity.IdentitySourcePortalSession, sharedidentity.IdentitySourceValidatedToken} {
			rr, env := srDecide(t, "member_"+verb+"_"+source, verb, map[string]string{
				"X-User-Email": srMember, "X-User-ID": "caller-chosen-id", sharedidentity.HeaderIdentitySource: source})
			if rr.Code != http.StatusOK {
				t.Fatalf("%s via %s: %d %s; want 200", verb, source, rr.Code, rr.Body.String())
			}
			if _, by := srStep(t, env); by != srMember {
				t.Fatalf("%s via %s: recorded by %q; want the verified reviewer %q", verb, source, by, srMember)
			}
		}
	}
}

func TestAHeaderOnlyMAPReviewerIsRefused(t *testing.T) {
	for _, verb := range []string{"approve", "reject"} {
		for _, source := range []string{"", "header", "Portal_Session", " portal_session"} {
			headers := map[string]string{"X-User-Email": srMember, "X-User-ID": srMember}
			if source != "" {
				headers[sharedidentity.HeaderIdentitySource] = source
			}
			rr, env := srDecide(t, "headeronly_"+verb, verb, headers)
			if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), workflow_control.ReviewRefusedReasonUnverified) {
				t.Fatalf("%s, source %q: %d %s; want 403 %s", verb, source, rr.Code, rr.Body.String(), workflow_control.ReviewRefusedReasonUnverified)
			}
			if st, _ := srStep(t, env); st != string(workflow_control.ApprovalStatusPending) {
				t.Fatalf("%s, source %q: the step is %q; want pending", verb, source, st)
			}
		}
	}
}

// Ruling (a) condition 2: a verification marker on a request that did not pass
// requireInternalProxyAuth verifies nothing. Through the stack without the
// proxy token the request is refused before any handler runs; a handler called
// without the middleware, the marker set, still sees no verified reviewer.
func TestAMarkerThatDidNotPassTheProxyAuthVerifiesNothing(t *testing.T) {
	srDirectory(t)
	env := setupMAPApproverEnv(t, "no_proxy_auth")
	defer env.cleanup()
	workflowControlService.SetHITLMirrorResolver(&srClauseMirror{rc: srClauseRow()})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/plans/"+env.planID+"/steps/"+env.stepID+"/approve",
		strings.NewReader(`{"comment":"Approved after full audit review"}`))
	req.Header.Set("X-Tenant-ID", "tenant-1")
	req.Header.Set("X-Org-ID", "org-1")
	req.Header.Set("X-User-Email", srMember)
	req.Header.Set(sharedidentity.HeaderIdentitySource, sharedidentity.IdentitySourcePortalSession)
	rr := httptest.NewRecorder()
	srStack().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("without the proxy token: %d; want 403 before any handler", rr.Code)
	}

	direct := mapHITLRequest("approve", env.planID, env.stepID, `{"comment":"Approved after full audit review"}`,
		map[string]string{"X-User-Email": srMember, sharedidentity.HeaderIdentitySource: sharedidentity.IdentitySourcePortalSession})
	rr = httptest.NewRecorder()
	mapStepApproveHandler(rr, direct)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), workflow_control.ReviewRefusedReasonUnverified) {
		t.Fatalf("a handler reached without the middleware: %d %s; want 403 %s", rr.Code, rr.Body.String(), workflow_control.ReviewRefusedReasonUnverified)
	}
	if st, _ := srStep(t, env); st != string(workflow_control.ApprovalStatusPending) {
		t.Fatalf("the step is %q; want pending", st)
	}
}

// The step-gate row records the requirements that asked for its approval, as
// the agent's hold does (#4724, ruling b).
func TestTheStepGateRowRecordsTheDecisionsRequirements(t *testing.T) {
	dec := &contract.Decision{DecisionID: "dec-1", Approval: &contract.ApprovalRequirement{},
		Determining: contract.Determining{MatchedRequirement: []string{"tenant:b", "tenant:a", "tenant:a"}}}
	rc := newStepGateHold(dec).requestContext("wcp")
	if got, want := rc["requirements"], []string{"tenant:a", "tenant:b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("requirements = %#v; want %#v (the canonical matched requirement)", got, want)
	}
	none := newStepGateHold(&contract.Decision{DecisionID: "dec-2"}).requestContext("map")
	if got, ok := none["requirements"].([]string); !ok || len(got) != 0 {
		t.Fatalf("a decision with no matched requirement records %#v; want an empty list", none["requirements"])
	}
}

// srUnreadableMirror is a mirror whose hold cannot be read.
type srUnreadableMirror struct{ srClauseMirror }

func (m *srUnreadableMirror) StepHoldRequestContext(context.Context, string, string, string, string) (map[string]interface{}, bool, error) {
	return nil, false, errors.New("read failed")
}

// An approval whose reviewer terms cannot be read is 503 APPROVAL_STATE_UNREADABLE
// on the MAP approve AND reject arms, as on the workflow routes; never a 409.
func TestAnUnreadableReviewerTermIsServiceUnavailableOnBothMAPArms(t *testing.T) {
	srDirectory(t)
	for _, verb := range []string{"approve", "reject"} {
		env := setupMAPApproverEnv(t, "unreadable_"+verb)
		workflowControlService.SetHITLMirrorResolver(&srUnreadableMirror{})
		body := `{"comment":"Approved after full audit review"}`
		if verb == "reject" {
			body = `{"reason":"Rejected after full audit review"}`
		}
		req := mapHITLRequest(verb, env.planID, env.stepID, body, map[string]string{
			"X-User-Email": srMember, sharedidentity.HeaderIdentitySource: sharedidentity.IdentitySourcePortalSession})
		routed := httptest.NewRequest(http.MethodPost, req.URL.String(), req.Body)
		routed.Header = req.Header
		rr := httptest.NewRecorder()
		srStack().ServeHTTP(rr, routed)
		env.cleanup()
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s with unreadable reviewer terms: %d %s; want 503", verb, rr.Code, rr.Body.String())
		}
	}
}
