// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package workflow_control

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"

	"axonflow/platform/agent/hitl/queue"
)

// #4724: A HELD STEP'S REVIEWER CLAUSE DECIDES WHO MAY APPROVE OR REJECT IT.
//
// The workflow (WCP) and multi-agent (MAP) planes approve held steps here
// (MAP delegates to these service methods). Before #4724 the approver was any
// caller-supplied X-User-ID, falling back to "system", and the clause the row
// recorded was never read. These tests are red on main: an outsider's approve
// and reject succeed there.

const (
	rgMember   = "member@corp.example"
	rgOutsider = "outsider@corp.example"
	rgGroup    = "Group::axonflow-minted:supervisors"
)

// clauseMirror is a mirror resolver whose step hold recorded rc.
type clauseMirror struct {
	recordingMirrorResolver
	rc    map[string]interface{}
	found bool
	err   error
}

func (m *clauseMirror) StepHoldRequestContext(context.Context, string, string, string, string) (map[string]interface{}, bool, error) {
	return m.rc, m.found, m.err
}

func clauseRow(eligible ...string) map[string]interface{} {
	e := make([]interface{}, 0, len(eligible))
	for _, g := range eligible {
		e = append(e, g)
	}
	return map[string]interface{}{
		"plane": "wcp", "decision_id": "dec-1",
		"approval_clauses":     []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": e}},
		"separation_of_duties": false,
		"requirements":         []interface{}{"tenant:supervisor_review"},
	}
}

// withDirectory installs a membership source in which only rgMember is in
// rgGroup, as the orchestrator's enterprise wiring would read it.
func withDirectory(t *testing.T) {
	t.Helper()
	queue.SetReviewerMembership(func(_ context.Context, _, email string) ([]string, bool, string) {
		switch email {
		case rgMember:
			return []string{rgGroup}, true, ""
		case rgOutsider:
			return []string{"Group::axonflow-minted:clerks"}, true, ""
		}
		return nil, false, "unprovisioned"
	})
	t.Cleanup(func() { queue.SetReviewerMembership(nil) })
}

func verified(email string) *queue.ReviewerIdentity {
	return &queue.ReviewerIdentity{ID: email, Email: email, Role: "user", DirectoryKeyed: true}
}

type gateOutcome struct {
	repo   *MockRepository
	wfID   string
	err    error
	mirror *clauseMirror
}

func decideUnder(t *testing.T, mirror *clauseMirror, reviewer *queue.ReviewerIdentity, reject bool) gateOutcome {
	t.Helper()
	repo := NewMockRepository()
	svc := NewService(repo, &MockApprovalPolicyEvaluator{}, nil)
	svc.SetHITLMirrorResolver(mirror)
	svc.SetAuditLogger(&captureAuditLogger{})
	wfID := approvableWorkflow(t, svc)
	ctx := WithStepReviewer(context.Background(), reviewer)
	var err error
	if reject {
		err = svc.RejectStep(ctx, wfID, "step-1", "tenant-1", "org-1", "caller-chosen-id", "rejected after review")
	} else {
		err = svc.ApproveStep(ctx, wfID, "step-1", "tenant-1", "org-1", "caller-chosen-id", "reviewed and approved")
	}
	return gateOutcome{repo: repo, wfID: wfID, err: err, mirror: mirror}
}

func stepStatus(t *testing.T, o gateOutcome) (ApprovalStatus, string) {
	t.Helper()
	step, err := o.repo.GetStep(context.Background(), o.wfID, "step-1")
	if err != nil {
		t.Fatal(err)
	}
	by := step.ApprovedBy
	if step.ApprovalStatus == nil {
		return "", by
	}
	return *step.ApprovalStatus, by
}

func refusalReason(err error) string {
	var r *queue.ReviewerRefusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func TestAnOutsidersApproveAndRejectOfAClauseBearingStepAreRefused(t *testing.T) {
	withDirectory(t)
	for _, reject := range []bool{false, true} {
		o := decideUnder(t, &clauseMirror{rc: clauseRow(rgGroup), found: true}, verified(rgOutsider), reject)
		if !errors.Is(o.err, queue.ErrReviewerNotEligible) || refusalReason(o.err) != queue.RefusalNotEligible {
			t.Fatalf("reject=%v: err = %v; want a not_eligible_for_any_clause refusal", reject, o.err)
		}
		if st, _ := stepStatus(t, o); st != ApprovalStatusPending {
			t.Fatalf("reject=%v: the refused review left the step %q; want pending", reject, st)
		}
		if len(o.mirror.calls) != 0 {
			t.Fatalf("reject=%v: a refused review resolved the mirror", reject)
		}
	}
}

func TestAMembersApproveAndRejectSucceedAndAreRecordedUnderTheirEmail(t *testing.T) {
	withDirectory(t)
	for _, c := range []struct {
		reject bool
		want   ApprovalStatus
	}{{false, ApprovalStatusApproved}, {true, ApprovalStatusRejected}} {
		o := decideUnder(t, &clauseMirror{rc: clauseRow(rgGroup), found: true}, verified(rgMember), c.reject)
		if o.err != nil {
			t.Fatalf("reject=%v: %v", c.reject, o.err)
		}
		if st, by := stepStatus(t, o); st != c.want || by != rgMember {
			t.Fatalf("reject=%v: step %q by %q; want %q by the verified reviewer %q, never the caller's id", c.reject, st, by, c.want, rgMember)
		}
	}
}

func TestAClauseBearingStepWithNoVerifiedReviewerIsRefused(t *testing.T) {
	withDirectory(t)
	for _, reject := range []bool{false, true} {
		o := decideUnder(t, &clauseMirror{rc: clauseRow(rgGroup), found: true}, nil, reject)
		if refusalReason(o.err) != ReviewRefusedReasonUnverified {
			t.Fatalf("reject=%v: err = %v; want %s (no \"system\" fallback)", reject, o.err, ReviewRefusedReasonUnverified)
		}
	}
	// A directory-keyed flag is what verification sets: an identity the
	// request only asserted (not directory-keyed) is not admitted either.
	asserted := &queue.ReviewerIdentity{ID: rgMember, Email: rgMember, Role: "user"}
	if o := decideUnder(t, &clauseMirror{rc: clauseRow(rgGroup), found: true}, asserted, false); o.err == nil {
		t.Fatal("a reviewer that is not directory-keyed was admitted")
	}
}

func TestAStepWithNoClauseIsDecidedExactlyAsBefore(t *testing.T) {
	for _, m := range []*clauseMirror{
		{found: false},
		{rc: map[string]interface{}{"plane": "wcp", "decision_id": "dec-1"}, found: true},
	} {
		for _, reject := range []bool{false, true} {
			o := decideUnder(t, m, nil, reject)
			if o.err != nil {
				t.Fatalf("found=%v reject=%v: %v", m.found, reject, o.err)
			}
			if _, by := stepStatus(t, o); by != "caller-chosen-id" {
				t.Fatalf("found=%v reject=%v: recorded by %q; an unclaused step keeps the caller's id", m.found, reject, by)
			}
		}
	}
}

func TestAStepWhoseReviewerTermsCannotBeReadIsRefused(t *testing.T) {
	withDirectory(t)
	o := decideUnder(t, &clauseMirror{err: errors.New("read failed")}, verified(rgMember), false)
	if !errors.Is(o.err, ErrApprovalStateUnreadable) {
		t.Fatalf("err = %v; want ErrApprovalStateUnreadable (fail closed)", o.err)
	}
}

// Ruling (b): this process composes no policy pack and installs no pack-pool
// resolver, so a step-gate row whose requirements name a pack is refused,
// never admitted, even for a reviewer the same clause admits on a row that
// names no pack (the control).
func TestAStepGateRowThatNamesAPackIsRefused(t *testing.T) {
	withDirectory(t)
	control := decideUnder(t, &clauseMirror{rc: clauseRow(rgGroup), found: true}, verified(rgMember), false)
	if control.err != nil {
		t.Fatalf("CONTROL: the member is refused on a row naming no pack: %v", control.err)
	}
	rc := clauseRow(rgGroup)
	rc["requirements"] = []interface{}{"pack:fincrime:high_value_review"}
	o := decideUnder(t, &clauseMirror{rc: rc, found: true}, verified(rgMember), false)
	if !errors.Is(o.err, queue.ErrReviewerNotEligible) {
		t.Fatalf("err = %v; want a refusal", o.err)
	}
	if st, _ := stepStatus(t, o); st != ApprovalStatusPending {
		t.Fatalf("the step is %q; want pending", st)
	}
}

func refusedCount(t *testing.T, action, reason string) float64 {
	t.Helper()
	queue.RegisterReviewMetrics()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "axonflow_hitl_review_refused_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["action"] == action && labels["reason"] == reason {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func TestARefusedStepReviewIsCounted(t *testing.T) {
	withDirectory(t)
	before := refusedCount(t, "reject", queue.RefusalNotEligible)
	decideUnder(t, &clauseMirror{rc: clauseRow(rgGroup), found: true}, verified(rgOutsider), true)
	if after := refusedCount(t, "reject", queue.RefusalNotEligible); after != before+1 {
		t.Fatalf("axonflow_hitl_review_refused_total{reject,not_eligible} went %v -> %v; want +1", before, after)
	}
}

// THE ROUTES: a header-only caller is no reviewer, and a refusal is 403 with
// the reason code only, never the clause's principals.
func TestTheStepRoutesRefuseAHeaderOnlyCallerAndTellOnlyTheReason(t *testing.T) {
	withDirectory(t)
	route := func(verify bool, email, action string) *httptest.ResponseRecorder {
		repo := NewMockRepository()
		svc := NewService(repo, &MockApprovalPolicyEvaluator{}, nil)
		svc.SetHITLMirrorResolver(&clauseMirror{rc: clauseRow(rgGroup), found: true})
		wfID := approvableWorkflow(t, svc)
		body := `{"comment": "Reviewed and approved for production"}`
		if action == "reject" {
			body = `{"reason": "Rejected after a careful review"}`
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+wfID+"/steps/step-1/"+action, strings.NewReader(body))
		req.Header.Set("X-Org-ID", "org-1")
		req.Header.Set("X-Tenant-ID", "tenant-1")
		req.Header.Set("X-User-Email", email)
		req.Header.Set("X-User-ID", email)
		req = req.WithContext(WithReviewerIdentityVerified(req.Context(), verify))
		req = mux.SetURLVars(req, map[string]string{"id": wfID, "step_id": "step-1"})
		rr := httptest.NewRecorder()
		h := NewHandler(svc)
		if action == "reject" {
			h.RejectStep(rr, req)
		} else {
			h.ApproveStep(rr, req)
		}
		return rr
	}
	for _, action := range []string{"approve", "reject"} {
		if rr := route(false, rgMember, action); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), ReviewRefusedReasonUnverified) {
			t.Fatalf("%s, a member's email in headers only: %d %s; want 403 %s", action, rr.Code, rr.Body.String(), ReviewRefusedReasonUnverified)
		}
		rr := route(true, rgOutsider, action)
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), queue.RefusalNotEligible) ||
			strings.Contains(rr.Body.String(), "supervisors") || strings.Contains(rr.Body.String(), "principals") || strings.Contains(rr.Body.String(), rgOutsider) {
			t.Fatalf("%s, a verified outsider: %d %s; want 403 naming the reason only", action, rr.Code, rr.Body.String())
		}
		if rr := route(true, rgMember, action); rr.Code != http.StatusOK {
			t.Fatalf("%s, a verified member: %d %s; want 200", action, rr.Code, rr.Body.String())
		}
	}
}

// ReviewerFromRequest: nil unless the middleware verified the identity; a
// shared synthetic login is a credential, never a person.
func TestReviewerFromRequestReadsOnlyAVerifiedIdentity(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-User-Email", "Member@Corp.Example")
	if ReviewerFromRequest(req) != nil {
		t.Fatal("an unverified request named a reviewer")
	}
	req = req.WithContext(WithReviewerIdentityVerified(req.Context(), true))
	r := ReviewerFromRequest(req)
	if r == nil || r.Email != rgMember || r.Role != "user" || !r.DirectoryKeyed {
		t.Fatalf("got %+v; want the canonical email, role user, directory-keyed", r)
	}
	req.Header.Set("X-User-Email", "org-1@axonflow.local")
	req.Header.Del("X-User-ID")
	if r := ReviewerFromRequest(req); r == nil || r.Role == "user" {
		t.Fatalf("the shared synthetic login read as a person: %+v", r)
	}
}

// A row that NAMES approval_clauses decides by them, whatever their shape: an
// empty list, a non-list value or a null is refused, never passed unchecked as
// a clause-less row would be.
func TestAClauseKeyOfAnyShapeIsCheckedNeverPassed(t *testing.T) {
	withDirectory(t)
	for name, v := range map[string]interface{}{
		"an empty list": []interface{}{},
		"a string":      "supervisors",
		"an object":     map[string]interface{}{"quorum": float64(1)},
		"a number":      float64(1),
		"null":          nil,
	} {
		rc := map[string]interface{}{"plane": "wcp", "decision_id": "dec-1", "approval_clauses": v}
		for _, reject := range []bool{false, true} {
			o := decideUnder(t, &clauseMirror{rc: rc, found: true}, verified(rgMember), reject)
			if !errors.Is(o.err, queue.ErrReviewerNotEligible) {
				t.Fatalf("%s, reject=%v: err = %v; want a refusal", name, reject, o.err)
			}
			if st, _ := stepStatus(t, o); st != ApprovalStatusPending {
				t.Fatalf("%s, reject=%v: the step is %q; want pending", name, reject, st)
			}
		}
	}
}
