// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/agent/rls"
	"axonflow/platform/orchestrator/workflow_control"
)

// #4771: a committed approve or reject of a step hold is a review event on its
// row, recorded after the transition committed and only then.
func TestACommittedStepReviewIsAReviewEventOnItsRow_RealPostgres(t *testing.T) {
	f := newHoldFixture(t)
	var mu sync.Mutex
	var events []queue.ReviewEvent
	queue.SetReviewEventRecorder(func(_ context.Context, ev queue.ReviewEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, ev)
	})
	t.Cleanup(func() { queue.SetReviewEventRecorder(nil) })

	approveWF, approveHold := f.gate("chain-approve", "step-a", time.Now().Add(time.Hour))
	rejectWF, rejectHold := f.gate("chain-reject", "step-r", time.Now().Add(time.Hour))
	if err := f.svc.ApproveStep(f.ctx, approveWF, "step-a", holdTenant, holdOrg, "member@corp.example", "ok"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if err := f.svc.RejectStep(f.ctx, rejectWF, "step-r", holdTenant, holdOrg, "member@corp.example", "no"); err != nil {
		t.Fatalf("reject: %v", err)
	}
	// A second resolve of a decided row commits nothing, and records nothing.
	(&wcpHITLMirrorResolver{db: f.db}).ResolveStepMirror(f.ctx, holdOrg, holdTenant, approveWF, "step-a", "approved", "someone-else", "again")

	mu.Lock()
	defer mu.Unlock()
	want := []struct {
		action string
		id     uuid.UUID
	}{{queue.ReviewApproved, approveHold}, {queue.ReviewRejected, rejectHold}}
	if len(events) != len(want) {
		t.Fatalf("%d review events; want %d: %+v", len(events), len(want), events)
	}
	for i, w := range want {
		ev := events[i]
		if ev.Action != w.action || ev.RequestID != w.id || ev.OrgID != holdOrg || ev.TenantID != holdTenant {
			t.Errorf("event %d = %+v; want %s on %s in %s/%s", i, ev, w.action, w.id, holdOrg, holdTenant)
		}
	}
	if f.status(approveHold) != "approved" || f.status(rejectHold) != "rejected" {
		t.Fatalf("the rows are %s / %s", f.status(approveHold), f.status(rejectHold))
	}
}

// #4830 R3: the row records whether the step's reviewer was a verified
// identity, which the signed record then states (reviewer_verified).
func TestAStepReviewRecordsWhetherItsReviewerWasVerified_RealPostgres(t *testing.T) {
	f := newHoldFixture(t)
	role := func(id uuid.UUID) string {
		var r string
		if err := rls.WithOrgScope(f.ctx, f.db, holdOrg, func(tx *sql.Tx) error {
			return tx.QueryRowContext(f.ctx, `SELECT COALESCE(reviewer_role, '') FROM hitl_approval_queue WHERE request_id = $1`, id).Scan(&r)
		}); err != nil {
			t.Fatalf("read role: %v", err)
		}
		return r
	}
	vWF, vHold := f.gate("role-verified", "step-v", time.Now().Add(time.Hour))
	uWF, uHold := f.gate("role-unverified", "step-u", time.Now().Add(time.Hour))
	verified := workflow_control.WithReviewerIdentityVerified(f.ctx, true)
	if err := f.svc.ApproveStep(verified, vWF, "step-v", holdTenant, holdOrg, "member@corp.example", "ok"); err != nil {
		t.Fatalf("verified approve: %v", err)
	}
	if err := f.svc.ApproveStep(f.ctx, uWF, "step-u", holdTenant, holdOrg, "asserted@corp.example", "ok"); err != nil {
		t.Fatalf("header-asserted approve: %v", err)
	}
	if got := role(vHold); got != "workflow_approver" {
		t.Errorf("a verified approval recorded role %q; want workflow_approver", got)
	}
	if got := role(uHold); got != "workflow_approver_unverified" {
		t.Errorf("a header-asserted approval recorded role %q; want workflow_approver_unverified", got)
	}
}
