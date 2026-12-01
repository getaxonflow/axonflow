// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package workflow_control

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"

	"axonflow/platform/agent/hitl/queue"
)

// #4771: a refused step review is a review event on the step's current hold,
// recorded once per (approval, reviewer, attempted action, reason).

// heldMirror is a clause-bearing step whose current hold is hold.
type heldMirror struct {
	clauseMirror
	hold  string
	found bool
}

func (m *heldMirror) CurrentHoldID(context.Context, string, string, string, string) (string, bool, error) {
	return m.hold, m.found, nil
}

type eventLog struct {
	mu     sync.Mutex
	events []queue.ReviewEvent
}

func recordEvents(t *testing.T) *eventLog {
	t.Helper()
	l := &eventLog{}
	queue.SetReviewEventRecorder(func(_ context.Context, ev queue.ReviewEvent) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.events = append(l.events, ev)
	})
	t.Cleanup(func() { queue.SetReviewEventRecorder(nil) })
	return l
}

func decideHeld(t *testing.T, m *heldMirror, reviewer *queue.ReviewerIdentity, reject bool) gateOutcome {
	t.Helper()
	repo := NewMockRepository()
	svc := NewService(repo, &MockApprovalPolicyEvaluator{}, nil)
	svc.SetHITLMirrorResolver(m)
	svc.SetAuditLogger(&captureAuditLogger{})
	wfID := approvableWorkflow(t, svc)
	ctx := WithStepReviewer(context.Background(), reviewer)
	var err error
	if reject {
		err = svc.RejectStep(ctx, wfID, "step-1", "tenant-1", "org-1", "caller-chosen-id", "rejected after review")
	} else {
		err = svc.ApproveStep(ctx, wfID, "step-1", "tenant-1", "org-1", "caller-chosen-id", "reviewed and approved")
	}
	return gateOutcome{repo: repo, wfID: wfID, err: err}
}

func TestARefusedStepReviewIsOneReviewEventOnItsHold(t *testing.T) {
	withDirectory(t)
	log := recordEvents(t)
	hold := uuid.New()
	m := &heldMirror{clauseMirror: clauseMirror{rc: clauseRow(rgGroup), found: true}, hold: hold.String(), found: true}

	// The outsider approves twice and rejects once; an unverified caller approves.
	for i := 0; i < 2; i++ {
		if o := decideHeld(t, m, verified(rgOutsider), false); o.err == nil {
			t.Fatal("the outsider's approve was not refused")
		}
	}
	if o := decideHeld(t, m, verified(rgOutsider), true); o.err == nil {
		t.Fatal("the outsider's reject was not refused")
	}
	if o := decideHeld(t, m, nil, false); o.err == nil {
		t.Fatal("the unverified approve was not refused")
	}

	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.events) != 3 {
		t.Fatalf("%d review events; want 3 (the repeated refusal recorded once): %+v", len(log.events), log.events)
	}
	want := []struct{ reviewer, attempted, reason string }{
		{rgOutsider, queue.ReviewApproved, queue.RefusalNotEligible},
		{rgOutsider, queue.ReviewRejected, queue.RefusalNotEligible},
		{"", queue.ReviewApproved, ReviewRefusedReasonUnverified},
	}
	for i, ev := range log.events {
		w := want[i]
		if ev.Action != queue.ReviewRefused || ev.RequestID != hold || ev.OrgID != "org-1" || ev.TenantID != "tenant-1" ||
			ev.ReviewerEmail != w.reviewer || ev.Attempted != w.attempted || ev.Reason != w.reason {
			t.Errorf("event %d = %+v; want refused on %s by %q attempting %s for %s", i, ev, hold, w.reviewer, w.attempted, w.reason)
		}
		if ev.RequestContext != nil {
			t.Errorf("event %d carries the row's context; the agent reads it from the row", i)
		}
	}
}

// A refused review of a step with no hold row records nothing.
func TestARefusalWithNoHoldRowRecordsNoEvent(t *testing.T) {
	withDirectory(t)
	log := recordEvents(t)
	m := &heldMirror{clauseMirror: clauseMirror{rc: clauseRow(rgGroup), found: true}, found: false}
	if o := decideHeld(t, m, verified(rgOutsider), false); o.err == nil {
		t.Fatal("the outsider's approve was not refused")
	}
	if len(log.events) != 0 {
		t.Fatalf("%d events for a step with no hold row; want none", len(log.events))
	}
}
