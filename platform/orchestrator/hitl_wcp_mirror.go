// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1
//
// #3408: resolve the decide-plane HITL mirror when the workflow-plane step
// resolves. Edition-neutral - the defect and the fix are identical on both.

package orchestrator

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/agent/rls"
	"axonflow/platform/orchestrator/workflow_control"
	logutil "axonflow/platform/shared/logger"
)

// wcpHITLMirrorResolver implements workflow_control.HITLMirrorResolver.
type wcpHITLMirrorResolver struct {
	db *sql.DB
}

// ResolveStepMirror flips the `wcp_step_gate` row for (workflowID, stepID) to
// a terminal status and writes its hitl_approval_history entry.
//
// The row is the step's CURRENT hold (queue.CurrentHoldID): its pending row,
// else its newest. A step can be held more than once - each hold is its own
// row, named workflow_control.DeriveHITLApprovalIDForHold(workflow, step, n)
// (#4249 row 5700138809) - so the first hold's id is not a pure function of
// the pair any more, and resolving it would leave a re-hold pending while its
// step is decided. The approve/reject response projects the same lookup.
//
// WHY NOT REUSE hitl.Repository.UpdateStatus, WHICH DOES THE SAME UPDATE.
// Two reasons, both structural rather than stylistic:
//
//   - hitl.Repository is `//go:build enterprise`, so it does not exist in the
//     community binary, which still compiles this resolver and still has to
//     resolve mirrors written BEFORE a licence downgrade. (Until the
//     2026-08-26 operator decision the sharper reason was that Evaluation ran
//     that binary AND wrote mirrors; Evaluation is no longer entitled to HITL,
//     so the standing reason is the leftover-rows one.)
//   - The agent process constructs the Repository with a BYPASSRLS lookup
//     pool for its by-id discovery reads; the orchestrator has no such HITL
//     wiring and needs none, because this path already knows the org.
//
// What IS shared is the statement itself: queue.ResolveMirror runs
// queue.UpdateStatusSQL, the same UPDATE the agent's approve/reject API runs.
// So "resolves in the test but not through the real portal" is not a shape
// this can take - the portal's own path and this path are one statement.
func (r *wcpHITLMirrorResolver) ResolveStepMirror(ctx context.Context, orgID, tenantID, workflowID, stepID, status, reviewerID, comment string) {
	if r == nil || r.db == nil {
		return
	}
	if workflowID == "" || stepID == "" {
		return
	}
	if orgID == "" {
		// The mirror's RLS wrap refuses an empty org outright
		// (rls.WithOrgScope), so calling on would produce a guaranteed error
		// rather than an attempt. Report it as the wiring defect it is: a
		// workflow row with no org_id is the reason a mirror would be left
		// pending here, and silence is what #3408 was made of.
		log.Printf("[WCP-HITL] mirror resolve SKIPPED for %s/%s: workflow carries no org_id",
			logutil.Sanitize(workflowID), logutil.Sanitize(stepID))
		queue.RecordMirrorResolve("no_org")
		return
	}

	// migrations/core/025:77 declares
	//   CHECK (status NOT IN ('approved','rejected') OR reviewer_id IS NOT NULL)
	// and an empty reviewer binds SQL NULL, so an unattributed approval would
	// fail the mirror resolution with a 23514 and leave the row pending - #3408
	// unfixed, on the one route that produces it.
	//
	// That route is real, not hypothetical: run.go's plan-resume handler passes
	// r.Header.Get("X-User-ID") with no fallback, and the identity headers are
	// STRIPPED unless AXONFLOW_TRUST_IDENTITY_HEADERS is on - which is the
	// default. Every other approve path substitutes "system"
	// (workflow_control/handlers.go:785 and :866, map_hitl_adapter.go:259 and
	// :447); that gap is fixed at its source too, and this is the fail-safe
	// backstop so a future caller cannot reintroduce it.
	//
	// "system" is the honest record of an unattributable approval, and it is
	// the value every one of the four approve/reject call sites substitutes,
	// so on the ordinary paths workflow_steps.approved_by carries it too.
	//
	// NOT GUARANTEED to match, and the difference matters exactly here:
	// repo.UpdateStepApproval writes approved_by verbatim, so a FUTURE caller
	// that reaches ApproveStep with an empty actor would store "" there while
	// this backstop stores "system". That divergence is the price of the
	// backstop existing at all - the alternative is a mirror that fails its
	// CHECK and stays pending - and it is strictly better than the two rows
	// disagreeing about whether a decision was made.
	if reviewerID == "" {
		reviewerID = "system"
	}

	requestID, found, err := queue.CurrentHoldID(ctx, r.db, orgID, wcpStepHold(workflowID, stepID))
	if err != nil {
		log.Printf("[WCP-HITL] mirror resolve FAILED for %s/%s: the current hold could not be read: %v",
			logutil.Sanitize(workflowID), logutil.Sanitize(stepID), err)
		queue.RecordMirrorResolve("error")
		return
	}
	if !found {
		// No row: no adapter was wired when the gate fired, or the enqueue
		// was refused. Counted as not_pending, as the resolve of a missing row
		// always was.
		queue.RecordMirrorResolve("not_pending")
		return
	}

	err = queue.ResolveMirror(ctx, r.db, queue.StatusParams{
		OrgID:     orgID,
		RequestID: requestID,
		Status:    status,
		// The workflow plane records ONE reviewer identity string
		// (workflow_steps.approved_by, resolved header-authoritatively by
		// workflow_control.Handler.getUserID / mapHITLActorIdentity). It is
		// written to both reviewer_id and reviewer_email because the decide
		// plane splits what this plane does not, and dropping it into only
		// one of them would make the same human look like two different
		// reviewers depending on which surface the auditor reads.
		ReviewerID:    reviewerID,
		ReviewerEmail: reviewerID,
		// #4830 R3: whether the reviewer was a VERIFIED identity (the agent's
		// validated token or the portal's session) is recorded on the row, so
		// the signed chain record says so. A step with no reviewer clause is
		// still approvable by a header-asserted identity, as before; it is
		// recorded as such, never with a verified approver's role.
		ReviewerRole: stepReviewerRole(ctx),
		Comment:      comment,
	}, tenantID)

	switch {
	case err == nil:
		log.Printf("[WCP-HITL] mirror %s resolved to %s for %s/%s",
			requestID, status, logutil.Sanitize(workflowID), logutil.Sanitize(stepID))
		queue.RecordMirrorResolve(status)
		// #4771: the committed review is a signed record on the approval's
		// chain. The agent writes it from the row (the reviewer, the policy and
		// the binding are the row's), so the event names only the row.
		queue.RecordReviewEvent(ctx, queue.ReviewEvent{Action: status, OrgID: orgID, TenantID: tenantID, RequestID: requestID})
	case errors.Is(err, queue.ErrNotPending):
		// Normal: no adapter was wired when the gate fired, or a second
		// approve attempt found the mirror already terminal. Counted rather
		// than logged at WARN so an operator can still see if it becomes the
		// common case.
		queue.RecordMirrorResolve("not_pending")
	default:
		log.Printf("[WCP-HITL] mirror resolve FAILED for %s/%s (approval %s): %v",
			logutil.Sanitize(workflowID), logutil.Sanitize(stepID), requestID, err)
		queue.RecordMirrorResolve("error")
	}
}

// The reviewer roles a step hold's mirror records: a verified reviewer's, and
// a header-asserted one's.
const (
	stepReviewerVerified   = "workflow_approver"
	stepReviewerUnverified = "workflow_approver_unverified"
)

func stepReviewerRole(ctx context.Context) string {
	if workflow_control.ReviewerIdentityIsVerified(ctx) {
		return stepReviewerVerified
	}
	return stepReviewerUnverified
}

// StepMirrorExpiry reads the expiry of the step's CURRENT hold - the row
// ResolveStepMirror resolves (#4254, #4249 row 5700138809) - so a step held
// again is judged by its own window, not by its first hold's. The lookup and
// the read share one transaction. expired reports that the queue has already
// expired the row.
//
// A workflow with no org_id reports no row rather than an error: the queue's
// writer refuses an empty org (RLS on hitl_approval_queue), so no row can exist
// for it. A resolver with no database has no rows for the same reason.
func (r *wcpHITLMirrorResolver) StepMirrorExpiry(ctx context.Context, orgID, tenantID, workflowID, stepID string) (time.Time, bool, bool, error) {
	if r == nil || r.db == nil || orgID == "" {
		return time.Time{}, false, false, nil
	}
	expiresAt, expired, found, err := queue.CurrentHoldExpiry(ctx, r.db, orgID, wcpStepHold(workflowID, stepID))
	if errors.Is(err, queue.ErrHoldNotPending) {
		return time.Time{}, false, true, fmt.Errorf("%w: %v", workflow_control.ErrApprovalHoldDecided, err)
	}
	return expiresAt, expired, found, err
}

// StepHoldRequestContext reads, from the request context the step's CURRENT
// hold recorded, ONLY the reviewer terms - its approval clauses, requirements,
// requester and separation of duties (#4724) - for the step gate's reviewer
// check; no caller text is read (workflow_control.StepHoldContextReader). found is
// false when the step has no row. A row's request context is written once, at
// enqueue, so reading it after the id lookup reads the same hold.
func (r *wcpHITLMirrorResolver) StepHoldRequestContext(ctx context.Context, orgID, tenantID, workflowID, stepID string) (map[string]interface{}, bool, error) {
	if r == nil || r.db == nil || orgID == "" {
		return nil, false, nil
	}
	id, found, err := queue.CurrentHoldID(ctx, r.db, orgID, wcpStepHold(workflowID, stepID))
	if err != nil || !found {
		return nil, false, err
	}
	var raw []byte
	err = rls.WithOrgScope(ctx, r.db, orgID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT jsonb_strip_nulls(jsonb_build_object(
			'approval_clauses', request_context->'approval_clauses',
			'requirements', request_context->'requirements',
			'requester', request_context->'requester',
			'separation_of_duties', request_context->'separation_of_duties'))
			FROM hitl_approval_queue WHERE request_id = $1`, id).Scan(&raw)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("the step's current hold %s was not found when its request context was read", id)
	}
	if err != nil {
		return nil, false, fmt.Errorf("read the step hold's request context: %w", err)
	}
	out := map[string]interface{}{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, fmt.Errorf("the step hold's request context is not a JSON object: %w", err)
	}
	return out, true, nil
}

// The step gate's reviewer check reads every clause through this resolver: a
// resolver that lost the method would decide clause-bearing steps unchecked.
var _ workflow_control.StepHoldContextReader = (*wcpHITLMirrorResolver)(nil)

// wcpStepHold names a WCP step's holds for the queue's by-id reads.
func wcpStepHold(workflowID, stepID string) queue.StepHold {
	return queue.StepHold{WorkflowID: workflowID, StepID: stepID, IDForHold: wcpHoldID(workflowID, stepID)}
}

// CurrentHoldID reads the request id of the step's current hold, the value the
// approve/reject responses project as `approval_id`. found is false when the
// step has no row.
func (r *wcpHITLMirrorResolver) CurrentHoldID(ctx context.Context, orgID, tenantID, workflowID, stepID string) (string, bool, error) {
	if r == nil || r.db == nil || orgID == "" {
		return "", false, nil
	}
	id, found, err := queue.CurrentHoldID(ctx, r.db, orgID, wcpStepHold(workflowID, stepID))
	if err != nil || !found {
		return "", false, err
	}
	return id.String(), true, nil
}
