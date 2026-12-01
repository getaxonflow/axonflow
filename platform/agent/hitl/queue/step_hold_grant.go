// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"axonflow/platform/agent/rls"
)

// A PLAN STEP'S REQUIREMENT HOLD, SPENT ONCE (#4779).
//
// A multi-agent plan in confirm or step mode holds each step on the workflow
// control plane. When the multi-agent plane's decision for the step is a
// challenge, the hold is the step's WCP step-hold row (request_type
// RequestTypeWCPStepGate, id StepHold.IDForHold(n)), carrying the requirement's
// reviewer clause, the matched requirement ids and a binding digest of the step
// as it was decided. The reviewer clause is enforced on that row by the step's
// approve and resume routes (queue.CheckReviewer). When the step runs, the
// plane decides it again, and a challenge is admitted only by spending that
// hold, once.
//
// The spend is the call-binding spend's (SpendBindingGrant), generalised:
//   - the SAME refusals, in the SAME order (classifyLifecycle is shared);
//   - the SAME single UPDATE ... consumed_at IS NULL ... FOR UPDATE SKIP LOCKED;
//   - the SAME separation-of-duties exclusions and org scoping;
//   - the SAME `consumed` history row.
// What differs is how the row is identified: it is the step's NEWEST hold as
// walkHolds reads it by its derived ids (never a row found by its context), and
// it must carry the binding digest AND the requirement set of the run-time
// decision. A floor hold (the mode's own hold, which carries no binding digest)
// is never spendable as a requirement grant: it classifies as GrantNotFound.
//
// The call-binding path (SpendBindingGrant, ConsumeBindingGrantSQL,
// classifyGrant's identity checks) is unchanged.

// ContextRequirements is the request_context key a hold records its matched
// requirement ids under (stepGateHold.requestContext writes it).
const ContextRequirements = "requirements"

// StepHoldGrantSpend is one attempt to admit a plan step by spending its hold.
type StepHoldGrantSpend struct {
	// Grant carries the organization, the CURRENT step's binding digest, the
	// caller's excluded identifiers, the actor and the plane, exactly as a
	// call-binding spend does. Grant.RequestID is ignored: the row spent is the
	// step's newest hold, found by its derived ids.
	Grant GrantSpend
	// Hold names the step whose hold is spent.
	Hold StepHold
	// RequirementIDs is the run-time decision's matched requirement set. The
	// hold must carry the same set.
	RequirementIDs []string
}

// ConsumeStepHoldGrantSQL spends a plan step's requirement hold. Every clause of
// ConsumeBindingGrantSQL is here, with the step hold's identity in place of the
// call binding's hold number: the row is the id walkHolds derived ($1), of the
// WCP step-hold type ($5), whose binding digest ($3) and requirement set ($6,
// sorted) are the run-time decision's.
const ConsumeStepHoldGrantSQL = `
		UPDATE hitl_approval_queue
		   SET consumed_at = CURRENT_TIMESTAMP,
		       updated_at = CURRENT_TIMESTAMP
		 WHERE id = (
		       SELECT id FROM hitl_approval_queue
		        WHERE request_id = $1
		          AND org_id = $2
		          AND request_type = $5
		          AND status = 'approved'
		          AND consumed_at IS NULL
		          AND expires_at > CURRENT_TIMESTAMP
		          AND request_context->>'binding_digest' = $3
		          AND COALESCE((SELECT array_agg(r ORDER BY r) FROM jsonb_array_elements_text(
		                 CASE WHEN jsonb_typeof(request_context->'requirements') = 'array'
		                      THEN request_context->'requirements' ELSE '[]'::jsonb END) AS r), '{}'::text[]) = $6::text[]
		          AND reviewed_at IS NOT NULL
		          AND reviewer_id IS NOT NULL
		          AND reviewer_role IS NOT NULL
		          AND reviewer_role <> 'service'
		          AND NOT (lower(reviewer_id) = ANY($4::text[])
		                   OR lower(COALESCE(reviewer_email, '')) = ANY($4::text[]))
		        FOR UPDATE SKIP LOCKED)
		RETURNING request_id, tenant_id, reviewer_id`

// ClassifyStepHoldGrantSQL reads why a plan step's hold could not be spent.
const ClassifyStepHoldGrantSQL = `
	SELECT request_id, request_type, status,
	       COALESCE(request_context->>'binding_digest', ''),
	       COALESCE((SELECT array_agg(r ORDER BY r) FROM jsonb_array_elements_text(
	           CASE WHEN jsonb_typeof(request_context->'requirements') = 'array'
	                THEN request_context->'requirements' ELSE '[]'::jsonb END) AS r), '{}'::text[]),
	       consumed_at IS NOT NULL,
	       expires_at > CURRENT_TIMESTAMP,
	       COALESCE(reviewer_role, ''),
	       lower(COALESCE(reviewer_id, '')),
	       lower(COALESCE(reviewer_email, '')),
	       reviewed_at IS NOT NULL
	  FROM hitl_approval_queue
	 WHERE request_id = $1 AND org_id = $2`

// sortedRequirements is a requirement set in the order both SQL statements
// compare it in, without empties.
func sortedRequirements(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func equalSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// stepHoldRow is the step hold classification's row.
type stepHoldRow struct {
	grantRow
	requirements []string
}

// classifyStepHoldGrant is the step hold's classification as a pure function.
// Its identity checks precede the call-binding lifecycle (classifyLifecycle),
// which it shares; it must agree with ConsumeStepHoldGrantSQL.
func classifyStepHoldGrant(r stepHoldRow, bindingDigest string, requirements []string, excluded []string) GrantOutcome {
	switch {
	case r.requestType != RequestTypeWCPStepGate || r.binding == "":
		// Another kind of row, or the mode's floor hold (no binding): never a
		// requirement grant.
		return GrantNotFound
	case r.binding != bindingDigest:
		return GrantBindingMismatch
	case !equalSets(sortedRequirements(r.requirements), sortedRequirements(requirements)):
		// Approved for another requirement set than the one holding the step now.
		return GrantBindingMismatch
	}
	return classifyLifecycle(r.grantRow, excluded)
}

// SpendStepHoldGrant spends a plan step's requirement hold, or says why it
// cannot, in ONE org-scoped transaction: the walk that finds the step's newest
// hold, the consume, and on a spend the `consumed` history row. The caller runs
// the step only after this returns GrantSpent; any error is a refusal.
func SpendStepHoldGrant(ctx context.Context, db *sql.DB, p StepHoldGrantSpend) (GrantOutcome, *Spent, error) {
	g := p.Grant
	if g.OrgID == "" {
		return "", nil, fmt.Errorf("SpendStepHoldGrant: OrgID must be non-empty (RLS on hitl_approval_queue)")
	}
	if g.BindingDigest == "" {
		return "", nil, fmt.Errorf("SpendStepHoldGrant: a binding is required; an approval that floats free of its step could be spent on another")
	}
	if p.Hold.WorkflowID == "" || p.Hold.StepID == "" || p.Hold.IDForHold == nil {
		return "", nil, fmt.Errorf("SpendStepHoldGrant: the step hold needs a workflow_id, a step_id and a hold id function")
	}
	excluded := make([]string, 0, len(g.Excluded))
	for _, e := range g.Excluded {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			excluded = append(excluded, e)
		}
	}
	if len(excluded) == 0 {
		return "", nil, fmt.Errorf("SpendStepHoldGrant: the caller's identifiers are required to exclude a self-approval")
	}
	requirements := sortedRequirements(p.RequirementIDs)
	if len(requirements) == 0 {
		return "", nil, fmt.Errorf("SpendStepHoldGrant: a requirement grant names the requirements it admits")
	}

	var outcome GrantOutcome
	var spent *Spent
	err := rls.WithOrgScope(ctx, db, g.OrgID, func(tx *sql.Tx) error {
		hold := p.Hold
		w, err := walkHolds(ctx, tx, &hold)
		if err != nil {
			return fmt.Errorf("read the holds of %s/%s: %w", hold.WorkflowID, hold.StepID, err)
		}
		if w.Holds == 0 {
			outcome = GrantNotFound
			return nil
		}
		// The NEWEST hold, by its derived id: the one the step is held by now.
		requestID := w.Last
		// THE ROW'S OWN REQUESTER is excluded too, with that principal's
		// subject (#4816 R3 HIGH): the party the hold was raised for never
		// admits their own step, whatever identifiers the caller passed. The
		// reviewer gate refuses the same party at approve time
		// (queue.CheckReviewer reads request_context.requester), and the
		// call-binding read SpendableGrant excludes its row's requester alike.
		var requester string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(request_context->>'requester', '') FROM hitl_approval_queue WHERE request_id = $1 AND org_id = $2`,
			requestID, g.OrgID).Scan(&requester); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read the requester of %s: %w", requestID, err)
		}
		excluded := withRequester(excluded, requester)
		var tenantID, reviewerID string
		var spentID uuid.UUID
		err = tx.QueryRowContext(ctx, ConsumeStepHoldGrantSQL, requestID, g.OrgID, g.BindingDigest,
			pq.Array(excluded), RequestTypeWCPStepGate, pq.Array(requirements)).Scan(&spentID, &tenantID, &reviewerID)
		switch {
		case err == nil:
			if hErr := insertHistory(ctx, tx, HistoryParams{
				RequestID:      spentID,
				OrgID:          g.OrgID,
				TenantID:       tenantID,
				Action:         "consumed",
				ActorID:        g.ActorID,
				Comment:        fmt.Sprintf("spent admitting exactly one step on %s", g.Plane),
				PreviousStatus: "approved",
				NewStatus:      "approved",
			}); hErr != nil {
				return hErr
			}
			outcome, spent = GrantSpent, &Spent{TenantID: tenantID, ReviewerID: reviewerID, RequestID: spentID}
			return nil
		case errors.Is(err, sql.ErrNoRows):
			o, cErr := classifyUnspentStepHold(ctx, tx, requestID, g, requirements, excluded)
			outcome = o
			return cErr
		default:
			return fmt.Errorf("consume step hold %s: %w", requestID, err)
		}
	})
	if err != nil {
		return "", nil, err
	}
	return outcome, spent, nil
}

// withRequester is excluded plus the row's requester and its subject.
func withRequester(excluded []string, requester string) []string {
	out := append([]string(nil), excluded...)
	if r := strings.ToLower(strings.TrimSpace(requester)); r != "" {
		out = append(out, r)
		if sub := strings.ToLower(strings.TrimSpace(PrincipalSubject(r))); sub != "" {
			out = append(out, sub)
		}
	}
	return out
}

func classifyUnspentStepHold(ctx context.Context, tx *sql.Tx, requestID uuid.UUID, g GrantSpend, requirements, excluded []string) (GrantOutcome, error) {
	var r stepHoldRow
	err := tx.QueryRowContext(ctx, ClassifyStepHoldGrantSQL, requestID, g.OrgID).Scan(
		&r.requestID, &r.requestType, &r.status, &r.binding, pq.Array(&r.requirements),
		&r.consumed, &r.live, &r.reviewerRole, &r.reviewerID, &r.reviewerEmail, &r.reviewed)
	if errors.Is(err, sql.ErrNoRows) {
		return GrantNotFound, nil
	}
	if err != nil {
		return "", fmt.Errorf("classify step hold %s: %w", requestID, err)
	}
	return classifyStepHoldGrant(r, g.BindingDigest, requirements, excluded), nil
}
