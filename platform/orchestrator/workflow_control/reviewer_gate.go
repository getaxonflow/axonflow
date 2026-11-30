// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package workflow_control

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"axonflow/platform/agent/hitl/queue"
	sharedidentity "axonflow/platform/shared/identity"
	logutil "axonflow/platform/shared/logger"
)

// THE REVIEWER CLAUSE ON A STEP GATE (#4724).
//
// A held workflow (WCP) or multi-agent (MAP) step whose approval requirement
// names a reviewer clause is approved or rejected only by a reviewer the clause
// admits, with the agent queue's own rule and reason codes (queue.CheckReviewer,
// #4721). The reviewer is taken from a VERIFIED identity only: the email beside
// the agent's validated-token marker or the portal's session marker
// (sharedidentity.ReviewerIdentityIsVerified), recorded on the context by the
// orchestrator's authentication middleware after the proxy token validated.
// Caller-supplied identity headers alone are never a reviewer, and a
// clause-bearing step is never approved by "system". A step whose row carries
// no clause is decided exactly as before.

// ReviewRefusedReasonUnverified is the refusal of a clause-bearing step's
// approve or reject that carries no verified reviewer identity.
const ReviewRefusedReasonUnverified = "reviewer_identity_unverified"

// A refusal is a *queue.ReviewerRefusal, the agent queue's own type: it matches
// queue.ErrReviewerNotEligible, and its Public form (the reason code only, never
// the clause's principals or the directory's state) is what the caller is told.

// StepHoldContextReader is implemented by a HITLMirrorResolver that can read
// the request context its step's current hold recorded (the approval clauses
// and requirements). A resolver without it records no clause this package can
// read, and its steps are decided as before.
type StepHoldContextReader interface {
	StepHoldRequestContext(ctx context.Context, orgID, tenantID, workflowID, stepID string) (requestContext map[string]interface{}, found bool, err error)
}

type reviewerVerifiedKey struct{}

// WithReviewerIdentityVerified records on ctx whether the request's
// HeaderIdentitySource names a verified reviewer identity. Only the
// orchestrator's authentication middleware calls it, after the proxy token
// validated, so a request that did not pass it carries no verification.
func WithReviewerIdentityVerified(ctx context.Context, verified bool) context.Context {
	return context.WithValue(ctx, reviewerVerifiedKey{}, verified)
}

// ReviewerIdentityIsVerified reports whether the request's X-User-Email is a
// verified identity (the agent's validated token or the portal's session), as
// the authentication middleware recorded it. Only such an email names a person
// a hold records as its requester (#4816 R3).
func ReviewerIdentityIsVerified(ctx context.Context) bool { return reviewerIdentityVerified(ctx) }

func reviewerIdentityVerified(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(reviewerVerifiedKey{}).(bool)
	return v
}

type reviewerKey struct{}

// WithStepReviewer records the request's reviewer on ctx for ApproveStep and
// RejectStep (ReviewerFromRequest).
func WithStepReviewer(ctx context.Context, reviewer *queue.ReviewerIdentity) context.Context {
	return context.WithValue(ctx, reviewerKey{}, reviewer)
}

func stepReviewerFrom(ctx context.Context) *queue.ReviewerIdentity {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(reviewerKey{}).(*queue.ReviewerIdentity)
	return r
}

// ReviewerFromRequest is the reviewer a step-gate approve or reject names: the
// X-User-Email (and X-User-ID) of a request whose identity the middleware
// verified, directory-keyed; nil for any other request. A shared synthetic
// identity (the portal's <org>@axonflow.local login) is a credential, never a
// person, and carries the service role, as on the agent queue.
func ReviewerFromRequest(r *http.Request) *queue.ReviewerIdentity {
	if r == nil || !reviewerIdentityVerified(r.Context()) {
		return nil
	}
	email := sharedidentity.CanonicalEmail(r.Header.Get("X-User-Email"))
	userID := strings.TrimSpace(r.Header.Get("X-User-ID"))
	if email == "" {
		return nil
	}
	if userID == "" {
		userID = email
	}
	role := "user"
	if sharedidentity.IsSharedSyntheticIdentity(email, false) || sharedidentity.IsSharedSyntheticIdentity(userID, false) {
		role = "service"
	}
	return &queue.ReviewerIdentity{ID: userID, Email: email, Role: role, DirectoryKeyed: true}
}

// checkStepReviewer refuses an approve or reject of a step whose current hold
// names a reviewer clause the request's reviewer does not satisfy. action is
// "approve" or "reject". A step with no hold row, or a row with no clause,
// passes unchanged (gated false); a row that cannot be read is refused (fail
// closed). gated is true when the clause applied and the reviewer satisfied it.
func (s *Service) checkStepReviewer(ctx context.Context, workflow *Workflow, stepID, action string) (gated bool, err error) {
	reader, ok := s.hitlMirror.(StepHoldContextReader)
	if s.hitlMirror == nil || !ok {
		return false, nil
	}
	rc, found, err := reader.StepHoldRequestContext(ctx, workflow.OrgID, workflow.TenantID, workflow.WorkflowID, stepID)
	if err != nil {
		s.logger.Printf("[WorkflowControl] Step %s refused: workflow=%s step=%s: the approval's reviewer terms could not be read: %v",
			action, logutil.Sanitize(workflow.WorkflowID), logutil.Sanitize(stepID), err)
		return false, fmt.Errorf("%w: the approval's reviewer terms could not be read, so the step is not decided (fail-closed)", ErrApprovalStateUnreadable)
	}
	if !found {
		return false, nil
	}
	if _, present := rc["approval_clauses"]; !present {
		return false, nil
	}
	reviewer := stepReviewerFrom(ctx)
	refuse := func(reason, detail string) error {
		queue.RecordReviewRefused(action, reason)
		s.logger.Printf("[WorkflowControl] Step %s REFUSED: workflow=%s step=%s reason=%s detail=%s",
			action, logutil.Sanitize(workflow.WorkflowID), logutil.Sanitize(stepID), reason, logutil.Sanitize(detail))
		s.chainStepRefusal(ctx, workflow, stepID, action, reason, reviewer)
		return &queue.ReviewerRefusal{Reason: reason, Detail: detail}
	}
	if reviewer == nil {
		return false, refuse(ReviewRefusedReasonUnverified, "the step's approval names a reviewer clause and the request carries no verified reviewer identity")
	}
	if err := queue.CheckReviewer(ctx, workflow.OrgID, *reviewer, rc); err != nil {
		var refusal *queue.ReviewerRefusal
		if errors.As(err, &refusal) {
			return false, refuse(refusal.Reason, refusal.Detail)
		}
		return false, refuse(queue.RefusalEligibilityUnknown, err.Error())
	}
	return true, nil
}

// GateRequester is the party a step gate's hold is raised for: email when the
// request's identity is verified, else the calling credential's id.
func GateRequester(ctx context.Context, email, credential string) string {
	if reviewerIdentityVerified(ctx) {
		if e := sharedidentity.CanonicalEmail(email); e != "" {
			return e
		}
	}
	return strings.TrimSpace(credential)
}

// chainStepRefusal records a refused step review as a review event (#4771):
// once per (approval, reviewer, attempted action, reason) in this process
// (queue.FirstRefusal), as the agent queue records its refusals. The event
// names the step's current hold; the orchestrator's recorder forwards it to the
// agent, which writes the signed record from the row (decision chain). With no
// recorder installed it is a no-op.
func (s *Service) chainStepRefusal(ctx context.Context, workflow *Workflow, stepID, action, reason string, reviewer *queue.ReviewerIdentity) {
	holdID, found, err := s.hitlMirror.CurrentHoldID(ctx, workflow.OrgID, workflow.TenantID, workflow.WorkflowID, stepID)
	if err != nil || !found {
		return
	}
	id, err := uuid.Parse(holdID)
	if err != nil {
		return
	}
	attempted := queue.ReviewApproved
	if action == "reject" {
		attempted = queue.ReviewRejected
	}
	ev := queue.ReviewEvent{Action: queue.ReviewRefused, OrgID: workflow.OrgID, TenantID: workflow.TenantID, RequestID: id, Reason: reason, Attempted: attempted}
	if reviewer != nil {
		ev.ReviewerID, ev.ReviewerEmail, ev.ReviewerRole = reviewer.ID, reviewer.Email, reviewer.Role
	}
	if !queue.FirstRefusal(id, ev.ReviewerEmail, attempted, reason) {
		return
	}
	queue.RecordReviewEvent(ctx, ev)
}
