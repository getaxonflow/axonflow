// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

// THE REVIEWER CLAUSE IS ENFORCED WHERE THE REVIEW IS GIVEN (#4712).
//
// An approval raised by a requirement carries that requirement's reviewer
// terms on its queue row, request_context.approval_clauses: each clause's
// quorum and the principals (usually directory groups) eligible to answer it.
// Until #4712 those terms were RECORDED and never read on approve or reject:
// the portal owner, in no named group, approved a request whose clause named
// casework supervisors, and the approval admitted the call.
//
// CheckReviewer is the one rule, and both hitl.Service copies (the platform
// copy and the ee/ overlay that ships) call it before they change a row's
// status, for approve AND reject alike: a person who may not approve a request
// may not reject it either, or the clause decides only half of the outcomes.
//
// WHAT IS TRUSTED, AND WHAT IS NOT.
//   - The reviewer is the AUTHENTICATED caller (hitl.resolveReviewer), never a
//     body field; this function is handed that identity and nothing else.
//   - Directory membership is read only for an email the agent itself verified
//     came over the customer portal's authenticated hop (DirectoryKeyed). An
//     email asserted by an upstream through AXONFLOW_TRUST_IDENTITY_HEADERS is
//     never a directory key, by the same ruling the group closure applies to
//     the trusted-header realm (#4345): a caller able to set that header could
//     otherwise name any member.
//   - Membership comes from the directory the policy names its groups in
//     (identity.SCIMDirectoryGroupRealm), through the process's one segment
//     resolver (SetReviewerMembership). A group in any other realm has no
//     membership source here, so whether the reviewer is in it is UNKNOWN.
//
// WHY THIS FILE CARRIES NO BUILD TAG. Its callers are the two hitl.Service
// copies, and the ee/ copy is untagged (the ee module is built with
// -tags enterprise for the image, and scanned WITHOUT it by the principal
// comparison census). So this file must compile on both, and it imports nothing
// enterprise-only: the reason codes the approval authority also spells are
// pinned equal to it by TestTheGatesReasonCodesAreTheApprovalAuthoritys, and the
// principal parse is wireFormPrincipal below, pinned to
// approval.WireFormCanonicalizer by the same test file. On the Community build
// nothing calls it: the platform hitl copy is enterprise-only.
//
// IT FAILS CLOSED. An unknown membership, an unreadable directory, no
// membership source wired, a malformed clause, a credential reviewer and the
// requester reviewing their own request are all refused. ONLY a row that
// carries no approval_clauses key at all - an approval nobody attached reviewer
// terms to - is reviewed as it was before #4712.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"axonflow/platform/shared/identity"
)

// ErrReviewerNotEligible is matched (errors.Is) by every refusal CheckReviewer
// returns, so a handler maps all of them to one 403 without parsing text.
var ErrReviewerNotEligible = errors.New("the reviewer does not satisfy this approval's reviewer clause")

// Refusal reasons. The first three are the approval authority's own exclusion
// vocabulary (shared/requirements/approval), adopted rather than paraphrased so
// an operator reads one word for one fact on both surfaces.
const (
	RefusalRequester          = "requester"
	RefusalNotEligible        = "not_eligible_for_any_clause"
	RefusalEligibilityUnknown = "eligibility_unknown"
	// RefusalCredential - the reviewer is a credential (a service, an API key,
	// a shared synthetic login), which is in no directory group and names no
	// person.
	RefusalCredential = "reviewer_is_a_credential"
	// RefusalMalformedClause - the row's reviewer terms cannot be read. They
	// were written by this platform, so this is corruption or tampering, and
	// is refused rather than read as "no terms".
	RefusalMalformedClause = "reviewer_clause_malformed"
	// RefusalUncountable - the terms ask for more than one approval (a quorum
	// above one, or a conjunction of clauses). One review cannot satisfy them,
	// and this queue records one review per row, so no single reviewer is
	// admitted: the gate stands on its own rather than relying on the queue
	// writer refusing such terms (approval_hold_enterprise.go requiredApprovals).
	RefusalUncountable = "reviewer_clause_uncountable"
)

// ReviewerRefusal is CheckReviewer's refusal: why, and the detail an operator
// needs to act on it.
type ReviewerRefusal struct {
	Reason string
	Detail string
}

func (e *ReviewerRefusal) Error() string {
	return fmt.Sprintf("%s: %s (%s)", ErrReviewerNotEligible.Error(), e.Detail, e.Reason)
}

// Public is the refusal as a caller is told it: the reason code only. Detail
// names the clause's principals and the directory's state for the reviewer
// (deactivated, unprovisioned), which an operator reads in the log and a
// caller must not be able to enumerate.
func (e *ReviewerRefusal) Public() string {
	return fmt.Sprintf("%s (%s)", ErrReviewerNotEligible.Error(), e.Reason)
}

// Is makes every refusal match ErrReviewerNotEligible.
func (e *ReviewerRefusal) Is(target error) bool { return target == ErrReviewerNotEligible }

// ReviewerIdentity is the authenticated reviewer, as the HITL handler resolved
// it. DirectoryKeyed is true only when Email came over a hop the agent verified
// (the customer portal's internal-service hop), never for a header the
// identity-header gate admitted from an arbitrary caller and never for a
// credential.
type ReviewerIdentity struct {
	ID             string
	Email          string
	Role           string
	DirectoryKeyed bool
}

// ReviewerMembership resolves a verified reviewer's directory groups, each
// rendered in the wire form a requirement names it in
// (Group::<realm>:<subject>). known=false is "could not be established" - a
// directory outage, a deactivated or unprovisioned user - and is NOT the same
// as a known empty set; detail says which.
type ReviewerMembership func(ctx context.Context, orgID, email string) (groups []string, known bool, detail string)

var reviewerMembership atomic.Pointer[ReviewerMembership]

// SetReviewerMembership installs the membership source; nil removes it. With
// none installed every group clause is unknown and refused.
func SetReviewerMembership(fn ReviewerMembership) {
	if fn == nil {
		reviewerMembership.Store(nil)
		return
	}
	reviewerMembership.Store(&fn)
}

// reviewRefusedTotal counts refused reviews by reason, so an operator can see a
// misconfigured clause (every reviewer refused eligibility_unknown) as a rate.
var reviewRefusedTotal = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "axonflow_hitl_review_refused_total",
		Help: "Approve/reject attempts refused because the reviewer does not satisfy the approval's reviewer clause, by action and reason.",
	},
	[]string{"action", "reason"},
)

// RegisterReviewMetrics registers the reviewer gate's counter. The Enterprise
// wiring calls it (wireApprovalChain); the Community build never reviews a
// clause, so it exposes no such series (R3 round 1, m6). Idempotent.
func RegisterReviewMetrics() {
	register("axonflow_hitl_review_refused_total", reviewRefusedTotal)
}

// RecordReviewRefused counts one refused review.
func RecordReviewRefused(action, reason string) {
	reviewRefusedTotal.WithLabelValues(action, reason).Inc()
}

// ReviewerClause is one clause of a row's reviewer terms.
type ReviewerClause struct {
	Quorum   int
	Eligible []string
}

// ReviewerClausesOf reads a row's reviewer terms. present is false only when
// the row carries no approval_clauses key; a key whose value is not a non-empty
// list of well-formed clauses is present and malformed (err).
func ReviewerClausesOf(requestContext map[string]interface{}) (clauses []ReviewerClause, present bool, err error) {
	raw, ok := requestContext["approval_clauses"]
	if !ok {
		return nil, false, nil
	}
	list, ok := raw.([]interface{})
	if !ok {
		// A row built in-process (not read back from JSONB) carries the
		// writer's own type.
		if typed, isTyped := raw.([]map[string]interface{}); isTyped {
			list = make([]interface{}, 0, len(typed))
			for _, m := range typed {
				list = append(list, m)
			}
		} else {
			return nil, true, fmt.Errorf("approval_clauses is %T, not a list", raw)
		}
	}
	if len(list) == 0 {
		return nil, true, errors.New("approval_clauses is an empty list")
	}
	for i, item := range list {
		m, ok := item.(map[string]interface{})
		if !ok {
			return nil, true, fmt.Errorf("clause %d is %T, not an object", i, item)
		}
		quorum, ok := numberAsInt(m["quorum"])
		if !ok || quorum < 1 {
			return nil, true, fmt.Errorf("clause %d has quorum %v", i, m["quorum"])
		}
		eligible, ok := stringList(m["eligible"])
		if !ok || len(eligible) == 0 {
			return nil, true, fmt.Errorf("clause %d names no eligible principal", i)
		}
		clauses = append(clauses, ReviewerClause{Quorum: quorum, Eligible: eligible})
	}
	return clauses, true, nil
}

// CheckReviewer refuses a review the row's reviewer terms do not admit, or
// returns nil. requester lists every identifier that names the party the
// approval was raised for (its requester principal, the row's user and client
// ids); a reviewer matching any of them, by id or email, case-insensitively,
// is reviewing their own request.
//
// One review counts toward one clause, so the reviewer must be eligible for at
// least one. The v11 hold queues only one-clause, quorum-one requirements
// (approval_hold_enterprise.go requiredApprovals), so for every row the agent
// queues today this is the whole rule.
func CheckReviewer(ctx context.Context, orgID string, reviewer ReviewerIdentity, requestContext map[string]interface{}, requester ...string) error {
	clauses, present, err := ReviewerClausesOf(requestContext)
	if !present {
		return nil
	}
	if err != nil {
		return &ReviewerRefusal{Reason: RefusalMalformedClause, Detail: err.Error()}
	}
	if len(clauses) != 1 || clauses[0].Quorum != 1 {
		return &ReviewerRefusal{Reason: RefusalUncountable, Detail: fmt.Sprintf(
			"the terms ask for %d clause(s), the first with quorum %d; one review on this queue satisfies exactly one clause of quorum one", len(clauses), clauses[0].Quorum)}
	}

	if r, ok := requestContext["requester"].(string); ok && r != "" {
		requester = append(requester, r)
		if sub := principalSubject(r); sub != "" {
			requester = append(requester, sub)
		}
	}
	if isRequester(reviewer, requester) {
		return &ReviewerRefusal{Reason: RefusalRequester, Detail: "the reviewer is the party this approval was raised for, and may not review their own request"}
	}
	if reviewer.Role != "user" {
		return &ReviewerRefusal{Reason: RefusalCredential, Detail: fmt.Sprintf(
			"the reviewer %q is a %s identity, which is in no directory group and names no person", reviewer.ID, reviewer.Role)}
	}

	// #4722: a pack's pool entries resolve through the organization's
	// binding, never as directory ids (pack_pool.go).
	pools, resolvable := packPoolsOf(ctx, orgID, requestContext)
	if !resolvable {
		return &ReviewerRefusal{Reason: RefusalEligibilityUnknown, Detail: "the row is held by a policy pack whose approver pool this process cannot resolve (no resolver installed, or the pack is not installed)"}
	}
	m := &membershipCache{ctx: ctx, orgID: orgID, reviewer: reviewer, pools: pools}
	var unknown []string
	for _, c := range clauses {
		for _, entry := range c.Eligible {
			match, known, why := m.matches(entry)
			if match {
				return nil
			}
			if !known {
				unknown = append(unknown, why)
			}
		}
	}
	if m.poolReason != "" {
		return &ReviewerRefusal{Reason: m.poolReason, Detail: m.poolDetail}
	}
	if len(unknown) > 0 {
		return &ReviewerRefusal{Reason: RefusalEligibilityUnknown, Detail: "membership could not be established: " + strings.Join(unknown, "; ")}
	}
	return &ReviewerRefusal{Reason: RefusalNotEligible, Detail: fmt.Sprintf("%q is in none of the principals the reviewer clause names", reviewer.Email)}
}

// membershipCache resolves the reviewer's groups at most once per check.
type membershipCache struct {
	ctx      context.Context
	orgID    string
	reviewer ReviewerIdentity
	resolved bool
	groups   map[string]struct{}
	known    bool
	detail   string
	// pools are the row's pack pools by local group name (#4722);
	// poolReason/poolDetail name the first pool that could admit no one.
	pools      map[string]PackPool
	poolReason string
	poolDetail string
}

// matches reports whether one eligible entry admits the reviewer, and whether
// that answer is known.
func (m *membershipCache) matches(entry string) (match, known bool, why string) {
	subjectType, realm, subject, err := wireFormPrincipal(entry)
	if err != nil {
		return false, false, fmt.Sprintf("eligible entry %q is not a principal (%v)", entry, err)
	}
	canonical := entry
	directoryRealm := string(identity.SCIMDirectoryGroupRealm)

	switch subjectType {
	case "Group":
		if pool, isPool := m.pools[subject]; isPool {
			if realm != directoryRealm {
				return false, false, fmt.Sprintf("%s: realm %q has no membership source on this plane (pack %s's pool is read through its %q binding)", canonical, realm, pool.PackID, directoryRealm)
			}
			switch pool.Status {
			case PackPoolBound:
				// The bound group stands in for the pool entry; checked below
				// exactly as a directly named directory group.
				canonical = pool.DirectoryGroup
			case PackPoolUnbound:
				m.notePool(RefusalPoolUnbound, fmt.Sprintf("policy pack %s's approver pool %q is bound to no directory group in this organization", pool.PackID, pool.Group))
				return false, false, fmt.Sprintf("%s: pack %s's pool is unbound", entry, pool.PackID)
			case PackPoolGroupMissing:
				m.notePool(RefusalPoolGroupMissing, fmt.Sprintf("policy pack %s's approver pool %q is bound to a directory group that no longer exists in this organization", pool.PackID, pool.Group))
				return false, false, fmt.Sprintf("%s: pack %s's bound group is missing", entry, pool.PackID)
			default:
				detail := pool.Detail
				if detail == "" {
					detail = "its binding could not be read"
				}
				return false, false, fmt.Sprintf("%s: pack %s's pool: %s", entry, pool.PackID, detail)
			}
		} else if realm != directoryRealm {
			return false, false, fmt.Sprintf("%s: realm %q has no membership source on this plane (groups are read from the %q directory)", canonical, realm, directoryRealm)
		}
		if !m.reviewer.DirectoryKeyed {
			return false, false, fmt.Sprintf("%s: the reviewer's email was not verified by the portal hop, so it does not key the directory", canonical)
		}
		m.resolve()
		if !m.known {
			return false, false, fmt.Sprintf("%s: %s", canonical, m.detail)
		}
		_, member := m.groups[canonical]
		return member, true, ""
	case "User":
		if realm != directoryRealm {
			return false, false, fmt.Sprintf("%s: realm %q is not one this plane can match a reviewer against", canonical, realm)
		}
		if !m.reviewer.DirectoryKeyed {
			return false, false, fmt.Sprintf("%s: the reviewer's email was not verified by the portal hop", canonical)
		}
		email := identity.CanonicalEmail(m.reviewer.Email)
		if email == "" || identity.CanonicalEmail(subject) != email {
			return false, true, ""
		}
		// The entry names this person, and a portal session says they are
		// them. The directory decides whether that person may still act: a
		// user SCIM deactivated, or never provisioned, holds a session the
		// directory no longer (or never) stood behind. So the same read a
		// group entry uses must succeed before the entry admits (R3 M3).
		m.resolve()
		if !m.known {
			return false, false, fmt.Sprintf("%s: %s", canonical, m.detail)
		}
		return true, true, ""
	default:
		// Service, Workload, Agent, Client: a credential. A person reviewing is
		// never one of these, so the entry does not admit them - known.
		return false, true, ""
	}
}

func (m *membershipCache) notePool(reason, detail string) {
	if m.poolReason == "" {
		m.poolReason, m.poolDetail = reason, detail
	}
}

func (m *membershipCache) resolve() {
	if m.resolved {
		return
	}
	m.resolved = true
	fn := reviewerMembership.Load()
	if fn == nil {
		m.detail = "no directory membership source is installed in this process"
		return
	}
	// Canonical, as the directory keys it; resolveReviewer already
	// canonicalizes, and the gate does not rely on its caller having done so.
	groups, known, detail := (*fn)(m.ctx, m.orgID, identity.CanonicalEmail(m.reviewer.Email))
	m.known, m.detail = known, detail
	if !known && m.detail == "" {
		m.detail = "the directory could not establish the reviewer's groups"
	}
	m.groups = make(map[string]struct{}, len(groups))
	for _, g := range groups {
		m.groups[g] = struct{}{}
	}
}

// principalSubjectTypes is the closed subject-type set of the principal wire
// form (approval.SubjectTypes, pinned equal in the enterprise test).
var principalSubjectTypes = []string{"User", "Service", "Workload", "Agent", "Client", "Group"}

// wireFormPrincipal parses <SubjectType>::<realm_id>:<subject_id> exactly as
// approval.WireFormCanonicalizer validates it: no surrounding whitespace, a
// known subject type, a non-empty realm and a non-empty subject, which may
// itself contain colons. The canonical form is the input verbatim. The
// canonicalizer's "realm contains a colon" check is not repeated: after a split
// on the FIRST colon the realm cannot contain one, in either implementation, so
// it is not a difference between them.
func wireFormPrincipal(ref string) (subjectType, realm, subject string, err error) {
	if ref == "" || ref != strings.TrimSpace(ref) {
		return "", "", "", errors.New("empty, or surrounded by whitespace")
	}
	subjectType, rest, ok := strings.Cut(ref, "::")
	if !ok {
		return "", "", "", errors.New("not realm-qualified; the form is <SubjectType>::<realm_id>:<subject_id>")
	}
	known := false
	for _, st := range principalSubjectTypes {
		known = known || st == subjectType
	}
	if !known {
		return "", "", "", fmt.Errorf("unknown subject type %q", subjectType)
	}
	realm, subject, ok = strings.Cut(rest, ":")
	if !ok || realm == "" || subject == "" {
		return "", "", "", errors.New("no realm, or no subject")
	}
	return subjectType, realm, subject, nil
}

func isRequester(reviewer ReviewerIdentity, requester []string) bool {
	ids := []string{strings.ToLower(strings.TrimSpace(reviewer.ID)), strings.ToLower(strings.TrimSpace(reviewer.Email))}
	for _, r := range requester {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		for _, id := range ids {
			if id != "" && id == r {
				return true
			}
		}
	}
	return false
}

// PrincipalSubject is the subject of a Type::realm:subject principal, or "".
// The approval hold reads requesters with it too, so a requester is parsed one
// way on both sides of the review.
func PrincipalSubject(principal string) string { return principalSubject(principal) }

func principalSubject(principal string) string {
	_, rest, ok := strings.Cut(principal, "::")
	if !ok {
		return ""
	}
	_, subject, ok := strings.Cut(rest, ":")
	if !ok {
		return ""
	}
	return subject
}

func numberAsInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	default:
		return 0, false
	}
}

func stringList(v interface{}) ([]string, bool) {
	switch l := v.(type) {
	case []string:
		return l, true
	case []interface{}:
		out := make([]string, 0, len(l))
		for _, item := range l {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

// ---------------------------------------------------------------------------
// Review events, for the signed decision chain (#4714)
// ---------------------------------------------------------------------------

// Review event actions.
const (
	ReviewApproved   = "approved"
	ReviewRejected   = "rejected"
	ReviewRefused    = "refused"
	ReviewConsumed   = "consumed"
	ReviewOverridden = "overridden"
	// ReviewHeld is a step held for its requirement's approval: the first
	// record on the approval's chain (#4771).
	ReviewHeld = "held"
)

// ReviewEvent is one human-review event on an approval: a person approved or
// rejected it, a review was refused, or the approval was spent by the call it
// admitted. The agent writes each as a signed human_review record on the
// approval's chain (approval_chain_enterprise.go).
type ReviewEvent struct {
	Action         string
	OrgID          string
	TenantID       string
	ClientID       string
	RequestID      uuid.UUID
	ReviewerID     string
	ReviewerEmail  string
	ReviewerRole   string
	PolicyID       string
	Requester      string
	RequestContext map[string]interface{}
	// Reason is a refusal's reason (Refusal*).
	Reason string
	// Attempted is what a refused review tried to do (approved, rejected,
	// overridden).
	Attempted string
	// SpendDecisionID is the decision id of the call that spent the approval.
	SpendDecisionID string
}

// ReviewEventRecorder writes one review event.
type ReviewEventRecorder func(ctx context.Context, ev ReviewEvent)

var reviewEventRecorder atomic.Pointer[ReviewEventRecorder]

// SetReviewEventRecorder installs the recorder; nil removes it.
func SetReviewEventRecorder(fn ReviewEventRecorder) {
	if fn == nil {
		reviewEventRecorder.Store(nil)
		return
	}
	reviewEventRecorder.Store(&fn)
}

// refusalSeen bounds how many signed records one approval's refusals can
// write: a refusal is recorded once per (approval, reviewer, attempted action,
// reason) in this
// process, and every repeat is only counted (RecordReviewRefused). Without it
// any caller in the organization could append signed records to an approval's
// chain without limit by retrying a refused review. Bounded memory: past
// maxRefusalsTracked distinct keys BOTH the key set and the per-approval counts
// are cleared, so each clear lets every approval carry up to
// maxRefusalsPerApproval more refusal records. Reaching a clear takes about
// maxRefusalsTracked/maxRefusalsPerApproval approvals driven to their cap.
var (
	refusalMu     sync.Mutex
	refusalSeen   = map[string]struct{}{}
	refusalPerRow = map[uuid.UUID]int{}
)

const (
	maxRefusalsTracked = 10000
	// maxRefusalsPerApproval caps the signed refusal records one approval can
	// carry, whatever reviewer identities a caller presents (under
	// AXONFLOW_TRUST_IDENTITY_HEADERS the caller chooses the email, so a key on
	// the email alone is not a bound). Past it, refusals are only counted.
	maxRefusalsPerApproval = 20
)

// FirstRefusal reports whether this refusal has not been recorded in this
// process yet, and marks it recorded.
func FirstRefusal(requestID uuid.UUID, reviewer, action, reason string) bool {
	key := requestID.String() + "\x00" + strings.ToLower(reviewer) + "\x00" + action + "\x00" + reason
	refusalMu.Lock()
	defer refusalMu.Unlock()
	if _, seen := refusalSeen[key]; seen {
		return false
	}
	if refusalPerRow[requestID] >= maxRefusalsPerApproval {
		return false
	}
	if len(refusalSeen) >= maxRefusalsTracked {
		refusalSeen = map[string]struct{}{}
		refusalPerRow = map[uuid.UUID]int{}
	}
	// Marked before the caller's (best-effort) write: a refusal whose record
	// fails to write is not retried in this process, exactly as any other
	// signed-chain record is not.
	refusalSeen[key] = struct{}{}
	refusalPerRow[requestID]++
	return true
}

// RecordReviewEvent hands ev to the installed recorder, if any. It is called
// only AFTER the event is durable (the status change committed, or the refusal
// decided), and never fails the review: the recorder is best-effort by
// contract, as every signed-chain writer is.
func RecordReviewEvent(ctx context.Context, ev ReviewEvent) {
	if fn := reviewEventRecorder.Load(); fn != nil {
		(*fn)(ctx, ev)
	}
}
