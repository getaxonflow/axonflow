// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The reviewer gate's rule, cell by cell, below the HTTP layer (the handler
// cells are in hitl/reviewer_clause_4712_test.go, in both copies).

const (
	gGroup  = "Group::axonflow-minted:supervisors"
	gMember = "sup@agency.example"
)

func gCtx(eligible ...interface{}) map[string]interface{} {
	return map[string]interface{}{
		"requester":        "User::axonflow-minted:clerk@agency.example",
		"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": eligible}},
	}
}

func gPerson(email string) ReviewerIdentity {
	return ReviewerIdentity{ID: email, Email: email, Role: "user", DirectoryKeyed: true}
}

func withMembership(t *testing.T, dir map[string][]string) *int {
	t.Helper()
	calls := 0
	SetReviewerMembership(func(_ context.Context, _ string, email string) ([]string, bool, string) {
		calls++
		g, ok := dir[email]
		if !ok {
			return nil, false, "no user"
		}
		return g, true, ""
	})
	t.Cleanup(func() { SetReviewerMembership(nil) })
	return &calls
}

func reasonOf(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	if !errors.Is(err, ErrReviewerNotEligible) {
		t.Fatalf("refusal %v does not match ErrReviewerNotEligible", err)
	}
	var r *ReviewerRefusal
	if !errors.As(err, &r) {
		t.Fatalf("refusal %v is not a *ReviewerRefusal", err)
	}
	return r.Reason
}

func TestCheckReviewerCells(t *testing.T) {
	calls := withMembership(t, map[string][]string{gMember: {gGroup}, "other@agency.example": {"Group::axonflow-minted:clerks"}})
	for _, tc := range []struct {
		name     string
		reviewer ReviewerIdentity
		rc       map[string]interface{}
		extra    []string
		want     string
	}{
		{"no clause key: today's behaviour", gPerson("anyone@agency.example"), map[string]interface{}{}, nil, ""},
		{"nil context: today's behaviour", gPerson("anyone@agency.example"), nil, nil, ""},
		{"member of the group", gPerson(gMember), gCtx(gGroup), nil, ""},
		{"member, email in another case (canonicalized before the lookup)", gPerson("SUP@Agency.Example"), gCtx(gGroup), nil, ""},
		{"outsider", gPerson("other@agency.example"), gCtx(gGroup), nil, RefusalNotEligible},
		{"eligible for the second of two entries", gPerson(gMember), gCtx("Group::axonflow-minted:clerks", gGroup), nil, ""},
		{"User:: entry naming the reviewer", gPerson(gMember), gCtx("User::axonflow-minted:" + gMember), nil, ""},
		{"User:: entry naming someone else", gPerson(gMember), gCtx("User::axonflow-minted:boss@agency.example"), nil, RefusalNotEligible},
		{"User:: entry in another realm", gPerson(gMember), gCtx("User::oidc:" + gMember), nil, RefusalEligibilityUnknown},
		{"Service:: entry never admits a person", gPerson(gMember), gCtx("Service::axonflow-api-credential:bot"), nil, RefusalNotEligible},
		{"bare group name (EX-47 shape)", gPerson(gMember), gCtx("supervisors"), nil, RefusalEligibilityUnknown},
		{"non-string eligible entry", gPerson(gMember), gCtx(float64(3)), nil, RefusalMalformedClause},
		{"requester by principal subject", gPerson("clerk@agency.example"), gCtx(gGroup), nil, RefusalRequester},
		{"requester by the row's client id", ReviewerIdentity{ID: "casework-agent", Email: "casework-agent@axonflow.local", Role: "service"}, gCtx(gGroup), []string{"casework-agent"}, RefusalRequester},
		{"requester by the row's user id, case-folded", gPerson("Clerk2@Agency.Example"), gCtx(gGroup), []string{"clerk2@agency.example"}, RefusalRequester},
		{"service role", ReviewerIdentity{ID: "k", Email: "k@axonflow.local", Role: "service"}, gCtx(gGroup), nil, RefusalCredential},
		{"system role (the risk router's reviewer)", ReviewerIdentity{ID: "system-auto-approve", Email: "system@axonflow.internal", Role: "system"}, gCtx(gGroup), nil, RefusalCredential},
		{"empty role", ReviewerIdentity{ID: gMember, Email: gMember}, gCtx(gGroup), nil, RefusalCredential},
		{"not directory keyed", ReviewerIdentity{ID: gMember, Email: gMember, Role: "user"}, gCtx(gGroup), nil, RefusalEligibilityUnknown},
		{"clauses not a list", gPerson(gMember), map[string]interface{}{"approval_clauses": "x"}, nil, RefusalMalformedClause},
		{"clause not an object", gPerson(gMember), map[string]interface{}{"approval_clauses": []interface{}{"x"}}, nil, RefusalMalformedClause},
		{"quorum absent", gPerson(gMember), map[string]interface{}{"approval_clauses": []interface{}{map[string]interface{}{"eligible": []interface{}{gGroup}}}}, nil, RefusalMalformedClause},
		{"quorum fractional", gPerson(gMember), map[string]interface{}{"approval_clauses": []interface{}{map[string]interface{}{"quorum": 1.5, "eligible": []interface{}{gGroup}}}}, nil, RefusalMalformedClause},
		{"eligible absent", gPerson(gMember), map[string]interface{}{"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1)}}}, nil, RefusalMalformedClause},
		{"in-process typed clauses", gPerson(gMember), map[string]interface{}{"approval_clauses": []map[string]interface{}{{"quorum": 1, "eligible": []string{gGroup}}}}, nil, ""},
		{"quorum 2 is uncountable by one review", gPerson(gMember), map[string]interface{}{"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(2), "eligible": []interface{}{gGroup}}}}, nil, RefusalUncountable},
		{"two clauses are uncountable by one review", gPerson(gMember), map[string]interface{}{"approval_clauses": []interface{}{
			map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{gGroup}},
			map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"Group::axonflow-minted:clerks"}}}}, nil, RefusalUncountable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := reasonOf(t, CheckReviewer(context.Background(), "org", tc.reviewer, tc.rc, tc.extra...))
			if got != tc.want {
				t.Fatalf("reason %q; want %q", got, tc.want)
			}
		})
	}
	// The directory is asked at most once per check, however many group
	// entries the clause names.
	*calls = 0
	_ = CheckReviewer(context.Background(), "org", gPerson("other@agency.example"), gCtx(gGroup, "Group::axonflow-minted:a", "Group::axonflow-minted:b"))
	if *calls != 1 {
		t.Fatalf("the directory was asked %d times for one check; want 1", *calls)
	}
}

// A User:: entry naming the reviewer admits only when the directory still
// stands behind that person: the same read a group entry needs must succeed.
// A user SCIM deactivated, or never provisioned, holds a portal session for
// an email the entry names and is refused (R3 M3).
func TestAUserEntryAdmitsOnlyAPersonTheDirectoryHolds(t *testing.T) {
	const deactivated, unprovisioned = "gone@agency.example", "never@agency.example"
	SetReviewerMembership(func(_ context.Context, _ string, email string) ([]string, bool, string) {
		switch email {
		case gMember:
			return nil, true, "" // active, in no group: a User entry still admits
		case deactivated:
			return nil, false, "the user is deactivated in the directory"
		default:
			return nil, false, "the user is not in the directory"
		}
	})
	t.Cleanup(func() { SetReviewerMembership(nil) })
	for _, tc := range []struct {
		name, email, want, detail string
	}{
		{"active and provisioned", gMember, "", ""},
		{"deactivated", deactivated, RefusalEligibilityUnknown, "deactivated"},
		{"never provisioned", unprovisioned, RefusalEligibilityUnknown, "not in the directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckReviewer(context.Background(), "org", gPerson(tc.email), gCtx("User::axonflow-minted:"+tc.email))
			if got := reasonOf(t, err); got != tc.want {
				t.Fatalf("reason %q; want %q (%v)", got, tc.want, err)
			}
			if tc.detail != "" && !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("refusal %q does not say %q", err.Error(), tc.detail)
			}
		})
	}
	// Not directory keyed: the entry names the email, and the email is not one
	// the portal hop verified, so it is never read as the person.
	r := ReviewerIdentity{ID: gMember, Email: gMember, Role: "user"}
	if got := reasonOf(t, CheckReviewer(context.Background(), "org", r, gCtx("User::axonflow-minted:"+gMember))); got != RefusalEligibilityUnknown {
		t.Fatalf("an unkeyed reviewer named by a User entry: reason %q; want %q", got, RefusalEligibilityUnknown)
	}
}

func TestCheckReviewerWithNoMembershipSourceIsUnknown(t *testing.T) {
	SetReviewerMembership(nil)
	if got := reasonOf(t, CheckReviewer(context.Background(), "org", gPerson(gMember), gCtx(gGroup))); got != RefusalEligibilityUnknown {
		t.Fatalf("reason %q; want %q", got, RefusalEligibilityUnknown)
	}
	// A source answering unknown with no detail still refuses, with a detail.
	SetReviewerMembership(func(context.Context, string, string) ([]string, bool, string) { return nil, false, "" })
	t.Cleanup(func() { SetReviewerMembership(nil) })
	err := CheckReviewer(context.Background(), "org", gPerson(gMember), gCtx(gGroup))
	if reasonOf(t, err) != RefusalEligibilityUnknown || err.Error() == "" {
		t.Fatalf("an unknown answer with no detail: %v", err)
	}
}

func TestReviewRefusalsAreCountedAndEventsReachTheRecorder(t *testing.T) {
	before := testutil.ToFloat64(reviewRefusedTotal.WithLabelValues("approved", RefusalNotEligible))
	RecordReviewRefused("approved", RefusalNotEligible)
	if testutil.ToFloat64(reviewRefusedTotal.WithLabelValues("approved", RefusalNotEligible))-before != 1 {
		t.Fatal("a refusal was not counted")
	}
	RecordReviewEvent(context.Background(), ReviewEvent{Action: ReviewApproved}) // nil recorder: a no-op
	var got []ReviewEvent
	SetReviewEventRecorder(func(_ context.Context, ev ReviewEvent) { got = append(got, ev) })
	t.Cleanup(func() { SetReviewEventRecorder(nil) })
	RecordReviewEvent(context.Background(), ReviewEvent{Action: ReviewConsumed})
	if len(got) != 1 || got[0].Action != ReviewConsumed {
		t.Fatalf("recorder received %+v", got)
	}
}

func TestARefusalIsRecordedOncePerApprovalReviewerAndReason(t *testing.T) {
	id := uuid.New()
	if !FirstRefusal(id, "Owner@X.Example", ReviewApproved, RefusalNotEligible) {
		t.Fatal("the first refusal was not recorded")
	}
	if FirstRefusal(id, "owner@x.example", ReviewApproved, RefusalNotEligible) {
		t.Fatal("a repeat of the same refusal was recorded again")
	}
	if !FirstRefusal(id, "owner@x.example", ReviewRejected, RefusalNotEligible) {
		t.Fatal("a refused REJECT after a refused approve was suppressed; they are different attempts")
	}
	if !FirstRefusal(id, "owner@x.example", ReviewApproved, RefusalCredential) || !FirstRefusal(uuid.New(), "owner@x.example", ReviewApproved, RefusalNotEligible) {
		t.Fatal("a different reason or a different approval was suppressed")
	}
	if got := (&ReviewerRefusal{Reason: RefusalNotEligible, Detail: "names Group::axonflow-minted:secret"}).Public(); strings.Contains(got, "secret") || !strings.Contains(got, RefusalNotEligible) {
		t.Fatalf("Public() = %q; want the reason code and no detail", got)
	}
}

func TestRefusalsPerApprovalAreCappedWhateverEmailIsPresented(t *testing.T) {
	id := uuid.New()
	signed := 0
	for i := 0; i < 3*maxRefusalsPerApproval; i++ {
		if FirstRefusal(id, fmt.Sprintf("forged-%d@x.example", i), ReviewApproved, RefusalEligibilityUnknown) {
			signed++
		}
	}
	if signed != maxRefusalsPerApproval {
		t.Fatalf("%d refusal records signed for one approval under churning emails; want the cap %d", signed, maxRefusalsPerApproval)
	}
}
