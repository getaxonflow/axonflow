// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
)

// #4779: a plan step's requirement hold is the step's WCP hold row, and the
// run-time admission spends it once, by the binding and requirement set of the
// decision, with the call-binding spend's refusals. Real Postgres, app role.

const (
	planClient    = "acme-plan-client"
	planRequester = "User::axonflow-minted:alice@corp.example"
	planEmail     = "alice@corp.example"
)

var planExcluded = []string{planClient, planRequester, planEmail}

// requirementHoldInput is a step's requirement hold as the multi-agent gate
// writes it: the WCP step-hold row with the binding digest and requirements.
// binding "" is the mode's floor hold.
func requirementHoldInput(wf, step, binding string, requirements []string) Input {
	in := holdInput(wf, step)
	in.ClientID, in.UserID = planClient, planRequester
	if binding != "" {
		in.RequestContext[ContextBindingDigest] = binding
		in.RequestContext[ContextRequirements] = requirements
		in.RequestContext["plane"] = "map"
	}
	return in
}

// mirrorReview decides a step hold through the workflow plane's real
// transition (ResolveMirror) as the named reviewer.
func mirrorReview(t *testing.T, db *sql.DB, org string, in Input, e *Enqueuer, status, reviewerID, email, role string) {
	t.Helper()
	r, _, err := e.Enqueue(context.Background(), in)
	if err != nil {
		t.Fatalf("enqueue %s/%s: %v", in.StepHold.WorkflowID, in.StepHold.StepID, err)
	}
	if status == "pending" {
		return
	}
	if err := ResolveMirror(context.Background(), db, StatusParams{
		OrgID: org, RequestID: r.RequestID, Status: status,
		ReviewerID: reviewerID, ReviewerEmail: email, ReviewerRole: role, Comment: "decided on the plan route",
	}, testTenant); err != nil {
		t.Fatalf("decide %s: %v", r.RequestID, err)
	}
}

func spendStep(t *testing.T, db *sql.DB, org, wf, step, binding string, requirements []string) GrantOutcome {
	t.Helper()
	o, _, err := SpendStepHoldGrant(context.Background(), db, StepHoldGrantSpend{
		Grant:          GrantSpend{OrgID: org, BindingDigest: binding, Excluded: planExcluded, ActorID: planRequester, Plane: "map"},
		Hold:           StepHold{WorkflowID: wf, StepID: step, IDForHold: testIDForHold(wf, step)},
		RequirementIDs: requirements,
	})
	if err != nil {
		t.Fatalf("spend %s/%s: %v", wf, step, err)
	}
	return o
}

var stepReqs = []string{"require.plan_step_review", "pack:fincrime:fc__velocity__spike"}

func TestAPlanStepRequirementHoldIsSpentOnceByItsOwnBindingAndRequirements(t *testing.T) {
	db := setup(t)
	e := newEnq(db, 0)
	d := newDigest()
	mirrorReview(t, db, testOrg, requirementHoldInput("plan-1", "step-0", d, stepReqs), e, "approved", "reviewer@corp.example", "reviewer@corp.example", "user")

	// The requirement set is compared as a set: order does not matter.
	if got := spendStep(t, db, testOrg, "plan-1", "step-0", d, []string{stepReqs[1], stepReqs[0]}); got != GrantSpent {
		t.Fatalf("first spend = %s; want spent", got)
	}
	if got := spendStep(t, db, testOrg, "plan-1", "step-0", d, stepReqs); got != GrantConsumed {
		t.Fatalf("a spent approval spent again = %s; want consumed", got)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM hitl_approval_queue WHERE request_type = 'wcp_step_gate' AND consumed_at IS NOT NULL`); n != 1 {
		t.Fatalf("%d step holds consumed; want exactly 1", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM hitl_approval_history WHERE action = 'consumed'`); n != 1 {
		t.Fatalf("%d consumed history rows; want exactly 1 (no spend without its trail)", n)
	}
}

func TestEveryPlanStepHoldTheRunCannotSpendIsClassified(t *testing.T) {
	db := setup(t)
	e := newEnq(db, 0)
	type cell struct {
		wf, step, binding string
		reqs              []string
		want              GrantOutcome
	}
	cells := map[string]cell{}
	held := func(name, status, reviewerID, email, role string) (string, string, string) {
		d := newDigest()
		wf := "plan-" + name
		mirrorReview(t, db, testOrg, requirementHoldInput(wf, "step-0", d, stepReqs), e, status, reviewerID, email, role)
		return wf, "step-0", d
	}
	wf, st, d := held("other-digest", "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	cells["approved for another binding (the step's content changed)"] = cell{wf, st, newDigest(), stepReqs, GrantBindingMismatch}
	wf, st, d = held("other-reqs", "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	cells["approved for another requirement set"] = cell{wf, st, d, []string{"require.something_else"}, GrantBindingMismatch}
	wf, st, d = held("pending", "pending", "", "", "")
	cells["not yet decided"] = cell{wf, st, d, stepReqs, GrantPending}
	wf, st, d = held("rejected", "rejected", "reviewer@corp.example", "reviewer@corp.example", "user")
	cells["rejected"] = cell{wf, st, d, stepReqs, GrantRejected}
	wf, st, d = held("credential", "approved", "healthcare-portal", "org-1@axonflow.local", "service")
	cells["approved by a credential"] = cell{wf, st, d, stepReqs, GrantReviewerUnattributed}
	wf, st, d = held("self-email", "approved", "someone", "Alice@Corp.Example", "user")
	cells["approved by the caller's own email, other case"] = cell{wf, st, d, stepReqs, GrantReviewerExcluded}
	wf, st, d = held("self-client", "approved", planClient, "", "user")
	cells["approved as the caller's client id"] = cell{wf, st, d, stepReqs, GrantReviewerExcluded}

	// The MODE'S FLOOR HOLD carries no binding: never a requirement grant.
	mirrorReview(t, db, testOrg, requirementHoldInput("plan-floor", "step-0", "", nil), e, "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	cells["the mode's floor hold, approved"] = cell{"plan-floor", "step-0", newDigest(), stepReqs, GrantNotFound}
	// A WORKFLOW-PLANE hold of the same step carrying the same requirements
	// but no binding (the WCP gate route's own policy hold): never a plan
	// step's requirement grant either.
	wcpHold := holdInput("plan-wcp", "step-0")
	wcpHold.ClientID, wcpHold.UserID = planClient, planRequester
	wcpHold.RequestContext[ContextRequirements] = stepReqs
	wcpHold.RequestContext["plane"] = "wcp"
	mirrorReview(t, db, testOrg, wcpHold, e, "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	cells["a workflow-plane hold with the same requirements and no binding"] = cell{"plan-wcp", "step-0", newDigest(), stepReqs, GrantNotFound}

	// ANOTHER STEP'S (and another plan's) approved hold cannot admit this step:
	// the step's own holds are walked by their derived ids.
	od := newDigest()
	mirrorReview(t, db, testOrg, requirementHoldInput("plan-other", "step-0", od, stepReqs), e, "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	cells["another plan's approval, same binding"] = cell{"plan-mine", "step-0", od, stepReqs, GrantNotFound}
	cells["another step's approval, same binding"] = cell{"plan-other", "step-1", od, stepReqs, GrantNotFound}

	for name, c := range cells {
		t.Run(name, func(t *testing.T) {
			if got := spendStep(t, db, testOrg, c.wf, c.step, c.binding, c.reqs); got != c.want {
				t.Fatalf("spend = %s; want %s", got, c.want)
			}
		})
	}
	// ANOTHER ORGANIZATION'S scope sees none of it.
	if got := spendStep(t, db, "wshitl-other-org", "plan-other", "step-0", od, stepReqs); got != GrantNotFound {
		t.Fatalf("spend from another organization = %s; want not_found", got)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM hitl_approval_queue WHERE consumed_at IS NOT NULL`); n != 0 {
		t.Fatalf("%d rows consumed by refusals; want 0", n)
	}
}

func TestConcurrentRunsSpendAPlanStepHoldExactlyOnce(t *testing.T) {
	db := setup(t)
	e := newEnq(db, 0)
	d := newDigest()
	mirrorReview(t, db, testOrg, requirementHoldInput("plan-race", "step-0", d, stepReqs), e, "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	const n = 8
	var wg sync.WaitGroup
	results := make(chan GrantOutcome, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o, _, err := SpendStepHoldGrant(context.Background(), db, StepHoldGrantSpend{
				Grant:          GrantSpend{OrgID: testOrg, BindingDigest: d, Excluded: planExcluded, ActorID: planRequester, Plane: "map"},
				Hold:           StepHold{WorkflowID: "plan-race", StepID: "step-0", IDForHold: testIDForHold("plan-race", "step-0")},
				RequirementIDs: stepReqs,
			})
			if err != nil {
				t.Errorf("spend: %v", err)
			}
			results <- o
		}()
	}
	wg.Wait()
	close(results)
	spent := 0
	for o := range results {
		if o == GrantSpent {
			spent++
		} else if o != GrantConsumed {
			t.Errorf("a losing spend answered %s; want consumed", o)
		}
	}
	if spent != 1 {
		t.Fatalf("%d of %d concurrent runs spent the approval; want exactly 1", spent, n)
	}
}

func TestASpendThatNamesNoRequirementOrNoCallerIsRefused(t *testing.T) {
	db := setup(t)
	ctx := context.Background()
	base := StepHoldGrantSpend{
		Grant:          GrantSpend{OrgID: testOrg, BindingDigest: newDigest(), Excluded: planExcluded, Plane: "map"},
		Hold:           StepHold{WorkflowID: "plan-x", StepID: "step-0", IDForHold: testIDForHold("plan-x", "step-0")},
		RequirementIDs: stepReqs,
	}
	for name, mut := range map[string]func(*StepHoldGrantSpend){
		"no requirements":     func(p *StepHoldGrantSpend) { p.RequirementIDs = nil },
		"no excluded callers": func(p *StepHoldGrantSpend) { p.Grant.Excluded = nil },
		"no binding":          func(p *StepHoldGrantSpend) { p.Grant.BindingDigest = "" },
		"no organization":     func(p *StepHoldGrantSpend) { p.Grant.OrgID = "" },
		"no hold id function": func(p *StepHoldGrantSpend) { p.Hold.IDForHold = nil },
	} {
		p := base
		mut(&p)
		if _, _, err := SpendStepHoldGrant(ctx, db, p); err == nil {
			t.Errorf("%s: the spend ran", name)
		}
	}
}

// THE ROW'S OWN REQUESTER never admits their own step (#4816 R3 HIGH): the
// requester the hold recorded, and that principal's subject, are excluded
// whatever the caller's identifiers are - here none of them name the requester.
func TestTheHoldsOwnRequesterCannotAdmitTheirStep(t *testing.T) {
	db := setup(t)
	e := newEnq(db, 0)
	for name, c := range map[string]struct{ requester, reviewer string }{
		"an email requester approving":                   {"exec@corp.example", "Exec@Corp.Example"},
		"a principal requester approving by its subject": {"User::axonflow-minted:exec@corp.example", "exec@corp.example"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDigest()
			wf := "plan-self-" + strings.ReplaceAll(name, " ", "-")
			in := requirementHoldInput(wf, "step-0", d, stepReqs)
			in.RequestContext["requester"] = c.requester
			mirrorReview(t, db, testOrg, in, e, "approved", c.reviewer, c.reviewer, "user")
			o, _, err := SpendStepHoldGrant(context.Background(), db, StepHoldGrantSpend{
				Grant:          GrantSpend{OrgID: testOrg, BindingDigest: d, Excluded: []string{"system", "some-client"}, Plane: "map"},
				Hold:           StepHold{WorkflowID: wf, StepID: "step-0", IDForHold: testIDForHold(wf, "step-0")},
				RequirementIDs: stepReqs,
			})
			if err != nil || o != GrantReviewerExcluded {
				t.Fatalf("spend = %s (%v); want reviewer_excluded", o, err)
			}
		})
	}
	// CONTROL: another reviewer's approval of the same shape is spent.
	d := newDigest()
	in := requirementHoldInput("plan-self-control", "step-0", d, stepReqs)
	in.RequestContext["requester"] = "exec@corp.example"
	mirrorReview(t, db, testOrg, in, e, "approved", "reviewer@corp.example", "reviewer@corp.example", "user")
	if o := spendStep(t, db, testOrg, "plan-self-control", "step-0", d, stepReqs); o != GrantSpent {
		t.Fatalf("another reviewer's approval = %s; want spent", o)
	}
}

// #4771: the spend names the row it spent, so the spend's chain record names
// the approval it consumed.
func TestASpentPlanStepHoldNamesTheRowItSpent(t *testing.T) {
	db := setup(t)
	e := newEnq(db, 0)
	d := newDigest()
	in := requirementHoldInput("plan-named", "step-0", d, stepReqs)
	row, _, err := e.Enqueue(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if err := ResolveMirror(context.Background(), db, StatusParams{OrgID: testOrg, RequestID: row.RequestID, Status: "approved",
		ReviewerID: "reviewer@corp.example", ReviewerEmail: "reviewer@corp.example", ReviewerRole: "user", Comment: "ok"}, testTenant); err != nil {
		t.Fatal(err)
	}
	o, spent, err := SpendStepHoldGrant(context.Background(), db, StepHoldGrantSpend{
		Grant:          GrantSpend{OrgID: testOrg, BindingDigest: d, Excluded: planExcluded, Plane: "map"},
		Hold:           StepHold{WorkflowID: "plan-named", StepID: "step-0", IDForHold: testIDForHold("plan-named", "step-0")},
		RequirementIDs: stepReqs,
	})
	if err != nil || o != GrantSpent || spent == nil || spent.RequestID != row.RequestID {
		t.Fatalf("spend = %s %+v %v; want spent naming %s", o, spent, err, row.RequestID)
	}
}
