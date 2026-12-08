// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/agent/license"
)

// #4821 PR-2 (master R3 on #4872): an active Hosted Starter subscription
// promotes the tenant to the paid rung, and the paid rung is HostedStarter.
// The sessions, the MCP tier gate and the envelopes all read this value, so a
// promotion that stamped the retired "Pro" would leave a subscriber on Free's
// rank and caps. This runs with no database: the one read the promotion takes
// (the subscription, through rls.WithOrgScope) is a sqlmock.
func TestHostedSubscriptionPromotesToHostedStarter(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE", "enforce")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE_PERCENT", "100")
	setHostedStarterTestConfig(t)

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	previous := authDB
	authDB = db
	t.Cleanup(func() { authDB = previous })

	// #5177: the one read is resolveHostedPlan's, which returns the grant in
	// force (if any) beside the paid-up subscription's plan (NULL for none,
	// #5214). Three rows: a
	// subscriber, a tenant with an operator grant only, and the control (no
	// paid source at all).
	cols := []string{"grant_id", "plan", "monthly_events", "burst_per_minute", "expires_at", "exists"}
	expires := time.Now().Add(24 * time.Hour)
	for _, c := range []struct {
		name  string
		row   []driver.Value
		paid  bool
		grant bool
	}{
		{"subscription", []driver.Value{nil, nil, nil, nil, nil, hostedPlanStarter}, true, false},
		{"grant", []driver.Value{"6f1c2b9e-0000-4000-8000-000000000001", "internal", int64(50000), int64(300), expires, nil}, true, true},
		{"none", []driver.Value{nil, nil, nil, nil, nil, nil}, false, false},
	} {
		mock.ExpectBegin()
		mock.ExpectExec(`set_config\('app.current_org_id'`).WithArgs("cs_paid").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`FROM hosted_plan_grants|hosted_subscriptions`).WithArgs("cs_paid").WillReturnRows(sqlmock.NewRows(cols).AddRow(c.row...))
		mock.ExpectCommit()
		// An unmetered admin route, so the plan read is the only database
		// touch: the promotion is what is under test, not the meter.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/decisions", nil)
		client, authErr := communitySaasEntitlement(req, "cs_paid", string(license.TierFree), "", "", 200, nil)
		if c.paid {
			if authErr != nil {
				t.Fatalf("%s: a paid tenant was refused: %+v", c.name, authErr)
			}
			if client.EffectiveTier != string(license.TierHostedStarter) || !client.HostedPaid {
				t.Fatalf("%s: tier = %q (HostedPaid %v), want %q", c.name, client.EffectiveTier, client.HostedPaid, license.TierHostedStarter)
			}
			if client.HostedPlan == nil {
				t.Fatalf("%s: a paid client carries no plan", c.name)
			}
			if c.grant && (client.HostedPlan.Source != hostedPlanSourceGrant || client.HostedPlan.MonthlyEvents != 50000 || client.HostedPlan.BurstPerMinute != 300) {
				t.Fatalf("grant: plan = %+v, want the grant's 50000/month and 300/min", client.HostedPlan)
			}
			if !c.grant && client.HostedPlan.Source != hostedPlanSourceSubscription {
				t.Fatalf("subscription: plan source = %q", client.HostedPlan.Source)
			}
		} else if authErr == nil || authErr.Code != "hosted_payment_required" {
			t.Fatalf("a tenant with no paid source = %+v, %+v; want 402 hosted_payment_required (the control)", client, authErr)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
