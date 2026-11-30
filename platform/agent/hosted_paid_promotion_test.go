// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http"
	"net/http/httptest"
	"testing"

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

	for _, paid := range []bool{true, false} {
		mock.ExpectBegin()
		mock.ExpectExec(`set_config\('app.current_org_id'`).WithArgs("cs_paid").WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`FROM hosted_subscriptions`).WithArgs("cs_paid").WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(paid))
		mock.ExpectCommit()
		// An unmetered admin route, so the subscription read is the only
		// database touch: the promotion is what is under test, not the meter.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/decisions", nil)
		client, authErr := communitySaasEntitlement(req, "cs_paid", string(license.TierFree), "", "", 200, nil)
		if paid {
			if authErr != nil {
				t.Fatalf("a subscriber was refused: %+v", authErr)
			}
			if client.EffectiveTier != string(license.TierHostedStarter) || !client.HostedPaid {
				t.Fatalf("a subscriber's tier = %q (HostedPaid %v), want %q", client.EffectiveTier, client.HostedPaid, license.TierHostedStarter)
			}
		} else if authErr == nil || authErr.Code != "hosted_payment_required" {
			t.Fatalf("a tenant with no subscription = %+v, %+v; want 402 hosted_payment_required (the control)", client, authErr)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
