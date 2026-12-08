// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/lib/pq"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
)

// #5214: per-plan audit retention for paid Hosted tenants.

// setPlanRetention sets the three plan retention variables ("" unsets one).
func setPlanRetention(t *testing.T, starter, team, scale string) {
	t.Helper()
	t.Setenv(hostedRetentionDaysEnv, starter)
	t.Setenv(hostedTeamRetentionDaysEnv, team)
	t.Setenv(hostedScaleRetentionDaysEnv, scale)
	t.Setenv(hostedFreeRetentionDaysEnv, "")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
}

func withinDays(t *testing.T, got time.Time, days int, what string) {
	t.Helper()
	want := time.Now().UTC().AddDate(0, 0, -days)
	if d := got.Sub(want); d < -time.Minute || d > time.Minute {
		t.Errorf("%s reads from %v; want %d days back (%v)", what, got, days, want)
	}
}

// Each paid tenant keeps its own plan's days: one paid bucket per retention,
// shortest first. A grant keeps the largest configured plan's days (Scale),
// and a tenant both subscribed and granted keeps the longer of the two.
func TestEachPaidHostedTenantKeepsItsPlansRetention(t *testing.T) {
	setPlanRetention(t, "30", "90", "365")
	svc, mock, admin := hostedCleanup(t, 3, true)
	tenants := func(want ...string) sqlmock.Argument { return tenantSetArg{want: want} }
	subs := [][2]string{{"cs_starter", hostedPlanStarter}, {"cs_team", hostedPlanTeam}, {"cs_scale", hostedPlanScale}, {"cs_starter_granted", hostedPlanStarter}}
	grants := []string{"cs_granted", "cs_starter_granted"}
	all := tenants("cs_starter", "cs_team", "cs_scale", "cs_starter_granted", "cs_granted")
	expectPaidPlans(admin, subs, grants)
	expectHostedDelete(admin, hostedTenantBatchDelete, 1, tenants("cs_starter"), cutoffDays(30))
	expectHostedDelete(admin, hostedTenantBatchDelete, 2, tenants("cs_team"), cutoffDays(90))
	expectHostedDelete(admin, hostedTenantBatchDelete, 3, tenants("cs_scale", "cs_starter_granted", "cs_granted"), cutoffDays(365))
	expectHostedDelete(admin, hostedDefaultBatchDelete, 4, cutoffDays(hostedRetentionCeilingDays), all)
	if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 10 {
		t.Fatalf("deleted %d, %v; want 10", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	for tenant, days := range map[string]int{"cs_starter": 30, "cs_team": 90, "cs_scale": 365, "cs_granted": 365, "cs_starter_granted": 365} {
		expectPaidPlans(admin, subs, grants)
		withinDays(t, svc.RetentionCutoffFor(context.Background(), tenant), days, tenant)
	}
}

// A plan's configured days are clamped to its own published ceiling; a plan
// whose variable is missing or invalid is kept for its ceiling, and that is
// counted per plan.
func TestAPlansRetentionIsClampedToItsCeilingAndFallsBackToIt(t *testing.T) {
	for _, c := range []struct {
		name                string
		starter, team, scal string
		plan                string
		want                int
		reason              string
	}{
		{"Team unset: 90", "30", "", "365", hostedPlanTeam, 90, "team_retention_days_unset"},
		{"Team invalid: 90", "30", "ninety", "365", hostedPlanTeam, 90, "team_retention_days_unset"},
		{"Team 400 clamped to 90", "30", "400", "365", hostedPlanTeam, 90, ""},
		{"Team 60 applied", "30", "60", "365", hostedPlanTeam, 60, ""},
		{"Scale unset: 365", "30", "90", "", hostedPlanScale, 365, "scale_retention_days_unset"},
		{"Scale 1000 clamped to 365", "30", "90", "1000", hostedPlanScale, 365, ""},
		{"Starter 90 clamped to 30", "90", "90", "365", hostedPlanStarter, 30, ""},
		{"grant, Scale unset: Team's days", "30", "90", "", hostedPlanGrant, 90, ""},
		{"grant, only Starter set: Starter's days", "20", "", "", hostedPlanGrant, 20, ""},
		{"grant, none set: Starter's ceiling", "", "", "", hostedPlanGrant, 30, "retention_days_unset"},
		{"unknown plan: the longest ceiling", "30", "90", "365", "hosted_mystery", 365, "unknown_plan"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setPlanRetention(t, c.starter, c.team, c.scal)
			var before float64
			if c.reason != "" {
				before = promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues(c.reason))
			}
			svc, mock, admin := hostedCleanup(t, 3, true)
			subs := [][2]string{{"cs_paid", c.plan}}
			var grants []string
			if c.plan == hostedPlanGrant {
				subs, grants = nil, []string{"cs_paid"}
			}
			expectPaidPlans(admin, subs, grants)
			expectHostedDelete(admin, hostedTenantBatchDelete, 0, sqlmock.AnyArg(), cutoffDays(c.want))
			expectHostedDelete(admin, hostedDefaultBatchDelete, 0, cutoffDays(hostedRetentionCeilingDays), sqlmock.AnyArg())
			if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
			if err := admin.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
			if c.reason != "" {
				if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues(c.reason)) - before; got != 1 {
					t.Errorf("%s grew by %v; want 1", c.reason, got)
				}
			}
			expectPaidPlans(admin, subs, grants)
			withinDays(t, svc.RetentionCutoffFor(context.Background(), "cs_paid"), c.want, "cs_paid")
		})
	}
}

// A database that predates community-saas 219 has no hosted_subscriptions.plan:
// the read falls back to one without it and every subscription is Starter.
func TestADatabaseWithoutThePlanColumnReadsEverySubscriptionAsStarter(t *testing.T) {
	setPlanRetention(t, "30", "90", "365")
	undefinedPlan := &pq.Error{Code: "42703", Message: `column "plan" does not exist`}
	expectPre219 := func(admin sqlmock.Sqlmock) {
		admin.ExpectQuery(paidHostedQuery).WithArgs(hostedRetentionGraceDays).WillReturnError(undefinedPlan)
		admin.ExpectQuery(`SELECT tenant_id, 'hosted_starter' FROM hosted_subscriptions\s+WHERE paid_until > NOW\(\) - make_interval\(days => \$1\)`).
			WithArgs(hostedRetentionGraceDays).WillReturnRows(sqlmock.NewRows([]string{"tenant_id", "plan"}).AddRow("cs_paid", hostedPlanStarter))
		admin.ExpectQuery(paidHostedGrantsQuery).WithArgs(hostedRetentionGraceDays).WillReturnError(&pgUndefinedTableError{table: "hosted_plan_grants"})
	}
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPre219(admin)
	expectHostedDelete(admin, hostedTenantBatchDelete, 1, tenantSetArg{want: []string{"cs_paid"}}, cutoffDays(30))
	expectHostedDelete(admin, hostedDefaultBatchDelete, 0, cutoffDays(hostedRetentionCeilingDays), sqlmock.AnyArg())
	if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 1 {
		t.Fatalf("deleted %d, %v; want 1", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	expectPre219(admin)
	withinDays(t, svc.RetentionCutoffFor(context.Background(), "cs_paid"), 30, "cs_paid")
	// The message form, as isRelationDoesNotExist matches 42P01.
	if !isHostedPlanColumnMissing(&pgMessageError{`pq: column "plan" does not exist`}) || isHostedPlanColumnMissing(&pgUndefinedTableError{table: "hosted_subscriptions"}) {
		t.Fatal("isHostedPlanColumnMissing misreads the undefined-column / undefined-table errors")
	}
}

type pgMessageError struct{ msg string }

func (e *pgMessageError) Error() string { return e.msg }

// The boot warns for each plan whose retention is missing or invalid.
func TestTheBootWarnsForEachPlanWithoutItsRetention(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	setPlanRetention(t, "30", "", "365")
	var buf bytes.Buffer
	log.SetOutput(&buf)
	WarnIfHostedRetentionUnset()
	log.SetOutput(os.Stderr)
	out := buf.String()
	if !strings.Contains(out, hostedTeamRetentionDaysEnv+" is missing or invalid") || strings.Contains(out, hostedScaleRetentionDaysEnv+" is missing") || strings.Contains(out, hostedRetentionDaysEnv+" is missing") {
		t.Fatalf("boot warning: %s", out)
	}
}
