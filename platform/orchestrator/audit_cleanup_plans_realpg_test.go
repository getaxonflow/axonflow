// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/google/uuid"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"axonflow/platform/agent/license"
)

// #5214, real Postgres with Hosted's audit_logs posture.

// applyHostedPlanMigrations applies community-saas 201 (checkout attempts),
// 216 (plan grants) and 219 (hosted_subscriptions.plan) on top of
// setupHostedRetentionRealPG's 189 and 191.
func applyHostedPlanMigrations(t *testing.T, d hostedRetentionDB) {
	t.Helper()
	for _, m := range []string{"201_hosted_checkout_attempts.sql", "216_hosted_plan_grants.sql", "219_hosted_subscription_plans.sql"} {
		src, err := os.ReadFile("../../migrations/community-saas/" + m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.master.Exec(string(src)); err != nil {
			t.Fatalf("apply %s: %v", m, err)
		}
	}
}

// seedPlanTenant registers tenant, subscribes it on plan (or grants it a plan
// when plan is hostedPlanGrant; "" = neither) and seeds one audit row per age.
func seedPlanTenant(t *testing.T, d hostedRetentionDB, tenant, plan string, ages []int) {
	t.Helper()
	if _, err := d.master.Exec(`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES ($1, 'x', 'p')`, tenant); err != nil {
		t.Fatalf("register %s: %v", tenant, err)
	}
	switch plan {
	case "":
	case hostedPlanGrant:
		if _, err := d.master.Exec(`INSERT INTO hosted_plan_grants (tenant_id, plan, monthly_events, burst_per_minute, reason, granted_by, expires_at)
			VALUES ($1, 'internal', 1000000, 100, 'internal team usage', 'ops@example.com', NOW() + INTERVAL '30 days')`, tenant); err != nil {
			t.Fatalf("grant %s: %v", tenant, err)
		}
	case hostedPlanStarter + "-pre219":
		if _, err := d.master.Exec(`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until)
			VALUES ($1::text, 'sub_' || $1::text, 'active', NOW() + INTERVAL '30 days')`, tenant); err != nil {
			t.Fatalf("subscribe %s: %v", tenant, err)
		}
	default:
		if _, err := d.master.Exec(`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until, plan)
			VALUES ($1::text, 'sub_' || $1::text, 'active', NOW() + INTERVAL '30 days', $2)`, tenant, plan); err != nil {
			t.Fatalf("subscribe %s on %s: %v", tenant, plan, err)
		}
	}
	for _, age := range ages {
		if _, err := d.master.Exec(`INSERT INTO audit_logs (id, request_id, timestamp, user_id, user_email, user_role, client_id, tenant_id, org_id, request_type, query, query_hash, policy_decision)
			VALUES ($1, $2, NOW() - make_interval(days => $3), 1, 'u@example.com', 'user', $4, $4, $4, 'query', 'q', 'h', 'allowed')`,
			uuid.NewString(), tenant+"-"+strconv.Itoa(age), age, tenant); err != nil {
			t.Fatalf("seed %s/%d: %v", tenant, age, err)
		}
	}
}

// Each paid tenant keeps its plan's retention: Starter 30, Team 90 (here
// from the fallback: AXONFLOW_HOSTED_TEAM_RETENTION_DAYS is unset), Scale
// 365, and a plan grant Scale's days. Reads follow.
func TestEachPaidHostedPlanKeepsItsRetention_RealPostgres(t *testing.T) {
	d := setupHostedRetentionRealPG(t)
	applyHostedPlanMigrations(t, d)
	ages := []int{10, 60, 100, 200, 400}
	for tenant, plan := range map[string]string{"cs_starter": hostedPlanStarter, "cs_team": hostedPlanTeam, "cs_scale": hostedPlanScale, "cs_granted": hostedPlanGrant} {
		seedPlanTenant(t, d, tenant, plan, ages)
	}
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv(hostedRetentionDaysEnv, "30")
	t.Setenv(hostedTeamRetentionDaysEnv, "")
	t.Setenv(hostedScaleRetentionDaysEnv, "365")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("team_retention_days_unset"))
	svc := hostedRetentionService(d)
	ctx := context.Background()
	if _, err := svc.CleanupExpiredAuditLogs(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("team_retention_days_unset")) - before; got != 1 {
		t.Errorf("team_retention_days_unset grew by %v; want 1", got)
	}
	for tenant, w := range map[string]struct {
		ages []int
		days int
	}{
		"cs_starter": {[]int{10}, 30},
		"cs_team":    {[]int{10, 60}, 90}, // a 60-day-old row survives, a 100-day-old one is deleted
		"cs_scale":   {[]int{10, 60, 100, 200}, 365},
		"cs_granted": {[]int{10, 60, 100, 200}, 365},
	} {
		if got := remainingAges(t, d, tenant); !equalInts(got, w.ages) {
			t.Errorf("%s kept rows aged %v; want %v", tenant, got, w.ages)
		}
		assertCutoffDays(t, svc.RetentionCutoffFor(ctx, tenant), w.days, tenant)
	}
}

// The paid set cannot be read (the platform-admin role lost SELECT on
// hosted_subscriptions): no tenant is excluded, so the default delete waits
// for the LONGEST plan ceiling, 365 days, since any tenant may be on Scale.
func TestAnUnreadablePaidSetWaitsForTheLongestPlanCeiling_RealPostgres(t *testing.T) {
	d := setupHostedRetentionRealPG(t)
	applyHostedPlanMigrations(t, d)
	ages := []int{10, 100, 200, 400}
	seedPlanTenant(t, d, "cs_scale", hostedPlanScale, ages)
	seedPlanTenant(t, d, "cs_free", "", ages)
	if _, err := d.master.Exec(`REVOKE SELECT ON hosted_subscriptions FROM axonflow_platform_admin`); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv(hostedRetentionDaysEnv, "30")
	t.Setenv(hostedTeamRetentionDaysEnv, "90")
	t.Setenv(hostedScaleRetentionDaysEnv, "365")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable"))
	// A short deployment retention: without the floor every row past 30 days
	// would go.
	svc := NewAuditCleanupService(d.app, &mockLicenseChecker{tier: license.TierCommunity, auditRetentionDays: 3})
	svc.SetRetentionAdminDB(d.admin)
	ctx := context.Background()
	if _, err := svc.CleanupExpiredAuditLogs(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable")) - before; got < 1 {
		t.Errorf("paid_tenants_unreadable grew by %v; want at least 1", got)
	}
	for _, tenant := range []string{"cs_scale", "cs_free"} {
		if got := remainingAges(t, d, tenant); !equalInts(got, []int{10, 100, 200}) {
			t.Errorf("%s kept rows aged %v; want [10 100 200] (only rows past 365 days go)", tenant, got)
		}
		assertCutoffDays(t, svc.RetentionCutoffFor(ctx, tenant), hostedLongestRetentionCeilingDays, tenant)
	}
}

// A database without community-saas 219 (no hosted_subscriptions.plan, and no
// plan grants table) keeps working: every subscription is Hosted Starter.
func TestADatabaseWithoutThePlanColumnKeepsStarterRetention_RealPostgres(t *testing.T) {
	d := setupHostedRetentionRealPG(t)
	var hasPlan bool
	if err := d.master.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'hosted_subscriptions' AND column_name = 'plan')`).Scan(&hasPlan); err != nil || hasPlan {
		t.Fatalf("PREMISE: hosted_subscriptions has a plan column (%v, %v); this test needs a database before 219", hasPlan, err)
	}
	ages := []int{10, 60, 400}
	seedPlanTenant(t, d, "cs_paid", hostedPlanStarter+"-pre219", ages)
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv(hostedRetentionDaysEnv, "30")
	t.Setenv(hostedTeamRetentionDaysEnv, "90")
	t.Setenv(hostedScaleRetentionDaysEnv, "365")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable"))
	svc := hostedRetentionService(d)
	ctx := context.Background()
	if _, err := svc.CleanupExpiredAuditLogs(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable")) - before; got != 0 {
		t.Errorf("paid_tenants_unreadable grew by %v; the pre-219 read must succeed", got)
	}
	if got := remainingAges(t, d, "cs_paid"); !equalInts(got, []int{10}) {
		t.Errorf("cs_paid kept rows aged %v; want [10] (Starter's 30 days)", got)
	}
	assertCutoffDays(t, svc.RetentionCutoffFor(ctx, "cs_paid"), 30, "cs_paid")
}
