// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"database/sql"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"axonflow/platform/agent/approletest"
	"axonflow/platform/agent/license"
)

// #4832 / #4840 R3, real Postgres: a paid Hosted Starter tenant's audit rows
// are kept for the plan's retention (AXONFLOW_HOSTED_RETENTION_DAYS). Paid is
// the agent's rule (a subscription OR a live licence row), widened by a 30-day
// grace after the paid period ends: past due, canceled, or lapsed within the
// grace still keep the plan retention; a subscription lapsed beyond it, a
// revoked or long-expired licence, and a tenant with nothing use the
// deployment retention. The tenant's reads reach as far back as its rows are
// kept. The paid tenants are read through the platform-admin pool:
// hosted_subscriptions is FORCE RLS per tenant (community-saas 191), so the
// app-role pool sees none of them.
func TestHostedRetentionFollowsTheAgentsPaidRuleWithAGraceWindow_RealPostgres(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	master, app, admin := open(env.MasterDSN), open(env.AppRoleDSN), open(env.AdminDSN)
	for _, m := range []string{"189_hosted_subscriptions.sql", "191_hosted_billing_rls.sql"} {
		src, err := os.ReadFile("../../migrations/community-saas/" + m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := master.Exec(string(src)); err != nil {
			t.Fatalf("apply %s: %v", m, err)
		}
	}
	// #4922: Hosted's audit_logs posture (FORCE RLS, both policies, from the
	// migration). Without it this test passed while production deleted nothing.
	approletest.ApplyHostedAuditLogsPosture(t, master, "../../migrations")
	assertRoles(t, app, admin)
	// tenant -> "kind|status-or-revoked|days from now the paid period ends".
	tenants := map[string]string{
		"cs_paid":        "sub|active|30",
		"cs_past_due":    "sub|past_due|30",
		"cs_canceled":    "sub|canceled|30",
		"cs_lapsed":      "sub|active|-1",    // inside the grace
		"cs_lapsed_long": "sub|past_due|-31", // beyond the grace
		// #4821: a LIVE Plugin Pro licence earns nothing; the tenant gets the
		// deployment retention like any unpaid tenant.
		"cs_lic":  "lic|live|30",
		"cs_none": "",
	}
	kept := map[string]int{"cs_paid": 1, "cs_past_due": 1, "cs_canceled": 1, "cs_lapsed": 1}
	for tenant, sub := range tenants {
		if _, err := master.Exec(`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES ($1, 'x', 'p') ON CONFLICT DO NOTHING`, tenant); err != nil {
			t.Fatalf("register %s: %v", tenant, err)
		}
		parts := strings.SplitN(sub, "|", 3)
		switch parts[0] {
		case "sub":
			if _, err := master.Exec(`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until)
				VALUES ($1::text, 'sub_' || $1::text, $2, NOW() + make_interval(days => $3::int))`, tenant, parts[1], parts[2]); err != nil {
				t.Fatalf("subscribe %s: %v", tenant, err)
			}
		case "lic":
			if _, err := master.Exec(`INSERT INTO plugin_user_licenses (tenant_id, claimed_by_email, tier, expires_at, revoked_at, license_token_jti)
				VALUES ($1::text, 'u@example.com', 'Pro', NOW() + make_interval(days => $3::int),
				        CASE WHEN $2::text = 'revoked' THEN NOW() END, 'jti_' || $1::text)`, tenant, parts[1], parts[2]); err != nil {
				t.Fatalf("license %s: %v", tenant, err)
			}
		}
		// One row 10 days old (inside the plan's 30, outside the deployment's
		// 3) and one 40 days old (outside both).
		for _, age := range []int{10, 40} {
			if _, err := master.Exec(`INSERT INTO audit_logs (id, request_id, timestamp, user_id, user_email, user_role, client_id, tenant_id, org_id, request_type, query, query_hash, policy_decision)
				VALUES ($4, $1, NOW() - make_interval(days => $2), 1, 'u@example.com', 'user', $3, $3, $3, 'query', 'q', 'h', 'allowed')`,
				tenant+"-"+strconv.Itoa(age), age, tenant, uuid.NewString()); err != nil {
				t.Fatalf("seed %s: %v", tenant, err)
			}
		}
	}

	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	// #4931 R3: the default bucket is floored at 30 days, so the unpaid tenants
	// here (all registered) are told apart by the Free retention, 3 days.
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	// PREMISE (#4922): the application pool sees none of the seeded rows.
	var visible int
	if err := app.QueryRow(`SELECT count(*) FROM audit_logs`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("the application pool sees %d audit rows (%v); under the Hosted posture it sees none", visible, err)
	}
	svc := NewAuditCleanupService(app, &mockLicenseChecker{tier: license.TierCommunity, auditRetentionDays: 3})
	svc.SetRetentionAdminDB(admin)
	if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	remaining := func(tenant string) int {
		var n int
		if err := master.QueryRow(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for tenant := range tenants {
		// Paid: the 10-day row, inside the plan's 30 days. Otherwise none, the
		// deployment's 3 days.
		if got := remaining(tenant); got != kept[tenant] {
			t.Errorf("%s kept %d rows; want %d", tenant, got, kept[tenant])
		}
		days := 3
		if kept[tenant] == 1 {
			days = 30
		}
		want := time.Now().UTC().AddDate(0, 0, -days)
		if d := svc.RetentionCutoffFor(context.Background(), tenant).Sub(want); d < -time.Minute || d > time.Minute {
			t.Errorf("%s reads from %v; want %d days back", tenant, svc.RetentionCutoffFor(context.Background(), tenant), days)
		}
	}
	// PREMISE: the app-role pool reads no tenant's subscription, which is why
	// the admin pool is used.
	var seen int
	if err := app.QueryRow(`SELECT count(*) FROM hosted_subscriptions`).Scan(&seen); err != nil || seen != 0 {
		t.Fatalf("the app-role pool read %d subscriptions (%v); the premise is that it reads none", seen, err)
	}
}
