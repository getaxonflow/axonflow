// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"axonflow/platform/agent/approletest"
)

// Community-saas/220: a Hosted plan grant may name the paid tiers by the
// Agent's wire names and carry a burst up to 30,000; the down migration
// restores 216's bounds and refuses while any row is outside them.
func TestMigration220HostedPlanGrantTierPlans_RealPostgres(t *testing.T) {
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
	for _, migration := range []string{
		"088_admin_audit_log.sql",
		"189_hosted_subscriptions.sql",
		"190_hosted_portal_identity.sql",
		"191_hosted_billing_rls.sql",
		"195_hosted_outcome_case_store.sql",
		"196_hosted_service_credential_lifecycle.sql",
		"199_hosted_signup_tokens.sql",
		// The plan resolver this test calls reads hosted_subscriptions.plan
		// (219, #5223, merged before 220); 219 needs 201 through 206.
		"201_hosted_checkout_attempts.sql",
		"202_hosted_checkout_unknown_outcome.sql",
		"203_tenant_deletion_stripe_customers.sql",
		"204_erased_checkout_expiry_bindings.sql",
		"205_hosted_outcome_module_quota.sql",
		"206_hosted_billing_app_role_boundary.sql",
		"216_hosted_plan_grants.sql",
		"219_hosted_subscription_plans.sql",
	} {
		applyMigrationFile(t, master, "../../migrations/community-saas/"+migration)
	}
	if _, err := master.Exec(`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES
		('cs_t1','h','q1'), ('cs_t2','h','q2'), ('cs_t3','h','q3'), ('cs_t4','h','q4')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ctx := context.Background()
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	grant := func(tenant, plan string, burst int) error {
		var id string
		return admin.QueryRowContext(ctx, hostedPlanGrantCall, tenant, plan, int64(1_500_000), burst,
			"a tier grant for the migration test", "ops@example.test", expires).Scan(&id)
	}
	checkViolation := func(err error) bool {
		var pqErr *pq.Error
		return errors.As(err, &pqErr) && pqErr.Code == "23514"
	}

	// Before 220: 216's bounds hold (the planted control for the widening).
	if err := grant("cs_t1", "hosted_team", 750); !checkViolation(err) {
		t.Fatalf("before 220, a hosted_team grant: %v, want a CHECK violation", err)
	}
	if err := grant("cs_t1", "internal", 1001); !checkViolation(err) {
		t.Fatalf("before 220, burst 1001: %v, want a CHECK violation", err)
	}

	applyMigrationFile(t, master, "../../migrations/community-saas/220_hosted_plan_grants_tier_plans.sql")

	for _, ok := range []struct {
		tenant, plan string
		burst        int
	}{{"cs_t1", "hosted_team", 750}, {"cs_t2", "hosted_scale", 30000}, {"cs_t3", "hosted_starter", 120}, {"cs_t4", "internal", 1}} {
		if err := grant(ok.tenant, ok.plan, ok.burst); err != nil {
			t.Fatalf("after 220, %s at %d/min: %v", ok.plan, ok.burst, err)
		}
	}
	for name, bad := range map[string]struct {
		plan  string
		burst int
	}{
		"burst 30001":       {"internal", 30001},
		"burst 0":           {"internal", 0},
		"bare name 'team'":  {"team", 10},
		"bare name 'scale'": {"scale", 10},
		"unknown plan":      {"hosted_enterprise", 10},
	} {
		if err := grant("cs_t4", bad.plan, bad.burst); !checkViolation(err) {
			t.Errorf("%s: %v, want a CHECK violation", name, err)
		}
	}
	// The request role still cannot write a grant, at any bound.
	if _, err := app.Exec(hostedPlanGrantCall, "cs_t4", "hosted_scale", int64(1), 10, "a reason here", "x", expires); err == nil {
		t.Fatal("the request role granted a plan")
	}
	// What the agent reads, as the request role, carries the widened burst.
	previous := authDB
	authDB = app
	t.Cleanup(func() { authDB = previous })
	if plan, err := resolveHostedPlan(ctx, app, "cs_t2"); err != nil || plan == nil || plan.BurstPerMinute != 30000 {
		t.Fatalf("resolved the scale grant as %+v (%v), want burst 30000", plan, err)
	}

	// The down migration refuses while a row is outside 216's bounds, revoked
	// rows included, and rolls everything back.
	down, err := os.ReadFile("../../migrations/community-saas/220_hosted_plan_grants_tier_plans_down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`SELECT csaas_hosted_plan_revoke('cs_t1', 'ops@example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(string(down)); err == nil || !strings.Contains(err.Error(), "3 row(s) outside 216's bounds") {
		t.Fatalf("down with tier grants present: %v, want a refusal naming 3 rows (the revoked one included)", err)
	}
	var forced bool
	if err := master.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid='hosted_plan_grants'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("a refused down left FORCE RLS = %v (%v)", forced, err)
	}
	if err := grant("cs_t3", "hosted_scale", 5000); err != nil {
		t.Fatalf("a refused down narrowed the bounds: %v", err)
	}
	if _, err := master.Exec(`DELETE FROM hosted_plan_grants WHERE plan <> 'internal' OR burst_per_minute > 1000`); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(string(down)); err != nil {
		t.Fatalf("down with every row inside 216's bounds: %v", err)
	}
	if err := master.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid='hosted_plan_grants'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("down left FORCE RLS = %v (%v)", forced, err)
	}
	var kept int
	if err := master.QueryRow(`SELECT count(*) FROM hosted_plan_grants`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("down kept %d grants (%v), want the one internal grant", kept, err)
	}
	if err := grant("cs_t1", "hosted_team", 750); !checkViolation(err) {
		t.Fatalf("after down, a hosted_team grant: %v, want 216's CHECK", err)
	}
	if err := grant("cs_t1", "internal", 1001); !checkViolation(err) {
		t.Fatalf("after down, burst 1001: %v, want 216's CHECK", err)
	}
	if err := grant("cs_t1", "internal", 1000); err != nil {
		t.Fatalf("after down, burst 1000: %v", err)
	}
}
