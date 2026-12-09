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

const hostedPlanGrantCall = `SELECT csaas_hosted_plan_grant($1, $2, $3, $4, $5, $6, $7)::text`

// Community-saas/216 (#5177) over the real core chain, with the three roles the
// deployment uses: the migration owner (master), the request role and the
// platform-admin role the portal's admin pool connects as.
func TestMigration216HostedPlanGrants_RealPostgres(t *testing.T) {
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
		"216_hosted_plan_grants.sql",
		// The agent's readers (resolver, ceilings) read 219's plan (#5214).
		"201_hosted_checkout_attempts.sql",
		"219_hosted_subscription_plans.sql",
	} {
		applyMigrationFile(t, master, "../../migrations/community-saas/"+migration)
	}
	for _, stmt := range []string{
		`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES
		 ('cs_grant','h','p1'), ('cs_sub','h','p2'), ('cs_both','h','p3'), ('cs_none','h','p4'), ('cs_term','h','p5'), ('cs_expired','h','p6')`,
		`UPDATE community_saas_registrations SET terminated_at = NOW() WHERE tenant_id = 'cs_term'`,
		`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until) VALUES
		 ('cs_sub', 'sub_a', 'active', NOW() + INTERVAL '30 days'),
		 ('cs_both', 'sub_b', 'active', NOW() + INTERVAL '30 days')`,
	} {
		if _, err := master.Exec(stmt); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	ctx := context.Background()
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	grant := func(db *sql.DB, tenant, plan string, monthly int64, burst int, reason string, until time.Time) (string, error) {
		var id string
		err := db.QueryRowContext(ctx, hostedPlanGrantCall, tenant, plan, monthly, burst, reason, "ops@example.test", until).Scan(&id)
		return id, err
	}
	code := func(err error) string {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) {
			return string(pqErr.Code)
		}
		return ""
	}

	// The request role reads but never writes: no INSERT, no grant, no revoke.
	if _, err := app.Exec(`INSERT INTO hosted_plan_grants (tenant_id, plan, monthly_events, burst_per_minute, reason, granted_by, expires_at)
		VALUES ('cs_none','internal',1,1,'a reason here','x',NOW()+INTERVAL '1 day')`); code(err) != "42501" {
		t.Fatalf("app role INSERT: %v, want permission denied", err)
	}
	if _, err := grant(app, "cs_none", "internal", 1, 1, "a reason here", expires); code(err) != "42501" {
		t.Fatalf("app role grant function: %v, want permission denied", err)
	}
	if _, err := app.Exec(`SELECT csaas_hosted_plan_revoke('cs_none', 'x')`); code(err) != "42501" {
		t.Fatalf("app role revoke function: %v, want permission denied", err)
	}
	var forced bool
	if err := master.QueryRow(`SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='hosted_plan_grants'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("FORCE RLS on hosted_plan_grants = %v (%v)", forced, err)
	}

	// Grant, repeat (idempotent), supersede.
	first, err := grant(admin, "cs_grant", "internal", 50000, 120, "internal use by the founding team", expires)
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if again, err := grant(admin, "cs_grant", "internal", 50000, 120, "internal use by the founding team", expires); err != nil || again != first {
		t.Fatalf("repeat grant = %s (%v), want the same grant %s", again, err, first)
	}
	second, err := grant(admin, "cs_grant", "internal", 50000, 300, "internal use by the founding team", expires)
	if err != nil || second == first {
		t.Fatalf("superseding grant = %s (%v)", second, err)
	}
	var unrevoked, revokedFirst int
	if err := master.QueryRow(`SELECT count(*) FILTER (WHERE revoked_at IS NULL), count(*) FILTER (WHERE grant_id::text=$1 AND revoked_at IS NOT NULL)
		FROM hosted_plan_grants WHERE tenant_id='cs_grant'`, first).Scan(&unrevoked, &revokedFirst); err != nil || unrevoked != 1 || revokedFirst != 1 {
		t.Fatalf("after supersede: unrevoked=%d first-revoked=%d (%v)", unrevoked, revokedFirst, err)
	}
	if _, err := grant(admin, "cs_both", "internal", 1000, 60, "a grant beside a subscription", expires); err != nil {
		t.Fatal(err)
	}

	// The schema's bounds hold whoever writes.
	for name, c := range map[string]struct {
		plan    string
		monthly int64
		burst   int
		reason  string
		until   time.Time
		want    string
	}{
		"unknown plan":       {"pro", 1, 1, "a reason here", expires, "23514"},
		"burst above 1000":   {"internal", 1, 1001, "a reason here", expires, "23514"},
		"zero monthly":       {"internal", 0, 1, "a reason here", expires, "23514"},
		"term over 366 days": {"internal", 1, 1, "a reason here", time.Now().Add(400 * 24 * time.Hour), "23514"},
		"already expired":    {"internal", 1, 1, "a reason here", time.Now().Add(-time.Hour), "23514"},
		"reason too short":   {"internal", 1, 1, "  short  ", expires, "23514"},
	} {
		if _, err := grant(admin, "cs_none", c.plan, c.monthly, c.burst, c.reason, c.until); code(err) != c.want {
			t.Errorf("%s: %v, want SQLSTATE %s", name, err, c.want)
		}
	}
	for _, tenant := range []string{"cs_term", "cs_unknown"} {
		if _, err := grant(admin, tenant, "internal", 1, 1, "a reason here", expires); code(err) != "P0002" {
			t.Errorf("%s: %v, want no_data_found (P0002)", tenant, err)
		}
	}

	// An expired grant that was never revoked: unrevoked, so only the expiry
	// filter keeps it out of the ceilings and the resolver.
	if _, err := grant(admin, "cs_expired", "internal", 1000, 900, "an expired grant, never revoked", expires); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(`UPDATE hosted_plan_grants SET granted_at = NOW() - INTERVAL '40 days', expires_at = NOW() - INTERVAL '1 minute'
		WHERE tenant_id = 'cs_expired'`); err != nil {
		t.Fatal(err)
	}

	// What the agent reads, as the request role.
	previous := authDB
	authDB = app
	t.Cleanup(func() { authDB = previous })
	ceilings, err := loadHostedPlanCeilings(ctx)
	if err != nil {
		t.Fatalf("ceilings: %v", err)
	}
	want := map[string]int{"cs_grant": 300, "cs_both": 60, "cs_sub": hostedPlanCeilingStarter}
	if len(ceilings) != len(want) {
		t.Fatalf("ceilings = %v, want %v", ceilings, want)
	}
	for tenant, burst := range want {
		if got, ok := ceilings[tenant]; !ok || got != burst {
			t.Fatalf("ceilings = %v, want %v", ceilings, want)
		}
	}
	t.Setenv("AXONFLOW_HOSTED_INCLUDED_EVENTS", "1000")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_PRO", "25")
	for tenant, check := range map[string]func(*hostedPlan) bool{
		"cs_grant": func(p *hostedPlan) bool {
			return p != nil && p.Source == hostedPlanSourceGrant && p.Name == "internal" && p.MonthlyEvents == 50000 && p.BurstPerMinute == 300 && p.GrantID == second && p.ExpiresAt != nil && p.ExpiresAt.Equal(expires)
		},
		"cs_both": func(p *hostedPlan) bool {
			return p != nil && p.Source == hostedPlanSourceGrant && p.BurstPerMinute == 60
		},
		"cs_sub": func(p *hostedPlan) bool {
			return p != nil && p.Source == hostedPlanSourceSubscription && p.MonthlyEvents == 1000 && p.BurstPerMinute == 25
		},
		"cs_none": func(p *hostedPlan) bool { return p == nil },
		"cs_expired": func(p *hostedPlan) bool { return p == nil },
	} {
		plan, err := resolveHostedPlan(ctx, app, tenant)
		if err != nil || !check(plan) {
			t.Errorf("%s: resolved plan %+v (%v)", tenant, plan, err)
		}
	}
	paidLookup := func(tenant string) bool {
		t.Helper()
		var paid bool
		if err := app.QueryRow(`SELECT csaas_paid_auth_lookup($1)`, tenant).Scan(&paid); err != nil {
			t.Fatalf("paid lookup %s: %v", tenant, err)
		}
		return paid
	}
	if !paidLookup("cs_grant") || paidLookup("cs_none") || !paidLookup("cs_sub") || paidLookup("cs_expired") {
		t.Fatal("csaas_paid_auth_lookup does not count an in-force grant as paid access")
	}

	// RLS: the request role sees only the scoped tenant's grants.
	var visible int
	if err := app.QueryRow(`SELECT count(*) FROM hosted_plan_grants`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unscoped app role sees %d grants (%v), want 0", visible, err)
	}

	// Revoke: counted, repeatable, and the tenant falls back.
	if _, err := admin.Exec(`SELECT csaas_hosted_plan_revoke('cs_grant', '  ')`); code(err) != "22023" {
		t.Fatalf("revoke without a revoker: %v, want invalid_parameter_value", err)
	}
	for i, want := range []int{1, 0} {
		var n int
		if err := admin.QueryRow(`SELECT csaas_hosted_plan_revoke('cs_grant', 'ops@example.test')`).Scan(&n); err != nil || n != want {
			t.Fatalf("revoke #%d = %d (%v), want %d", i+1, n, err, want)
		}
	}
	if plan, err := resolveHostedPlan(ctx, app, "cs_grant"); err != nil || plan != nil {
		t.Fatalf("revoked grant still resolves: %+v (%v)", plan, err)
	}
	if paidLookup("cs_grant") {
		t.Fatal("a revoked grant still counts as paid access")
	}
	// An expired grant is out of force too.
	if _, err := master.Exec(`ALTER TABLE hosted_plan_grants DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(`UPDATE hosted_plan_grants SET granted_at = NOW() - INTERVAL '2 days', expires_at = NOW() - INTERVAL '1 second'
		WHERE tenant_id = 'cs_both' AND revoked_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	if plan, err := resolveHostedPlan(ctx, app, "cs_both"); err != nil || plan == nil || plan.Source != hostedPlanSourceSubscription {
		t.Fatalf("expired grant beside a subscription resolved %+v (%v), want the subscription", plan, err)
	}

	// The down migration refuses while any grant (revoked included) exists,
	// and restores 199's lookup when the table is empty.
	down, err := os.ReadFile("../../migrations/community-saas/216_hosted_plan_grants_down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(string(down)); err == nil || !strings.Contains(err.Error(), "row(s)") {
		t.Fatalf("down with grants present: %v, want a refusal", err)
	}
	var stillForced bool
	if err := master.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid='hosted_plan_grants'::regclass`).Scan(&stillForced); err != nil || !stillForced {
		t.Fatalf("a refused down left FORCE RLS = %v (%v); the refusal must roll everything back", stillForced, err)
	}
	if _, err := master.Exec(`DELETE FROM hosted_plan_grants`); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(string(down)); err != nil {
		t.Fatalf("down on an empty table: %v", err)
	}
	var exists bool
	if err := master.QueryRow(`SELECT to_regclass('hosted_plan_grants') IS NOT NULL
		OR EXISTS (SELECT 1 FROM pg_proc WHERE proname IN ('csaas_hosted_plan_grant','csaas_hosted_plan_revoke','csaas_hosted_plan_burst_ceilings'))`).Scan(&exists); err != nil || exists {
		t.Fatalf("down left 216's objects behind (%v)", err)
	}
	if !paidLookup("cs_sub") || paidLookup("cs_grant") {
		t.Fatal("199's csaas_paid_auth_lookup was not restored by the down migration")
	}
	// And the up applies again over the reverted schema.
	applyMigrationFile(t, master, "../../migrations/community-saas/216_hosted_plan_grants.sql")
}
