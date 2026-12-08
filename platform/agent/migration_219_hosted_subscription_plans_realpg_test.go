// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/lib/pq"

	"axonflow/platform/agent/approletest"
)

// Community-saas/219 (#5214) over the real core chain, with the deployment's
// roles: the subscription plan column (default and CHECK), the checkout
// attempt's plan, the pre-authentication ceilings function's new plan column
// as the request role calls it, and a down file that refuses while a Team or
// Scale subscription exists, then restores 216's function.
func TestMigration219HostedSubscriptionPlans_RealPostgres(t *testing.T) {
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
	master, app := open(env.MasterDSN), open(env.AppRoleDSN)
	for _, migration := range []string{
		"088_admin_audit_log.sql",
		"189_hosted_subscriptions.sql",
		"190_hosted_portal_identity.sql",
		"191_hosted_billing_rls.sql",
		"195_hosted_outcome_case_store.sql",
		"196_hosted_service_credential_lifecycle.sql",
		"199_hosted_signup_tokens.sql",
		"201_hosted_checkout_attempts.sql",
		"202_hosted_checkout_unknown_outcome.sql",
		"203_tenant_deletion_stripe_customers.sql",
		"204_erased_checkout_expiry_bindings.sql",
		"205_hosted_outcome_module_quota.sql",
		"206_hosted_billing_app_role_boundary.sql",
		"216_hosted_plan_grants.sql",
	} {
		applyMigrationFile(t, master, "../../migrations/community-saas/"+migration)
	}
	// A subscriber from before 219.
	for _, stmt := range []string{
		`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES
		 ('cs_old','h','p1'), ('cs_team','h','p2'), ('cs_grant','h','p3'), ('cs_lapsed','h','p4')`,
		`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until) VALUES
		 ('cs_old', 'sub_old', 'active', NOW() + INTERVAL '30 days'),
		 ('cs_lapsed', 'sub_lapsed', 'active', NOW() - INTERVAL '1 day')`,
	} {
		if _, err := master.Exec(stmt); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	applyMigrationFile(t, master, "../../migrations/community-saas/219_hosted_subscription_plans.sql")
	code := func(err error) string {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) {
			return string(pqErr.Code)
		}
		return ""
	}

	// The existing row is Hosted Starter; a new one may be Team; anything
	// else is refused by the CHECK.
	var plan string
	if err := master.QueryRow(`SELECT plan FROM hosted_subscriptions WHERE tenant_id='cs_old'`).Scan(&plan); err != nil || plan != "hosted_starter" {
		t.Fatalf("pre-219 subscriber plan = %q, %v", plan, err)
	}
	if _, err := master.Exec(`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until, plan)
		VALUES ('cs_team', 'sub_team', 'active', NOW() + INTERVAL '30 days', 'hosted_team')`); err != nil {
		t.Fatalf("a Team subscription: %v", err)
	}
	if _, err := master.Exec(`UPDATE hosted_subscriptions SET plan='hosted_enterprise' WHERE tenant_id='cs_old'`); code(err) != "23514" {
		t.Fatalf("an unknown plan: %v, want a CHECK violation", err)
	}
	// The request role still cannot write the subscription (Stripe events,
	// through the webhook's own pool, are the only writers).
	if _, err := app.Exec(`UPDATE hosted_subscriptions SET plan='hosted_scale'`); code(err) != "42501" {
		t.Fatalf("app role UPDATE plan: %v, want permission denied", err)
	}
	// A checkout attempt records its plan, Hosted Starter by default.
	if _, err := master.Exec(`INSERT INTO hosted_checkout_attempts (attempt_id, tenant_id, plan) VALUES (gen_random_uuid(), 'cs_team', 'hosted_scale')`); err != nil {
		t.Fatalf("attempt with a plan: %v", err)
	}
	if _, err := master.Exec(`INSERT INTO hosted_checkout_attempts (attempt_id, tenant_id, plan, status) VALUES (gen_random_uuid(), 'cs_old', 'internal', 'failed')`); code(err) != "23514" {
		t.Fatalf("attempt with an unsellable plan: %v, want a CHECK violation", err)
	}
	if _, err := master.Exec(`SELECT csaas_hosted_plan_grant('cs_grant','internal',1000,300,'internal use by the team','ops@example.test',NOW()+INTERVAL '30 days')`); err != nil {
		t.Fatalf("grant: %v", err)
	}

	// The ceilings function as the request role calls it: each paid tenant
	// once, a subscriber with its plan, a grant with its burst, nobody lapsed.
	rows, err := app.Query(`SELECT tenant_id, burst_per_minute, plan FROM csaas_hosted_plan_burst_ceilings() ORDER BY tenant_id`)
	if err != nil {
		t.Fatalf("ceilings as the request role: %v", err)
	}
	var got []string
	for rows.Next() {
		var tenant string
		var burst sql.NullInt64
		var p sql.NullString
		if err := rows.Scan(&tenant, &burst, &p); err != nil {
			t.Fatal(err)
		}
		got = append(got, tenant+":"+map[bool]string{true: "burst", false: "-"}[burst.Valid]+":"+p.String)
	}
	_ = rows.Close()
	if strings.Join(got, ",") != "cs_grant:burst:,cs_old:-:hosted_starter,cs_team:-:hosted_team" {
		t.Fatalf("ceilings = %v", got)
	}

	// The member trigger's seat backstop: 2 for a Starter organization, 25
	// for a Team one (the Portal enforces each plan's own count).
	addMember := func(tenant string, n int) error {
		_, err := master.Exec(`INSERT INTO hosted_portal_members (member_id, org_id, tenant_id, email, display_name, hosted_role, status)
			VALUES (gen_random_uuid(), $1, $1, $2, 'x', 'member', 'invited')`, tenant, tenant+"-"+string(rune('a'+n))+"@example.test")
		return err
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name, license_key, tier) VALUES
		 ('cs_team', 'Team', 'hosted-219-team', 'PROFESSIONAL'), ('cs_old', 'Old', 'hosted-219-old', 'PROFESSIONAL')`,
		`UPDATE community_saas_registrations SET org_id = tenant_id`,
	} {
		if _, err := master.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if err := addMember("cs_team", i); err != nil {
			t.Fatalf("Team member %d: %v", i+1, err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := addMember("cs_old", i); err != nil {
			t.Fatalf("Starter member %d: %v", i+1, err)
		}
	}
	if err := addMember("cs_old", 2); err == nil || !strings.Contains(err.Error(), "seat limit") {
		t.Fatalf("a third Starter member: %v, want the seat backstop", err)
	}

	// Down refuses while a Team subscription exists, and changes nothing.
	down := "../../migrations/community-saas/219_hosted_subscription_plans_down.sql"
	if err := applyMigrationFileErr(master, down); err == nil || !strings.Contains(err.Error(), "Hosted Team or Hosted Scale") {
		t.Fatalf("down with a Team subscription: %v, want a refusal", err)
	}
	if err := master.QueryRow(`SELECT plan FROM hosted_subscriptions WHERE tenant_id='cs_team'`).Scan(&plan); err != nil || plan != "hosted_team" {
		t.Fatalf("after the refused down the plan is %q, %v", plan, err)
	}
	// With no named plan left it reverts: 216's two-column function returns.
	if _, err := master.Exec(`UPDATE hosted_subscriptions SET plan='hosted_starter'`); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(`DELETE FROM hosted_portal_members`); err != nil {
		t.Fatal(err)
	}
	applyMigrationFile(t, master, down)
	// 190's trigger again: a third member is refused for every organization.
	for i := 0; i < 2; i++ {
		if err := addMember("cs_team", 10+i); err != nil {
			t.Fatalf("after the down, member %d: %v", i+1, err)
		}
	}
	if err := addMember("cs_team", 12); err == nil || !strings.Contains(err.Error(), "seat limit") {
		t.Fatalf("after the down a third member: %v, want 190's two-seat refusal", err)
	}
	var cols int
	if err := app.QueryRow(`SELECT count(*) FROM (SELECT * FROM csaas_hosted_plan_burst_ceilings()) c`).Scan(&cols); err != nil {
		t.Fatalf("216's function after the down, as the request role: %v", err)
	}
	if err := master.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_name='hosted_subscriptions' AND column_name='plan'`).Scan(&cols); err != nil || cols != 0 {
		t.Fatalf("plan column after the down: %d, %v", cols, err)
	}
	var forced bool
	if err := master.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid='hosted_subscriptions'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("FORCE RLS after the down: %v, %v", forced, err)
	}
	// And up again.
	applyMigrationFile(t, master, "../../migrations/community-saas/219_hosted_subscription_plans.sql")
	if err := master.QueryRow(`SELECT plan FROM hosted_subscriptions WHERE tenant_id='cs_team'`).Scan(&plan); err != nil || plan != "hosted_starter" {
		t.Fatalf("re-applied: %q, %v", plan, err)
	}
}

// applyMigrationFileErr applies a migration file and returns its error (one
// simple-protocol Exec: a refusal rolls the whole file back).
func applyMigrationFileErr(db *sql.DB, path string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = db.Exec(string(body))
	return err
}
