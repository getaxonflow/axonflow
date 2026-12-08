// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"database/sql"
	"testing"

	"axonflow/platform/agent/approletest"
)

// Community SaaS 218 (v11.11.0): hosted_outcome_admit_request accepts a
// per-minute limit up to 200, so the Hosted Starter burst of 120 admits outcome
// requests. As 195 left it, any limit above 100 returned FALSE and refused
// every request. Called as the request role, as the case-workflows service
// calls it.
func TestMigration218HostedOutcomeAdmitBurst_RealPostgres(t *testing.T) {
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
	} {
		applyMigrationFile(t, master, "../../migrations/community-saas/"+migration)
	}
	// admit calls the function n times for org with limit, as the request role
	// with the organization set, and returns how many calls it admitted.
	admit := func(org string, limit, n int) int {
		t.Helper()
		admitted := 0
		for i := 0; i < n; i++ {
			tx, err := app.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SELECT set_config('app.current_org_id', $1, true)`, org); err != nil {
				t.Fatal(err)
			}
			var ok bool
			if err := tx.QueryRow(`SELECT hosted_outcome_admit_request($1, $2)`, org, limit).Scan(&ok); err != nil {
				t.Fatalf("hosted_outcome_admit_request(%s, %d) as the request role: %v", org, limit, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if ok {
				admitted++
			}
		}
		return admitted
	}

	// Before 218: 195's bound refuses 120 outright.
	if got := admit("cs_before", 120, 1); got != 0 {
		t.Fatalf("before 218, a limit of 120 admitted %d request(s); 195 refuses any limit above 100", got)
	}
	if got := admit("cs_before100", 100, 1); got != 1 {
		t.Fatalf("before 218, a limit of 100 admitted %d request(s), want 1", got)
	}

	applyMigrationFile(t, master, "../../migrations/community-saas/218_hosted_outcome_admit_burst_200.sql")
	if got := admit("cs_120", 120, 121); got != 120 {
		t.Fatalf("after 218, 121 calls at a limit of 120 admitted %d, want exactly 120", got)
	}
	if got := admit("cs_200", 200, 1); got != 1 {
		t.Fatalf("after 218, a limit of 200 admitted %d request(s), want 1", got)
	}
	for _, bad := range []int{201, 0} {
		if got := admit("cs_bad", bad, 1); got != 0 {
			t.Fatalf("after 218, a limit of %d admitted %d request(s), want 0", bad, got)
		}
	}
	var check string
	if err := master.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conname = 'hosted_outcome_rate_windows_count_check'`).Scan(&check); err != nil || check != "CHECK (((request_count >= 1) AND (request_count <= 200)))" {
		t.Fatalf("after 218 the rate-window CHECK is %q (%v), want 1..200", check, err)
	}
	// Ownership and grants are as 195 left them: the function stays SECURITY
	// DEFINER, PUBLIC has no EXECUTE, and the request role keeps it.
	var definer, publicExec, appExec bool
	if err := master.QueryRow(`SELECT p.prosecdef,
		has_function_privilege('public', p.oid, 'EXECUTE'),
		has_function_privilege('axonflow_app_role', p.oid, 'EXECUTE')
		FROM pg_proc p WHERE p.oid = 'hosted_outcome_admit_request(varchar, integer)'::regprocedure`).Scan(&definer, &publicExec, &appExec); err != nil {
		t.Fatal(err)
	}
	if !definer || publicExec || !appExec {
		t.Fatalf("after 218: SECURITY DEFINER=%v, PUBLIC EXECUTE=%v, app role EXECUTE=%v; want true, false, true", definer, publicExec, appExec)
	}

	// The down restores the 1..100 CHECK even with a window counted above 100
	// (cs_120's window holds 120 at this point).
	applyMigrationFile(t, master, "../../migrations/community-saas/218_hosted_outcome_admit_burst_200_down.sql")
	if err := master.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conname = 'hosted_outcome_rate_windows_count_check'`).Scan(&check); err != nil || check != "CHECK (((request_count >= 1) AND (request_count <= 100)))" {
		t.Fatalf("after 218's down the rate-window CHECK is %q (%v), want 1..100", check, err)
	}
	if got := admit("cs_down", 120, 1); got != 0 {
		t.Fatalf("after 218's down, a limit of 120 admitted %d request(s); the down restores 195's bound of 100", got)
	}
	if got := admit("cs_down100", 100, 1); got != 1 {
		t.Fatalf("after 218's down, a limit of 100 admitted %d request(s), want 1", got)
	}
}
