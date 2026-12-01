// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package approletest

import (
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// ApplyHostedAuditLogsPosture puts audit_logs under the exact Hosted posture
// of community-saas/192 (#4922, #4932). See ApplyHostedOrgPosture.
func ApplyHostedAuditLogsPosture(t *testing.T, master *sql.DB, migrationsDir string) {
	t.Helper()
	ApplyHostedOrgPosture(t, master, migrationsDir, "audit_logs")
}

// ApplyHostedOrgPosture puts table under the exact Hosted posture of
// community-saas/192: ENABLE and FORCE RLS, its permissive <table>_hosted_org
// policy and the RESTRICTIVE <table>_hosted_guard the migration's generator
// creates on org_id. Both statements are taken from the migration text, so a
// test follows the migration if it changes. migrationsDir is the repository's
// migrations directory (the parent of core/ and community-saas/). It fails
// the test if either statement cannot be found or does not end up in
// pg_policy.
func ApplyHostedOrgPosture(t *testing.T, master *sql.DB, migrationsDir, table string) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(migrationsDir, "community-saas", "192_hosted_customer_data_rls.sql"))
	if err != nil {
		t.Fatal(err)
	}
	q := regexp.QuoteMeta(table)
	permissive := regexp.MustCompile(`(?s)CREATE POLICY ` + q + `_hosted_org ON ` + q + `\s+USING \(.*?\);`).Find(src)
	guardFormat := regexp.MustCompile(`EXECUTE format\(\s*'(CREATE POLICY %I ON %I AS RESTRICTIVE (?:[^']|'')*)'`).FindSubmatch(src)
	if permissive == nil || guardFormat == nil {
		t.Fatalf("community-saas/192 no longer has the %s_hosted_org statement or the RESTRICTIVE guard generator this helper applies", table)
	}
	for _, s := range []string{
		`ALTER TABLE ` + table + ` ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE ` + table + ` FORCE ROW LEVEL SECURITY`,
		`DROP POLICY IF EXISTS ` + table + `_hosted_org ON ` + table,
		string(permissive),
		`DROP POLICY IF EXISTS ` + table + `_hosted_guard ON ` + table,
		`DO $$ BEGIN EXECUTE format('` + string(guardFormat[1]) + `', '` + table + `_hosted_guard', '` + table + `', 'org_id', 'org_id'); END $$`,
	} {
		if _, err := master.Exec(s); err != nil {
			t.Fatalf("hosted %s posture: %v\n%s", table, err, s)
		}
	}
	var org, guard sql.NullBool
	if err := master.QueryRow(`SELECT
		bool_or(polpermissive) FILTER (WHERE polname = $1 || '_hosted_org'),
		bool_or(polpermissive) FILTER (WHERE polname = $1 || '_hosted_guard')
		FROM pg_policy WHERE polrelid = $1::regclass`, table).Scan(&org, &guard); err != nil {
		t.Fatal(err)
	}
	if !org.Valid || !org.Bool || !guard.Valid || guard.Bool {
		t.Fatalf("posture not in place on %s: _hosted_org permissive=%v, _hosted_guard permissive=%v", table, org, guard)
	}
}

// AssertBypassRLS fails the test unless db's role has rolbypassrls == want.
func AssertBypassRLS(t *testing.T, db *sql.DB, want bool, name string) {
	t.Helper()
	var bypass bool
	if err := db.QueryRow(`SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&bypass); err != nil {
		t.Fatal(err)
	}
	if bypass != want {
		t.Fatalf("the %s pool's rolbypassrls = %v; the test needs %v", name, bypass, want)
	}
}
