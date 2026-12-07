// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"database/sql"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"axonflow/platform/agent"
	"axonflow/platform/agent/approletest"
	"axonflow/platform/agent/license"
)

// assertRoles checks the premise every Hosted cleanup test rests on: the
// application pool cannot bypass RLS and the admin pool can.
func assertRoles(t *testing.T, app, admin *sql.DB) {
	t.Helper()
	approletest.AssertBypassRLS(t, app, false, "application")
	approletest.AssertBypassRLS(t, admin, true, "platform-admin")
}

type hostedRetentionDB struct {
	master, app, admin *sql.DB
}

func openRetentionPool(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// setupHostedRetentionRealPG is the core schema plus community-saas 189 and
// 191, with Hosted's audit_logs posture taken from community-saas/192's text
// (approletest.ApplyHostedAuditLogsPosture).
func setupHostedRetentionRealPG(t *testing.T) hostedRetentionDB {
	t.Helper()
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	d := hostedRetentionDB{openRetentionPool(t, env.MasterDSN), openRetentionPool(t, env.AppRoleDSN), openRetentionPool(t, env.AdminDSN)}
	for _, m := range []string{"189_hosted_subscriptions.sql", "191_hosted_billing_rls.sql"} {
		src, err := os.ReadFile("../../migrations/community-saas/" + m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.master.Exec(string(src)); err != nil {
			t.Fatalf("apply %s: %v", m, err)
		}
	}
	approletest.ApplyHostedAuditLogsPosture(t, d.master, "../../migrations")
	assertRoles(t, d.app, d.admin)
	return d
}

// setupHostedRetentionBootChainRealPG is the schema a Hosted database has: the
// migrations the agent's boot selects in community-saas mode (core and every
// community-saas file, interleaved by version), applied by the agent's own
// runner. audit_logs' posture here is community-saas/192 itself, not a copy
// of its statements; the test fails if FORCE RLS or either policy is absent.
func setupHostedRetentionBootChainRealPG(t *testing.T) hostedRetentionDB {
	t.Helper()
	approletest.SkipUnlessEnabled(t)
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	migs, err := agent.CollectMigrations("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	var hosted int
	for _, m := range migs {
		if m.Category == "community-saas" {
			hosted++
		}
	}
	if hosted == 0 {
		t.Fatal("the community-saas boot selected no community-saas migration")
	}
	dsn, cleanup := approletest.StartPostgres(t)
	t.Cleanup(cleanup)
	master := openRetentionPool(t, dsn)
	vars := agent.MigrationSessionVars{DBPassword: "testpass", DeploymentOrgID: "local-dev-org", DeploymentKind: "dev"}
	// The runner applies the ledger migration (020) itself before the loop,
	// so the loop skips it: applied plus skipped covers the whole chain.
	applied, skipped, err := agent.RunMigrations(openRetentionPool(t, dsn), migs, vars)
	if err != nil {
		t.Fatalf("the community-saas boot chain: %v", err)
	}
	if applied+skipped != len(migs) || skipped > 1 {
		t.Fatalf("the community-saas boot chain applied %d and skipped %d of %d migrations", applied, skipped, len(migs))
	}
	t.Logf("community-saas boot chain: %d of %d migrations applied (%d community-saas)", applied, len(migs), hosted)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	roleDSN := func(role, pw string) string {
		if _, err := master.Exec(`ALTER ROLE ` + role + ` WITH LOGIN PASSWORD '` + pw + `'`); err != nil {
			t.Fatalf("alter %s: %v", role, err)
		}
		r := *u
		r.User = url.UserPassword(role, pw)
		return r.String()
	}
	d := hostedRetentionDB{master, openRetentionPool(t, roleDSN("axonflow_app_role", "e11AppPw")), openRetentionPool(t, roleDSN("axonflow_platform_admin", "e11AdminPw"))}
	var force bool
	var policies int
	if err := master.QueryRow(`SELECT c.relforcerowsecurity AND c.relrowsecurity,
		(SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid
		   AND ((p.polname = 'audit_logs_hosted_org' AND p.polpermissive) OR (p.polname = 'audit_logs_hosted_guard' AND NOT p.polpermissive)))
		FROM pg_class c WHERE c.oid = 'audit_logs'::regclass`).Scan(&force, &policies); err != nil {
		t.Fatal(err)
	}
	if !force || policies != 2 {
		t.Fatalf("after the community-saas boot chain audit_logs has FORCE RLS=%v and %d of the 2 Hosted policies", force, policies)
	}
	assertRoles(t, d.app, d.admin)
	return d
}

// seedHostedRetention seeds one audit row per age for each tenant and
// registers/subscribes the tenants as described. Ages are days.
func seedHostedRetention(t *testing.T, d hostedRetentionDB, ages []int) map[string]string {
	t.Helper()
	// tenant -> "registered?|days from now the paid period ends ('' = no subscription)"
	tenants := map[string]string{
		"cs_paid":         "reg|30",
		"cs_grace":        "reg|-10", // lapsed inside the 30-day grace
		"cs_grace_29":     "reg|-29", // the grace boundary, inside: paid (#4931 R3)
		"cs_grace_31":     "reg|-31", // the grace boundary, outside: Free
		"cs_past_grace":   "reg|-45", // lapsed beyond it: Free
		"cs_never_paid":   "reg|",    // registered, never paid: Free
		"cs_trial":        "reg|",    // a connector trial organization: Free
		"cs_unregistered": "noreg|",  // a tenant id with no registration
		"deployment-org":  "noreg|",  // the deployment's own tenant
	}
	for tenant, spec := range tenants {
		parts := strings.SplitN(spec, "|", 2)
		if parts[0] == "reg" {
			if _, err := d.master.Exec(`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES ($1, 'x', 'p')`, tenant); err != nil {
				t.Fatalf("register %s: %v", tenant, err)
			}
		}
		if parts[1] != "" {
			if _, err := d.master.Exec(`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until)
				VALUES ($1::text, 'sub_' || $1::text, 'active', NOW() + make_interval(days => $2::int))`, tenant, parts[1]); err != nil {
				t.Fatalf("subscribe %s: %v", tenant, err)
			}
		}
	}
	// audit_logs.tenant_id is NOT NULL (core/059), so a system row carries the
	// empty tenant id; it has no registration and keeps the deployment retention.
	insert := func(tenant string, age int) {
		if _, err := d.master.Exec(`INSERT INTO audit_logs (id, request_id, timestamp, user_id, user_email, user_role, client_id, tenant_id, org_id, request_type, query, query_hash, policy_decision)
			VALUES ($1, $2, NOW() - make_interval(days => $3), 1, 'u@example.com', 'user', $4, $4, $4, 'query', 'q', 'h', 'allowed')`,
			uuid.NewString(), tenant+"-"+strconv.Itoa(age), age, tenant); err != nil {
			t.Fatalf("seed %q/%d: %v", tenant, age, err)
		}
	}
	for tenant := range tenants {
		for _, age := range ages {
			insert(tenant, age)
		}
	}
	for _, age := range ages {
		insert("", age)
	}
	return tenants
}

func remainingAges(t *testing.T, d hostedRetentionDB, tenant string) []int {
	t.Helper()
	rows, err := d.master.Query(`SELECT EXTRACT(DAY FROM NOW() - timestamp)::int FROM audit_logs WHERE tenant_id = $1 ORDER BY 1`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var a int
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func hostedRetentionService(d hostedRetentionDB) *AuditCleanupService {
	// The deployment licence keeps rows ten years, as production's does.
	svc := NewAuditCleanupService(d.app, &mockLicenseChecker{tier: license.TierEnterprise, auditRetentionDays: 3650})
	svc.SetRetentionAdminDB(d.admin)
	return svc
}

// #4922 + #4870, real Postgres with Hosted's audit_logs posture: in enforce
// mode a paid (or within-grace) tenant keeps 30 days, a registered tenant
// without a paid subscription keeps the Free 3 days, and system rows, the
// deployment's own tenant and unregistered tenant ids keep the deployment
// retention. Report mode deletes nothing and counts what enforce would.
func TestHostedAuditRetentionDeletesByBucketUnderFORCERLS_RealPostgres(t *testing.T) {
	assertHostedBucketRetention(t, setupHostedRetentionRealPG(t))
}

// The same, on the schema the Hosted boot builds: every community-saas
// migration applied by the agent's runner, community-saas/192 included.
func TestHostedAuditRetentionDeletesByBucketOnTheHostedBootChain_RealPostgres(t *testing.T) {
	assertHostedBucketRetention(t, setupHostedRetentionBootChainRealPG(t))
}

// #4922: with no platform-admin pool the Hosted cleanup deletes nothing in
// enforce mode, never falls back to the application pool, and counts
// admin_pool_missing.
func TestHostedAuditRetentionWithoutAnAdminPoolDeletesNothing_RealPostgres(t *testing.T) {
	d := setupHostedRetentionBootChainRealPG(t)
	ages := []int{1, 5, 40, 400}
	tenants := seedHostedRetention(t, d, ages)
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc := NewAuditCleanupService(d.app, &mockLicenseChecker{tier: license.TierEnterprise, auditRetentionDays: 3650})
	before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("admin_pool_missing"))
	n, err := svc.CleanupExpiredAuditLogs(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("without an admin pool the cleanup deleted %d, %v", n, err)
	}
	if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("admin_pool_missing")) - before; got != 1 {
		t.Fatalf("admin_pool_missing counted %v; want 1", got)
	}
	for tenant := range tenants {
		if got := remainingAges(t, d, tenant); len(got) != len(ages) {
			t.Fatalf("%q kept %v; without an admin pool nothing is deleted", tenant, got)
		}
	}
	var total int
	if err := d.master.QueryRow(`SELECT count(*) FROM audit_logs`).Scan(&total); err != nil || total != (len(tenants)+1)*len(ages) {
		t.Fatalf("audit_logs holds %d rows (%v); want every seeded row, %d", total, err, (len(tenants)+1)*len(ages))
	}
}

func assertHostedBucketRetention(t *testing.T, d hostedRetentionDB) {
	t.Helper()
	ages := []int{1, 5, 40, 400}
	seedHostedRetention(t, d, ages)
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	svc := hostedRetentionService(d)
	ctx := context.Background()

	// PREMISE (#4922): the application pool sees no audit row at all.
	var visible int
	if err := d.app.QueryRow(`SELECT count(*) FROM audit_logs`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("the application pool sees %d audit rows (%v); under the Hosted posture it sees none", visible, err)
	}

	want := map[string][]int{
		"cs_paid": {1, 5}, "cs_grace": {1, 5}, "cs_grace_29": {1, 5},
		"cs_past_grace": {1}, "cs_grace_31": {1}, "cs_never_paid": {1}, "cs_trial": {1},
		"cs_unregistered": ages, "deployment-org": ages, "": ages,
	}

	t.Run("report deletes nothing and counts each bucket", func(t *testing.T) {
		t.Setenv(hostedAuditRetentionModeEnv, "")
		before := map[string]float64{}
		for _, b := range []string{hostedAuditBucketPaid, hostedAuditBucketFree, hostedAuditBucketDefault} {
			before[b] = promtestutil.ToFloat64(hostedAuditRetentionRows.WithLabelValues(b, hostedAuditRetentionReport))
		}
		var buf bytes.Buffer
		log.SetOutput(&buf)
		n, err := svc.CleanupExpiredAuditLogs(ctx)
		log.SetOutput(os.Stderr)
		if err != nil || n != 0 {
			t.Fatalf("report run deleted %d, %v", n, err)
		}
		for tenant := range want {
			if got := remainingAges(t, d, tenant); len(got) != len(ages) {
				t.Fatalf("report mode deleted rows of %q: %v left", tenant, got)
			}
		}
		// paid: 3 tenants x (40, 400); free: 4 tenants x (5, 40, 400); default: none older than 3650 days.
		for b, w := range map[string]float64{hostedAuditBucketPaid: 6, hostedAuditBucketFree: 12, hostedAuditBucketDefault: 0} {
			if got := promtestutil.ToFloat64(hostedAuditRetentionRows.WithLabelValues(b, hostedAuditRetentionReport)) - before[b]; got != w {
				t.Errorf("report counted %v %s rows; want %v", got, b, w)
			}
		}
		for _, frag := range []string{"mode=report", "paid tenants=3 days=30 would_delete=6", "free tenants=4 days=3 would_delete=12", "default tenants=- days=3650 would_delete=0"} {
			if !strings.Contains(buf.String(), frag) {
				t.Errorf("the report line lacks %q: %s", frag, buf.String())
			}
		}
		for tenant, days := range map[string]int{"cs_never_paid": 3650, "cs_paid": 30, "cs_unregistered": 3650} {
			assertCutoffDays(t, svc.RetentionCutoffFor(ctx, tenant), days, tenant+" (report)")
		}
	})

	t.Run("enforce deletes by bucket and reads follow", func(t *testing.T) {
		t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
		n, err := svc.CleanupExpiredAuditLogs(ctx)
		if err != nil || n != 18 {
			t.Fatalf("enforce deleted %d, %v; want 18 (6 paid + 12 free)", n, err)
		}
		for tenant, w := range want {
			if got := remainingAges(t, d, tenant); !equalInts(got, w) {
				t.Errorf("%q kept rows aged %v; want %v", tenant, got, w)
			}
		}
		for tenant, days := range map[string]int{"cs_never_paid": 3, "cs_trial": 3, "cs_past_grace": 3, "cs_grace_31": 3,
			"cs_paid": 30, "cs_grace": 30, "cs_grace_29": 30, "cs_unregistered": 3650, "deployment-org": 3650} {
			assertCutoffDays(t, svc.RetentionCutoffFor(ctx, tenant), days, tenant+" (enforce)")
		}
	})
}

// The first enforce run on a backlog is bounded: batches of
// hostedAuditDeleteBatch rows up to hostedAuditDeleteRunCap per run, with the
// remainder logged; the next run continues.
func TestHostedAuditRetentionDeletesInBoundedBatches_RealPostgres(t *testing.T) {
	d := setupHostedRetentionRealPG(t)
	seedHostedRetention(t, d, []int{1, 5, 6, 7, 40})
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	prevBatch, prevCap := hostedAuditDeleteBatch, hostedAuditDeleteRunCap
	hostedAuditDeleteBatch, hostedAuditDeleteRunCap = 2, 5
	t.Cleanup(func() { hostedAuditDeleteBatch, hostedAuditDeleteRunCap = prevBatch, prevCap })
	svc := hostedRetentionService(d)
	// Past retention: paid 3 x (40) = 3; free 4 x (5, 6, 7, 40) = 16; total 19.
	var buf bytes.Buffer
	log.SetOutput(&buf)
	n1, err := svc.CleanupExpiredAuditLogs(context.Background())
	log.SetOutput(os.Stderr)
	if err != nil || n1 != 5 {
		t.Fatalf("first run deleted %d, %v; want the cap, 5", n1, err)
	}
	if !strings.Contains(buf.String(), "remaining=") || !strings.Contains(buf.String(), "free tenants=4 days=3 deleted=2 remaining=14") {
		t.Fatalf("the first run must log what it left: %s", buf.String())
	}
	total := n1
	for i := 0; i < 5 && total < 19; i++ {
		n, err := svc.CleanupExpiredAuditLogs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	if total != 19 {
		t.Fatalf("the runs deleted %d in all; want 19", total)
	}
}

func assertCutoffDays(t *testing.T, got time.Time, days int, what string) {
	t.Helper()
	want := time.Now().UTC().AddDate(0, 0, -days)
	if d := got.Sub(want); d < -time.Minute || d > time.Minute {
		t.Errorf("%s reads from %v; want %d days back", what, got, days)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// #4931 follow-up (N6, and the report-mode count timeout): the limits each
// Hosted statement runs under, read back from PostgreSQL inside the
// transaction. Each timeout is set (non-zero) and bounded; a COUNT gets long
// enough for a large first report but three of them still fit inside one run.
func TestHostedAuditStatementLimitsAreSetAndBounded_RealPostgres(t *testing.T) {
	d := setupHostedRetentionRealPG(t)
	applied := func(limits string) (lock, stmt time.Duration) {
		t.Helper()
		var lockS, stmtS float64
		if err := inHostedAuditStatement(context.Background(), d.admin, limits, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT EXTRACT(EPOCH FROM current_setting('lock_timeout')::interval),
			                           EXTRACT(EPOCH FROM current_setting('statement_timeout')::interval)`).Scan(&lockS, &stmtS)
		}); err != nil {
			t.Fatal(err)
		}
		return time.Duration(lockS * float64(time.Second)), time.Duration(stmtS * float64(time.Second))
	}
	lock, stmt := applied(hostedAuditDeleteLimits)
	if lock <= 0 || lock > 30*time.Second {
		t.Errorf("a delete's lock_timeout is %v; want set and at most 30s", lock)
	}
	if stmt <= 0 || stmt > 2*time.Minute {
		t.Errorf("a delete's statement_timeout is %v; want set and at most 2m", stmt)
	}
	lock, stmt = applied(hostedAuditCountLimits)
	if lock <= 0 || lock > 30*time.Second {
		t.Errorf("a count's lock_timeout is %v; want set and at most 30s", lock)
	}
	if stmt < 2*time.Minute || 3*stmt > hostedAuditRunDeadline {
		t.Errorf("a count's statement_timeout is %v; want at least 2m (a large first report) and three within the %v run deadline", stmt, hostedAuditRunDeadline)
	}
	// The limits are LOCAL: the pool's next statement runs without them.
	var after string
	if err := d.admin.QueryRow(`SELECT current_setting('statement_timeout')`).Scan(&after); err != nil || after != "0" {
		t.Errorf("statement_timeout outside the transaction is %q (%v); SET LOCAL must not leak into the pool", after, err)
	}
}

// #4931 follow-up: the NULL paid_until rule keeps a pending checkout only
// while it is fresh. A pending row last updated more than the grace ago (an
// abandoned checkout) is Free; one updated 5 days ago keeps the plan's 30.
func TestAnAbandonedPendingCheckoutIsFree_RealPostgres(t *testing.T) {
	d := setupHostedRetentionBootChainRealPG(t)
	ages := []int{1, 5, 40}
	for tenant, updatedDaysAgo := range map[string]int{"cs_abandoned": 40, "cs_checkout_recent": 5} {
		if _, err := d.master.Exec(`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix) VALUES ($1, 'x', 'p')`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := d.master.Exec(`INSERT INTO hosted_subscriptions (tenant_id, stripe_subscription_id, status, paid_until, updated_at)
			VALUES ($1::text, 'sub_' || $1::text, 'pending', NULL, NOW() - make_interval(days => $2::int))`, tenant, updatedDaysAgo); err != nil {
			t.Fatal(err)
		}
		for _, age := range ages {
			if _, err := d.master.Exec(`INSERT INTO audit_logs (id, request_id, timestamp, user_id, user_email, user_role, client_id, tenant_id, org_id, request_type, query, query_hash, policy_decision)
				VALUES ($1, $2, NOW() - make_interval(days => $3), 1, 'u@example.com', 'user', $4, $4, $4, 'query', 'q', 'h', 'allowed')`,
				uuid.NewString(), tenant+"-"+strconv.Itoa(age), age, tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc := hostedRetentionService(d)
	if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	for tenant, w := range map[string][]int{"cs_abandoned": {1}, "cs_checkout_recent": {1, 5}} {
		if got := remainingAges(t, d, tenant); !equalInts(got, w) {
			t.Errorf("%s kept rows aged %v; want %v", tenant, got, w)
		}
	}
	assertCutoffDays(t, svc.RetentionCutoffFor(context.Background(), "cs_abandoned"), 3, "cs_abandoned")
	assertCutoffDays(t, svc.RetentionCutoffFor(context.Background(), "cs_checkout_recent"), 30, "cs_checkout_recent")
}
