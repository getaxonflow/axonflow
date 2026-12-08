// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"database/sql/driver"
	"log"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/lib/pq"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"axonflow/platform/agent/license"
	"axonflow/platform/shared/execution"
)

func TestAuditCleanupService_CleanupExpiredAuditLogs(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	tests := []struct {
		name          string
		tier          license.Tier
		retentionDays int
		rowsAffected  int64
		expectDelete  bool
		expectErr     bool
	}{
		{
			name:          "Community tier - 3 day retention",
			tier:          license.TierCommunity,
			retentionDays: 3,
			rowsAffected:  10,
			expectDelete:  true,
		},
		{
			name:          "Evaluation tier - 14 day retention",
			tier:          license.TierEvaluation,
			retentionDays: 14,
			rowsAffected:  5,
			expectDelete:  true,
		},
		{
			name:          "Enterprise tier - 3650 day retention",
			tier:          license.TierEnterprise,
			retentionDays: 3650,
			rowsAffected:  0,
			expectDelete:  true,
		},
		{
			name:          "Zero retention - no cleanup",
			tier:          license.TierEnterprise,
			retentionDays: 0,
			expectDelete:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := &mockLicenseChecker{
				tier:               tt.tier,
				auditRetentionDays: tt.retentionDays,
			}

			svc := NewAuditCleanupService(db, checker)

			// Not Community SaaS: no hosted subscription is read (sqlmock
			// fails any query it does not expect), one deployment-wide DELETE.
			if tt.expectDelete {
				mock.ExpectExec(`DELETE FROM audit_logs WHERE timestamp < \$1`).
					WillReturnResult(sqlmock.NewResult(0, tt.rowsAffected))
			}

			count, err := svc.CleanupExpiredAuditLogs(context.Background())

			if tt.expectErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if count != tt.rowsAffected {
				t.Errorf("expected %d rows affected, got %d", tt.rowsAffected, count)
			}

			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("unfulfilled mock expectations: %v", err)
			}
		})
	}
}

func TestAuditCleanupService_CleanupExpiredAuditLogs_NilDB(t *testing.T) {
	checker := &DefaultLicenseChecker{}
	svc := NewAuditCleanupService(nil, checker)

	count, err := svc.CleanupExpiredAuditLogs(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 rows affected with nil db, got %d", count)
	}
}

func TestAuditCleanupService_RetentionCutoff(t *testing.T) {
	tests := []struct {
		name          string
		retentionDays int
		expectZero    bool
	}{
		{
			name:          "Community - 3 days",
			retentionDays: 3,
		},
		{
			name:          "Evaluation - 14 days",
			retentionDays: 14,
		},
		{
			name:          "Zero retention - no cutoff",
			retentionDays: 0,
			expectZero:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := &mockLicenseChecker{
				auditRetentionDays: tt.retentionDays,
			}
			t.Setenv("DEPLOYMENT_MODE", "enterprise")
			svc := NewAuditCleanupService(nil, checker)

			cutoff := svc.RetentionCutoffFor(context.Background(), "t1")

			if tt.expectZero {
				if !cutoff.IsZero() {
					t.Errorf("expected zero time, got %v", cutoff)
				}
				return
			}

			expected := time.Now().UTC().AddDate(0, 0, -tt.retentionDays)
			diff := cutoff.Sub(expected)
			if diff < -time.Second || diff > time.Second {
				t.Errorf("cutoff %v not within 1s of expected %v", cutoff, expected)
			}
		})
	}
}

func TestAuditCleanupService_CleanupExpiredAuditLogs_DBError(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	checker := &mockLicenseChecker{
		tier:               license.TierCommunity,
		auditRetentionDays: 3,
	}
	svc := NewAuditCleanupService(db, checker)

	mock.ExpectExec(`DELETE FROM audit_logs WHERE timestamp < \$1`).
		WillReturnError(context.DeadlineExceeded)

	_, err = svc.CleanupExpiredAuditLogs(context.Background())
	if err == nil {
		t.Error("expected error, got nil")
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unfulfilled mock expectations: %v", err)
	}
}

// cutoffDays matches a DELETE's cutoff argument that is `days` days before now.
type cutoffDays int

func (d cutoffDays) Match(v driver.Value) bool {
	ts, ok := v.(time.Time)
	if !ok {
		return false
	}
	want := time.Now().UTC().AddDate(0, 0, -int(d))
	diff := ts.Sub(want)
	return diff > -time.Minute && diff < time.Minute
}

// hostedCleanup is a Community SaaS cleanup with a platform-admin pool.
func hostedCleanup(t *testing.T, deploymentDays int, admin bool) (*AuditCleanupService, sqlmock.Sqlmock, sqlmock.Sqlmock) {
	t.Helper()
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc := NewAuditCleanupService(db, &mockLicenseChecker{tier: license.TierCommunity, auditRetentionDays: deploymentDays})
	var adminMock sqlmock.Sqlmock
	if admin {
		adminDB, am, err := sqlmock.New()
		if err != nil {
			t.Fatalf("sqlmock: %v", err)
		}
		t.Cleanup(func() { _ = adminDB.Close() })
		svc.SetRetentionAdminDB(adminDB)
		adminMock = am
	}
	return svc, mock, adminMock
}

const (
	paidHostedQuery = `SELECT tenant_id, plan FROM hosted_subscriptions\s+WHERE paid_until > NOW\(\) - make_interval\(days => \$1\)\s+OR \(paid_until IS NULL AND updated_at > NOW\(\) - make_interval\(days => \$1\)\)`
	// #5177: the second paid source, operator plan grants.
	paidHostedGrantsQuery = `SELECT tenant_id FROM hosted_plan_grants\s+WHERE LEAST\(expires_at, COALESCE\(revoked_at, expires_at\)\) > NOW\(\) - make_interval\(days => \$1\)`
	// #4922: every Hosted delete runs on the platform-admin pool, in batches;
	// #4931 R3: the outer DELETE repeats the bucket's predicate.
	hostedTenantBatchDelete  = `DELETE FROM audit_logs WHERE id IN \(SELECT id FROM audit_logs WHERE tenant_id = ANY\(\$1\) AND timestamp < \$2 LIMIT 5000\) AND tenant_id = ANY\(\$1\) AND timestamp < \$2$`
	hostedDefaultBatchDelete = `DELETE FROM audit_logs WHERE id IN \(SELECT id FROM audit_logs WHERE timestamp < \$1 AND \(tenant_id IS NULL OR NOT tenant_id = ANY\(\$2\)\) LIMIT 5000\) AND timestamp < \$1 AND \(tenant_id IS NULL OR NOT tenant_id = ANY\(\$2\)\)$`
	hostedAllBatchDelete     = `DELETE FROM audit_logs WHERE id IN \(SELECT id FROM audit_logs WHERE timestamp < \$1 LIMIT 5000\) AND timestamp < \$1$`
)

// expectHostedStatement expects the short transaction every Hosted count and
// delete runs in, with its lock and statement timeouts (#4931 R3).
func expectHostedStatement(m sqlmock.Sqlmock, limits string) {
	m.ExpectBegin()
	m.ExpectExec(regexp.QuoteMeta(limits)).WillReturnResult(sqlmock.NewResult(0, 0))
}

// expectHostedDelete expects one batch: the transaction, the DELETE, COMMIT.
func expectHostedDelete(m sqlmock.Sqlmock, pattern string, n int64, args ...driver.Value) {
	expectHostedStatement(m, hostedAuditDeleteLimits)
	m.ExpectExec(pattern).WithArgs(args...).WillReturnResult(sqlmock.NewResult(0, n))
	m.ExpectCommit()
}

// expectPaid answers the paid reads (subscriptions since #4821, then operator
// plan grants since #5177, which this answers with none), each asked with the
// grace window. sqlmock refuses any other query, so a licence read coming back
// fails every test that calls this.
func expectPaid(m sqlmock.Sqlmock, subscriptions []string) {
	expectPaidSources(m, subscriptions, nil)
}

// expectPaidSources is expectPaid with the granted tenants named too. Every
// subscription is on Hosted Starter (expectPaidPlans names other plans).
func expectPaidSources(m sqlmock.Sqlmock, subscriptions, grants []string) {
	plans := make([][2]string, 0, len(subscriptions))
	for _, t := range subscriptions {
		plans = append(plans, [2]string{t, hostedPlanStarter})
	}
	expectPaidPlans(m, plans, grants)
}

// expectPaidPlans answers the paid reads with each subscription's
// {tenant, plan} (#5214) and the granted tenants.
func expectPaidPlans(m sqlmock.Sqlmock, subscriptions [][2]string, grants []string) {
	sub := sqlmock.NewRows([]string{"tenant_id", "plan"})
	for _, t := range subscriptions {
		sub.AddRow(t[0], t[1])
	}
	m.ExpectQuery(paidHostedQuery).WithArgs(hostedRetentionGraceDays).WillReturnRows(sub)
	granted := sqlmock.NewRows([]string{"tenant_id"})
	for _, t := range grants {
		granted.AddRow(t)
	}
	m.ExpectQuery(paidHostedGrantsQuery).WithArgs(hostedRetentionGraceDays).WillReturnRows(granted)
}

// #4832: a paid Hosted Starter tenant keeps its audit rows for the plan's
// retention (AXONFLOW_HOSTED_RETENTION_DAYS, what the billing status
// advertises), read from hosted_subscriptions through the admin pool; every
// other tenant uses the deployment retention and excludes it.
func TestAPaidHostedTenantKeepsAuditRowsForThePlanRetention(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaid(admin, []string{"cs_paid_a", "cs_paid_b"})
	expectHostedDelete(admin, hostedTenantBatchDelete, 4, sqlmock.AnyArg(), cutoffDays(30))
	// The deployment's 3 days are floored at the published 30 (#4931 R3).
	expectHostedDelete(admin, hostedDefaultBatchDelete, 17, cutoffDays(hostedRetentionCeilingDays), sqlmock.AnyArg())
	n, err := svc.CleanupExpiredAuditLogs(context.Background())
	if err != nil || n != 21 {
		t.Fatalf("deleted %d, %v; want 21 (4 at the plan's 30 days + 17 at the floored default)", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// #5177: a tenant on an operator plan grant is paid, and keeps the plan
// retention exactly as a subscriber does. Its id reaches the per-tenant
// bucket and is excluded from the default one; a tenant in both sources is
// counted once.
func TestAGrantedHostedTenantKeepsAuditRowsForThePlanRetention(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaidSources(admin, []string{"cs_paid_a"}, []string{"cs_granted", "cs_paid_a"})
	tenants := func(want ...string) sqlmock.Argument { return tenantSetArg{want: want} }
	expectHostedDelete(admin, hostedTenantBatchDelete, 2, tenants("cs_paid_a", "cs_granted"), cutoffDays(30))
	expectHostedDelete(admin, hostedDefaultBatchDelete, 5, cutoffDays(hostedRetentionCeilingDays), tenants("cs_paid_a", "cs_granted"))
	n, err := svc.CleanupExpiredAuditLogs(context.Background())
	if err != nil || n != 7 {
		t.Fatalf("deleted %d, %v; want 7 (2 at the plan's 30 days + 5 at the floored default)", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// tenantSetArg matches a pq string array holding exactly these tenants, in
// any order.
type tenantSetArg struct{ want []string }

func (a tenantSetArg) Match(v driver.Value) bool {
	var got pq.StringArray
	if err := got.Scan(v); err != nil {
		if s, ok := v.(string); !ok || got.Scan(s) != nil {
			return false
		}
	}
	if len(got) != len(a.want) {
		return false
	}
	seen := map[string]bool{}
	for _, g := range got {
		seen[g] = true
	}
	for _, w := range a.want {
		if !seen[w] {
			return false
		}
	}
	return true
}

// No paid tenant: the deployment retention only, floored at the published 30
// days (#4931 R3).
func TestAHostedDeploymentWithNoPaidTenantUsesTheDeploymentRetention(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaid(admin, nil)
	expectHostedDelete(admin, hostedAllBatchDelete, 9, cutoffDays(hostedRetentionCeilingDays))
	if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 9 {
		t.Fatalf("deleted %d, %v; want 9", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// #4931 R3: on Community SaaS a missing hosted_subscriptions table FAILS
// CLOSED. No tenant can be told paid from free, so nothing is counted or
// deleted (sqlmock refuses any further statement), and the run is counted.
func TestAHostedDeploymentWithoutTheSubscriptionsTableDeletesNothing(t *testing.T) {
	for _, mode := range []string{hostedAuditRetentionEnforce, hostedAuditRetentionReport} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
			t.Setenv(hostedFreeRetentionDaysEnv, "3")
			t.Setenv(hostedAuditRetentionModeEnv, mode)
			before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("subscriptions_table_missing"))
			svc, mock, admin := hostedCleanup(t, 3650, true)
			admin.ExpectQuery(paidHostedQuery).WillReturnError(&pgUndefinedTableError{table: "hosted_subscriptions"})
			if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 0 {
				t.Fatalf("deleted %d, %v; want 0", n, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
			if err := admin.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
			if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("subscriptions_table_missing")) - before; got != 1 {
				t.Fatalf("subscriptions_table_missing grew by %v; want 1", got)
			}
		})
	}
}

// #4931 R3: an invalid or expired licence reads back as a short retention (the
// Community tier's 3 days). The default bucket - system rows, the deployment's
// tenant, unregistered ids - is never deleted before the published 30 days;
// an unlimited (0) licence deletes nothing from it.
func TestTheHostedDefaultBucketIsFlooredAtThePublishedRetention(t *testing.T) {
	for deployment, want := range map[int]int{1: 30, 3: 30, 29: 30, 30: 30, 365: 365, 3650: 3650, 0: 0} {
		if got := hostedDefaultRetentionDays(deployment); got != want {
			t.Errorf("hostedDefaultRetentionDays(%d) = %d; want %d", deployment, got, want)
		}
	}
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaid(admin, nil)
	admin.ExpectQuery(`SELECT tenant_id FROM community_saas_registrations`).
		WillReturnRows(sqlmock.NewRows([]string{"tenant_id"}).AddRow("cs_free"))
	expectHostedDelete(admin, hostedTenantBatchDelete, 2, sqlmock.AnyArg(), cutoffDays(3))
	expectHostedDelete(admin, hostedDefaultBatchDelete, 1, cutoffDays(hostedRetentionCeilingDays), sqlmock.AnyArg())
	if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 3 {
		t.Fatalf("deleted %d, %v; want 3", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	expectPaid(admin, nil)
	if got, want := svc.RetentionCutoffFor(context.Background(), "an-unregistered-id"), time.Now().UTC().AddDate(0, 0, -hostedRetentionCeilingDays); got.Sub(want) > time.Minute || want.Sub(got) > time.Minute {
		t.Fatalf("an unregistered tenant reads from %v; want the floored 30 days (%v)", got, want)
	}
}

// THE CEILING (#4832 ruling): when the plan's days cannot be applied, a paid
// tenant's rows are kept for the published 30 days - never deleted earlier,
// never kept longer - and the run is counted.
func TestUnappliedHostedRetentionKeepsPaidRowsForThePublishedCeiling(t *testing.T) {
	t.Run("AXONFLOW_HOSTED_RETENTION_DAYS unset", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "")
		t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
		before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("retention_days_unset"))
		svc, mock, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid_a"})
		expectHostedDelete(admin, hostedTenantBatchDelete, 1, sqlmock.AnyArg(), cutoffDays(hostedRetentionCeilingDays))
		expectHostedDelete(admin, hostedDefaultBatchDelete, 2, cutoffDays(hostedRetentionCeilingDays), sqlmock.AnyArg())
		if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("retention_days_unset")) - before; got != 1 {
			t.Fatalf("retention_days_unset grew by %v; want 1", got)
		}
	})
	t.Run("no platform-admin pool: nothing is deleted (#4922)", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
		t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
		before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("admin_pool_missing"))
		svc, mock, _ := hostedCleanup(t, 3, false) // no admin pool
		// sqlmock refuses any statement: the application pool, which reads
		// nothing under FORCE RLS, is never used for a Hosted delete.
		if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 0 {
			t.Fatalf("deleted %d, %v; want 0 with no admin pool", n, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("admin_pool_missing")) - before; got != 1 {
			t.Fatalf("admin_pool_missing grew by %v; want 1", got)
		}
	})
	t.Run("the paid tenants cannot be read", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
		t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
		before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable"))
		svc, mock, admin := hostedCleanup(t, 3, true)
		admin.ExpectQuery(paidHostedQuery).WillReturnError(context.DeadlineExceeded)
		// No tenant can be excluded and any may be on Hosted Scale, so the
		// default delete waits for the LONGEST plan ceiling, 365 days (#5214).
		expectHostedDelete(admin, hostedAllBatchDelete, 5, cutoffDays(hostedLongestRetentionCeilingDays))
		if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if err := admin.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable")) - before; got != 1 {
			t.Fatalf("paid_tenants_unreadable grew by %v; want 1", got)
		}
	})
	t.Run("the read failed, the deployment keeps longer than the ceiling", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
		t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
		svc, mock, admin := hostedCleanup(t, 3650, true)
		admin.ExpectQuery(paidHostedQuery).WillReturnError(context.DeadlineExceeded)
		// The longer of the two: the deployment's 3650 days.
		expectHostedDelete(admin, hostedAllBatchDelete, 0, cutoffDays(3650))
		if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

// Outside Community SaaS no hosted subscription is ever read, the admin pool
// included.
func TestASelfHostedCleanupReadsNoHostedSubscription(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "enterprise")
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	db, mock, _ := sqlmock.New()
	defer db.Close()
	adminDB, admin, _ := sqlmock.New()
	defer adminDB.Close()
	// A short deployment retention: a hosted read here would be visible as a
	// raised (ceiling) cutoff or a counted unapplied run.
	svc := NewAuditCleanupService(db, &mockLicenseChecker{tier: license.TierEnterprise, auditRetentionDays: 3})
	svc.SetRetentionAdminDB(adminDB)
	before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable"))
	mock.ExpectExec(`DELETE FROM audit_logs WHERE timestamp < \$1`).WithArgs(cutoffDays(3)).WillReturnResult(sqlmock.NewResult(0, 1))
	if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable")) - before; got != 0 {
		t.Fatalf("a self-hosted cleanup counted %v unapplied hosted runs; want none", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// pgUndefinedTableError is a minimal stand-in for pq's
// `*pq.Error{Code:"42P01"}` (isRelationDoesNotExist matches the message).
type pgUndefinedTableError struct {
	table string
}

func (e *pgUndefinedTableError) Error() string {
	return "ERROR: relation \"" + e.table + "\" does not exist (SQLSTATE 42P01)"
}

func TestAuditCleanupService_SetExecutionRepo(t *testing.T) {
	checker := &DefaultLicenseChecker{}
	svc := NewAuditCleanupService(nil, checker)

	if svc.executionRepo != nil {
		t.Error("executionRepo should be nil initially")
	}

	// SetExecutionRepo should set the field (we can't easily create a real repo, but nil→nil is fine)
	svc.SetExecutionRepo(nil)
	if svc.executionRepo != nil {
		t.Error("executionRepo should remain nil after setting nil")
	}
}

func TestAuditCleanupService_PurgeExcessExecutionHistory_NilRepo(t *testing.T) {
	checker := &mockLicenseChecker{
		maxExecutionHistory: 50,
	}
	svc := NewAuditCleanupService(nil, checker)

	// Without execution repo, should return 0
	count, err := svc.PurgeExcessExecutionHistory(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 purged with nil repo, got %d", count)
	}
}

func TestAuditCleanupService_StartCleanupWorker(t *testing.T) {
	checker := &mockLicenseChecker{
		auditRetentionDays:  3,
		maxExecutionHistory: 50,
	}
	svc := NewAuditCleanupService(nil, checker)

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel immediately to test that the worker stops gracefully
	cancel()

	// Should not panic or hang
	svc.StartCleanupWorker(ctx, 100*time.Millisecond)

	// Give it a moment to start and stop
	time.Sleep(50 * time.Millisecond)
}

func TestAuditCleanupService_StartCleanupWorker_DefaultInterval(t *testing.T) {
	checker := &mockLicenseChecker{
		auditRetentionDays: 14,
	}
	svc := NewAuditCleanupService(nil, checker)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// interval=0 should use default (1 hour)
	svc.StartCleanupWorker(ctx, 0)
	time.Sleep(50 * time.Millisecond)
}

func TestAuditCleanupService_PurgeExcessExecutionHistory_NilDB(t *testing.T) {
	checker := &mockLicenseChecker{
		maxExecutionHistory: 50,
	}
	// executionRepo is set but db is nil — should return 0
	svc := NewAuditCleanupService(nil, checker)

	count, err := svc.PurgeExcessExecutionHistory(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 purged with nil db, got %d", count)
	}
}

func TestAuditCleanupService_PurgeExcessExecutionHistory_DBQueryError(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	checker := &mockLicenseChecker{
		maxExecutionHistory: 50,
	}
	svc := NewAuditCleanupService(db, checker)
	svc.SetExecutionRepo(&mockPurgeRepo{}) // set a non-nil repo

	mock.ExpectQuery(`SELECT DISTINCT tenant_id FROM execution_history`).
		WillReturnError(context.DeadlineExceeded)

	_, err = svc.PurgeExcessExecutionHistory(context.Background())
	if err == nil {
		t.Error("expected error, got nil")
	}
}

// mockPurgeRepo implements execution.ExecutionRepository for purge tests.
type mockPurgeRepo struct{}

func (m *mockPurgeRepo) Create(_ context.Context, _ *execution.ExecutionStatus) error { return nil }
func (m *mockPurgeRepo) Get(_ context.Context, _ string) (*execution.ExecutionStatus, error) {
	return nil, nil
}
func (m *mockPurgeRepo) Update(_ context.Context, _ *execution.ExecutionStatus) error { return nil }
func (m *mockPurgeRepo) List(_ context.Context, _ execution.ListExecutionsRequest) ([]execution.ExecutionStatus, int, error) {
	return nil, 0, nil
}

// v9 Phase 8 #2384 PR-C1: Delete/Update*/Expire signatures gained
// orgID + tenantID for RLS scoping (mig 042 execution_history is gated by
// app.current_tenant_id).
func (m *mockPurgeRepo) Delete(_ context.Context, _, _, _ string) error { return nil }
func (m *mockPurgeRepo) UpdateStatus(_ context.Context, _, _, _ string, _ execution.ExecutionStatusValue, _ *time.Time, _ string) error {
	return nil
}
func (m *mockPurgeRepo) UpdateSteps(_ context.Context, _, _, _ string, _ []execution.StepStatus) error {
	return nil
}
func (m *mockPurgeRepo) UpdateCost(_ context.Context, _, _, _ string, _, _ *float64) error {
	return nil
}
func (m *mockPurgeRepo) CountActive(_ context.Context, _ string) (int, error) { return 0, nil }
func (m *mockPurgeRepo) GetByPlanID(_ context.Context, _ string) (*execution.ExecutionStatus, error) {
	return nil, execution.ErrExecutionNotFound
}
func (m *mockPurgeRepo) GetByMetadata(_ context.Context, _, _ string) (*execution.ExecutionStatus, error) {
	return nil, execution.ErrExecutionNotFound
}
func (m *mockPurgeRepo) ExpireExecution(_ context.Context, _, _, _ string, _ map[string]interface{}) error {
	return nil
}
func (m *mockPurgeRepo) PurgeOldest(_ context.Context, _, _ string, _ int) (int64, error) {
	return 0, nil
}

func TestAuditCleanupService_PurgeExcessExecutionHistory_UnlimitedHistory(t *testing.T) {
	db, _, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	checker := &mockLicenseChecker{
		maxExecutionHistory: -1, // unlimited
	}
	svc := NewAuditCleanupService(db, checker)

	count, err := svc.PurgeExcessExecutionHistory(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 purged with unlimited history, got %d", count)
	}
}

// The orchestrator warns at boot when a Community SaaS deployment has no
// valid plan retention, and says nothing otherwise.
func TestTheBootWarnsWhenHostedRetentionIsUnset(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, c := range []struct {
		mode, days string
		warn       bool
	}{
		{"community-saas", "", true},
		{"community-saas", "zero", true},
		{"community-saas", "30", false},
		{"enterprise", "", false},
	} {
		buf.Reset()
		t.Setenv("DEPLOYMENT_MODE", c.mode)
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", c.days)
		WarnIfHostedRetentionUnset()
		if got := strings.Contains(buf.String(), "AXONFLOW_HOSTED_RETENTION_DAYS is missing or invalid"); got != c.warn {
			t.Errorf("mode %s days %q: warned %t; want %t", c.mode, c.days, got, c.warn)
		}
	}
}

// captureTenants records a text[] argument.
type captureTenants struct{ into *[]string }

func (c captureTenants) Match(v driver.Value) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	s = strings.Trim(s, "{}")
	*c.into = strings.Split(s, ",")
	for i, t := range *c.into {
		(*c.into)[i] = strings.Trim(t, `"`)
	}
	return true
}

// #4840 R3 (4): the configured plan retention is clamped to the published
// ceiling in code.
func TestThePlanRetentionIsClampedToThePublishedCeiling(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "90")
	t.Setenv(hostedAuditRetentionModeEnv, hostedAuditRetentionEnforce)
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaid(admin, []string{"cs_paid"})
	expectHostedDelete(admin, hostedTenantBatchDelete, 0, sqlmock.AnyArg(), cutoffDays(hostedRetentionCeilingDays))
	expectHostedDelete(admin, hostedDefaultBatchDelete, 0, cutoffDays(hostedRetentionCeilingDays), sqlmock.AnyArg())
	if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// #4840 R3 (2): a tenant's audit reads reach exactly as far back as the
// cleanup keeps its rows.
func TestATenantReadsAsFarBackAsItsRowsAreKept(t *testing.T) {
	within := func(t *testing.T, got time.Time, days int) {
		t.Helper()
		want := time.Now().UTC().AddDate(0, 0, -days)
		if d := got.Sub(want); d < -time.Minute || d > time.Minute {
			t.Fatalf("cutoff %v; want %d days back (%v)", got, days, want)
		}
	}
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Run("paid by subscription", func(t *testing.T) {
		svc, _, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid"})
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_paid"), 30)
	})
	t.Run("not paid: the deployment retention, floored at 30 (#4931 R3)", func(t *testing.T) {
		svc, _, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid"})
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_free"), hostedRetentionCeilingDays)
	})
	t.Run("unset plan retention: the ceiling", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "")
		svc, _, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid"})
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_paid"), hostedRetentionCeilingDays)
	})
	t.Run("the paid set unreadable: what the cleanup keeps, the longest plan ceiling (#5214)", func(t *testing.T) {
		svc, _, _ := hostedCleanup(t, 3, false)
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_free"), hostedLongestRetentionCeilingDays)
	})
	t.Run("self-hosted: the deployment retention, nothing read", func(t *testing.T) {
		t.Setenv("DEPLOYMENT_MODE", "enterprise")
		db, _, _ := sqlmock.New()
		defer db.Close()
		adminDB, admin, _ := sqlmock.New()
		defer adminDB.Close()
		svc := NewAuditCleanupService(db, &mockLicenseChecker{tier: license.TierEnterprise, auditRetentionDays: 3})
		svc.SetRetentionAdminDB(adminDB)
		within(t, svc.RetentionCutoffFor(context.Background(), "t1"), 3)
		if err := admin.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}
