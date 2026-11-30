// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"database/sql/driver"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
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
	paidHostedQuery = `SELECT tenant_id FROM hosted_subscriptions\s+WHERE paid_until > NOW\(\) - make_interval\(days => \$1\)`
)

// expectPaid answers the paid read (subscriptions only since #4821), asked
// with the grace window. sqlmock refuses any other query, so a licence read
// coming back fails every test that calls this.
func expectPaid(m sqlmock.Sqlmock, subscriptions []string) {
	sub := sqlmock.NewRows([]string{"tenant_id"})
	for _, t := range subscriptions {
		sub.AddRow(t)
	}
	m.ExpectQuery(paidHostedQuery).WithArgs(hostedRetentionGraceDays).WillReturnRows(sub)
}

// #4832: a paid Hosted Starter tenant keeps its audit rows for the plan's
// retention (AXONFLOW_HOSTED_RETENTION_DAYS, what the billing status
// advertises), read from hosted_subscriptions through the admin pool; every
// other tenant uses the deployment retention and excludes it.
func TestAPaidHostedTenantKeepsAuditRowsForThePlanRetention(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaid(admin, []string{"cs_paid_a", "cs_paid_b"})
	mock.ExpectExec(`DELETE FROM audit_logs WHERE tenant_id = ANY\(\$1\) AND timestamp < \$2`).
		WithArgs(sqlmock.AnyArg(), cutoffDays(30)).WillReturnResult(sqlmock.NewResult(0, 4))
	mock.ExpectExec(`DELETE FROM audit_logs\s+WHERE timestamp < \$1\s+AND \(tenant_id IS NULL OR NOT tenant_id = ANY\(\$2\)\)`).
		WithArgs(cutoffDays(3), sqlmock.AnyArg()).WillReturnResult(sqlmock.NewResult(0, 17))
	n, err := svc.CleanupExpiredAuditLogs(context.Background())
	if err != nil || n != 21 {
		t.Fatalf("deleted %d, %v; want 21 (4 at the plan's 30 days + 17 at the deployment's 3)", n, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// No paid tenant, or no subscriptions table: the deployment retention only.
func TestAHostedDeploymentWithNoPaidTenantUsesTheDeploymentRetention(t *testing.T) {
	for name, reply := range map[string]func(sqlmock.Sqlmock){
		"no paid tenant": func(m sqlmock.Sqlmock) {
			expectPaid(m, nil)
		},
		"no subscriptions table": func(m sqlmock.Sqlmock) {
			m.ExpectQuery(paidHostedQuery).WillReturnError(&pgUndefinedTableError{table: "hosted_subscriptions"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
			svc, mock, admin := hostedCleanup(t, 3, true)
			reply(admin)
			mock.ExpectExec(`DELETE FROM audit_logs WHERE timestamp < \$1`).WithArgs(cutoffDays(3)).WillReturnResult(sqlmock.NewResult(0, 9))
			if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 9 {
				t.Fatalf("deleted %d, %v; want 9", n, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// THE CEILING (#4832 ruling): when the plan's days cannot be applied, a paid
// tenant's rows are kept for the published 30 days - never deleted earlier,
// never kept longer - and the run is counted.
func TestUnappliedHostedRetentionKeepsPaidRowsForThePublishedCeiling(t *testing.T) {
	t.Run("AXONFLOW_HOSTED_RETENTION_DAYS unset", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "")
		before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("retention_days_unset"))
		svc, mock, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid_a"})
		mock.ExpectExec(`DELETE FROM audit_logs WHERE tenant_id = ANY\(\$1\) AND timestamp < \$2`).
			WithArgs(sqlmock.AnyArg(), cutoffDays(hostedRetentionCeilingDays)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`DELETE FROM audit_logs\s+WHERE timestamp < \$1\s+AND \(tenant_id IS NULL OR NOT tenant_id = ANY\(\$2\)\)`).
			WithArgs(cutoffDays(3), sqlmock.AnyArg()).WillReturnResult(sqlmock.NewResult(0, 2))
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
	t.Run("the paid tenants cannot be read", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
		before := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable"))
		svc, mock, _ := hostedCleanup(t, 3, false) // no admin pool
		// No tenant can be excluded, so the default delete waits for the ceiling.
		mock.ExpectExec(`DELETE FROM audit_logs WHERE timestamp < \$1`).
			WithArgs(cutoffDays(hostedRetentionCeilingDays)).WillReturnResult(sqlmock.NewResult(0, 5))
		if _, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
		if got := promtestutil.ToFloat64(hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable")) - before; got != 1 {
			t.Fatalf("paid_tenants_unreadable grew by %v; want 1", got)
		}
	})
	t.Run("the read failed, the deployment keeps longer than the ceiling", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
		svc, mock, admin := hostedCleanup(t, 365, true)
		admin.ExpectQuery(paidHostedQuery).WillReturnError(context.DeadlineExceeded)
		// The longer of the two: the deployment's 365 days.
		mock.ExpectExec(`DELETE FROM audit_logs WHERE timestamp < \$1`).
			WithArgs(cutoffDays(365)).WillReturnResult(sqlmock.NewResult(0, 0))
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
	svc, mock, admin := hostedCleanup(t, 3, true)
	expectPaid(admin, []string{"cs_paid"})
	mock.ExpectExec(`DELETE FROM audit_logs WHERE tenant_id = ANY\(\$1\) AND timestamp < \$2`).
		WithArgs(sqlmock.AnyArg(), cutoffDays(hostedRetentionCeilingDays)).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`DELETE FROM audit_logs\s+WHERE timestamp < \$1\s+AND \(tenant_id IS NULL OR NOT tenant_id = ANY\(\$2\)\)`).
		WithArgs(cutoffDays(3), sqlmock.AnyArg()).WillReturnResult(sqlmock.NewResult(0, 0))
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
	t.Run("not paid", func(t *testing.T) {
		svc, _, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid"})
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_free"), 3)
	})
	t.Run("unset plan retention: the ceiling", func(t *testing.T) {
		t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "")
		svc, _, admin := hostedCleanup(t, 3, true)
		expectPaid(admin, []string{"cs_paid"})
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_paid"), hostedRetentionCeilingDays)
	})
	t.Run("the paid set unreadable: what the cleanup keeps", func(t *testing.T) {
		svc, _, _ := hostedCleanup(t, 3, false)
		within(t, svc.RetentionCutoffFor(context.Background(), "cs_free"), hostedRetentionCeilingDays)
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
