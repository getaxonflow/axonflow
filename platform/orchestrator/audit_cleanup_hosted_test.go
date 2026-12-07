// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"database/sql/driver"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

// #4870: report is the default and anything but exactly "enforce" is report;
// the free retention is 1..30 days or unset.
func TestHostedAuditRetentionSettingsParse(t *testing.T) {
	for v, want := range map[string]string{"": "report", "report": "report", "enforce": "enforce", "Enforce": "report", "true": "report"} {
		t.Setenv(hostedAuditRetentionModeEnv, v)
		if got := hostedAuditRetentionMode(); got != want {
			t.Errorf("mode %q = %q; want %q", v, got, want)
		}
	}
	for v, want := range map[string]int{"3": 3, "30": 30, "0": 0, "31": 0, "-1": 0, "x": 0, "": 0} {
		t.Setenv(hostedFreeRetentionDaysEnv, v)
		got, ok := hostedFreeRetentionDays()
		if got != want || ok != (want > 0) {
			t.Errorf("free days %q = %d,%v; want %d", v, got, ok, want)
		}
	}
}

// Report mode (the default) counts every bucket on the platform-admin pool
// and executes no DELETE: each count runs in the short limited transaction,
// and sqlmock refuses any other statement.
func TestHostedAuditRetentionReportModeDeletesNothing(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, "")
	svc, mock, admin := hostedCleanup(t, 3650, true)
	expectPaid(admin, []string{"cs_paid"})
	admin.ExpectQuery(`SELECT tenant_id FROM community_saas_registrations`).
		WillReturnRows(sqlmock.NewRows([]string{"tenant_id"}).AddRow("cs_paid").AddRow("cs_free"))
	count := func(pattern string, n int, args ...driver.Value) {
		expectHostedStatement(admin, hostedAuditCountLimits)
		admin.ExpectQuery(pattern).WithArgs(args...).WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(n))
		admin.ExpectCommit()
	}
	count(`SELECT COUNT\(\*\) FROM audit_logs WHERE tenant_id = ANY\(\$1\) AND timestamp < \$2`, 4, sqlmock.AnyArg(), cutoffDays(30))
	count(`SELECT COUNT\(\*\) FROM audit_logs WHERE tenant_id = ANY\(\$1\) AND timestamp < \$2`, 9, sqlmock.AnyArg(), cutoffDays(3))
	count(`SELECT COUNT\(\*\) FROM audit_logs WHERE timestamp < \$1 AND \(tenant_id IS NULL OR NOT tenant_id = ANY\(\$2\)\)`, 0, cutoffDays(3650), sqlmock.AnyArg())
	if n, err := svc.CleanupExpiredAuditLogs(context.Background()); err != nil || n != 0 {
		t.Fatalf("report mode deleted %d, %v", n, err)
	}
	if err := admin.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// #4931 follow-up (N7): a run is bounded by hostedAuditRunDeadline. With a
// short deadline and a COUNT that would take seconds, the run stops at the
// deadline with an error instead of waiting the statement out.
func TestAHostedRunStopsAtItsDeadline(t *testing.T) {
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedFreeRetentionDaysEnv, "3")
	t.Setenv(hostedAuditRetentionModeEnv, "")
	prev := hostedAuditRunDeadline
	hostedAuditRunDeadline = 200 * time.Millisecond
	t.Cleanup(func() { hostedAuditRunDeadline = prev })
	svc, _, admin := hostedCleanup(t, 3650, true)
	expectPaid(admin, []string{"cs_paid"})
	admin.ExpectQuery(`SELECT tenant_id FROM community_saas_registrations`).
		WillReturnRows(sqlmock.NewRows([]string{"tenant_id"}).AddRow("cs_free"))
	expectHostedStatement(admin, hostedAuditCountLimits)
	admin.ExpectQuery(`SELECT COUNT\(\*\) FROM audit_logs`).WillDelayFor(5 * time.Second).
		WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(1))
	start := time.Now()
	_, err := svc.CleanupExpiredAuditLogs(context.Background())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the run took %v; the 200ms deadline must stop it", elapsed)
	}
	if err == nil {
		t.Fatal("a run cut off by its deadline must return an error")
	}
}
