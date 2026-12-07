// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gorilla/mux"

	sharedidentity "axonflow/platform/shared/identity"
)

// #4840 R3 (2): every audit read clamps its window to the CALLER TENANT's
// retention, the one the cleanup keeps its rows for: a paid Hosted Starter
// tenant reads its plan's 30 days. Since #4931 a registered tenant without a
// paid subscription reads the Free retention (3 days) only once that retention
// is ENFORCED; with it unset, or in report mode, the cleanup deletes nothing
// at 3 days, so the read reaches back to the 30-day default floor
// (hostedDefaultRetentionDays).

// recordTimes is a sqlmock value converter that records every time argument a
// handler sends to the database.
type recordTimes struct{ seen *[]time.Time }

func (r recordTimes) ConvertValue(v interface{}) (driver.Value, error) {
	if ts, ok := v.(time.Time); ok {
		*r.seen = append(*r.seen, ts)
	}
	return driver.DefaultParameterConverter.ConvertValue(v)
}

// auditReadsFrom runs one audit read for tenant and returns the time arguments
// its queries carried. The database answers every query with an error: only
// the window the handler asked for matters here.
func auditReadsFrom(t *testing.T, tenant string, read func(w http.ResponseWriter, tenant string)) []time.Time {
	t.Helper()
	var seen []time.Time
	db, mock, err := sqlmock.New(sqlmock.ValueConverterOption(recordTimes{&seen}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.MatchExpectationsInOrder(false)
	for i := 0; i < 8; i++ {
		mock.ExpectBegin()
		mock.ExpectExec(`.`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`.`).WillReturnError(errors.New("stop"))
		mock.ExpectRollback()
	}
	withGlobalAuditLogger(&AuditLogger{db: db}, func() {
		read(httptest.NewRecorder(), tenant)
	})
	return seen
}

func newReadRequest(t *testing.T, method, target, body, tenant string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", tenant)
	req.Header.Set("X-Axonflow-Proxy-Auth", validProxyToken(t))
	req.Header.Set(sharedidentity.HeaderUserRole, "developer")
	req.Header.Set("X-User-Email", "dev@acme.com")
	return req
}

// auditReads are the read routes that clamp to the retention window.
var auditReads = map[string]func(t *testing.T) func(w http.ResponseWriter, tenant string){
	"search": func(t *testing.T) func(http.ResponseWriter, string) {
		return func(w http.ResponseWriter, tenant string) {
			auditSearchHandler(w, newReadRequest(t, http.MethodPost, "/api/v1/audit/search", `{"limit":50}`, tenant))
		}
	},
	"export": func(t *testing.T) func(http.ResponseWriter, string) {
		return func(w http.ResponseWriter, tenant string) {
			auditExportHandler(w, newReadRequest(t, http.MethodPost, "/api/v1/audit/export?format=json", `{}`, tenant))
		}
	},
	"tenant search": func(t *testing.T) func(http.ResponseWriter, string) {
		return func(w http.ResponseWriter, tenant string) {
			req := newReadRequest(t, http.MethodGet, "/api/v1/audit/tenant/"+tenant, "", tenant)
			tenantAuditLogsHandler(w, mux.SetURLVars(req, map[string]string{"tenant_id": tenant}))
		}
	},
}

// readsFromDaysBack reports whether a time argument is `days` days back.
func readsFromDaysBack(seen []time.Time, days int) bool {
	want := time.Now().UTC().AddDate(0, 0, -days)
	for _, ts := range seen {
		if d := ts.Sub(want); d > -time.Minute && d < time.Minute {
			return true
		}
	}
	return false
}

// hostedFreeArm is one state of the Free retention (#4931) and the window an
// unpaid, registered tenant's read must then reach back to.
type hostedFreeArm struct {
	name     string
	mode     string // AXONFLOW_HOSTED_AUDIT_RETENTION_MODE
	freeDays string // AXONFLOW_HOSTED_FREE_RETENTION_DAYS; "" leaves it unset
	wantFree int
}

var hostedFreeArms = []hostedFreeArm{
	// (a) enforced, set, with the admin pool and a registration row: 3 days.
	{name: "free retention enforced", mode: hostedAuditRetentionEnforce, freeDays: "3", wantFree: 3},
	// (b) not in force: the cleanup keeps the rows to the 30-day floor.
	{name: "free retention unset", mode: hostedAuditRetentionEnforce, freeDays: "", wantFree: hostedRetentionCeilingDays},
	{name: "report mode", mode: "report", freeDays: "3", wantFree: hostedRetentionCeilingDays},
}

// withHostedRetentionReads installs a Hosted cleanup service (deployment
// retention 3, an admin pool) as the one audit reads consult, with paid as the
// paid set and cs_free registered.
func withHostedRetentionReads(t *testing.T, arm hostedFreeArm, paid ...string) {
	t.Helper()
	withEnterpriseProxyValidator(t)
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	t.Setenv(hostedAuditRetentionModeEnv, arm.mode)
	t.Setenv(hostedFreeRetentionDaysEnv, arm.freeDays)
	svc, _, admin := hostedCleanup(t, 3, true) // sets DEPLOYMENT_MODE=community-saas
	admin.MatchExpectationsInOrder(false)
	for i := 0; i < 4; i++ {
		expectPaid(admin, paid)
		admin.ExpectQuery(regexp.QuoteMeta(registeredHostedTenantSQL)).WithArgs("cs_free").
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	}
	prev := auditCleanupService
	auditCleanupService = svc
	t.Cleanup(func() { auditCleanupService = prev })
}

// assertReadWindows checks a read for the paid tenant (always 30 days) and the
// unpaid registered one (the arm's window, and not the other one).
func assertReadWindows(t *testing.T, what string, arm hostedFreeArm, read func(http.ResponseWriter, string)) {
	t.Helper()
	paid := auditReadsFrom(t, "cs_paid", read)
	if !readsFromDaysBack(paid, 30) || readsFromDaysBack(paid, 3) {
		t.Fatalf("%s: the paid tenant's %s was bounded at %v; want 30 days back", arm.name, what, paid)
	}
	other := 30
	if arm.wantFree == 30 {
		other = 3
	}
	free := auditReadsFrom(t, "cs_free", read)
	if !readsFromDaysBack(free, arm.wantFree) || readsFromDaysBack(free, other) {
		t.Fatalf("%s: an unpaid tenant's %s was bounded at %v; want %d days back", arm.name, what, free, arm.wantFree)
	}
}

func TestEveryAuditReadReachesBackAsFarAsTheCallerTenantKeepsRows(t *testing.T) {
	for _, arm := range hostedFreeArms {
		for name, route := range auditReads {
			t.Run(arm.name+"/"+name, func(t *testing.T) {
				withHostedRetentionReads(t, arm, "cs_paid")
				assertReadWindows(t, name, arm, route(t))
			})
		}
	}
}
