// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gorilla/mux"

	sharedidentity "axonflow/platform/shared/identity"
)

// #4840 R3 (2): every audit read clamps its window to the CALLER TENANT's
// retention, the one the cleanup keeps its rows for: a paid Hosted Starter
// tenant reads its plan's 30 days, any other tenant the deployment's 3.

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

func withHostedRetentionReads(t *testing.T, paid ...string) {
	t.Helper()
	withEnterpriseProxyValidator(t)
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	svc, _, admin := hostedCleanup(t, 3, true) // sets DEPLOYMENT_MODE=community-saas
	admin.MatchExpectationsInOrder(false)
	for i := 0; i < 4; i++ {
		expectPaid(admin, paid)
	}
	prev := auditCleanupService
	auditCleanupService = svc
	t.Cleanup(func() { auditCleanupService = prev })
}

func TestEveryAuditReadReachesBackAsFarAsTheCallerTenantKeepsRows(t *testing.T) {
	for name, route := range auditReads {
		t.Run(name, func(t *testing.T) {
			withHostedRetentionReads(t, "cs_paid")
			read := route(t)
			paid := auditReadsFrom(t, "cs_paid", read)
			if !readsFromDaysBack(paid, 30) || readsFromDaysBack(paid, 3) {
				t.Fatalf("the paid tenant's %s was bounded at %v; want 30 days back", name, paid)
			}
			free := auditReadsFrom(t, "cs_free", read)
			if !readsFromDaysBack(free, 3) || readsFromDaysBack(free, 30) {
				t.Fatalf("an unpaid tenant's %s was bounded at %v; want 3 days back", name, free)
			}
		})
	}
}
