// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

// expectRecoveryUpToTheNewTenant queues everything a successful recovery
// verify does before the detection posture: the token lookup, the
// transaction that consumes it and inserts the new registration, and the
// tenant and organization registration.
func expectRecoveryUpToTheNewTenant(mock sqlmock.Sqlmock, token string) {
	mock.ExpectQuery("SELECT email, expires_at, consumed_at").
		WithArgs(hashRecoveryToken(token)).
		WillReturnRows(sqlmock.NewRows([]string{"email", "expires_at", "consumed_at"}).
			AddRow("alice@example.com", time.Now().UTC().Add(10*time.Minute), nil))
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT COUNT.*FROM community_saas_registrations").
		WithArgs("alice@example.com").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectExec("UPDATE community_saas_recovery_tokens").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`SELECT csaas_recovery_insert\(\$1, \$2, \$3, \$4, \$5, \$6\)`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec("UPDATE community_saas_recovery_tokens").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	mock.ExpectExec("SELECT register_org").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec("SELECT register_tenant").WillReturnResult(sqlmock.NewResult(0, 0))
}

// TestRecoveryRecordsSQLInjectionBlockForTheRecoveredOrganization: a recovery
// mints a NEW cs_ organization, and before #4716's census it was the one
// Community SaaS path that handed out credentials for an organization with no
// sqli=block (#4017 covered registration only). The override and its
// DETECTION_POSTURE_SET row are written for the tenant the response names,
// from the request's address, before the secret is returned.
func TestRecoveryRecordsSQLInjectionBlockForTheRecoveredOrganization(t *testing.T) {
	router, mock, _ := newRecoveryRouterWithDB(t)
	expectRecoveryUpToTheNewTenant(mock, "posture")
	org := expectRegistrationPosture(mock, sqlmock.AnyArg())

	w := httptest.NewRecorder()
	router.ServeHTTP(w, postVerifyJSON("posture"))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var resp recoveryVerifyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
	if resp.Secret == "" {
		t.Fatal("a successful recovery returned no secret")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("the recovered organization's sqli=block and its audit row were not written: %v", err)
	}
	if org.got == "" || org.got != resp.TenantID {
		t.Fatalf("the posture was recorded for %q and the response names tenant %q; they must be the same organization", org.got, resp.TenantID)
	}
}

// TestRecoveryFailsClosedWhenThePostureCannotBeRecorded: no credentials leave
// the handler for an organization whose sqli=block could not be recorded.
func TestRecoveryFailsClosedWhenThePostureCannotBeRecorded(t *testing.T) {
	for _, tc := range []struct {
		name  string
		queue func(sqlmock.Sqlmock)
	}{
		{"the override cannot be written", func(m sqlmock.Sqlmock) {
			m.ExpectBegin()
			m.ExpectExec(`SELECT set_config\('app\.current_org_id', \$1, true\)`).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(`INSERT INTO detection_action_overrides`).WillReturnError(errors.New(`relation "detection_action_overrides" does not exist`))
			m.ExpectRollback()
		}},
		{"the audit row cannot be written", func(m sqlmock.Sqlmock) {
			m.ExpectBegin()
			m.ExpectExec(`SELECT set_config\('app\.current_org_id', \$1, true\)`).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(`INSERT INTO detection_action_overrides`).WillReturnResult(sqlmock.NewResult(1, 1))
			m.ExpectExec(`INSERT INTO admin_audit_log`).WillReturnError(errors.New("audit insert refused"))
			m.ExpectRollback()
		}},
		{"the posture transaction cannot start", func(m sqlmock.Sqlmock) {
			m.ExpectBegin().WillReturnError(errors.New("pool exhausted"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, mock, _ := newRecoveryRouterWithDB(t)
			expectRecoveryUpToTheNewTenant(mock, "posture")
			tc.queue(mock)

			w := httptest.NewRecorder()
			router.ServeHTTP(w, postVerifyJSON("posture"))

			if w.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500; body=%s", w.Code, w.Body.String())
			}
			body := w.Body.String()
			for _, leaked := range []string{`"secret"`, `"secret_prefix"`, `"tenant_id"`, communitySaasTenantPrefix} {
				if strings.Contains(body, leaked) {
					t.Errorf("a refused recovery disclosed %s: %s", leaked, body)
				}
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unmet expectations: %v", err)
			}
		})
	}
}
