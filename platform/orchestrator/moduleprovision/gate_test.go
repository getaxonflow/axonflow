// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package moduleprovision

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

var probe = regexp.QuoteMeta(`SELECT to_regclass($1) IS NOT NULL`)

func served(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func call(t *testing.T, g *Gate, method string) (*httptest.ResponseRecorder, errorResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	g.Wrap(served)(rec, httptest.NewRequest(method, "/api/v1/masfeat/registry", nil))
	var body errorResponse
	if rec.Code != http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("refusal body is not JSON: %v (%s)", err, rec.Body.String())
		}
	}
	return rec, body
}

func TestAMissingTableAnswersTheTypedConflictWithNoDatabaseText(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery(probe).WithArgs("t_one").WillReturnRows(sqlmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery(probe).WithArgs("t_two").WillReturnRows(sqlmock.NewRows([]string{"ok"}).AddRow(false))

	g := New(db, "test", "Not here: fixed sentence.", "t_one", "t_two")
	rec, body := call(t, g, http.MethodGet)
	if rec.Code != http.StatusConflict || body.ErrorCode != ErrCodeNotProvisioned || body.Error != "Not here: fixed sentence." {
		t.Fatalf("got %d %+v, want 409 %s with the fixed sentence", rec.Code, body, ErrCodeNotProvisioned)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAbsentIsProbedAgainAndPresentIsCached(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// First request: absent. Second: the agent has since applied the
	// migration, so present. Third: served from the cache, no query.
	mock.ExpectQuery(probe).WithArgs("t_one").WillReturnRows(sqlmock.NewRows([]string{"ok"}).AddRow(false))
	mock.ExpectQuery(probe).WithArgs("t_one").WillReturnRows(sqlmock.NewRows([]string{"ok"}).AddRow(true))

	g := New(db, "test", "absent", "t_one")
	if rec, _ := call(t, g, http.MethodGet); rec.Code != http.StatusConflict {
		t.Fatalf("first: %d, want 409", rec.Code)
	}
	if rec, _ := call(t, g, http.MethodGet); rec.Code != http.StatusOK {
		t.Fatalf("second: %d, want 200 once the table exists", rec.Code)
	}
	if rec, _ := call(t, g, http.MethodGet); rec.Code != http.StatusOK {
		t.Fatalf("third: %d, want 200 from the cache", rec.Code)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestAFailedProbeIsAnInternalErrorNeverAbsentAndCarriesNoDatabaseText(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery(probe).WillReturnError(errors.New(`pq: permission denied for relation pg_class`))

	g := New(db, "test", "absent", "t_one")
	rec, body := call(t, g, http.MethodGet)
	if rec.Code != http.StatusInternalServerError || body.ErrorCode != ErrCodeInternal {
		t.Fatalf("got %d %+v, want 500 %s", rec.Code, body, ErrCodeInternal)
	}
	if strings.Contains(rec.Body.String(), "pq:") || strings.Contains(rec.Body.String(), "pg_class") {
		t.Fatalf("the body carries database text: %s", rec.Body.String())
	}
}

func TestPreflightAndAGateWithoutADatabasePassThrough(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	g := New(db, "test", "absent", "t_one")
	if rec, _ := call(t, g, http.MethodOptions); rec.Code != http.StatusOK {
		t.Fatalf("OPTIONS: %d, want it passed through unprobed", rec.Code)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	var nilGate *Gate
	if rec, _ := call(t, nilGate, http.MethodGet); rec.Code != http.StatusOK {
		t.Fatalf("nil gate: %d, want pass-through", rec.Code)
	}
	if rec, _ := call(t, New(nil, "test", "absent", "t_one"), http.MethodGet); rec.Code != http.StatusOK {
		t.Fatalf("no database: %d, want pass-through", rec.Code)
	}
}
