// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package portallapse

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/shared/licence/awsmp"
)

var notEntitled = &awsmp.Error{Class: awsmp.ClassNotEntitled, Reason: "aws_error", AWSType: "NoEntitlementsAllowedException", Message: "none"}
var t0 = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

func mock(t *testing.T) (*sqlmockDB, sqlmock.Sqlmock) {
	t.Helper()
	db, m, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &sqlmockDB{db}, m
}

type sqlmockDB struct{ Querier }

func TestKeyPathIsUntouched(t *testing.T) {
	db, _ := mock(t)
	p, err := decide(context.Background(), nil, nil, true, db, func() time.Time { return t0 })
	if p != nil || err != nil || p.ReadOnly() {
		t.Fatalf("key path: %v %v", p, err)
	}
}

func TestSwitchOffRefusesLikeAnyProcess(t *testing.T) {
	db, _ := mock(t)
	if _, err := decide(context.Background(), nil, notEntitled, false, db, func() time.Time { return t0 }); !errors.Is(err, notEntitled) {
		t.Fatalf("got %v; want the boot refusal", err)
	}
}

func TestOnlyNotEntitledEntersTheCarveOut(t *testing.T) {
	db, _ := mock(t)
	unreachable := &awsmp.Error{Class: awsmp.ClassUnreachable, Reason: "transport"}
	if _, err := decide(context.Background(), nil, unreachable, true, db, func() time.Time { return t0 }); !errors.Is(err, unreachable) {
		t.Fatalf("got %v; want unreachable to refuse", err)
	}
}

func TestCarveOutNeedsAPriorMarketplaceBoot(t *testing.T) {
	db, m := mock(t)
	m.ExpectQuery(regexp.QuoteMeta(`SELECT portal_lapsed_read_only_since()`)).WillReturnRows(sqlmock.NewRows([]string{"s"}).AddRow(nil))
	_, err := decide(context.Background(), nil, notEntitled, true, db, func() time.Time { return t0 })
	if err == nil || !strings.Contains(err.Error(), "booted on the AWS Marketplace licence source before") {
		t.Fatalf("got %v", err)
	}
}

func TestCarveOutSunsetsAfter90Days(t *testing.T) {
	for _, c := range []struct {
		age      time.Duration
		readOnly bool
	}{{0, true}, {Sunset - time.Second, true}, {Sunset, false}, {Sunset + 24*time.Hour, false}} {
		db, m := mock(t)
		m.ExpectQuery(regexp.QuoteMeta(`SELECT portal_lapsed_read_only_since()`)).WillReturnRows(sqlmock.NewRows([]string{"s"}).AddRow(t0))
		p, err := decide(context.Background(), nil, notEntitled, true, db, func() time.Time { return t0.Add(c.age) })
		if c.readOnly && (err != nil || !p.ReadOnly()) {
			t.Fatalf("age %v: %v %v; want read-only", c.age, p, err)
		}
		if !c.readOnly && (err == nil || !strings.Contains(err.Error(), "ended after 90 days")) {
			t.Fatalf("age %v: %v; want the sunset refusal", c.age, err)
		}
	}
}

func TestReadOnlyMiddleware(t *testing.T) {
	p := &Portal{bootReadOnly: true}
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for _, c := range []struct {
		method, path string
		served       bool
	}{
		{http.MethodGet, "/api/v1/audit/search", true},
		{http.MethodGet, "/api/v1/policies", true},
		{http.MethodPost, "/api/v1/auth/login", true},
		{http.MethodPost, "/api/v1/auth/logout", true},
		{http.MethodPost, "/api/v1/audit/export", true},
		{http.MethodPost, "/api/v1/evidence/export", true},
		{http.MethodPost, "/api/v1/policies", false},
		{http.MethodPost, "/api/v1/keys", false},
		{http.MethodPost, "/api/v1/keys/bootstrap/rearm", false},
		// R3 #4993 S1: access-reducing writes are never blocked by a lapse.
		{http.MethodDelete, "/api/v1/keys/3", true},
		{http.MethodDelete, "/api/v1/users/a@example.com/roles/r1", true},
		{http.MethodDelete, "/api/v1/scim/tokens/t1", true},
		{http.MethodDelete, "/api/v1/admin/organizations/mp-org/user-tokens", true},
		{http.MethodDelete, "/api/v1/admin/organizations/mp-org/owner", true},
		{http.MethodDelete, "/scim/v2/Users/u1", true},
		{http.MethodPost, "/api/v1/auth/change-password", true},
		{http.MethodPost, "/api/v1/auth/reset-password", true},
		{http.MethodPost, "/api/v1/users/a@example.com/roles", false},
		{http.MethodPost, "/api/v1/scim/tokens", false},
		{http.MethodPost, "/api/v1/hitl/queue/1/approve", false},
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(c.method, c.path, nil))
		if served := rr.Code == http.StatusTeapot; served != c.served {
			t.Errorf("%s %s: status %d; served=%v want %v", c.method, c.path, rr.Code, served, c.served)
		}
		if !c.served && rr.Code != http.StatusPaymentRequired {
			t.Errorf("%s %s: status %d; want 402", c.method, c.path, rr.Code)
		}
	}
	if (&Portal{}).ReadOnly() {
		t.Fatal("an entitled portal reads as read-only")
	}
}

func TestSCIMPatchOnlyDeprovisions(t *testing.T) {
	p := &Portal{bootReadOnly: true}
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for body, served := range map[string]bool{
		`{"Operations":[{"op":"replace","path":"active","value":false}]}`:                         true,
		`{"Operations":[{"op":"Replace","value":{"active":false}}]}`:                              true,
		`{"Operations":[{"op":"replace","path":"active","value":true}]}`:                          false,
		`{"Operations":[{"op":"replace","value":{"active":false,"userName":"x"}}]}`:               false,
		`{"Operations":[{"op":"add","path":"emails","value":[{"value":"a@b"}]}]}`:                 false,
		`{"Operations":[{"op":"replace","path":"active","value":false},{"op":"add","path":"x"}]}`: false,
		`not json`: false,
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodPatch, "/scim/v2/Users/u1", strings.NewReader(body)))
		if got := rr.Code == http.StatusTeapot; got != served {
			t.Errorf("PATCH %s: served=%v want %v", body, got, served)
		}
	}
}

// R3 #5064 (1): a tier unit held by another process at boot (the licence is
// live) never enters the lapsed read-only carve-out: the Portal refuses to
// start like any process, without reading or starting the carve-out clock.
func TestTierHeldNeverEntersTheCarveOut(t *testing.T) {
	db, m := mock(t)
	held := &awsmp.Error{Class: awsmp.ClassTierHeld, Reason: "tier_unit_held", Message: "held"}
	p, err := decide(context.Background(), nil, held, true, db, func() time.Time { return t0 })
	if !errors.Is(err, held) || p != nil {
		t.Fatalf("got %v, %v; want the tier_held refusal and no Portal", p, err)
	}
	if err := m.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
