// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/shared/licence/clientkey"
)

const mpLookupSQL = `SELECT org_id, scopes, expires_at, revoked_at FROM agent_lookup_portal_api_key($1)`

func withMockAuthDB(t *testing.T) sqlmock.Sqlmock {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	prev := authDB
	authDB = db
	t.Cleanup(func() { authDB = prev; _ = db.Close() })
	return mock
}

func TestMarketplaceClientAuth(t *testing.T) {
	t.Setenv("ORG_ID", "mp-org")
	const secret = "axon_abcdefghijklmnopqrstuvwxyz012345"

	t.Run("valid agent:client key", func(t *testing.T) {
		mock := withMockAuthDB(t)
		mock.ExpectQuery(regexp.QuoteMeta(mpLookupSQL)).WithArgs(clientkey.HashKey(secret)).
			WillReturnRows(sqlmock.NewRows([]string{"org_id", "scopes", "expires_at", "revoked_at"}).AddRow("mp-org", []byte(`["agent:client"]`), nil, nil))
		c, aerr := authenticateMarketplaceClient(context.Background(), "mp-org", secret)
		if aerr != nil || c.OrgID != "mp-org" || c.ClientID == "mp-org" || c.LicenseTier != "Enterprise" {
			t.Fatalf("got %+v, %v", c, aerr)
		}
	})

	refusals := map[string]func(sqlmock.Sqlmock){
		"unknown": func(m sqlmock.Sqlmock) {
			m.ExpectQuery(regexp.QuoteMeta(mpLookupSQL)).WillReturnRows(sqlmock.NewRows([]string{"org_id", "scopes", "expires_at", "revoked_at"}))
		},
		"portal-only scope": func(m sqlmock.Sqlmock) {
			m.ExpectQuery(regexp.QuoteMeta(mpLookupSQL)).WillReturnRows(sqlmock.NewRows([]string{"org_id", "scopes", "expires_at", "revoked_at"}).AddRow("mp-org", []byte(`["read:usage"]`), nil, nil))
		},
		"another org": func(m sqlmock.Sqlmock) {
			m.ExpectQuery(regexp.QuoteMeta(mpLookupSQL)).WillReturnRows(sqlmock.NewRows([]string{"org_id", "scopes", "expires_at", "revoked_at"}).AddRow("other", []byte(`["agent:client"]`), nil, nil))
		},
	}
	var first *AuthError
	for name, setup := range refusals {
		t.Run(name, func(t *testing.T) {
			setup(withMockAuthDB(t))
			_, aerr := authenticateMarketplaceClient(context.Background(), "mp-org", secret)
			if aerr == nil || aerr.HTTPStatus != http.StatusUnauthorized || aerr.Code != "invalid_credentials" {
				t.Fatalf("got %+v", aerr)
			}
			if first == nil {
				first = aerr
			} else if *first != *aerr {
				t.Fatalf("refusals differ: %+v vs %+v", first, aerr)
			}
		})
	}

	t.Run("licence-shaped secret is refused without a lookup, identically", func(t *testing.T) {
		withMockAuthDB(t) // no expectations: any query fails
		_, aerr := authenticateMarketplaceClient(context.Background(), "mp-org", "AXON-eyJ0aWVyIjoiRW50ZXJwcmlzZSJ9.sig")
		if aerr == nil || *aerr != *marketplaceClientRefusal() {
			t.Fatalf("got %+v", aerr)
		}
	})

	t.Run("lookup failure is 500, never 503 (-32603 is a plugin allow path, #4988)", func(t *testing.T) {
		mock := withMockAuthDB(t)
		mock.ExpectQuery(regexp.QuoteMeta(mpLookupSQL)).WillReturnError(errors.New("connection refused"))
		_, aerr := authenticateMarketplaceClient(context.Background(), "mp-org", secret)
		if aerr == nil || aerr.HTTPStatus != http.StatusInternalServerError {
			t.Fatalf("got %+v", aerr)
		}
	})
}
