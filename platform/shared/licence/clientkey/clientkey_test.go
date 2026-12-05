// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package clientkey

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

const lookupSQL = `SELECT org_id, scopes, expires_at, revoked_at FROM agent_lookup_portal_api_key($1)`

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func mockDB(t *testing.T) (*sql.DB, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, mock
}

func TestAuthenticate(t *testing.T) {
	const org = "mp-1b2c3d4e"
	const secret = "axon_abcdefghijklmnopqrstuvwxyz012345"
	row := func(org string, scopes string, exp, rev any) *sqlmock.Rows {
		return sqlmock.NewRows([]string{"org_id", "scopes", "expires_at", "revoked_at"}).AddRow(org, []byte(scopes), exp, rev)
	}
	type tc struct {
		name     string
		rows     *sqlmock.Rows
		dbErr    error
		clientID string
		reason   string // "" = accept
	}
	cases := []tc{
		{name: "valid key", rows: row(org, `["agent:client"]`, nil, nil), clientID: org},
		{name: "valid key with other scopes and a future expiry", rows: row(org, `["read:usage","agent:client"]`, now.Add(time.Hour), nil), clientID: org},
		{name: "unknown key", rows: sqlmock.NewRows([]string{"org_id", "scopes", "expires_at", "revoked_at"}), clientID: org, reason: "unknown"},
		{name: "revoked", rows: row(org, `["agent:client"]`, nil, now.Add(-time.Hour)), clientID: org, reason: "revoked"},
		{name: "expired exactly now", rows: row(org, `["agent:client"]`, now, nil), clientID: org, reason: "expired"},
		{name: "Portal-only key (no agent:client)", rows: row(org, `["read:policies","write:logs"]`, nil, nil), clientID: org, reason: "scope"},
		{name: "empty scopes", rows: row(org, `[]`, nil, nil), clientID: org, reason: "scope"},
		{name: "clientId names another org", rows: row(org, `["agent:client"]`, nil, nil), clientID: "someone-else", reason: "org_mismatch"},
		{name: "key of an org that is not this deployment", rows: row("other-org", `["agent:client"]`, nil, nil), clientID: "other-org", reason: "not_deployment_org"},
		{name: "database failure", dbErr: errors.New("connection refused"), clientID: org, reason: "lookup_failed"},
	}
	var messages []string
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db, mock := mockDB(t)
			q := mock.ExpectQuery(regexp.QuoteMeta(lookupSQL)).WithArgs(HashKey(secret))
			if c.dbErr != nil {
				q.WillReturnError(c.dbErr)
			} else {
				q.WillReturnRows(c.rows)
			}
			key, err := Authenticate(context.Background(), db, c.clientID, secret, org, now)
			if c.reason == "" {
				if err != nil || key == nil || key.OrgID != org {
					t.Fatalf("got %v, %v; want accepted", key, err)
				}
				return
			}
			var r *Refusal
			if !errors.As(err, &r) || r.Reason != c.reason || !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("got %v; want refusal %s wrapping ErrInvalidCredentials", err, c.reason)
			}
			if c.dbErr != nil && (r.Cause == nil || strings.Contains(err.Error(), c.dbErr.Error())) {
				t.Fatalf("lookup_failed must keep the cause for the log and never show it to the client: cause=%v error=%q", r.Cause, err.Error())
			}
			messages = append(messages, err.Error())
		})
	}
	// N1-d: every refusal reads identically to a client.
	for _, m := range messages {
		if m != ErrInvalidCredentials.Error() {
			t.Fatalf("a refusal leaks its reason to the client: %q", m)
		}
	}
	if len(messages) == 0 {
		t.Fatal("no refusals were exercised")
	}
}

func TestAuthenticateEmptyInputsNeverQuery(t *testing.T) {
	db, _ := mockDB(t) // no expectations: any query fails the mock
	for _, in := range [][3]string{{"", "s", "o"}, {"c", "", "o"}, {"c", "s", ""}} {
		if _, err := Authenticate(context.Background(), db, in[0], in[1], in[2], now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("%v: %v", in, err)
		}
	}
}

func TestValidateScopes(t *testing.T) {
	if err := ValidateScopes([]string{"read:license", "agent:client", "write:logs"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"admin"}, {"agent:client", "*"}, {"Agent:Client"}, {"read:license "}} {
		if err := ValidateScopes(bad); err == nil {
			t.Errorf("ValidateScopes(%q) accepted", bad)
		}
	}
}

func TestHashKeyMatchesPortal(t *testing.T) {
	// The Portal stores hex(sha256(key)) (customer-portal/api/keys.go hashAPIKey).
	if HashKey("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("HashKey is not hex SHA-256")
	}
}

func TestEnsureBootstrapKey(t *testing.T) {
	good := strings.Repeat("aB3", 16) // 48 chars, [A-Za-z0-9]
	db, mock := mockDB(t)
	mock.ExpectQuery(regexp.QuoteMeta(`SELECT agent_insert_bootstrap_key($1, $2, $3)`)).
		WithArgs("org-1", HashKey(good), good[:8]+"...").
		WillReturnRows(sqlmock.NewRows([]string{"inserted"}).AddRow(true))
	if ins, err := EnsureBootstrapKey(context.Background(), db, "org-1", good); err != nil || !ins {
		t.Fatalf("first boot: %v %v", ins, err)
	}
	// Second boot (or a concurrent one, or after a revocation): the function
	// answers false and that is success, not a boot failure.
	mock.ExpectQuery(regexp.QuoteMeta(`SELECT agent_insert_bootstrap_key($1, $2, $3)`)).
		WillReturnRows(sqlmock.NewRows([]string{"inserted"}).AddRow(false))
	if ins, err := EnsureBootstrapKey(context.Background(), db, "org-1", good); err != nil || ins {
		t.Fatalf("second boot: %v %v", ins, err)
	}
	for _, bad := range []string{"", "short", strings.Repeat("a", 42), strings.Repeat("a", 47) + "!", strings.Repeat("a", 129)} {
		if _, err := EnsureBootstrapKey(context.Background(), db, "org-1", bad); err == nil {
			t.Errorf("secret %q accepted", bad)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestPinDeploymentOrg(t *testing.T) {
	db, mock := mockDB(t)
	pin := regexp.QuoteMeta(`SELECT agent_pin_deployment_org($1)`)
	mock.ExpectQuery(pin).WithArgs("mp-a").WillReturnRows(sqlmock.NewRows([]string{"p"}).AddRow("mp-a"))
	if err := PinDeploymentOrg(context.Background(), db, "mp-a"); err != nil {
		t.Fatalf("first boot: %v", err)
	}
	// A stack update set OrganizationID, or a restore into a new stack:
	mock.ExpectQuery(pin).WithArgs("acme").WillReturnRows(sqlmock.NewRows([]string{"p"}).AddRow("mp-a"))
	err := PinDeploymentOrg(context.Background(), db, "acme")
	var m *OrgPinMismatch
	if !errors.As(err, &m) || m.Pinned != "mp-a" || !strings.Contains(err.Error(), `Set the stack's OrganizationID to "mp-a"`) {
		t.Fatalf("got %v; want a refusal naming the pinned id and the fix", err)
	}
	if err := PinDeploymentOrg(context.Background(), db, ""); err == nil {
		t.Fatal("empty org accepted")
	}
}
