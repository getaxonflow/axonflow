// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

const (
	testAppPassword   = "AppRolePassw0rdGeneratedByTheStack0123456789abcd"
	testAdminPassword = "PlatformAdminPassw0rdGeneratedByTheStack012345"
)

var testRoleTarget = roleDBTarget{host: "db.internal.example", port: "5432", name: "axonflow", sslmode: "require"}

func testRoleEnv(over map[string]string) func(string) string {
	env := map[string]string{
		EnvProvisionAppRoles: "true",
		EnvAppRoleURL:        "postgres://axonflow_app_role:" + testAppPassword + "@db.internal.example:5432/axonflow?sslmode=require",
		EnvPlatformAdminURL:  "postgres://axonflow_platform_admin:" + testAdminPassword + "@db.internal.example:5432/axonflow?sslmode=require",
	}
	for k, v := range over {
		env[k] = v
	}
	return func(k string) string { return env[k] }
}

func TestRoleDSNPasswordAcceptsOnlyTheStackShape(t *testing.T) {
	app := provisionedRoles[0]
	good := testRoleEnv(nil)(EnvAppRoleURL)
	if p, err := roleDSNPassword(good, app, testRoleTarget); err != nil || p != testAppPassword {
		t.Fatalf("a stack-shaped DSN must be accepted: %q %v", p, err)
	}
	// The default port is 5432, as libpq reads it.
	if _, err := roleDSNPassword(strings.Replace(good, ":5432/", "/", 1), app, testRoleTarget); err != nil {
		t.Fatalf("a DSN without a port must default to 5432: %v", err)
	}
	refused := map[string]string{
		"empty":                   "",
		"another role":            strings.Replace(good, "axonflow_app_role:", "axonflow_platform_admin:", 1),
		"the master role":         strings.Replace(good, "axonflow_app_role:", "axonflow:", 1),
		"another host":            strings.Replace(good, "db.internal.example", "attacker.example", 1),
		"another port":            strings.Replace(good, ":5432/", ":6543/", 1),
		"another database":        strings.Replace(good, "/axonflow?", "/postgres?", 1),
		"a weaker sslmode":        strings.Replace(good, "sslmode=require", "sslmode=disable", 1),
		"no sslmode":              strings.Replace(good, "?sslmode=require", "", 1),
		"an extra parameter":      good + "&options=-c%20log_statement%3Dall",
		"punctuation in password": strings.Replace(good, testAppPassword, testAppPassword[:40]+"%27%3B--", 1),
		"a short password":        strings.Replace(good, testAppPassword, "short1", 1),
		"no password":             strings.Replace(good, ":"+testAppPassword, "", 1),
		"another scheme":          strings.Replace(good, "postgres://", "mysql://", 1),
	}
	for name, dsn := range refused {
		if _, err := roleDSNPassword(dsn, app, testRoleTarget); err == nil {
			t.Errorf("%s: accepted, want refused", name)
		} else if strings.Contains(err.Error(), testAppPassword) {
			t.Errorf("%s: the error carries the password: %v", name, err)
		}
	}
}

func TestScramVerifierIsTheOnePostgresChecks(t *testing.T) {
	salt := []byte("0123456789abcdef")
	v, err := scramSHA256Verifier(testAppPassword, salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^SCRAM-SHA-256\$4096:([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)$`).FindStringSubmatch(v)
	if m == nil {
		t.Fatalf("not the pg_authid SCRAM format: %s", v)
	}
	if strings.Contains(v, testAppPassword) {
		t.Fatal("the verifier carries the password")
	}
	gotSalt, _ := base64.StdEncoding.DecodeString(m[1])
	stored, _ := base64.StdEncoding.DecodeString(m[2])
	server, _ := base64.StdEncoding.DecodeString(m[3])
	// Recompute independently from RFC 5802: StoredKey = H(HMAC(SaltedPassword, "Client Key")).
	salted, _ := pbkdf2.Key(sha256.New, testAppPassword, gotSalt, 4096, 32)
	h := hmac.New(sha256.New, salted)
	h.Write([]byte("Client Key"))
	wantStored := sha256.Sum256(h.Sum(nil))
	h = hmac.New(sha256.New, salted)
	h.Write([]byte("Server Key"))
	if string(gotSalt) != string(salt) || string(stored) != string(wantStored[:]) || string(server) != string(h.Sum(nil)) {
		t.Fatal("the verifier does not match RFC 5802 for this password and salt")
	}
	other, _ := scramSHA256Verifier(testAdminPassword, salt, 4096)
	if other == v {
		t.Fatal("two passwords gave one verifier")
	}
}

// roleRow is a pg_roles/pg_auth_members answer for one role.
type roleRow struct {
	canLogin, super, bypass, createRole, createDB, replication bool
	memberships                                                int
}

func asCreated(bypass bool) roleRow { return roleRow{canLogin: true, bypass: bypass} }

func expectRole(mock sqlmock.Sqlmock, name string, r roleRow) {
	mock.ExpectQuery(`SELECT r\.rolcanlogin, r\.rolsuper, r\.rolbypassrls, r\.rolcreaterole, r\.rolcreatedb, r\.rolreplication, \(SELECT count\(\*\) FROM pg_auth_members m WHERE m\.member = r\.oid\) FROM pg_roles r WHERE r\.rolname = \$1`).
		WithArgs(name).
		WillReturnRows(sqlmock.NewRows([]string{"a", "b", "c", "d", "e", "f", "g"}).
			AddRow(r.canLogin, r.super, r.bypass, r.createRole, r.createDB, r.replication, r.memberships))
}

// expectLocked expects the transaction and the advisory lock that open every run.
func expectLocked(mock sqlmock.Sqlmock) {
	mock.ExpectBegin()
	mock.ExpectExec(`^SELECT pg_advisory_xact_lock\(\$1\)$`).WithArgs(appRoleProvisionLockKey).
		WillReturnResult(sqlmock.NewResult(0, 0))
}

const alterVerifierRe = `PASSWORD 'SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+'$`

// fakeLogins answers logins from a table of DSN -> ok; a missing DSN fails.
type fakeLogins struct {
	ok    map[string]bool
	calls int
}

func (f *fakeLogins) probe(_ context.Context, dsn string) (string, error) {
	f.calls++
	if f.ok[dsn] {
		return strings.TrimPrefix(strings.SplitN(dsn, ":", 3)[1], "//"), nil
	}
	return "", errors.New("pq: password authentication failed")
}

// failThenLogIn fails each DSN's first login and lets every later one in, as
// a role does before and after its password is set.
func failThenLogIn() roleLoginProbe {
	seen := map[string]bool{}
	return func(_ context.Context, dsn string) (string, error) {
		if !seen[dsn] {
			seen[dsn] = true
			return "", errors.New("pq: password authentication failed")
		}
		return strings.TrimPrefix(strings.SplitN(dsn, ":", 3)[1], "//"), nil
	}
}

func TestProvisionKeepsRolesWhoseDSNAlreadyLogsIn(t *testing.T) {
	db, mock, _ := sqlmock.New()
	defer func() { _ = db.Close() }()
	env := testRoleEnv(nil)
	logins := &fakeLogins{ok: map[string]bool{env(EnvAppRoleURL): true, env(EnvPlatformAdminURL): true}}
	expectLocked(mock)
	expectRole(mock, "axonflow_app_role", asCreated(false))
	expectRole(mock, "axonflow_platform_admin", asCreated(true))
	mock.ExpectCommit()
	got, err := provisionAppRoleLogins(context.Background(), db, testRoleTarget, env, logins.probe)
	if err != nil {
		t.Fatal(err)
	}
	if got["axonflow_app_role"] != "kept" || got["axonflow_platform_admin"] != "kept" {
		t.Fatalf("a rerun must change nothing: %v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("a rerun issued a statement beyond the lock and the two role reads: %v", err)
	}
}

func TestProvisionSetsOnlyTheVerifier(t *testing.T) {
	db, mock, _ := sqlmock.New()
	defer func() { _ = db.Close() }()
	expectLocked(mock)
	expectRole(mock, "axonflow_app_role", asCreated(false))
	expectRole(mock, "axonflow_platform_admin", asCreated(true))
	mock.ExpectExec(`^ALTER ROLE "axonflow_app_role" ` + alterVerifierRe).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`^ALTER ROLE "axonflow_platform_admin" ` + alterVerifierRe).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectCommit()
	got, err := provisionAppRoleLogins(context.Background(), db, testRoleTarget, testRoleEnv(nil), failThenLogIn())
	if err != nil {
		t.Fatal(err)
	}
	if got["axonflow_app_role"] != "set" || got["axonflow_platform_admin"] != "set" {
		t.Fatalf("want both set: %v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("want the lock, both role reads, then exactly one ALTER ROLE ... PASSWORD '<verifier>' per role: %v", err)
	}
}

func TestProvisionRefuses(t *testing.T) {
	bad := func(app, admin roleRow) func(sqlmock.Sqlmock) {
		return func(m sqlmock.Sqlmock) {
			expectLocked(m)
			expectRole(m, "axonflow_app_role", app)
			if app == asCreated(false) {
				expectRole(m, "axonflow_platform_admin", admin)
			}
			m.ExpectRollback()
		}
	}
	ok := asCreated(false)
	okAdmin := asCreated(true)
	cases := []struct {
		name     string
		env      map[string]string
		noTarget bool
		roles    func(sqlmock.Sqlmock)
		probe    roleLoginProbe
		want     string
	}{
		{name: "app role bypasses RLS", roles: bad(roleRow{canLogin: true, bypass: true}, okAdmin), want: "not as migration 098 created it"},
		{name: "app role is a superuser", roles: bad(roleRow{canLogin: true, super: true}, okAdmin), want: "not as migration 098 created it"},
		{name: "app role cannot log in", roles: bad(roleRow{}, okAdmin), want: "not as migration 098 created it"},
		{name: "app role has CREATEROLE", roles: bad(roleRow{canLogin: true, createRole: true}, okAdmin), want: "not as migration 098 created it"},
		{name: "app role has CREATEDB", roles: bad(roleRow{canLogin: true, createDB: true}, okAdmin), want: "not as migration 098 created it"},
		{name: "app role has REPLICATION", roles: bad(roleRow{canLogin: true, replication: true}, okAdmin), want: "not as migration 098 created it"},
		{name: "app role is a member of another role", roles: bad(roleRow{canLogin: true, memberships: 1}, okAdmin), want: "not as migration 098 created it"},
		// The second role fails its check: the first must not have been
		// altered (the mock refuses any statement not expected).
		{name: "admin lost BYPASSRLS", roles: bad(ok, roleRow{canLogin: true}), want: "not as migration 098 created it"},
		{name: "admin is a member of another role", roles: bad(ok, roleRow{canLogin: true, bypass: true, memberships: 2}), want: "not as migration 098 created it"},
		{name: "admin has CREATEROLE", roles: bad(ok, roleRow{canLogin: true, bypass: true, createRole: true}), want: "not as migration 098 created it"},
		{name: "migration 098 not applied", roles: func(m sqlmock.Sqlmock) {
			expectLocked(m)
			m.ExpectQuery(`SELECT r\.rolcanlogin`).WithArgs("axonflow_app_role").WillReturnRows(sqlmock.NewRows([]string{"a", "b", "c", "d", "e", "f", "g"}))
			m.ExpectRollback()
		}, want: "does not exist"},
		{name: "the lock cannot be taken", roles: func(m sqlmock.Sqlmock) {
			m.ExpectBegin()
			m.ExpectExec(`pg_advisory_xact_lock`).WillReturnError(errors.New("canceling statement due to statement timeout"))
			m.ExpectRollback()
		}, want: "provisioning lock"},
		{name: "the two DSNs share one password", env: map[string]string{
			EnvPlatformAdminURL: "postgres://axonflow_platform_admin:" + testAppPassword + "@db.internal.example:5432/axonflow?sslmode=require",
		}, roles: func(sqlmock.Sqlmock) {}, want: "same password"},
		{name: "a DSN names another host", env: map[string]string{
			EnvPlatformAdminURL: "postgres://axonflow_platform_admin:" + testAdminPassword + "@elsewhere.example:5432/axonflow?sslmode=require",
		}, roles: func(sqlmock.Sqlmock) {}, want: "must name the database host"},
		{name: "a DSN is missing", env: map[string]string{EnvPlatformAdminURL: ""}, roles: func(sqlmock.Sqlmock) {}, want: "is not set"},
		{name: "master built from DATABASE_URL", noTarget: true, roles: func(sqlmock.Sqlmock) {}, want: "DATABASE_HOST"},
		{name: "the login still fails after the ALTER", roles: func(m sqlmock.Sqlmock) {
			expectLocked(m)
			expectRole(m, "axonflow_app_role", ok)
			expectRole(m, "axonflow_platform_admin", okAdmin)
			m.ExpectExec(`ALTER ROLE "axonflow_app_role"`).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(`ALTER ROLE "axonflow_platform_admin"`).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectCommit()
		}, probe: func(context.Context, string) (string, error) {
			return "", errors.New("pq: password authentication failed")
		}, want: "does not log in after"},
		{name: "the login lands on another role", roles: func(m sqlmock.Sqlmock) {
			expectLocked(m)
			expectRole(m, "axonflow_app_role", ok)
			expectRole(m, "axonflow_platform_admin", okAdmin)
			m.ExpectExec(`ALTER ROLE "axonflow_app_role"`).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(`ALTER ROLE "axonflow_platform_admin"`).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectCommit()
		}, probe: func(context.Context, string) (string, error) { return "axonflow", nil }, want: "logged in as"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, mock, _ := sqlmock.New()
			defer func() { _ = db.Close() }()
			tc.roles(mock)
			target := testRoleTarget
			if tc.noTarget {
				target = roleDBTarget{}
			}
			probe := tc.probe
			if probe == nil {
				probe = (&fakeLogins{ok: map[string]bool{}}).probe
			}
			_, err := provisionAppRoleLogins(context.Background(), db, target, testRoleEnv(tc.env), probe)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a refusal containing %q, got %v", tc.want, err)
			}
			for _, p := range []string{testAppPassword, testAdminPassword} {
				if strings.Contains(err.Error(), p) {
					t.Fatalf("the refusal carries a password: %v", err)
				}
			}
			// Every expected statement ran and nothing else did: a refusal
			// at a check issued no ALTER.
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("statements: %v", err)
			}
		})
	}
}

// captureLog sends the standard logger to a buffer for the test.
func captureRoleLog(t *testing.T) *strings.Builder {
	t.Helper()
	var b strings.Builder
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	return &b
}

func assertNoRoleSecret(t *testing.T, where, text string) {
	t.Helper()
	env := testRoleEnv(nil)
	for _, secret := range []string{env(EnvAppRoleURL), env(EnvPlatformAdminURL), testAppPassword, testAdminPassword} {
		if strings.Contains(text, secret) {
			t.Fatalf("%s carries a DSN or a password:\n%s", where, text)
		}
	}
}

// The boot path, end to end on the success path: whatever it logs, through the
// standard logger or any other, carries neither DSN nor either password. The
// positive control is that it does log both roles.
func TestBootLogNeverCarriesADSNOrPassword(t *testing.T) {
	for _, already := range []bool{false, true} {
		db, mock, _ := sqlmock.New()
		expectLocked(mock)
		expectRole(mock, "axonflow_app_role", asCreated(false))
		expectRole(mock, "axonflow_platform_admin", asCreated(true))
		probe := failThenLogIn()
		if already {
			env := testRoleEnv(nil)
			probe = (&fakeLogins{ok: map[string]bool{env(EnvAppRoleURL): true, env(EnvPlatformAdminURL): true}}).probe
		} else {
			mock.ExpectExec(`ALTER ROLE "axonflow_app_role"`).WillReturnResult(sqlmock.NewResult(0, 0))
			mock.ExpectExec(`ALTER ROLE "axonflow_platform_admin"`).WillReturnResult(sqlmock.NewResult(0, 0))
		}
		mock.ExpectCommit()
		prev := bootRoleLoginProbe
		bootRoleLoginProbe = probe
		out := captureRoleLog(t)
		provisionAppRoleLoginsAtBoot(db, testRoleTarget, testRoleEnv(nil))
		bootRoleLoginProbe = prev
		_ = db.Close()
		text := out.String()
		if !strings.Contains(text, "Database role axonflow_app_role: login") || !strings.Contains(text, "Database role axonflow_platform_admin: login") {
			t.Fatalf("positive control: the boot did not log the two roles:\n%s", text)
		}
		assertNoRoleSecret(t, "the boot log", text)
	}
}

// The refusal path ends in log.Fatalf with the returned error. A driver error
// that quotes a DSN (as some connection errors do) must reach it redacted.
func TestBootRefusalNeverCarriesADSNOrPassword(t *testing.T) {
	env := testRoleEnv(nil)
	leaky := func(_ context.Context, dsn string) (string, error) {
		return "", errors.New("cannot connect to " + dsn + " (password " + testAppPassword + ", " + testAdminPassword + ")")
	}
	db, mock, _ := sqlmock.New()
	defer func() { _ = db.Close() }()
	expectLocked(mock)
	expectRole(mock, "axonflow_app_role", asCreated(false))
	expectRole(mock, "axonflow_platform_admin", asCreated(true))
	mock.ExpectExec(`ALTER ROLE`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`ALTER ROLE`).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectCommit()
	out := captureRoleLog(t)
	err := runAppRoleProvisionAtBoot(db, testRoleTarget, env, leaky, log.Printf)
	if err == nil || !strings.Contains(err.Error(), "does not log in after") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("positive control: want the redacted login refusal, got %v", err)
	}
	assertNoRoleSecret(t, "the fatal error", err.Error())
	assertNoRoleSecret(t, "the boot log", out.String())
	// A DSN-shape refusal names the variable, never its value.
	for _, over := range []map[string]string{
		{EnvAppRoleURL: strings.Replace(env(EnvAppRoleURL), "db.internal.example", "elsewhere.example", 1)},
		{EnvPlatformAdminURL: strings.Replace(env(EnvPlatformAdminURL), "sslmode=require", "sslmode=disable", 1)},
	} {
		err := runAppRoleProvisionAtBoot(nil, testRoleTarget, testRoleEnv(over), leaky, log.Printf)
		if err == nil {
			t.Fatal("want a refusal")
		}
		for _, v := range over {
			if strings.Contains(err.Error(), v) {
				t.Fatalf("the refusal carries the DSN: %v", err)
			}
		}
		assertNoRoleSecret(t, "the fatal error", err.Error())
	}
}

func TestProvisionIsOffUnlessTheStackTurnsItOn(t *testing.T) {
	for _, v := range []string{"", "false", "1", "TRUE", "yes"} {
		if appRoleProvisionEnabled(testRoleEnv(map[string]string{EnvProvisionAppRoles: v})) {
			t.Errorf("%q turned the step on; only \"true\" does", v)
		}
	}
	if !appRoleProvisionEnabled(testRoleEnv(nil)) {
		t.Error("\"true\" did not turn the step on")
	}
	// Off means no statement at all: a nil database would panic on use.
	provisionAppRoleLoginsAtBoot(nil, testRoleTarget, testRoleEnv(map[string]string{EnvProvisionAppRoles: ""}))
}
