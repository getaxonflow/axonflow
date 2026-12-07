// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Stack-provisioned database role logins (enterprise #5130).
//
// Migration 098 creates axonflow_app_role and axonflow_platform_admin with
// LOGIN and no password; their grants come from the migrations alone. Until
// #5130 a person then set the two passwords and stored the two DSN secrets by
// hand (scripts/operators/provision-app-role.sh). A stack that provisions them
// itself (the AWS Marketplace render, when a workflow module is on) instead
// generates both passwords in the buyer's account, composes both DSN secrets,
// and sets AXONFLOW_DB_PROVISION_APP_ROLES=true on the agent. The agent, which
// already holds the master connection and applies the migrations, then makes
// each role's password the one its DSN carries, right after the migrations and
// before any pool opens as either role. This is the pattern ADR-076 §1b uses
// for the bootstrap client key: the stack generates the secret, the agent
// receives it as a secret reference and records it once.
//
// It changes the password and nothing else: no attribute, membership or
// grant, so the roles are exactly what the migrations made them, as with the
// manual step. It is idempotent: a role whose DSN already logs in is not
// touched. Only the SCRAM-SHA-256 verifier reaches the server, computed here,
// so the password itself never appears in a statement the server could log.

// EnvProvisionAppRoles turns the step on. Only the value "true" does.
const EnvProvisionAppRoles = "AXONFLOW_DB_PROVISION_APP_ROLES"

// provisionedRole is one role this step manages and the DSN that names it.
type provisionedRole struct {
	name      string
	dsnEnv    string
	bypassRLS bool // the attribute migration 098 gives it; anything else refuses
}

var provisionedRoles = []provisionedRole{
	{name: "axonflow_app_role", dsnEnv: EnvAppRoleURL, bypassRLS: false},
	{name: "axonflow_platform_admin", dsnEnv: EnvPlatformAdminURL, bypassRLS: true},
}

// roleDBTarget is the database the master connection reaches. A role DSN must
// name the same one, so the step never sends a password anywhere else.
type roleDBTarget struct {
	host, port, name, sslmode string
}

// generatedPasswordRe is the shape a stack-generated password has
// (GenerateSecretString with ExcludePunctuation). Restricting to it keeps the
// password URL-safe and makes SASLprep the identity, so the verifier computed
// here is the one PostgreSQL computes at login.
var generatedPasswordRe = regexp.MustCompile(`^[A-Za-z0-9]{32,128}$`)

func appRoleProvisionEnabled(getenv func(string) string) bool {
	return getenv(EnvProvisionAppRoles) == "true"
}

// roleDSNPassword validates a role DSN against the target and returns its
// password. It never returns or formats the DSN itself.
func roleDSNPassword(dsn string, role provisionedRole, target roleDBTarget) (string, error) {
	if strings.TrimSpace(dsn) == "" {
		return "", fmt.Errorf("%s is not set", role.dsnEnv)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("%s is not a URL", role.dsnEnv)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", fmt.Errorf("%s: scheme must be postgres", role.dsnEnv)
	}
	if u.User == nil || u.User.Username() != role.name {
		return "", fmt.Errorf("%s must authenticate as %s", role.dsnEnv, role.name)
	}
	password, ok := u.User.Password()
	if !ok || !generatedPasswordRe.MatchString(password) {
		return "", fmt.Errorf("%s: the password must be 32-128 letters and digits (a stack-generated password)", role.dsnEnv)
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	if !strings.EqualFold(u.Hostname(), target.host) || port != target.port {
		return "", fmt.Errorf("%s must name the database host the agent migrates (%s:%s)", role.dsnEnv, target.host, target.port)
	}
	if u.Path != "/"+target.name {
		return "", fmt.Errorf("%s must name the database %q", role.dsnEnv, target.name)
	}
	q := u.Query()
	for k := range q {
		if k != "sslmode" {
			return "", fmt.Errorf("%s: unexpected parameter %q", role.dsnEnv, k)
		}
	}
	if q.Get("sslmode") != target.sslmode {
		return "", fmt.Errorf("%s: sslmode must be %q, as on the master connection", role.dsnEnv, target.sslmode)
	}
	return password, nil
}

// scramSHA256Verifier computes the verifier PostgreSQL stores for password
// (RFC 5802/7677, the format of pg_authid.rolpassword). An ALTER ROLE that
// passes it stores it as is, so the password never reaches the server.
func scramSHA256Verifier(password string, salt []byte, iterations int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	serverKey := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, b64(salt), b64(storedKey[:]), b64(serverKey)), nil
}

// roleLoginProbe logs in with dsn and returns the role it authenticated as.
type roleLoginProbe func(ctx context.Context, dsn string) (string, error)

func probeRoleLogin(ctx context.Context, dsn string) (string, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return "", err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	var current string
	if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&current); err != nil {
		return "", err
	}
	return current, nil
}

// appRoleProvisionLockKey serializes the step across agents that boot
// together (a service with more than one task, or a rolling deployment). Two
// concurrent ALTER ROLE statements on one role fail with "tuple concurrently
// updated"; under the lock the second agent finds the role already logging in
// and changes nothing. The value is fixed and appears nowhere else.
const appRoleProvisionLockKey int64 = 0x41584631_35313330 // "AXF1" "5130"

// roleShape is what pg_roles and pg_auth_members say about one role.
type roleShape struct {
	canLogin, super, bypass, createRole, createDB, replication bool
	memberships                                                int
}

const roleShapeQuery = `SELECT r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication, ` +
	`(SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid) FROM pg_roles r WHERE r.rolname = $1`

// checkRoleShape refuses a role that is not exactly what migration 098 made:
// LOGIN, not a superuser, no CREATEROLE, CREATEDB or REPLICATION, the RLS
// bypass the role is meant to have, and a member of no other role.
func checkRoleShape(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, role provisionedRole) error {
	var r roleShape
	err := q.QueryRowContext(ctx, roleShapeQuery, role.name).
		Scan(&r.canLogin, &r.super, &r.bypass, &r.createRole, &r.createDB, &r.replication, &r.memberships)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("role %s does not exist: migration 098 has not run", role.name)
	}
	if err != nil {
		return fmt.Errorf("read role %s: %w", role.name, err)
	}
	if !r.canLogin || r.super || r.createRole || r.createDB || r.replication || r.bypass != role.bypassRLS || r.memberships != 0 {
		return fmt.Errorf("role %s is not as migration 098 created it (login=%v superuser=%v createrole=%v createdb=%v replication=%v bypassrls=%v memberships=%d; "+
			"want login=true, superuser, createrole, createdb and replication false, bypassrls=%v, memberships=0); refusing to give it a password",
			role.name, r.canLogin, r.super, r.createRole, r.createDB, r.replication, r.bypass, r.memberships, role.bypassRLS)
	}
	return nil
}

// provisionAppRoleLogins makes each managed role's password the one in its
// DSN. It returns, per role, "kept" (the DSN already logged in) or "set".
//
// Everything is checked before anything changes: both DSNs, then both roles,
// under a transaction-scoped advisory lock. Only then are the ALTERs issued,
// in the same transaction, so a refusal at any check changes nothing and two
// agents never alter a role at the same time. The logins are re-probed after
// the commit, because a new connection sees the password only then.
func provisionAppRoleLogins(ctx context.Context, master *sql.DB, target roleDBTarget, getenv func(string) string, probe roleLoginProbe) (map[string]string, error) {
	if target.host == "" || target.port == "" || target.name == "" || target.sslmode == "" {
		return nil, errors.New("the master connection must be configured from DATABASE_HOST, DATABASE_PORT, DATABASE_NAME and DATABASE_SSLMODE")
	}
	// Validate every DSN before touching anything.
	passwords := make([]string, len(provisionedRoles))
	for i, role := range provisionedRoles {
		p, err := roleDSNPassword(getenv(role.dsnEnv), role, target)
		if err != nil {
			return nil, err
		}
		passwords[i] = p
	}
	if passwords[0] == passwords[1] {
		return nil, errors.New("the two role DSNs carry the same password; each role needs its own")
	}

	tx, err := master.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // a no-op after Commit
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", appRoleProvisionLockKey); err != nil {
		return nil, fmt.Errorf("take the role provisioning lock: %w", err)
	}
	// Check both roles before any ALTER.
	for _, role := range provisionedRoles {
		if err := checkRoleShape(ctx, tx, role); err != nil {
			return nil, err
		}
	}
	result := map[string]string{}
	for i, role := range provisionedRoles {
		if got, err := probe(ctx, getenv(role.dsnEnv)); err == nil && got == role.name {
			result[role.name] = "kept"
			continue
		}
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, fmt.Errorf("salt: %w", err)
		}
		verifier, err := scramSHA256Verifier(passwords[i], salt, 4096)
		if err != nil {
			return nil, fmt.Errorf("verifier for %s: %w", role.name, err)
		}
		// ALTER ROLE takes no bind parameters. The role name is one of two
		// constants and the verifier is base64, '$', ':' and digits.
		if _, err := tx.ExecContext(ctx,
			"ALTER ROLE "+pq.QuoteIdentifier(role.name)+" PASSWORD "+pq.QuoteLiteral(verifier)); err != nil {
			return nil, fmt.Errorf("set the password of %s: %w", role.name, err)
		}
		result[role.name] = "set"
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit the role passwords: %w", err)
	}
	for _, role := range provisionedRoles {
		if result[role.name] != "set" {
			continue
		}
		got, err := probe(ctx, getenv(role.dsnEnv))
		if err != nil {
			return nil, fmt.Errorf("%s does not log in after its password was set: %w", role.dsnEnv, err)
		}
		if got != role.name {
			return nil, fmt.Errorf("%s logged in as %q, want %s", role.dsnEnv, got, role.name)
		}
	}
	return result, nil
}

// redactRoleSecrets removes both DSNs and both passwords from text, so no
// log line or fatal error can carry them, whatever a driver error quotes.
func redactRoleSecrets(text string, getenv func(string) string) string {
	for _, role := range provisionedRoles {
		dsn := getenv(role.dsnEnv)
		if dsn == "" {
			continue
		}
		text = strings.ReplaceAll(text, dsn, "["+role.dsnEnv+"]")
		if u, err := url.Parse(dsn); err == nil && u.User != nil {
			if p, ok := u.User.Password(); ok && p != "" {
				text = strings.ReplaceAll(text, p, "[redacted]")
				text = strings.ReplaceAll(text, url.QueryEscape(p), "[redacted]")
			}
		}
	}
	return text
}

// runAppRoleProvisionAtBoot runs the step and reports through logf. It
// returns the error to stop the boot with, already redacted.
func runAppRoleProvisionAtBoot(master *sql.DB, target roleDBTarget, getenv func(string) string, probe roleLoginProbe, logf func(string, ...any)) error {
	if !appRoleProvisionEnabled(getenv) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := provisionAppRoleLogins(ctx, master, target, getenv, probe)
	if err != nil {
		return errors.New(redactRoleSecrets(err.Error(), getenv))
	}
	for _, role := range provisionedRoles {
		logf("✅ Database role %s: login %s (%s)", role.name, result[role.name], role.dsnEnv)
	}
	return nil
}

// bootRoleLoginProbe is the probe the boot uses; tests replace it.
var bootRoleLoginProbe roleLoginProbe = probeRoleLogin

// provisionAppRoleLoginsAtBoot runs the step on the migration connection. Any
// failure is fatal: the pools that open next would fail on the same roles.
func provisionAppRoleLoginsAtBoot(master *sql.DB, target roleDBTarget, getenv func(string) string) {
	if err := runAppRoleProvisionAtBoot(master, target, getenv, bootRoleLoginProbe, log.Printf); err != nil {
		log.Fatalf("❌ Stack-provisioned database roles (%s): %v", EnvProvisionAppRoles, err)
	}
}
