// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"axonflow/platform/agent/approletest"
)

// #5130 on a real PostgreSQL, the way a Marketplace module stack runs it:
//
//   - the agent's own migration runner applies the in-vpc-enterprise set
//     with the self-hosted-outcomes profile (core + enterprise + the
//     outcome-module schema) on the boot connection;
//   - the step gives both roles the stack-generated passwords, and each DSN
//     then logs in as exactly its role;
//   - a rerun (every later boot, every stack update) changes nothing: the
//     stored verifiers are byte-equal;
//   - the roles' attributes, memberships and grants are exactly what the
//     migrations made them, and exactly what the manual runbook step
//     (scripts/operators/provision-app-role.sh) leaves, so the stack-made role
//     is as least-privileged as the hand-made one;
//   - after a manual rotation the step converges back to the stack's passwords;
//   - a role tampered away from what 098 made (NOBYPASSRLS on the admin,
//     CREATEDB, a role membership) is refused and NEITHER role is altered;
//   - four agents booting at once, eight rounds: all succeed, and exactly
//     one sets each role (without the advisory lock PostgreSQL fails one with
//     "tuple concurrently updated");
//   - neither password reaches the server log, with every statement logged
//     (positive control: the ALTER ROLE itself is in the log);
//   - when AXONFLOW_TEST_CASE_WORKFLOWS_PYTHON names a Python with psycopg, the
//     case-workflows sidecar's own startup certification
//     (ee/examples/payment-exception-shadow durable_store.certify) accepts the
//     generated app-role DSN and refuses the platform-admin one.
func TestStackProvisionedRoleLogins_RealPG(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	runID := fmt.Sprintf("e5130-%d", time.Now().UnixNano())
	t.Setenv(approletest.TestRunIDEnv, runID)
	// As the stack's agent task sets them for DeploymentMode=in-vpc-enterprise
	// (the SelfHostedOutcomeBackend condition): core + enterprise + the exact
	// outcome-module migrations.
	t.Setenv("DEPLOYMENT_MODE", "in-vpc-enterprise")
	t.Setenv("AXONFLOW_BACKEND_PROFILE", "self-hosted-outcomes")
	masterDSN, cleanup := approletest.StartPostgres(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	master, err := openMigrationDB(masterDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = master.Close() })
	master.SetMaxOpenConns(1)
	for _, q := range []string{"ALTER SYSTEM SET log_statement = 'all'", "ALTER SYSTEM SET log_min_error_statement = 'debug5'", "SELECT pg_reload_conf()"} {
		if _, err := master.Exec(q); err != nil {
			t.Fatal(err)
		}
	}

	migrations, err := collectMigrations("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateMigrationDependencies(migrations); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RunMigrations(master, migrations, MigrationSessionVars{
		DBPassword: "testpass", DeploymentOrgID: "mp-e5130", DeploymentKind: "production",
	}); err != nil {
		t.Fatalf("the in-vpc-enterprise migration set did not apply: %v", err)
	}
	before := roleGrantSnapshot(t, master)

	u, err := url.Parse(masterDSN)
	if err != nil {
		t.Fatal(err)
	}
	target := roleDBTarget{host: u.Hostname(), port: u.Port(), name: strings.TrimPrefix(u.Path, "/"), sslmode: "disable"}
	appPW, adminPW := stackPassword(t), stackPassword(t)
	dsn := func(role, pw string) string {
		return fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable", role, pw, target.host, target.port, target.name)
	}
	env := map[string]string{
		EnvProvisionAppRoles: "true",
		EnvAppRoleURL:        dsn("axonflow_app_role", appPW),
		EnvPlatformAdminURL:  dsn("axonflow_platform_admin", adminPW),
	}
	getenv := func(k string) string { return env[k] }
	// Each run on the single master connection gets its own deadline. The pool
	// holds one connection, so a lock or transaction left open on it would
	// otherwise block the next run forever; with the deadline it fails.
	provisionOnMaster := func() (map[string]string, error) {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return provisionAppRoleLogins(c, master, target, getenv, probeRoleLogin)
	}

	got, err := provisionOnMaster()
	if err != nil {
		t.Fatal(err)
	}
	if got["axonflow_app_role"] != "set" || got["axonflow_platform_admin"] != "set" {
		t.Fatalf("first boot: want both set, got %v", got)
	}
	for role, d := range map[string]string{"axonflow_app_role": env[EnvAppRoleURL], "axonflow_platform_admin": env[EnvPlatformAdminURL]} {
		if who, err := probeRoleLogin(ctx, d); err != nil || who != role {
			t.Fatalf("%s: the generated DSN does not log in as the role: %q %v", role, who, err)
		}
	}
	verifiers := storedVerifiers(t, master)
	for role, v := range verifiers {
		if !strings.HasPrefix(v, "SCRAM-SHA-256$4096:") {
			t.Fatalf("%s: stored verifier is not SCRAM-SHA-256: %.20s", role, v)
		}
	}

	// Every later boot and stack update: nothing changes.
	got, err = provisionOnMaster()
	if err != nil {
		t.Fatal(err)
	}
	if got["axonflow_app_role"] != "kept" || got["axonflow_platform_admin"] != "kept" {
		t.Fatalf("rerun: want both kept, got %v", got)
	}
	if after := storedVerifiers(t, master); after["axonflow_app_role"] != verifiers["axonflow_app_role"] ||
		after["axonflow_platform_admin"] != verifiers["axonflow_platform_admin"] {
		t.Fatal("rerun rewrote a stored verifier; it must not touch a role whose DSN logs in")
	}
	if after := roleGrantSnapshot(t, master); after != before {
		t.Fatalf("the step changed a role attribute, membership or grant:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// The manual runbook step leaves the same roles (it too sets only passwords).
	if _, err := exec.LookPath("psql"); err != nil {
		t.Log("psql is not on PATH: the manual-runbook comparison leg is skipped")
	} else {
		script, _ := filepath.Abs("../../scripts/operators/provision-app-role.sh")
		cmd := exec.Command("bash", script)
		cmd.Env = append(os.Environ(), "DATABASE_URL="+masterDSN, "FORCE_RESET=1",
			"APP_ROLE_PASSWORD=ManualRunbookAppPassword0123456789",
			"PLATFORM_ADMIN_PASSWORD=ManualRunbookAdminPassword012345678")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("manual runbook step failed: %v\n%s", err, out)
		}
		if manual := roleGrantSnapshot(t, master); manual != before {
			t.Fatalf("the manual runbook step and the stack step leave different roles:\nstack:\n%s\nmanual:\n%s", before, manual)
		}
		got, err = provisionOnMaster()
		if err != nil || got["axonflow_app_role"] != "set" || got["axonflow_platform_admin"] != "set" {
			t.Fatalf("after a manual rotation the next boot must restore the stack's passwords: %v %v", got, err)
		}
	}

	clearPasswords := func() {
		t.Helper()
		for _, q := range []string{`ALTER ROLE axonflow_app_role PASSWORD NULL`, `ALTER ROLE axonflow_platform_admin PASSWORD NULL`} {
			if _, err := master.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}

	// A refusal at the second role's check changes nothing at all: the first
	// role, which passed its check, is not altered either.
	for _, tamper := range []struct{ break_, restore string }{
		{`ALTER ROLE axonflow_platform_admin NOBYPASSRLS`, `ALTER ROLE axonflow_platform_admin BYPASSRLS`},
		{`ALTER ROLE axonflow_platform_admin CREATEDB`, `ALTER ROLE axonflow_platform_admin NOCREATEDB`},
		{`GRANT pg_read_all_data TO axonflow_platform_admin`, `REVOKE pg_read_all_data FROM axonflow_platform_admin`},
	} {
		clearPasswords()
		if _, err := master.Exec(tamper.break_); err != nil {
			t.Fatal(err)
		}
		if _, err := provisionOnMaster(); err == nil ||
			!strings.Contains(err.Error(), "not as migration 098 created it") {
			t.Fatalf("%s: want a refusal, got %v", tamper.break_, err)
		}
		if v := storedVerifiers(t, master); v["axonflow_app_role"] != "" || v["axonflow_platform_admin"] != "" {
			t.Fatalf("%s: the refusal still set a password", tamper.break_)
		}
		if _, err := master.Exec(tamper.restore); err != nil {
			t.Fatal(err)
		}
	}
	if after := roleGrantSnapshot(t, master); after != before {
		t.Fatalf("restoring the tampered roles did not return them to the migrated state:\n%s", after)
	}

	// Agents that boot together (more than one task, a rolling deployment):
	// each with its own master connection, on roles none of their DSNs log
	// in as yet. Under the advisory lock every agent succeeds and exactly one
	// of them sets each role; the rest find it logging in.
	const agents, rounds = 4, 8
	for round := 0; round < rounds; round++ {
		clearPasswords()
		pools := make([]*sql.DB, agents)
		for i := range pools {
			p, err := openMigrationDB(masterDSN)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Ping(); err != nil {
				t.Fatal(err)
			}
			pools[i] = p
		}
		start := make(chan struct{})
		type outcome struct {
			got map[string]string
			err error
		}
		results := make(chan outcome, agents)
		for _, p := range pools {
			go func(p *sql.DB) {
				<-start
				got, err := provisionAppRoleLogins(ctx, p, target, getenv, probeRoleLogin)
				results <- outcome{got, err}
			}(p)
		}
		close(start)
		sets := map[string]int{}
		for range pools {
			o := <-results
			if o.err != nil {
				t.Fatalf("round %d: a concurrent boot failed: %v", round, o.err)
			}
			for role, r := range o.got {
				if r == "set" {
					sets[role]++
				}
			}
		}
		for _, p := range pools {
			_ = p.Close()
		}
		if sets["axonflow_app_role"] != 1 || sets["axonflow_platform_admin"] != 1 {
			t.Fatalf("round %d: want exactly one agent to set each role, got %v", round, sets)
		}
	}

	// The case-workflows sidecar's own certification, on the generated DSN.
	if py := os.Getenv("AXONFLOW_TEST_CASE_WORKFLOWS_PYTHON"); py == "" {
		t.Log("AXONFLOW_TEST_CASE_WORKFLOWS_PYTHON is unset: the sidecar certification leg is skipped")
	} else {
		src, _ := filepath.Abs("../../ee/examples/payment-exception-shadow")
		certify := func(d string) ([]byte, error) {
			cmd := exec.Command(py, "-I", "-c",
				"import os, sys; sys.path.insert(0, sys.argv[1]); from durable_store import PostgresCaseRepository; "+
					"PostgresCaseRepository(os.environ['AXONFLOW_DB_APP_ROLE_URL']).certify('axonflow_app_role'); print('certified')", src)
			cmd.Env = []string{"AXONFLOW_DB_APP_ROLE_URL=" + d}
			return cmd.CombinedOutput()
		}
		if out, err := certify(env[EnvAppRoleURL]); err != nil || !strings.Contains(string(out), "certified") {
			t.Fatalf("the sidecar refused the generated app-role DSN: %v\n%s", err, out)
		}
		if out, err := certify(env[EnvPlatformAdminURL]); err == nil {
			t.Fatalf("positive control: the sidecar must refuse a BYPASSRLS DSN, got\n%s", out)
		}
	}

	// Neither password reached the server log; the ALTER did (logging was on).
	ids, err := exec.Command("docker", "ps", "-q", "--filter", "label="+approletest.TestRunLabelKey+"="+runID).Output()
	if err != nil || len(strings.Fields(string(ids))) != 1 {
		t.Fatalf("could not find this test's container by its run label: %v %q", err, ids)
	}
	logs, err := exec.Command("docker", "logs", strings.TrimSpace(string(ids))).CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs: %v", err)
	}
	for _, pw := range []string{appPW, adminPW} {
		if strings.Contains(string(logs), pw) {
			t.Fatal("a stack-generated password reached the PostgreSQL server log")
		}
	}
	if !strings.Contains(string(logs), `ALTER ROLE "axonflow_app_role" PASSWORD 'SCRAM-SHA-256$4096:`) {
		t.Fatal("positive control: statement logging did not capture the step's ALTER ROLE with its verifier, so the check above proved nothing")
	}
}

// stackPassword draws a password the way the stack's GenerateSecretString
// does (48 letters and digits).
func stackPassword(t *testing.T) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 48)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}

func storedVerifiers(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT rolname, coalesce(rolpassword, '') FROM pg_authid WHERE rolname IN ('axonflow_app_role', 'axonflow_platform_admin')`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var r, v string
		if err := rows.Scan(&r, &v); err != nil {
			t.Fatal(err)
		}
		out[r] = v
	}
	return out
}

// roleGrantSnapshot is everything about the two roles except the password:
// attributes, memberships, and every table, column, sequence, routine, schema
// and default privilege they hold.
func roleGrantSnapshot(t *testing.T, db *sql.DB) string {
	t.Helper()
	const roles = `('axonflow_app_role', 'axonflow_platform_admin')`
	queries := []string{
		`SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit, coalesce(rolvaliduntil::text, ''), coalesce(array_to_string(rolconfig, ','), '') FROM pg_roles WHERE rolname IN ` + roles + ` ORDER BY 1`,
		`SELECT m.rolname, g.rolname, a.admin_option FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid WHERE m.rolname IN ` + roles + ` OR g.rolname IN ` + roles + ` ORDER BY 1, 2`,
		`SELECT grantee, table_schema, table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee IN ` + roles + ` ORDER BY 1, 2, 3, 4`,
		`SELECT grantee, table_schema, table_name, column_name, privilege_type FROM information_schema.role_column_grants WHERE grantee IN ` + roles + ` ORDER BY 1, 2, 3, 4, 5`,
		`SELECT grantee, object_schema, object_name, object_type, privilege_type FROM information_schema.role_usage_grants WHERE grantee IN ` + roles + ` ORDER BY 1, 2, 3, 4, 5`,
		`SELECT grantee, routine_schema, specific_name, privilege_type FROM information_schema.role_routine_grants WHERE grantee IN ` + roles + ` ORDER BY 1, 2, 3, 4`,
		`SELECT r.rolname, n.nspname, has_schema_privilege(r.oid, n.oid, 'USAGE'), has_schema_privilege(r.oid, n.oid, 'CREATE') FROM pg_roles r CROSS JOIN pg_namespace n WHERE r.rolname IN ` + roles + ` ORDER BY 1, 2`,
		`SELECT coalesce(pg_get_userbyid(defaclrole), ''), coalesce(defaclnamespace::regnamespace::text, ''), defaclobjtype, defaclacl::text FROM pg_default_acl ORDER BY 1, 2, 3, 4`,
	}
	var b strings.Builder
	for _, q := range queries {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatalf("snapshot %q: %v", q, err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				if i > 0 {
					b.WriteByte('|')
				}
				if raw, ok := v.([]byte); ok {
					v = string(raw)
				}
				fmt.Fprintf(&b, "%v", v)
			}
			b.WriteByte('\n')
		}
		_ = rows.Close()
		b.WriteString("--\n")
	}
	if !strings.Contains(b.String(), "axonflow_app_role|") {
		t.Fatal("positive control: the snapshot does not see axonflow_app_role")
	}
	return b.String()
}
