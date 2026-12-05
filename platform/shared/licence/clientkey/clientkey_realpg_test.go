// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package clientkey

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"axonflow/platform/agent/approletest"

	_ "github.com/lib/pq"
)

const repoRoot = "../../../.."

// Real Postgres: core migrations through approletest (which provisions
// axonflow_app_role and axonflow_platform_admin), then the enterprise
// customer_portal_api_keys table (102) and this PR's migration (177). Gated by
// approletest.SkipUnlessEnabled (TEST_PG_INTEGRATION and Docker).
var adminDSN string

// External cluster (no Docker): set all three DSNs to run against a throwaway
// local cluster whose roles axonflow_app_role (NOBYPASSRLS) and
// axonflow_platform_admin (BYPASSRLS) exist with core/098-style default
// privileges. The test then creates a stand-in organizations table instead of
// applying the core chain. scripts: .claude/lane-scratch/m1/run-clientkey-realpg.sh
const (
	extMasterDSN = "AXONFLOW_CLIENTKEY_PG_MASTER_DSN"
	extAppDSN    = "AXONFLOW_CLIENTKEY_PG_APP_DSN"
	extAdminDSN  = "AXONFLOW_CLIENTKEY_PG_ADMIN_DSN"
)

func realPG(t *testing.T) (master, app *sql.DB) {
	t.Helper()
	approletest.SkipUnlessEnabled(t)
	var masterDSN, appDSN string
	external := os.Getenv(extMasterDSN) != ""
	if external {
		masterDSN, appDSN, adminDSN = os.Getenv(extMasterDSN), os.Getenv(extAppDSN), os.Getenv(extAdminDSN)
		if appDSN == "" || adminDSN == "" {
			t.Fatalf("set all of %s, %s and %s", extMasterDSN, extAppDSN, extAdminDSN)
		}
	} else {
		env := approletest.Setup(t, filepath.Join(repoRoot, "migrations", "core"))
		masterDSN, appDSN, adminDSN = env.MasterDSN, env.AppRoleDSN, env.AdminDSN
	}
	var err error
	master, err = sql.Open("postgres", masterDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = master.Close() })
	var version string
	_ = master.QueryRow(`SHOW server_version`).Scan(&version)
	t.Logf("PostgreSQL server_version %s (external=%v)", version, external)
	if external {
		if _, err := master.Exec(`CREATE TABLE IF NOT EXISTS organizations (org_id VARCHAR(255) PRIMARY KEY, name TEXT, license_key TEXT, tier TEXT)`); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		"migrations/enterprise/102_customer_portal_api_keys.sql",
		"migrations/enterprise/177_marketplace_client_keys_and_org_pin.sql",
	} {
		b, err := os.ReadFile(filepath.Join(repoRoot, f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := master.Exec(string(b)); err != nil {
			t.Fatalf("apply %s: %v", f, err)
		}
	}
	if _, err := master.Exec(`INSERT INTO organizations (org_id, name, license_key, tier) VALUES ('mp-org', 'mp', 'n/a', 'Enterprise')`); err != nil {
		t.Fatal(err)
	}
	app, err = sql.Open("postgres", appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	approletest.AssertCurrentUser(t, app, "axonflow_app_role")
	return master, app
}

func TestRealPGBootstrapPinAndLookupAsAppRole(t *testing.T) {
	master, app := realPG(t)
	ctx := context.Background()
	secret := strings.Repeat("Zx9", 16)

	// Concurrent first boots: exactly one inserts, none fails.
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ins, err := EnsureBootstrapKey(ctx, app, "mp-org", secret)
			if err != nil {
				errs <- err
				return
			}
			results <- ins
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("a concurrent first boot failed: %v", err)
	}
	inserted := 0
	for r := range results {
		if r {
			inserted++
		}
	}
	if inserted != 1 {
		t.Fatalf("%d boots inserted the bootstrap key; want exactly 1", inserted)
	}

	// The agent's lookup, as the app role.
	if _, err := Authenticate(ctx, app, "mp-org", secret, "mp-org", time.Now()); err != nil {
		t.Fatalf("bootstrap key does not authenticate: %v", err)
	}

	// Revoke it; a restart must NOT bring it back.
	if _, err := master.Exec(`UPDATE customer_portal_api_keys SET revoked_at = NOW() WHERE name = 'bootstrap'`); err != nil {
		t.Fatal(err)
	}
	if ins, err := EnsureBootstrapKey(ctx, app, "mp-org", secret); err != nil || ins {
		t.Fatalf("restart after revocation: inserted=%v err=%v; want no insert", ins, err)
	}
	var r *Refusal
	if _, err := Authenticate(ctx, app, "mp-org", secret, "mp-org", time.Now()); !errors.As(err, &r) || r.Reason != "revoked" {
		t.Fatalf("revoked bootstrap key: %v; want revoked", err)
	}

	// R3 M1: a DIFFERENT valid secret (edited or rotated in Secrets Manager)
	// after the revocation issues nothing - the issuance marker, not the
	// secret's hash, is the identity.
	other := strings.Repeat("Qw7", 16)
	if ins, err := EnsureBootstrapKey(ctx, app, "mp-org", other); err != nil || ins {
		t.Fatalf("boot with a different secret after revocation: inserted=%v err=%v; want no insert", ins, err)
	}
	if _, err := Authenticate(ctx, app, "mp-org", other, "mp-org", time.Now()); !errors.As(err, &r) || r.Reason != "unknown" {
		t.Fatalf("the different secret authenticates: %v", err)
	}
	var keys int
	if err := master.QueryRow(`SELECT COUNT(*) FROM customer_portal_api_keys WHERE org_id = 'mp-org'`).Scan(&keys); err != nil || keys != 1 {
		t.Fatalf("%d keys for the org (err %v); want exactly the one bootstrap key", keys, err)
	}
	// An explicit re-arm allows exactly one more issuance.
	var rearmed bool
	if err := app.QueryRow(`SELECT portal_rearm_bootstrap_key()`).Scan(&rearmed); err != nil || !rearmed {
		t.Fatalf("re-arm: %v %v", rearmed, err)
	}
	if ins, err := EnsureBootstrapKey(ctx, app, "mp-org", other); err != nil || !ins {
		t.Fatalf("after re-arm: inserted=%v err=%v; want one insert", ins, err)
	}

	// Pin: first boot pins, a changed ORG_ID refuses.
	if err := PinDeploymentOrg(ctx, app, "mp-org"); err != nil {
		t.Fatal(err)
	}
	var m *OrgPinMismatch
	if err := PinDeploymentOrg(ctx, app, "renamed"); !errors.As(err, &m) || m.Pinned != "mp-org" {
		t.Fatalf("changed ORG_ID: %v; want OrgPinMismatch", err)
	}

	// Nothing but the definer functions reaches the two metadata tables - not
	// the app role, and not the BYPASSRLS platform_admin pool (R3 S1).
	pools := map[string]*sql.DB{"axonflow_app_role": app}
	if admin, err := sql.Open("postgres", adminDSN); err == nil {
		t.Cleanup(func() { _ = admin.Close() })
		approletest.AssertCurrentUser(t, admin, "axonflow_platform_admin")
		pools["axonflow_platform_admin"] = admin
	}
	for role, db := range pools {
		for _, tbl := range []string{"deployment_org_pin", "deployment_bootstrap_key"} {
			if _, err := db.Exec(`SELECT 1 FROM ` + tbl); err == nil {
				t.Errorf("%s can read %s directly", role, tbl)
			}
			if _, err := db.Exec(`DELETE FROM ` + tbl); err == nil {
				t.Errorf("%s can write %s directly", role, tbl)
			}
		}
	}

	// The down migration refuses while the deployment is pinned (R3 M2).
	down, err := os.ReadFile(filepath.Join(repoRoot, "migrations/enterprise/177_marketplace_client_keys_and_org_pin_down.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := master.Exec(string(down)); err == nil || !strings.Contains(err.Error(), "down refused") {
		t.Fatalf("down with a pinned deployment: %v; want a refusal", err)
	}
}
