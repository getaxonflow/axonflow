// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package portallapse

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"axonflow/platform/agent/approletest"
	"axonflow/platform/shared/licence/awsmp"

	_ "github.com/lib/pq"
)

const repoRoot = "../../../.."

// Runs against core migrations in Docker (approletest), or, with the three
// AXONFLOW_CLIENTKEY_PG_*_DSN variables set, against a throwaway local cluster
// with stand-in roles (no Docker): the same harness as clientkey's realpg test.
func TestRealPGPortalLapsedReadOnly(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	var masterDSN, appDSN, adminDSN string
	external := os.Getenv("AXONFLOW_CLIENTKEY_PG_MASTER_DSN") != ""
	if external {
		masterDSN = os.Getenv("AXONFLOW_CLIENTKEY_PG_MASTER_DSN")
		appDSN = os.Getenv("AXONFLOW_CLIENTKEY_PG_APP_DSN")
		adminDSN = os.Getenv("AXONFLOW_CLIENTKEY_PG_ADMIN_DSN")
	} else {
		env := approletest.Setup(t, filepath.Join(repoRoot, "migrations", "core"))
		masterDSN, appDSN, adminDSN = env.MasterDSN, env.AppRoleDSN, env.AdminDSN
	}
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	master, app, admin := open(masterDSN), open(appDSN), open(adminDSN)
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
		"migrations/enterprise/178_marketplace_portal_lapsed_read_only.sql",
	} {
		b, err := os.ReadFile(filepath.Join(repoRoot, f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := master.Exec(string(b)); err != nil {
			t.Fatalf("apply %s: %v", f, err)
		}
	}
	ctx := context.Background()
	notEntitled := &awsmp.Error{Class: awsmp.ClassNotEntitled, Reason: "aws_error", Message: "none"}
	now := time.Now()

	// No prior Marketplace boot (no pin): no carve-out.
	if _, err := decide(ctx, nil, notEntitled, true, app, func() time.Time { return now }); err == nil || !strings.Contains(err.Error(), "before") {
		t.Fatalf("no pin: %v; want a refusal", err)
	}
	// A prior Marketplace boot pinned the org: the carve-out starts, once.
	var pinned string
	if err := app.QueryRow(`SELECT agent_pin_deployment_org('mp-org')`).Scan(&pinned); err != nil {
		t.Fatal(err)
	}
	// The rearm check's read of the pin: never pins, returns the pinned org.
	var pinnedRead sql.NullString
	if err := app.QueryRow(`SELECT portal_pinned_deployment_org()`).Scan(&pinnedRead); err != nil || pinnedRead.String != "mp-org" {
		t.Fatalf("portal_pinned_deployment_org = %v (%v); want mp-org", pinnedRead, err)
	}
	p, err := decide(ctx, nil, notEntitled, true, app, func() time.Time { return now })
	if err != nil || !p.ReadOnly() {
		t.Fatalf("first lapsed boot: %v %v; want read-only", p, err)
	}
	first := p.since
	p2, err := decide(ctx, nil, notEntitled, true, app, func() time.Time { return now.Add(time.Hour) })
	if err != nil || !p2.since.Equal(first) {
		t.Fatalf("second boot moved the clock: %v -> %v (%v)", first, p2.since, err)
	}
	// 90 days later: sunset.
	if _, err := decide(ctx, nil, notEntitled, true, app, func() time.Time { return first.Add(Sunset) }); err == nil || !strings.Contains(err.Error(), "ended after 90 days") {
		t.Fatalf("after 90 days: %v; want the sunset refusal", err)
	}
	// The down refuses while the carve-out is running.
	down, _ := os.ReadFile(filepath.Join(repoRoot, "migrations/enterprise/178_marketplace_portal_lapsed_read_only_down.sql"))
	if _, err := master.Exec(string(down)); err == nil || !strings.Contains(err.Error(), "down refused") {
		t.Fatalf("down during the carve-out: %v; want a refusal", err)
	}
	// A renewal clears the clock.
	var cleared bool
	if err := app.QueryRow(`SELECT portal_clear_lapsed_read_only()`).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("clear: %v %v", cleared, err)
	}
	// The next lapse starts a new clock (the database's NOW(), not the old
	// first entry).
	time.Sleep(10 * time.Millisecond)
	p3, err := decide(ctx, nil, notEntitled, true, app, time.Now)
	if err != nil || !p3.ReadOnly() || !p3.since.After(first) {
		t.Fatalf("after a renewal the next lapse starts a new 90 days: since %v (first %v) %v", p3.since, first, err)
	}
	// No pool reaches the table directly.
	for role, db := range map[string]*sql.DB{"axonflow_app_role": app, "axonflow_platform_admin": admin} {
		if _, err := db.Exec(`DELETE FROM deployment_portal_lapse`); err == nil {
			t.Errorf("%s can write deployment_portal_lapse directly", role)
		}
	}
}
