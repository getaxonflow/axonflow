// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"axonflow/platform/agent/approletest"
)

// The renewal's two calls bind against migration 215's real functions as the
// platform-admin role (argument types included): with no grant recorded the
// renewal answers P0002 and points at the bootstrap task, and a revoke finds
// nothing to revoke. The SQL contract itself (renew, replay, revoke, horizon)
// is proven by ee/platform/hostedmoduleauthority's real-Postgres leg.
func TestMarketplaceModuleRenewalBindsTheRealFunctions_RealPG(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	master, err := sql.Open("postgres", env.MasterDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = master.Close() })
	master.SetMaxOpenConns(1)
	for _, rel := range []string{"189_hosted_subscriptions.sql", "191_hosted_billing_rls.sql",
		"195_hosted_outcome_case_store.sql", "205_hosted_outcome_module_quota.sql",
		"206_hosted_billing_app_role_boundary.sql", "207_self_hosted_outcome_authority_references.sql",
		"208_hosted_outcome_investigation_receipts.sql", "215_self_hosted_outcome_marketplace_eligibility.sql"} {
		body, err := os.ReadFile("../../migrations/community-saas/" + rel)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := master.Exec(string(body)); err != nil {
			t.Fatalf("apply %s: %v", rel, err)
		}
	}
	admin, err := sql.Open("postgres", env.AdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	var logs []string
	src := &mmSource{ents: mmEnts("support_refund")}
	r := &marketplaceModuleRenewer{
		cfg:    marketplaceModuleConfig{OrgID: "org-mp", TenantID: "tenant-a", ModuleID: "support_refund", SecretRef: mmRef},
		source: src, db: admin, now: time.Now,
		logf: func(f string, a ...any) { logs = append(logs, f) },
	}
	if wait := r.tick(context.Background()); wait != time.Hour {
		t.Fatalf("renewal with no grant waited %s; want 1h (logs %v)", wait, logs)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "bootstrap task") {
		t.Fatalf("no grant must point at the bootstrap task, got: %v", logs)
	}
	// The lock, the persisted-union read and the grant read all run as the
	// platform-admin role against the real schema.
	if strings.Contains(joined, "renewal lock") || strings.Contains(joined, "named-module union") || strings.Contains(joined, "could not read its grant") {
		t.Fatalf("a tick query failed on the real schema: %v", logs)
	}
	// The renewal binds the real function's eleven arguments: P0002, no grant.
	var renewed string
	err = admin.QueryRow(mmRenewSQL, "org-mp", "tenant-a", "support_refund", "org-mp", strings.Repeat("a", 64), mmRef,
		int64(3_000_000), time.Now().Add(time.Hour), marketplaceModuleRenewalActor, "awsmp-renew:realpg",
		pq.Array([]string{"support_refund"})).Scan(&renewed)
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "P0002" {
		t.Fatalf("renew with no grant: %v; want P0002", err)
	}
	// A second replica's tick, while this one holds the lock, does nothing.
	holder, err := admin.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	var locked bool
	if err := holder.QueryRowContext(context.Background(), mmLockSQL, r.lockKey()).Scan(&locked); err != nil || !locked {
		t.Fatalf("take the lock: %v %v", locked, err)
	}
	reads := src.reads
	r.tick(context.Background())
	if src.reads != reads {
		t.Fatal("a replica read the contract while another held the renewal lock")
	}
	var outcome string
	if err := admin.QueryRow(`SELECT hosted_outcome_marketplace_revoke_eligibility($1,$2,$3,$4,$5,$6)`,
		"org-mp", "tenant-a", "support_refund", "core_lapsed", marketplaceModuleRenewalActor, "awsmp-revoke:realpg").Scan(&outcome); err != nil || outcome != "none" {
		t.Fatalf("revoke with nothing to revoke: %q, %v; want none", outcome, err)
	}
}
