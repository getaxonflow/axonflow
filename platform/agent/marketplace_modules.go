// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/lib/pq"

	"axonflow/platform/shared/licence/awsmp"
)

// AWS Marketplace module renewal (ADR-076 revision 7, §9a). On a Marketplace
// deployment that runs a workflow module, the contract in the buyer's AWS
// License Manager is the module's eligibility. The bootstrap task records the
// module grant; from then on this loop, on the agent's own licence read,
// renews the grant's 72-hour eligibility receipt daily while the contract names
// the module, and revokes it once a refusal is confirmed. It writes receipts
// only through migration 215's hosted_outcome_marketplace_renew_eligibility
// and _revoke_eligibility, which touch aws_marketplace rows and nothing else.
//
// One agent replica works per tick (a session advisory lock), so replicas do
// not contend for the contract's dimensions themselves. The modules seen named
// count for 72 hours (awsmp.ModuleTracker): each renewal persists the names
// ITS read saw, dated by that renewal, and every tick reads them back, so
// neither a peer's hold nor a restart undercounts the module selection, and a
// module seen once stops counting 72 hours later. In a grant's last 60 days
// the loop runs the image's bootstrap binary (after releasing the lock, which
// the bootstrap takes), and that replaces the grant: the yearly renewal is the
// agent's, not a stack update's.
//
// Nothing here runs unless AXONFLOW_MARKETPLACE_OUTCOME_MODULE is set: a stack
// with no module never reads a module dimension and never writes a receipt.
const (
	envMarketplaceOutcomeModule    = "AXONFLOW_MARKETPLACE_OUTCOME_MODULE"
	envMarketplaceOutcomeTenant    = "AXONFLOW_MARKETPLACE_OUTCOME_TENANT"
	envMarketplaceEligibilityRef   = "AXONFLOW_MARKETPLACE_ELIGIBILITY_REF"
	marketplaceModuleRenewalActor  = "agent:awsmp-module-renewal"
	marketplaceGrantRenewalActor   = "agent:awsmp-grant-renewal"
	marketplaceModuleRenewEvery    = 24 * time.Hour
	marketplaceModuleRetryNoAnswer = time.Hour
	// marketplaceGrantRenewWindow equals the bootstrap's
	// MarketplaceGrantRenewWindow (ee), which replaces a grant this close to
	// expiry; the agent cannot import it.
	marketplaceGrantRenewWindow = 60 * 24 * time.Hour
	marketplaceBootstrapBinary  = "/app/bin/marketplace-module-bootstrap"
	marketplaceBootstrapTimeout = 10 * time.Minute
)

// marketplaceModuleConfig is the stack's module, read from the environment.
type marketplaceModuleConfig struct {
	OrgID, TenantID, ModuleID, SecretRef string
}

// marketplaceModuleConfigFromEnv returns nil when no module is configured. A
// partial or invalid configuration is an error the caller makes fatal: a stack
// that asked for a module and silently renewed nothing would stop the module
// 72 hours later with no explanation.
func marketplaceModuleConfigFromEnv(getenv func(string) string, rt marketplaceModuleSource, orgID string) (*marketplaceModuleConfig, error) {
	module := strings.TrimSpace(getenv(envMarketplaceOutcomeModule))
	tenant := strings.TrimSpace(getenv(envMarketplaceOutcomeTenant))
	ref := strings.TrimSpace(getenv(envMarketplaceEligibilityRef))
	if module == "" && tenant == "" && ref == "" {
		return nil, nil
	}
	if rt == nil {
		return nil, fmt.Errorf("%s is set but the AWS Marketplace licence source is not active; module renewal reads the AWS Marketplace contract", envMarketplaceOutcomeModule)
	}
	if _, ok := awsmp.ModuleEntitlementName(module); !ok || module == "fincrime" {
		return nil, fmt.Errorf("%s=%q is not a module this version licenses through AWS Marketplace (support_refund, payment_exception)", envMarketplaceOutcomeModule, module)
	}
	if tenant == "" || ref == "" || strings.TrimSpace(orgID) == "" {
		return nil, fmt.Errorf("%s needs %s and %s (set by the stack) and the deployment organization", envMarketplaceOutcomeModule, envMarketplaceOutcomeTenant, envMarketplaceEligibilityRef)
	}
	if !strings.HasPrefix(ref, "arn:aws:secretsmanager:") && !strings.HasPrefix(ref, "arn:aws-us-gov:secretsmanager:") && !strings.HasPrefix(ref, "arn:aws-cn:secretsmanager:") {
		return nil, fmt.Errorf("%s must be the stack's Secrets Manager ARN", envMarketplaceEligibilityRef)
	}
	return &marketplaceModuleConfig{OrgID: orgID, TenantID: tenant, ModuleID: module, SecretRef: ref}, nil
}

// marketplaceModuleSource is the licence read the loop needs; *awsmp.Runtime
// in production.
type marketplaceModuleSource interface {
	ReadModules(context.Context) (*awsmp.ModuleEntitlements, error)
	Lapsed() bool
}

// marketplaceModuleDB is the database the loop works through: one pinned
// connection per tick, so the session advisory lock and the writes share it.
type marketplaceModuleDB interface {
	Conn(ctx context.Context) (*sql.Conn, error)
}

type marketplaceModuleRenewer struct {
	cfg     marketplaceModuleConfig
	source  marketplaceModuleSource
	db      marketplaceModuleDB
	tracker awsmp.ModuleTracker
	now     func() time.Time
	logf    func(string, ...any)
	// renewGrant replaces the grant in its last 60 days; nil runs the image's
	// bootstrap binary (runBootstrapBinary).
	renewGrant func(ctx context.Context) (string, error)
	// discardConn drops a connection whose unlock failed; nil is discardConn.
	discardConn func(*sql.Conn)
}

const (
	mmLockSQL   = `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`
	mmUnlockSQL = `SELECT pg_advisory_unlock(hashtextextended($1, 0))`
	mmSeedSQL   = `SELECT n.module_id, a.created_at FROM hosted_module_authority_audit a
	 CROSS JOIN LATERAL jsonb_array_elements_text(a.event_json::jsonb -> 'named_modules') AS n(module_id)
	 WHERE a.org_id = $1 AND a.event_type = 'self_hosted_eligibility_renewed'
	   AND a.created_at > now() - interval '72 hours'`
	mmGrantSQL = `SELECT monthly_allowance, expires_at FROM hosted_outcome_module_grants
	 WHERE org_id = $1 AND tenant_id = $2 AND module_id = $3 AND deployment_mode = 'self_hosted'
	   AND eligibility_source = 'aws_marketplace' AND status = 'active' AND revoked_at IS NULL`
	mmRenewSQL  = `SELECT hosted_outcome_marketplace_renew_eligibility($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`
	mmRevokeSQL = `SELECT hosted_outcome_marketplace_revoke_eligibility($1,$2,$3,$4,$5,$6)`
)

func (r *marketplaceModuleRenewer) lockKey() string {
	return "axonflow:awsmp-module-renewal:" + r.cfg.OrgID + ":" + r.cfg.ModuleID
}

// tick takes the renewal lock, reads the contract once, acts on the verdict,
// and returns how long to wait before the next read. The yearly grant
// replacement runs after the lock is released: the bootstrap takes the same
// lock, so the stack's bootstrap and the agent never write the stack's
// authority key secret at once.
func (r *marketplaceModuleRenewer) tick(ctx context.Context) time.Duration {
	wait, grantExpires := r.lockedTick(ctx)
	if !grantExpires.IsZero() {
		r.replaceGrant(ctx, grantExpires)
	}
	return wait
}

// discardConn drops a pinned connection whose session lock state is unknown
// (the unlock failed), so the pool never hands it out holding the lock.
func discardConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

// lockedTick is one tick under the lock. A non-zero time means the grant
// expires then, inside the renewal window, and must be replaced.
func (r *marketplaceModuleRenewer) lockedTick(ctx context.Context) (time.Duration, time.Time) {
	conn, err := r.db.Conn(ctx)
	if err != nil {
		r.logf("⚠️ [licence] AWS Marketplace module %s: no database connection (%v); retrying in %s", r.cfg.ModuleID, err, marketplaceModuleRetryNoAnswer)
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	defer func() { _ = conn.Close() }()
	var locked bool
	if err := conn.QueryRowContext(ctx, mmLockSQL, r.lockKey()).Scan(&locked); err != nil {
		r.logf("⚠️ [licence] AWS Marketplace module %s: could not take the renewal lock (%v); retrying in %s", r.cfg.ModuleID, err, marketplaceModuleRetryNoAnswer)
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	if !locked {
		r.logf("[licence] AWS Marketplace module %s: another agent replica is renewing; re-checking in %s", r.cfg.ModuleID, marketplaceModuleRetryNoAnswer)
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	defer func() {
		var released bool
		err := conn.QueryRowContext(context.Background(), mmUnlockSQL, r.lockKey()).Scan(&released)
		if err != nil || !released {
			r.logf("⚠️ [licence] AWS Marketplace module %s: releasing the renewal lock failed (%v, released=%v); discarding the connection", r.cfg.ModuleID, err, released)
			discard := r.discardConn
			if discard == nil {
				discard = discardConn
			}
			discard(conn)
		}
	}()
	r.seed(ctx, conn)

	at := r.now().UTC()
	ents, err := r.source.ReadModules(ctx)
	if err != nil {
		ents = nil
		r.logf("[licence] AWS Marketplace module %s: contract read gave no answer (%v); the current eligibility stands until it expires", r.cfg.ModuleID, err)
	}
	verdict, refusal := r.tracker.Observe(at, r.cfg.ModuleID, ents, r.source.Lapsed())
	switch verdict {
	case awsmp.ModuleRenew:
		return r.renew(ctx, conn, at, ents)
	case awsmp.ModuleStop:
		r.revoke(ctx, conn, at, refusal)
		if refusal != nil && refusal.Reason == "core_lapsed" {
			// A renewed contract brings the module back within the hour.
			return marketplaceModuleRetryNoAnswer, time.Time{}
		}
		return marketplaceModuleRenewEvery, time.Time{}
	default:
		if refusal != nil {
			r.logf("[licence] AWS Marketplace module %s: %v; re-reading in %s before acting (a peer's read can hold the dimension briefly)", r.cfg.ModuleID, refusal, awsmp.ContentionTolerance)
			return awsmp.ContentionTolerance, time.Time{}
		}
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
}

// seed folds the named-module unions persisted by recent renewals (any
// replica's, or this process's before a restart) into the tracker. A failed
// read seeds nothing: the tracker still counts what this process has seen.
func (r *marketplaceModuleRenewer) seed(ctx context.Context, conn *sql.Conn) {
	rows, err := conn.QueryContext(ctx, mmSeedSQL, r.cfg.OrgID)
	if err != nil {
		r.logf("⚠️ [licence] AWS Marketplace module %s: could not read the persisted named-module union (%v)", r.cfg.ModuleID, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var module string
		var at time.Time
		if rows.Scan(&module, &at) == nil {
			r.tracker.SeenNamed(module, at)
		}
	}
}

func (r *marketplaceModuleRenewer) renew(ctx context.Context, conn *sql.Conn, at time.Time, ents *awsmp.ModuleEntitlements) (time.Duration, time.Time) {
	var allowance int64
	var grantExpires time.Time
	err := conn.QueryRowContext(ctx, mmGrantSQL, r.cfg.OrgID, r.cfg.TenantID, r.cfg.ModuleID).Scan(&allowance, &grantExpires)
	if errors.Is(err, sql.ErrNoRows) {
		r.logf("[licence] AWS Marketplace module %s: no module grant is recorded for tenant %s yet; the stack's bootstrap task records it (retrying in %s)", r.cfg.ModuleID, r.cfg.TenantID, marketplaceModuleRetryNoAnswer)
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	if err != nil {
		r.logf("⚠️ [licence] AWS Marketplace module %s: could not read its grant: %v (retrying in %s)", r.cfg.ModuleID, err, marketplaceModuleRetryNoAnswer)
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	if ents.CaseCeiling < allowance {
		// Fails closed: the receipt is not renewed and runs out.
		r.logf("❌ [licence] AWS Marketplace module %s: the contract's tier was downgraded to %s, which caps cases at %d a month, below this grant's %d; the module's eligibility is not renewed and stops within %s. Restore the tier on AWS Marketplace to keep it running",
			r.cfg.ModuleID, ents.Tier, ents.CaseCeiling, allowance, awsmp.ModuleEligibilityTTL)
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	expires := at.Add(awsmp.ModuleEligibilityTTL).Truncate(time.Microsecond)
	proof := awsmp.ModuleProofDigest(ents.LicenseArn, ents.NamedList(), r.cfg.ModuleID, expires)
	var outcome string
	err = conn.QueryRowContext(ctx, mmRenewSQL,
		r.cfg.OrgID, r.cfg.TenantID, r.cfg.ModuleID, r.cfg.OrgID, proof, r.cfg.SecretRef,
		ents.CaseCeiling, expires, marketplaceModuleRenewalActor, "awsmp-renew:"+proof,
		// Only this read's names, dated by this renewal: re-persisting the
		// union would re-date a module seen once and keep it counting forever.
		pq.Array(ents.NamedList())).Scan(&outcome)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "P0002" {
			r.logf("[licence] AWS Marketplace module %s: no module grant is recorded for tenant %s yet; the stack's bootstrap task records it (retrying in %s)", r.cfg.ModuleID, r.cfg.TenantID, marketplaceModuleRetryNoAnswer)
		} else {
			r.logf("⚠️ [licence] AWS Marketplace module %s: eligibility renewal failed: %v (retrying in %s)", r.cfg.ModuleID, err, marketplaceModuleRetryNoAnswer)
		}
		return marketplaceModuleRetryNoAnswer, time.Time{}
	}
	r.logf("[licence] AWS Marketplace module %s: eligibility %s until %s", r.cfg.ModuleID, outcome, expires.Format(time.RFC3339))
	if grantExpires.Sub(at) < marketplaceGrantRenewWindow {
		return marketplaceModuleRenewEvery, grantExpires
	}
	return marketplaceModuleRenewEvery, time.Time{}
}

// replaceGrant runs the yearly renewal: the bootstrap replaces a grant in its
// last 60 days. A failure is logged and retried on the next daily tick; the
// grant itself still runs until it expires.
func (r *marketplaceModuleRenewer) replaceGrant(ctx context.Context, grantExpires time.Time) {
	run := r.renewGrant
	if run == nil {
		run = runBootstrapBinary
	}
	out, err := run(ctx)
	if err != nil {
		r.logf("⚠️ [licence] AWS Marketplace module %s: its grant expires %s and the yearly renewal failed: %v %s (retrying tomorrow)", r.cfg.ModuleID, grantExpires.Format(time.RFC3339), err, out)
		return
	}
	var result struct {
		Outcome string `json:"outcome"`
	}
	if json.Unmarshal([]byte(out), &result) != nil || (result.Outcome != "installed" && result.Outcome != "replaced") {
		r.logf("⚠️ [licence] AWS Marketplace module %s: its grant expires %s and the yearly renewal did not replace it: %s (retrying tomorrow)", r.cfg.ModuleID, grantExpires.Format(time.RFC3339), out)
		return
	}
	r.logf("[licence] AWS Marketplace module %s: grant renewed (it expired %s): %s", r.cfg.ModuleID, grantExpires.Format(time.RFC3339), out)
}

// runBootstrapBinary runs the image's bootstrap with the agent's own
// environment (module, tenant, references, platform-admin DSN) as the agent's
// act. It answers the binary's last output line.
func runBootstrapBinary(ctx context.Context) (string, error) {
	if _, err := os.Stat(marketplaceBootstrapBinary); err != nil {
		return "", fmt.Errorf("this image carries no %s", marketplaceBootstrapBinary)
	}
	ctx, cancel := context.WithTimeout(ctx, marketplaceBootstrapTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, marketplaceBootstrapBinary)
	cmd.Env = append(os.Environ(), "AXONFLOW_MARKETPLACE_BOOTSTRAP_ACTOR="+marketplaceGrantRenewalActor,
		"AXONFLOW_MARKETPLACE_BOOTSTRAP_MODE=install")
	raw, err := cmd.CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	return lines[len(lines)-1], err
}

func (r *marketplaceModuleRenewer) revoke(ctx context.Context, conn *sql.Conn, at time.Time, refusal *awsmp.ModuleRefusal) {
	reason := "aws_marketplace_refused"
	if refusal != nil {
		reason = refusal.Reason
	}
	var outcome string
	err := conn.QueryRowContext(ctx, mmRevokeSQL,
		r.cfg.OrgID, r.cfg.TenantID, r.cfg.ModuleID, reason, marketplaceModuleRenewalActor,
		fmt.Sprintf("awsmp-revoke:%s:%d", r.cfg.ModuleID, at.UnixNano())).Scan(&outcome)
	if err != nil {
		r.logf("⚠️ [licence] AWS Marketplace module %s: revoking eligibility failed: %v; it still expires on its own within %s", r.cfg.ModuleID, err, awsmp.ModuleEligibilityTTL)
		return
	}
	r.logf("❌ [licence] AWS Marketplace module %s stopped: %v (eligibility %s)", r.cfg.ModuleID, refusal, outcome)
}

// run ticks until ctx ends.
func (r *marketplaceModuleRenewer) run(ctx context.Context) {
	for {
		wait := r.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// startMarketplaceModuleRenewal starts the loop when the stack configures a
// module. A configured module with no usable platform-admin pool is fatal: the
// module would stop 72 hours later with nothing in the log at the cause.
func startMarketplaceModuleRenewal(ctx context.Context, getenv func(string) string, rt *awsmp.Runtime) {
	var source marketplaceModuleSource
	orgID := ""
	if rt != nil {
		source, orgID = rt, rt.OrgID
	}
	cfg, err := marketplaceModuleConfigFromEnv(getenv, source, orgID)
	if err != nil {
		log.Fatalf("❌ AWS Marketplace module: %v", err)
	}
	if cfg == nil {
		return
	}
	adminDB, adminErr := OpenPlatformAdminConnection(ctx, 3)
	RequirePlatformAdminPoolOrFatal("AWSMP-MODULE-RENEWAL", adminDB, adminErr)
	if adminErr != nil || adminDB == nil {
		log.Fatalf("❌ AWS Marketplace module %s: the platform-admin database pool is required to renew its eligibility (%v)", cfg.ModuleID, adminErr)
	}
	r := &marketplaceModuleRenewer{cfg: *cfg, source: source, db: adminDB, now: time.Now, logf: log.Printf}
	log.Printf("[licence] AWS Marketplace module %s: renewing eligibility for tenant %s from the contract", cfg.ModuleID, cfg.TenantID)
	go r.run(ctx)
}
