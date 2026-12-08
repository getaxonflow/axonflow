// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// Per-tenant Hosted plan resolution (#5177).
//
// Before #5177 a paid Hosted tenant was metered against ONE fleet-wide
// allowance: AXONFLOW_HOSTED_INCLUDED_EVENTS governed events a month and
// COMMUNITY_SAAS_MINUTE_LIMIT_PRO governed requests a minute, read from the
// environment at every call site. The only paid authority was an active,
// paid-up hosted_subscriptions row, which Stripe alone writes.
//
// A hostedPlan is the allowance ONE tenant is metered against, resolved per
// request from the database (never from a process cache: a cancellation, an
// expiry or a revocation takes effect on the next request). The sources, in
// precedence order:
//
//  1. an operator-issued grant in force (community-saas/216
//     hosted_plan_grants: not revoked, expires_at in the future), which
//     carries its own allowance;
//  2. an active, paid-up subscription, metered against its plan's configured
//     values (hosted_subscriptions.plan: Hosted Starter, Team or Scale, #5214;
//     hosted_plan_catalog.go);
//  3. nothing: no paid access (nil plan).
//
// A later paid tier with its own allowance is a new source feeding the same
// struct; the call sites read the plan, not the environment.

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"axonflow/platform/agent/license"
	"axonflow/platform/agent/rls"
	logutil "axonflow/platform/shared/logger"
)

const (
	hostedPlanStarter  = "hosted_starter"
	hostedPlanInternal = "internal"

	hostedPlanSourceSubscription = "subscription"
	hostedPlanSourceGrant        = "grant"
)

// hostedPlan is one tenant's paid Hosted allowance in force.
type hostedPlan struct {
	// Name is the plan's wire name: hostedPlanStarter, or a grant's plan
	// (hostedPlanInternal).
	Name string
	// Source says what authorised it: hostedPlanSourceSubscription or
	// hostedPlanSourceGrant.
	Source string
	// MonthlyEvents is the governed events allowed per calendar month (UTC).
	MonthlyEvents int64
	// BurstPerMinute is the governed requests allowed per minute.
	BurstPerMinute int
	// GrantID and ExpiresAt describe a grant; empty and nil for a
	// subscription.
	GrantID   string
	ExpiresAt *time.Time
	// Cases, Seats and RetentionDays are the plan's other limits (#5214); a
	// grant takes them from the largest configured plan
	// (hostedGrantPlanShape). PriceUSDMonthly is the subscription's list
	// price, empty for a grant.
	Cases           int64
	Seats           int64
	RetentionDays   int64
	PriceUSDMonthly string
}

// hostedStarterPlanFromEnvironment is the Hosted Starter subscription's plan:
// the fleet-wide values every subscriber shares.
func hostedStarterPlanFromEnvironment() *hostedPlan {
	return &hostedPlan{
		Name:           hostedPlanStarter,
		Source:         hostedPlanSourceSubscription,
		MonthlyEvents:  hostedMonthlyAllowance(),
		BurstPerMinute: minuteLimitForTier(string(license.TierHostedStarter)),
	}
}

// resolveHostedPlan returns the tenant's plan in force, or nil when the tenant
// has no paid Hosted access. One statement under the tenant's RLS scope reads
// both sources, so a grant and a subscription are seen at the same instant.
func resolveHostedPlan(ctx context.Context, db *sql.DB, tenantID string) (*hostedPlan, error) {
	if db == nil {
		return nil, errors.New("hosted entitlement database unavailable")
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var (
		grantID, planName sql.NullString
		monthly, burst    sql.NullInt64
		expiresAt         sql.NullTime
		subscribedPlan    sql.NullString
	)
	err := rls.WithOrgScope(lookupCtx, db, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(lookupCtx, `
			SELECT g.grant_id::text, g.plan, g.monthly_events, g.burst_per_minute, g.expires_at,
			       (SELECT s.plan FROM hosted_subscriptions s
			         WHERE s.tenant_id = $1 AND s.status = 'active' AND s.paid_until > NOW())
			  FROM (SELECT 1) AS one
			  LEFT JOIN hosted_plan_grants g
			    ON g.tenant_id = $1 AND g.revoked_at IS NULL AND g.expires_at > NOW()`, tenantID).
			Scan(&grantID, &planName, &monthly, &burst, &expiresAt, &subscribedPlan)
	})
	if err != nil {
		return nil, err
	}
	if grantID.Valid {
		if !monthly.Valid || monthly.Int64 <= 0 || !burst.Valid || burst.Int64 <= 0 {
			// The migration's CHECKs make this unreachable; a grant whose
			// allowance cannot be read is refused rather than read as
			// unlimited or as zero.
			return nil, errors.New("hosted plan grant has no readable allowance")
		}
		expires := expiresAt.Time.UTC()
		plan := &hostedPlan{
			Name:           planName.String,
			Source:         hostedPlanSourceGrant,
			MonthlyEvents:  monthly.Int64,
			BurstPerMinute: int(burst.Int64),
			GrantID:        grantID.String,
			ExpiresAt:      &expires,
		}
		hostedGrantPlanShape(plan)
		return plan, nil
	}
	if subscribedPlan.Valid {
		return hostedSubscriptionPlan(subscribedPlan.String), nil
	}
	return nil, nil
}

// hostedTenantHasPaidPlan reports whether a plan is in force for the tenant:
// an operator-issued grant or an active paid subscription. Either brings its
// tenant inside the paid gate even when the tenant is outside the rollout
// cohort (hostedPaidGateAppliesToTenant): the tenant paid for, or was granted,
// a plan, and outside the gate it would be metered as Free instead.
func hostedTenantHasPaidPlan(ctx context.Context, db *sql.DB, tenantID string) (bool, error) {
	plan, err := resolveHostedPlan(ctx, db, tenantID)
	if err != nil {
		return false, err
	}
	return plan != nil, nil
}

// minuteLimitForPlan is the per-minute limit of a tenant whose plan is known,
// falling back to the tier's when it is not.
func minuteLimitForPlan(plan *hostedPlan, tier string) int {
	if plan != nil && plan.BurstPerMinute > 0 {
		return plan.BurstPerMinute
	}
	return minuteLimitForTier(tier)
}

// monthlyAllowanceForPlan is the monthly governed-event allowance of a tenant
// whose plan is known, falling back to the fleet-wide value when it is not.
func monthlyAllowanceForPlan(plan *hostedPlan) int64 {
	if plan != nil && plan.MonthlyEvents > 0 {
		return plan.MonthlyEvents
	}
	return hostedMonthlyAllowance()
}

// =============================================================================
// The pre-authentication ceiling
// =============================================================================
//
// Authenticate's per-credential limiter runs BEFORE bcrypt (auth.go), keyed on
// the presented client id, at COMMUNITY_SAAS_MINUTE_LIMIT. Every request the
// tenant sends is counted there, and the per-minute limit its plan or tier
// sets is checked after authentication against that same count. So when the
// pre-authentication ceiling is BELOW a tenant's effective burst, the tenant's
// own limit is unreachable: it is refused at the lower number, with a
// pre-authentication 429 that names neither its plan nor its tier. On Hosted
// the deployment ran with a ceiling of 20 against a Hosted Starter burst of
// 25, so a plugin user (three POSTs per governed tool call) was held to about
// six tool calls a minute.
//
// The rule this enforces: the ceiling for a credential is never below that
// tenant's effective burst, and is hostedPreAuthBurstMultiple times it, so
// the requests around each governed call do not spend the governed limit.
//
//   - Every credential: at least the Free tier's burst
//     (COMMUNITY_SAAS_MINUTE_LIMIT_FREE), the lowest any authenticated tenant
//     is metered against.
//   - A paid tenant: at least its plan's burst - a grant's burst_per_minute,
//     or the fleet-wide Hosted Starter burst for a subscriber.
//
// The limiter cannot read the tenant's plan per request: nothing is
// authenticated yet, so a flood of made-up client ids would buy one database
// read each. It reads a periodically refreshed in-memory set of the paid
// tenants instead (csaas_hosted_plan_burst_ceilings: tenant id and ceiling,
// nothing else). A new grant or subscription reaches the set within
// hostedPlanCeilingRefresh, and a revoked or lapsed one leaves it within the
// same bound; until then the tenant has the Free floor, never less. The set
// only ever RAISES the ceiling; the entitlement and the plan's own limits are
// still read per request after the credential is checked.

const hostedPlanCeilingRefresh = 60 * time.Second

// hostedPlanCeilingStarter marks a subscriber in the set: its ceiling is the
// fleet-wide Hosted Starter burst, read when the limit is asked for so an
// environment change applies without a reload.
const hostedPlanCeilingStarter = 0

var hostedPlanCeilings = struct {
	mu         sync.RWMutex
	byTenant   map[string]int
	loadedAt   time.Time
	refreshing bool
	// load is the reader; a test replaces it.
	load func(ctx context.Context) (map[string]int, error)
}{load: loadHostedPlanCeilings}

func loadHostedPlanCeilings(ctx context.Context) (map[string]int, error) {
	if authDB == nil {
		return nil, errors.New("hosted plan ceilings: no database")
	}
	rows, err := authDB.QueryContext(ctx, `SELECT tenant_id, burst_per_minute, plan FROM csaas_hosted_plan_burst_ceilings()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ceilings := map[string]int{}
	for rows.Next() {
		var tenantID string
		var burst sql.NullInt64
		var plan sql.NullString
		if err := rows.Scan(&tenantID, &burst, &plan); err != nil {
			return nil, err
		}
		ceilings[tenantID] = hostedPlanCeilingStarter
		switch {
		case burst.Valid && burst.Int64 > 0:
			// A grant: its own burst.
			ceilings[tenantID] = int(burst.Int64)
		case plan.Valid && plan.String != hostedPlanStarter:
			// A Team or Scale subscription (#5214): its plan's configured
			// burst, read at this refresh. Starter keeps the marker, read when
			// the limit is asked for.
			if b := hostedSubscriptionPlan(plan.String).BurstPerMinute; b > 0 {
				ceilings[tenantID] = b
			}
		}
	}
	return ceilings, rows.Err()
}

// refreshHostedPlanCeilingsIfStale starts one background refresh when the set
// is older than hostedPlanCeilingRefresh. It never blocks the request: until
// the first load completes, every tenant has the Free floor.
func refreshHostedPlanCeilingsIfStale() {
	// The common case, a fresh set, takes only the read lock, so concurrent
	// requests do not serialise on the write lock to learn nothing is due.
	hostedPlanCeilings.mu.RLock()
	fresh := hostedPlanCeilings.refreshing || time.Since(hostedPlanCeilings.loadedAt) < hostedPlanCeilingRefresh
	hostedPlanCeilings.mu.RUnlock()
	if fresh {
		return
	}
	// Re-checked under the write lock: another request may have started the
	// refresh between the two locks.
	hostedPlanCeilings.mu.Lock()
	if hostedPlanCeilings.refreshing || time.Since(hostedPlanCeilings.loadedAt) < hostedPlanCeilingRefresh {
		hostedPlanCeilings.mu.Unlock()
		return
	}
	hostedPlanCeilings.refreshing = true
	load := hostedPlanCeilings.load
	hostedPlanCeilings.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ceilings, err := load(ctx)
		hostedPlanCeilings.mu.Lock()
		defer hostedPlanCeilings.mu.Unlock()
		hostedPlanCeilings.refreshing = false
		// A failed load keeps the previous set and is retried after the same
		// interval, so a database outage does not turn into a read per request.
		hostedPlanCeilings.loadedAt = time.Now()
		if err != nil {
			log.Printf("[CSAAS-RL] hosted plan ceilings refresh failed: %s", logutil.Sanitize(err.Error()))
			return
		}
		hostedPlanCeilings.byTenant = ceilings
	}()
}

// hostedPreAuthBurstMultiple is how far the pre-authentication ceiling sits
// above the burst a tenant is metered against after authentication (master
// ruling, v11.11.0 re-cut). The pre-authentication limiter counts EVERY
// request the credential sends, and a plugin sends about three per governed
// tool call (the check, the audit, a read), so a ceiling equal to the burst
// held a Free tenant at 25/min to about eight governed calls a minute. At 4x
// the governed per-minute limit, checked after authentication on its own
// count, is the limit the tenant meets: Free 25 -> 100, Starter 120 -> 480,
// Team 750 -> 3,000, Scale 5,000 -> 20,000, a grant 4x its burst. The failed
// credential budget (hostedFailedAuthLimit) stays at the base: the raise is
// spent only by requests that pass the credential check.
const hostedPreAuthBurstMultiple = 4

// hostedPreAuthMinuteLimit is the pre-authentication per-credential ceiling
// for clientID: base, raised to hostedPreAuthBurstMultiple times the Free
// burst for every credential, and to that multiple of the tenant's plan burst
// for a paid tenant in the set. On a Community SaaS deployment only;
// elsewhere base is returned unchanged.
func hostedPreAuthMinuteLimit(clientID string, base int) int {
	if !isCommunitySaasMode() {
		return base
	}
	ceiling := base
	if free := hostedPreAuthBurstMultiple * minuteLimitForTier(string(license.TierFree)); free > ceiling {
		ceiling = free
	}
	if os.Getenv("AXONFLOW_HOSTED_PAID_GATE") != "enforce" {
		// Without the paid gate no tenant is metered as paid.
		return ceiling
	}
	refreshHostedPlanCeilingsIfStale()
	hostedPlanCeilings.mu.RLock()
	planCeiling, paid := hostedPlanCeilings.byTenant[strings.TrimSpace(clientID)]
	hostedPlanCeilings.mu.RUnlock()
	if paid {
		if planCeiling == hostedPlanCeilingStarter {
			planCeiling = minuteLimitForTier(string(license.TierHostedStarter))
		}
		planCeiling *= hostedPreAuthBurstMultiple
		if planCeiling > ceiling {
			ceiling = planCeiling
		}
	}
	return ceiling
}
