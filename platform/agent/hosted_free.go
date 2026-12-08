// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// Hosted Free (#5215): a tenant with no paid plan may use Hosted before paying.
//
// Before #5215, with the paid gate enforcing, every governed call from a
// tenant without a plan was refused 402. With AXONFLOW_HOSTED_FREE_DAILY_EVENTS
// above zero such a tenant is admitted as Hosted Free instead, on the
// existing non-paid path: the Free tier's per-minute limit
// (COMMUNITY_SAAS_MINUTE_LIMIT_FREE, every call counted) and the per-tenant
// daily counter, which for a Free tenant counts only governed events (the
// metered routes, and check_policy / check_output on MCP), up to the daily
// allowance. At the allowance the tenant gets the at-limit envelope
// (hosted_limit_envelope.go, limit_type daily_quota): AxonFlow stops governing
// it until the UTC day resets or it upgrades; it is never bricked.
//
// Free covers Basic-credential clients (plugins, SDKs, HTTP). The public MCP
// connector keeps its own trial-or-402 rule, and case workflows (the Portal's
// outcomes routes) stay paid. AXONFLOW_HOSTED_FREE_DAILY_EVENTS=0 restores the
// 402: it is the rollback switch.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"

	"axonflow/platform/agent/license"
	"axonflow/platform/agent/rls"
	logutil "axonflow/platform/shared/logger"
)

const (
	hostedPlanFree        = "free"
	hostedFreeDailyEnv    = "AXONFLOW_HOSTED_FREE_DAILY_EVENTS"
	hostedFreeDisplayName = "Hosted Free"
)

// hostedFreeDailyEvents is the Free daily allowance, 0 when Hosted Free is
// off (unset, zero or not a number: off, never unlimited).
func hostedFreeDailyEvents() int {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(hostedFreeDailyEnv)))
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// hostedFreeEnabled reports whether a Community SaaS deployment admits
// tenants with no plan as Hosted Free.
func hostedFreeEnabled() bool {
	return isCommunitySaasMode() && hostedFreeDailyEvents() > 0
}

// hostedFreeLimitEnvelope is the at-limit envelope of the Free daily
// allowance.
func hostedFreeLimitEnvelope(ctx context.Context, tenantID string, limit int) hostedLimitEnvelope {
	return newHostedLimitEnvelope(ctx, tenantID, hostedPlanFree, hostedFreeDisplayName,
		LimitTypeDailyQuota, hostedLimitPeriodDay, int64(limit))
}

// hostedFreeDailyBody is the Free daily envelope plus the fields the daily
// quota answer always carried (tier, window, remaining, upgrade), so a
// client reading either shape keeps working. Like the paid envelope it has no
// resets_at: a plugin would stamp it as its throttle and not see an upgrade
// until midnight.
func hostedFreeDailyBody(env hostedLimitEnvelope, tier string) map[string]any {
	body := env.Body("hosted_daily_limit_reached")
	body["tier"] = tier
	body["window"] = "daily_utc"
	body["remaining"] = 0
	body["upgrade"] = map[string]any{"tier": string(license.TierHostedStarter), "compare_url": env.UpgradeURL}
	return body
}

// hostedFreeAdmit admits n governed events for a Hosted Free tenant, in
// authentication (and in the AuthZEN batch's handler meter, n = its entries),
// the way the paid ledger admits under its lock (master R3 on #5229):
//  1. the Free per-minute limit (COMMUNITY_SAAS_MINUTE_LIMIT_FREE, 25) first,
//     on the tier key the per-route check uses, one slot per event. A call it
//     refuses never reaches step 2, so it consumes no daily allowance. Routes
//     that authenticate in their own handler (/api/request, the legacy MCP
//     routes) run no per-route minute check, so this is their only one;
//  2. then the daily allowance, all or none (hostedFreeDailyReserver): n
//     events are counted only if all n fit, so a refused call or batch counts
//     nothing and concurrent calls never overshoot.
//
// Past the allowance it returns the at-limit refusal, which every caller of
// Authenticate renders as it renders the paid monthly limit
// (writeHostedMonthlyLimitReached, writeMCPMonthlyLimitReached: the envelope
// carries limit_type daily_quota). A counter that cannot be read refuses 503,
// as the daily quota always has.
func hostedFreeAdmit(ctx context.Context, tenantID string, n int) *CommunitySaasAuthError {
	if n < 1 {
		n = 1
	}
	perMinute := minuteLimitForTier(string(license.TierFree))
	for i := 0; i < n; i++ {
		if checkRateLimitRedis(ctx, tierMinuteKey(tenantID), perMinute) != nil {
			return hostedReservationRefusal(errHostedMinuteLimitReached, tenantID, perMinute)
		}
	}
	limit := hostedFreeDailyEvents()
	dailyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	admitted, err := hostedFreeDailyReserver(dailyCtx, tenantID, n, limit, authDB)
	if err != nil {
		log.Printf("[CSAAS-RL] daily_quota_backend_unavailable tenant=%s error=%v", logutil.Sanitize(tenantID), err)
		return &CommunitySaasAuthError{StatusCode: http.StatusServiceUnavailable, Code: "hosted_meter_unavailable",
			Message: "Daily quota service temporarily unavailable"}
	}
	if !admitted {
		log.Printf("[CSAAS-RL] daily_quota hosted_free tenant=%s limit=%d", logutil.Sanitize(tenantID), limit)
		env := hostedFreeLimitEnvelope(ctx, tenantID, limit)
		return &CommunitySaasAuthError{StatusCode: http.StatusTooManyRequests, Code: "hosted_monthly_limit_reached",
			Message: env.Message(), TenantID: tenantID, LimitEnvelope: &env, RetryAfter: "300"}
	}
	return nil
}

// hostedFreeDailyReserver is the seam tests use; production reserves on
// the per-tenant daily counter.
var hostedFreeDailyReserver = reserveHostedFreeDaily

// hostedFreeDailyScript reserves n on the day key only if the total stays
// within the allowance: all or none, atomically (one script).
var hostedFreeDailyScript = redis.NewScript(`
local c = tonumber(redis.call('GET', KEYS[1]) or '0')
local n = tonumber(ARGV[1])
if c + n > tonumber(ARGV[2]) then return {0, c} end
local v = redis.call('INCRBY', KEYS[1], n)
if v == n then redis.call('EXPIRE', KEYS[1], 90000) end
return {1, v}`)

// reserveHostedFreeDaily counts n events on the same per-tenant daily counter
// the Free status reads (hostedFreeUsedToday): Redis when configured, else
// community_saas_daily_usage under the tenant's scope (the 198 pattern).
// It reports false, counting nothing, when the n would pass the allowance.
func reserveHostedFreeDaily(ctx context.Context, tenantID string, n, limit int, db *sql.DB) (bool, error) {
	if n < 1 || limit < 1 || n > limit {
		return false, nil
	}
	if redisClient != nil {
		key := fmt.Sprintf("csaas:daily:%s:%s", tenantID, time.Now().UTC().Format("20060102"))
		res, err := hostedFreeDailyScript.Run(ctx, redisClient, []string{key}, n, limit).Result()
		if err == nil {
			if vals, ok := res.([]interface{}); ok && len(vals) == 2 {
				admitted, _ := vals[0].(int64)
				return admitted == 1, nil
			}
		}
		log.Printf("[CSAAS-RL] Hosted Free daily reserve on Redis failed for %s (%v); using the database", logutil.Sanitize(tenantID), err)
	}
	if db == nil {
		return false, ErrDatabaseUnavailable
	}
	admitted := false
	err := rls.WithOrgScope(ctx, db, tenantID, func(tx *sql.Tx) error {
		var total int
		err := tx.QueryRowContext(ctx, `
			INSERT INTO community_saas_daily_usage (tenant_id, day, req_count)
			VALUES ($1, CURRENT_DATE, $2)
			ON CONFLICT (tenant_id, day) DO UPDATE
			   SET req_count = community_saas_daily_usage.req_count + EXCLUDED.req_count
			 WHERE community_saas_daily_usage.req_count + EXCLUDED.req_count <= $3
			RETURNING req_count`, tenantID, n, limit).Scan(&total)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		admitted = true
		return nil
	})
	return admitted, err
}

// isFreeDaily reports whether an envelope is the Hosted Free daily limit.
func (e hostedLimitEnvelope) isFreeDaily() bool {
	return e.PlanName == hostedPlanFree && e.LimitType == LimitTypeDailyQuota
}

// hostedLimitBody is the at-limit body of an envelope: the Free daily shape
// (hostedFreeDailyBody) or the paid monthly one.
func hostedLimitBody(e hostedLimitEnvelope) map[string]any {
	if e.isFreeDaily() {
		return hostedFreeDailyBody(e, string(license.TierFree))
	}
	return e.Body("hosted_monthly_limit_reached")
}

// writeHostedFreeDailyLimitReachedJSONRPC is the MCP server's Free daily
// refusal (enforceMCPSessionLimits): the paid monthly JSON-RPC shape, -32043,
// with the Free envelope.
func writeHostedFreeDailyLimitReachedJSONRPC(w http.ResponseWriter, id interface{}, tenantID string, limit int) {
	log.Printf("[CSAAS-RL] daily_quota hosted_free mcp tenant=%s limit=%d", logutil.Sanitize(tenantID), limit)
	env := hostedFreeLimitEnvelope(context.Background(), tenantID, limit)
	writeMCPMonthlyLimitReached(w, id, &env)
}
