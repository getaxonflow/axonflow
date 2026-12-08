// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"log"

	"axonflow/platform/agent/license"
)

// dailyLimitForTenant resolves the per-tenant daily write-quota for the
// community-saas daily-cap check. The flow:
//
//  1. If the request resolved to a SaaS Plugin tier (EffectiveTier is one
//     of Free / Pro / Premium), use that tier's `DailyEventQuota` from
//     the typed `TierLimits` struct. The locked numbers per
//     PRD_TENANT_DURABILITY_AND_CLAIM (V1 Plugin Pro umbrella #1958) are
//     Free=200, Pro=2,000, Premium=5,000.
//
//  2. Otherwise (no tier resolution happened — e.g. self-hosted callers
//     hitting the same path, or a community build with the SaaS path
//     short-circuited), fall back to the legacy `COMMUNITY_SAAS_DAILY_LIMIT`
//     env var (default 500). This preserves backward compat for operators
//     running their own community-saas stacks (e.g. the perf-testing rig
//     that needs an explicit cap).
//
// `client == nil` is defensively handled — falls through to the env-var
// path. In practice the daily-cap call site only fires when auth has
// already produced a non-nil Client.
func dailyLimitForTenant(client *Client) int {
	if client != nil && client.EffectiveTier != "" {
		return dailyLimitForTier(client.EffectiveTier)
	}
	return dailyLimitForTier("")
}

// dailyLimitForTier resolves the daily quota by tier string alone.
// Used by the MCP server path (umbrella #1958 + #1976) where the
// session struct carries tier as a string but doesn't reconstruct a
// full *Client. Same semantics as dailyLimitForTenant otherwise: -1
// or 0 falls through to the env-var fallback.
func dailyLimitForTier(tier string) int {
	const envFallbackDefault = 500

	// #5215: on a Hosted deployment with Hosted Free on, the Free tier's
	// daily allowance is AXONFLOW_HOSTED_FREE_DAILY_EVENTS (1,000 at launch),
	// counted in governed events (enforceCommunitySaasDailyCap,
	// enforceMCPSessionLimits), not the license constant.
	if tier == string(license.TierFree) && hostedFreeEnabled() {
		return hostedFreeDailyEvents()
	}
	if tier != "" {
		limits := license.GetTierLimits(license.Tier(tier))
		if limits.DailyEventQuota > 0 {
			return limits.DailyEventQuota
		}
	}
	return getEnvInt("COMMUNITY_SAAS_DAILY_LIMIT", envFallbackDefault)
}

// minuteLimitForTenant returns the per-minute burst rate limit for a
// community-SaaS tenant. Free=25/min, Pro=200/min, Premium=200/min.
// The pre-bcrypt rate limiter in auth.go runs at the Pro ceiling
// (200/min) to prevent CPU exhaustion; this function supplies the
// tier-specific threshold enforced post-auth.
func minuteLimitForTenant(client *Client) int {
	if client != nil && client.HostedPlan != nil {
		return minuteLimitForPlan(client.HostedPlan, client.EffectiveTier)
	}
	if client != nil && client.EffectiveTier != "" {
		return minuteLimitForTier(client.EffectiveTier)
	}
	return minuteLimitForTier("")
}

// minuteLimitForSession is the per-minute limit of an MCP session: its paid
// plan's burst when the request was admitted under one (#5177), else its
// tier's.
func minuteLimitForSession(session *mcpSession) int {
	if session != nil && session.client != nil && session.client.HostedPlan != nil {
		return minuteLimitForPlan(session.client.HostedPlan, session.tier)
	}
	if session == nil {
		return minuteLimitForTier("")
	}
	return minuteLimitForTier(session.tier)
}

func minuteLimitForTier(tier string) int {
	switch license.Tier(tier) {
	case license.TierHostedStarter:
		return positiveMinuteLimit("COMMUNITY_SAAS_MINUTE_LIMIT_PRO", 200)
	default:
		return positiveMinuteLimit("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", 25)
	}
}

// positiveMinuteLimit reads a per-minute limit. A configured value of zero or
// less is a misconfiguration, never "unlimited" or "refuse everything": it is
// logged and the default applies (master R3 round 2 on #4879).
func positiveMinuteLimit(name string, def int) int {
	if v := getEnvInt(name, def); v > 0 {
		return v
	}
	log.Printf("[CSAAS-RL] %s is not a positive number; using the default %d/min", name, def)
	return def
}
