// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// The at-limit envelope (#5214, operator ruling 2026-12-08). At a plan limit
// (a paid plan's monthly governed events, or the Free daily cap) AxonFlow
// blocks nothing: it stops governing and metering that tenant until the
// period resets or the tenant upgrades. The client keeps running its calls
// with a warning (each plugin's local seatbelt still applies). Routes where
// AxonFlow itself runs the work (/api/request, /api/v1/process and the other
// proxied routes, /mcp/resources/query, /mcp/tools/execute) keep answering
// with this envelope and their work waits: the server never runs unmetered
// work past a limit, and the message there says the request was not run
// (WorkWaits).
//
// The wire shape keeps every field a shipped plugin reads to recognise a
// limit, so no plugin blocks on it: HTTP 429, the X-Axonflow-Tier-Limit
// header, `limit_type` (monthly_governed_events or daily_quota: the Claude
// Code plugin 1.16.2 degrades only for those and the per-minute types, and
// DENIES any other), `error` and, on MCP, JSON-RPC -32043. It adds
// limit_reached, mode, plan, limit, limit_reached_at, period_resets_at and
// upgrade_url. The reset is deliberately NOT named `resets_at`: a plugin
// stamps that as its local throttle deadline and would not call again until
// the period ends, so an upgrade would go unseen for up to a month.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	hostedLimitModeUngoverned = "ungoverned_until_reset"
	hostedLimitPeriodMonth    = "month"
	hostedLimitPeriodDay      = "day"
)

// hostedLimitPeriodEnd is when the period containing now ends: the next UTC
// month or the next UTC day.
func hostedLimitPeriodEnd(period string, now time.Time) time.Time {
	now = now.UTC()
	if period == hostedLimitPeriodDay {
		return time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	}
	return time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
}

// hostedLimitReachedAt records, per tenant and period, when the tenant first
// reached its limit, and returns that time. Redis when the deployment has it
// (shared by every agent task, SET NX), else this task's memory (the first
// time this task saw it). It is shown to people, never an input to any
// decision, so a lost write costs nothing. No count of ungoverned calls is
// kept: the plugins stop calling while their local throttle holds, so a
// server count would be misleading (master ruling 2026-12-08).
var hostedLimitHitMemory = struct {
	sync.Mutex
	at map[string]time.Time
}{at: map[string]time.Time{}}

func hostedLimitHitKey(tenantID, period string, now time.Time) string {
	now = now.UTC()
	stamp := now.Format("2006-01")
	if period == hostedLimitPeriodDay {
		stamp = now.Format("2006-01-02")
	}
	return "hosted:limit_reached_at:" + tenantID + ":" + stamp
}

func recordHostedLimitReached(ctx context.Context, tenantID, period string, now time.Time) time.Time {
	key := hostedLimitHitKey(tenantID, period, now)
	now = now.UTC().Truncate(time.Second)
	if redisClient != nil {
		rctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		ttl := time.Until(hostedLimitPeriodEnd(period, now)) + 24*time.Hour
		if _, err := redisClient.SetNX(rctx, key, now.Unix(), ttl).Result(); err == nil {
			if v, err := redisClient.Get(rctx, key).Result(); err == nil {
				if sec, perr := strconv.ParseInt(v, 10, 64); perr == nil {
					return time.Unix(sec, 0).UTC()
				}
			}
		}
	}
	hostedLimitHitMemory.Lock()
	defer hostedLimitHitMemory.Unlock()
	if at, ok := hostedLimitHitMemory.at[key]; ok {
		return at
	}
	if len(hostedLimitHitMemory.at) > 100000 {
		// Bounded: a period's keys are only ever read in that period.
		hostedLimitHitMemory.at = map[string]time.Time{}
	}
	hostedLimitHitMemory.at[key] = now
	return now
}

// hostedUpgradeURL is where a tenant at its limit upgrades: the Hosted
// Portal's start page, or the public pricing page when no Portal is set.
func hostedUpgradeURL() string {
	if base, err := hostedPortalPublicBaseURL(); err == nil && base != "" {
		return base + "/hosted/start"
	}
	return "https://getaxonflow.com/saas-pricing/"
}

// hostedLimitEnvelope is the body of the at-limit answer. planName is the
// plan's wire name ("" is Free), limit the allowance reached, limitType the
// wire limit_type the plugins key on.
type hostedLimitEnvelope struct {
	PlanName    string
	PlanDisplay string
	LimitType   string
	Period      string
	Limit       int64
	ReachedAt   time.Time
	ResetsAt    time.Time
	UpgradeURL  string
	// WorkWaits marks a route where AxonFlow itself runs the work
	// (/api/request, /api/v1/process and the other proxied routes, the MCP
	// connector query and execute routes). There nothing runs ungoverned: the request was not
	// run and is accepted again after the reset or an upgrade, so the message
	// says that. The wire fields, mode included, are the same on every route,
	// because a shipped plugin keys on them.
	WorkWaits bool
}

func newHostedLimitEnvelope(ctx context.Context, tenantID, planName, planDisplay, limitType, period string, limit int64) hostedLimitEnvelope {
	now := time.Now().UTC()
	return hostedLimitEnvelope{
		PlanName: planName, PlanDisplay: planDisplay, LimitType: limitType, Period: period, Limit: limit,
		ReachedAt:  recordHostedLimitReached(ctx, tenantID, period, now),
		ResetsAt:   hostedLimitPeriodEnd(period, now),
		UpgradeURL: hostedUpgradeURL(),
	}
}

// Message is the one sentence every surface shows.
func (e hostedLimitEnvelope) Message() string {
	what := "monthly limit of " + hostedFormatCount(e.Limit) + " governed events"
	if e.Period == hostedLimitPeriodDay {
		what = "daily limit of " + hostedFormatCount(e.Limit) + " governed events"
	}
	if e.WorkWaits {
		return fmt.Sprintf("AxonFlow: your %s plan reached its %s at %s. This request was not run; it will be accepted after %s or an upgrade: %s",
			e.PlanDisplay, what, e.ReachedAt.Format("2006-01-02 15:04 UTC"), e.ResetsAt.Format("2006-01-02 15:04 UTC"), e.UpgradeURL)
	}
	return fmt.Sprintf("AxonFlow: your %s plan reached its %s at %s. AxonFlow is not governing calls until %s or an upgrade: %s",
		e.PlanDisplay, what, e.ReachedAt.Format("2006-01-02 15:04 UTC"), e.ResetsAt.Format("2006-01-02 15:04 UTC"), e.UpgradeURL)
}

// Body is the REST body: the fields the plugins read, plus the new ones.
func (e hostedLimitEnvelope) Body(errorCode string) map[string]any {
	return map[string]any{
		"error":             errorCode,
		"message":           e.Message(),
		"limit_type":        e.LimitType,
		"limit_reached":     true,
		"mode":              hostedLimitModeUngoverned,
		"plan":              e.PlanName,
		"plan_display_name": e.PlanDisplay,
		"limit":             e.Limit,
		"period":            e.Period,
		"limit_reached_at":  e.ReachedAt.Format(time.RFC3339),
		"period_resets_at":  e.ResetsAt.Format(time.RFC3339),
		"upgrade_url":       e.UpgradeURL,
		// Kept from the envelope before #5214, which clients read.
		"higher_usage_path": "paid_enterprise_poc",
	}
}

// hostedFormatCount is n with thousands separators.
func hostedFormatCount(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}
