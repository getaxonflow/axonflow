// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func resetTierMinute(t *testing.T, tenant string) {
	t.Helper()
	key := tierMinuteKey(tenant)
	rateLimitMu.Lock()
	delete(rateLimitMap, key)
	rateLimitMu.Unlock()
	t.Cleanup(func() {
		rateLimitMu.Lock()
		delete(rateLimitMap, key)
		rateLimitMu.Unlock()
	})
}

// #4839: a paid Hosted tenant used to skip the per-minute check on every
// route the monthly ledger does not meter (audit and admin reads). Every
// authenticated route now counts against the plan's burst; only the daily
// cap is skipped for a paid tenant.
func TestPaidHostedNonMeteredRouteCountsAgainstThePlanBurst(t *testing.T) {
	const tenant = "cs_4839_paid_reader"
	resetTierMinute(t, tenant)
	original := proxyDailyLimitChecker
	t.Cleanup(func() { proxyDailyLimitChecker = original })
	proxyDailyLimitChecker = func(_ context.Context, _ string, _ int, _ *sql.DB) error {
		t.Fatal("a paid Hosted tenant must not be checked against the daily quota")
		return nil
	}
	auth := &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: tenant, Client: &Client{
		EffectiveTier: "HostedStarter", HostedPaid: true,
		HostedPlan: &hostedPlan{Source: hostedPlanSourceGrant, BurstPerMinute: 4, MonthlyEvents: 100},
	}}
	for i := 1; i <= 4; i++ {
		if enforceCommunitySaasDailyCap(httptest.NewRecorder(), auth) {
			t.Fatalf("request %d of a 4/min plan was refused", i)
		}
	}
	rr := httptest.NewRecorder()
	if !enforceCommunitySaasDailyCap(rr, auth) {
		t.Fatal("the 5th non-metered request of a 4/min paid plan was admitted: a paid tenant has no per-minute ceiling")
	}
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" || !strings.Contains(rr.Body.String(), "4 req/min") {
		t.Fatalf("refusal = %d %q (Retry-After %q), want 429 naming the plan's 4 req/min", rr.Code, rr.Body.String(), rr.Header().Get("Retry-After"))
	}
}

// A request Authenticate metered had its burst checked under the ledger lock
// and its event committed: it is neither counted again nor refused here.
func TestPaidHostedRequestMeteredByAuthIsNotCountedTwice(t *testing.T) {
	const tenant = "cs_4839_paid_metered"
	resetTierMinute(t, tenant)
	rateLimitMu.Lock()
	rateLimitMap[tierMinuteKey(tenant)] = &RateLimitEntry{Count: 999, ResetTime: time.Now().Add(30 * time.Second)}
	rateLimitMu.Unlock()
	auth := &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: tenant, Client: &Client{
		EffectiveTier: "HostedStarter", HostedPaid: true, hostedMeteredByAuth: true,
		HostedPlan: &hostedPlan{Source: hostedPlanSourceGrant, BurstPerMinute: 4, MonthlyEvents: 100},
	}}
	if enforceCommunitySaasDailyCap(httptest.NewRecorder(), auth) {
		t.Fatal("a request the ledger already admitted was refused after its event was committed")
	}
	if got := rateLimitCount(tierMinuteKey(tenant)); got != 999 {
		t.Fatalf("tier window count = %d, want 999: a metered request was counted twice", got)
	}
}

// The metered flag is set by Authenticate exactly for a paid request on a
// metered route; nothing else may set it (an unpaid tenant never carries it).
func TestHostedMeteredByAuthIsOnlyForPaidMeteredRequests(t *testing.T) {
	const tenant = "cs_4839_free_flagged"
	resetTierMinute(t, tenant)
	original := proxyDailyLimitChecker
	t.Cleanup(func() { proxyDailyLimitChecker = original })
	proxyDailyLimitChecker = func(_ context.Context, _ string, _ int, _ *sql.DB) error { return nil }
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "2")
	// A Free client carrying the flag (it cannot, but the check must not trust it).
	auth := &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: tenant, Client: &Client{EffectiveTier: "Free", hostedMeteredByAuth: true}}
	for i := 1; i <= 2; i++ {
		if enforceCommunitySaasDailyCap(httptest.NewRecorder(), auth) {
			t.Fatalf("Free request %d refused", i)
		}
	}
	if !enforceCommunitySaasDailyCap(httptest.NewRecorder(), auth) {
		t.Fatal("an unpaid client skipped its per-minute check on the metered flag")
	}
}
