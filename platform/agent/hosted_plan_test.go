// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"axonflow/platform/agent/license"
)

// withHostedPlanCeilings installs a ceilings loader for one test and resets
// the shared set around it, so each test starts from an empty, stale set.
func withHostedPlanCeilings(t *testing.T, load func(context.Context) (map[string]int, error)) {
	t.Helper()
	reset := func() {
		hostedPlanCeilings.mu.Lock()
		hostedPlanCeilings.byTenant, hostedPlanCeilings.loadedAt, hostedPlanCeilings.refreshing = nil, time.Time{}, false
		hostedPlanCeilings.mu.Unlock()
	}
	hostedPlanCeilings.mu.Lock()
	previous := hostedPlanCeilings.load
	hostedPlanCeilings.load = load
	hostedPlanCeilings.mu.Unlock()
	reset()
	t.Cleanup(func() {
		reset()
		hostedPlanCeilings.mu.Lock()
		hostedPlanCeilings.load = previous
		hostedPlanCeilings.mu.Unlock()
	})
}

// waitForHostedPlanCeilings triggers a refresh and waits for it to land.
func waitForHostedPlanCeilings(t *testing.T) {
	t.Helper()
	hostedPreAuthMinuteLimit("cs_trigger", 1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hostedPlanCeilings.mu.RLock()
		done := !hostedPlanCeilings.loadedAt.IsZero() && !hostedPlanCeilings.refreshing
		hostedPlanCeilings.mu.RUnlock()
		if done {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the plan ceilings set was never loaded")
}

// THE GUARANTEE (#5177, and the live finding behind it): the pre-credential
// limiter's ceiling is never below the burst the tenant is metered against
// after authentication. Otherwise the tenant's own limit is unreachable: on
// Hosted the deployment ran the limiter at 20/min against a Hosted Starter
// burst of 25, so a plugin user was refused at 20 with a 429 that named
// neither its plan nor its tier. The limiter values below are the live ones
// (pre-auth 20, Free 25, Starter 25) plus a grant above every one of them.
func TestThePreAuthenticationCeilingIsNeverBelowTheTenantsEffectiveBurst(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE", "enforce")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "25")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_PRO", "40")
	withHostedPlanCeilings(t, func(context.Context) (map[string]int, error) {
		return map[string]int{"cs_subscriber": hostedPlanCeilingStarter, "cs_granted": 300}, nil
	})
	waitForHostedPlanCeilings(t)
	const liveBase = 20
	for _, c := range []struct {
		tenant string
		plan   *hostedPlan
		tier   string
		want   int
	}{
		{"cs_free", nil, string(license.TierFree), 100},
		{"cs_subscriber", hostedStarterPlanFromEnvironment(), string(license.TierHostedStarter), 160},
		{"cs_granted", &hostedPlan{Source: hostedPlanSourceGrant, MonthlyEvents: 50000, BurstPerMinute: 300}, string(license.TierHostedStarter), 1200},
	} {
		got := hostedPreAuthMinuteLimit(c.tenant, liveBase)
		effective := minuteLimitForPlan(c.plan, c.tier)
		if got < effective {
			t.Fatalf("%s: pre-authentication ceiling %d is below its effective burst %d: its own limit is unreachable", c.tenant, got, effective)
		}
		if got != c.want {
			t.Fatalf("%s: pre-authentication ceiling = %d, want %d", c.tenant, got, c.want)
		}
	}
	// A base above every ceiling is kept: the set only raises.
	if got := hostedPreAuthMinuteLimit("cs_granted", 5000); got != 5000 {
		t.Fatalf("a base above the grant's ceiling = %d, want 5000 kept", got)
	}
}

// Master ruling (v11.11.0 re-cut): the pre-authentication ceiling counts
// every request a credential sends, about three per governed tool call from a
// plugin, so it is 4x the burst the tenant is metered against after
// authentication: at the approved bursts Free 100, Starter 480, Team 3,000,
// Scale 20,000, and a grant 4x its own. The governed per-minute limits are
// unchanged (minuteLimitForPlan); the failed-credential budget stays at the
// base.
func TestThePreAuthenticationCeilingIsFourTimesThePlanBurst(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE", "enforce")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT", "25")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "25")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_PRO", "120")
	withHostedPlanCeilings(t, func(context.Context) (map[string]int, error) {
		// What loadHostedPlanCeilings yields: the Starter marker, a Team and
		// a Scale subscription's configured burst, a grant's own.
		return map[string]int{"cs_starter": hostedPlanCeilingStarter, "cs_team": 750, "cs_scale": 5000, "cs_grant": 30000}, nil
	})
	waitForHostedPlanCeilings(t)
	for tenant, want := range map[string]int{"cs_free": 100, "cs_starter": 480, "cs_team": 3000, "cs_scale": 20000, "cs_grant": 120000} {
		if got := hostedPreAuthMinuteLimit(tenant, 25); got != want {
			t.Errorf("%s: pre-authentication ceiling = %d, want %d", tenant, got, want)
		}
	}
	if got := minuteLimitForTier(string(license.TierFree)); got != 25 {
		t.Errorf("the Free governed per-minute limit moved to %d; only the pre-authentication ceiling is 4x", got)
	}
	if got := hostedFailedAuthLimit(); got != 25 {
		t.Errorf("the failed-credential budget = %d, want the base 25, never a raised ceiling", got)
	}
}

// Off Hosted the limiter is untouched, and without the paid gate no tenant is
// metered as paid, so only the Free floor applies.
func TestThePreAuthenticationCeilingOutsideTheGate(t *testing.T) {
	withHostedPlanCeilings(t, func(context.Context) (map[string]int, error) {
		return map[string]int{"cs_granted": 300}, nil
	})
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "25")
	t.Setenv("DEPLOYMENT_MODE", "in-vpc-enterprise")
	if got := hostedPreAuthMinuteLimit("cs_granted", 20); got != 20 {
		t.Fatalf("self-hosted: ceiling = %d, want the base 20 unchanged", got)
	}
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE", "")
	if got := hostedPreAuthMinuteLimit("cs_granted", 20); got != 100 {
		t.Fatalf("gate off: ceiling = %d, want the Free floor 4x25 = 100", got)
	}
}

// A failed refresh keeps the set it had and does not retry per request.
func TestAFailedCeilingRefreshKeepsThePreviousSet(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE", "enforce")
	calls := 0
	withHostedPlanCeilings(t, func(context.Context) (map[string]int, error) {
		calls++
		if calls == 1 {
			return map[string]int{"cs_granted": 300}, nil
		}
		return nil, errors.New("database unavailable")
	})
	waitForHostedPlanCeilings(t)
	hostedPlanCeilings.mu.Lock()
	hostedPlanCeilings.loadedAt = time.Time{} // stale again
	hostedPlanCeilings.mu.Unlock()
	waitForHostedPlanCeilings(t)
	if got := hostedPreAuthMinuteLimit("cs_granted", 20); got != 1200 {
		t.Fatalf("after a failed refresh the grant's ceiling = %d, want 4x300 = 1200 kept", got)
	}
	for i := 0; i < 50; i++ {
		hostedPreAuthMinuteLimit("cs_granted", 20)
	}
	if calls != 2 {
		t.Fatalf("the loader ran %d times; a failed refresh must back off for the interval, not retry per request", calls)
	}
}

// The resolver's fallbacks: a tenant whose plan is unknown is metered by its
// tier and the fleet-wide allowance, exactly as before #5177.
func TestPlanLimitFallbacks(t *testing.T) {
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_PRO", "25")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "10")
	t.Setenv("AXONFLOW_HOSTED_INCLUDED_EVENTS", "1000")
	if got := minuteLimitForPlan(nil, string(license.TierHostedStarter)); got != 25 {
		t.Fatalf("no plan, Starter tier = %d", got)
	}
	if got := minuteLimitForPlan(nil, string(license.TierFree)); got != 10 {
		t.Fatalf("no plan, Free tier = %d", got)
	}
	if got := monthlyAllowanceForPlan(nil); got != 1000 {
		t.Fatalf("no plan monthly = %d", got)
	}
	grant := &hostedPlan{Source: hostedPlanSourceGrant, MonthlyEvents: 7, BurstPerMinute: 3}
	if minuteLimitForPlan(grant, string(license.TierHostedStarter)) != 3 || monthlyAllowanceForPlan(grant) != 7 {
		t.Fatal("a grant's own allowance was not used")
	}
	sub := hostedStarterPlanFromEnvironment()
	if sub.MonthlyEvents != 1000 || sub.BurstPerMinute != 25 || sub.Source != hostedPlanSourceSubscription {
		t.Fatalf("a subscription's plan = %+v, want the fleet-wide 1000 and 25", sub)
	}
	session := &mcpSession{tier: string(license.TierHostedStarter), client: &Client{HostedPlan: grant}}
	if minuteLimitForSession(session) != 3 {
		t.Fatal("an MCP session admitted under a grant is not limited by the grant's burst")
	}
	if minuteLimitForSession(&mcpSession{tier: string(license.TierFree)}) != 10 {
		t.Fatal("an MCP session with no plan is not limited by its tier")
	}
	if minuteLimitForTenant(&Client{EffectiveTier: string(license.TierHostedStarter), HostedPlan: grant}) != 3 {
		t.Fatal("a REST client admitted under a grant is not limited by the grant's burst")
	}
}
