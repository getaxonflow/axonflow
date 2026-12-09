// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #5183: a Community SaaS request passes two per-minute limits. The
// pre-credential limiter counts every attempt on ratelimit:<tenant> under
// COMMUNITY_SAAS_MINUTE_LIMIT (default 200): that window is the
// per-credential ceiling. The tenant tier's limit (Free 25) then admits on its
// OWN key, tierMinuteKey, atomically. Before, the tier read the pre-credential
// window, so the attempts it refused stayed counted there and a Free client
// retrying every 2 seconds held the window above 25 forever.
//
// These tests drive a request the way it reaches the two checks: the
// pre-credential limiter as Authenticate runs it, then the tier check.

const (
	tierTestBaseLimit = 200 // the pre-credential ceiling's default
	tierTestFreeLimit = 25  // minuteLimitForTier("Free")
)

// stubDailyCapPasses keeps the daily quota out of the per-minute question.
func stubDailyCapPasses(t *testing.T) {
	t.Helper()
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "25")
	prev := proxyDailyLimitChecker
	proxyDailyLimitChecker = func(context.Context, string, int, *sql.DB) error { return nil }
	t.Cleanup(func() { proxyDailyLimitChecker = prev })
}

// tierCheck is one of the two post-credential tier checks; it reports whether
// it refused the request for the per-minute limit.
type tierCheck struct {
	name string
	run  func(t *testing.T, tenant string) bool
}

var tierChecks = []tierCheck{
	{"proxy", func(t *testing.T, tenant string) bool {
		rr := httptest.NewRecorder()
		refused := enforceCommunitySaasDailyCap(rr, &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: tenant,
			Client: &Client{EffectiveTier: "Free"}})
		if refused && rr.Code != http.StatusTooManyRequests {
			t.Errorf("proxy refusal status = %d, want 429", rr.Code)
		}
		return refused
	}},
	{"mcp", func(t *testing.T, tenant string) bool {
		rr := httptest.NewRecorder()
		session := &mcpSession{tenantID: tenant, tier: "Free", authenticatedThisRequest: true}
		switch got := enforceMCPSessionLimits(rr, &jsonRPCRequest{JSONRPC: "2.0", ID: 1}, session); got {
		case "":
			return false
		case LimitTypePerMinute:
			return true
		default:
			t.Errorf("mcp refusal = %q, want the per-minute limit", got)
			return true
		}
	}},
}

// request is one Free-tenant request: the pre-credential limiter, then (if it
// admitted) the tier check. It reports what each decided.
func request(t *testing.T, check tierCheck, tenant string) (baseAdmitted, tierAdmitted bool) {
	t.Helper()
	if checkRateLimitRedis(context.Background(), tenant, tierTestBaseLimit) != nil {
		return false, false
	}
	return true, !check.run(t, tenant)
}

// withInMemoryLimiter runs the test with no Redis, on the in-memory limiter,
// and clears the windows it used afterwards.
func withInMemoryLimiter(t *testing.T) {
	t.Helper()
	prev := redisClient
	redisClient = nil
	t.Cleanup(func() {
		redisClient = prev
		rateLimitMu.Lock()
		for k := range rateLimitMap {
			if strings.Contains(k, "cs_tier_") {
				delete(rateLimitMap, k)
			}
		}
		rateLimitMu.Unlock()
	})
}

func withLimiterBackend(t *testing.T, backend string) {
	t.Helper()
	if backend == "redis" {
		withMiniredisLimiter(t)
	} else {
		withInMemoryLimiter(t)
	}
}

// A Free client that keeps retrying past its tier limit is admitted again once
// its admitted requests leave the window.
func TestFreeClientRetryingPastTheTierLimitRecovers(t *testing.T) {
	for _, check := range tierChecks {
		t.Run(check.name, func(t *testing.T) {
			mr, now := withMiniredisLimiter(t)
			stubDailyCapPasses(t)
			tenant := "cs_tier_retry_" + check.name

			for i := 0; i < tierTestFreeLimit; i++ {
				if _, ok := request(t, check, tenant); !ok {
					t.Fatalf("request %d of %d refused under the tier limit", i+1, tierTestFreeLimit)
				}
			}
			// Throttled at 25: it retries every 2 seconds until just before the
			// first 25 are a minute old.
			for i := 0; i < 29; i++ {
				*now = now.Add(2 * time.Second)
				base, tier := request(t, check, tenant)
				if !base {
					t.Fatalf("retry %d refused by the pre-credential limiter (ceiling %d)", i+1, tierTestBaseLimit)
				}
				if tier {
					t.Fatalf("retry %d admitted over the Free limit", i+1)
				}
			}
			if m, _ := mr.ZMembers("ratelimit:" + tierMinuteKey(tenant)); len(m) != tierTestFreeLimit {
				t.Fatalf("the tier window holds %d entries after the refusals; want only the %d admitted", len(m), tierTestFreeLimit)
			}
			// 60s after the first 25: the admit script trims them.
			*now = now.Add(2 * time.Second)
			if _, ok := request(t, check, tenant); !ok {
				t.Fatalf("a retry after the window passed was refused (tier count %d): the refusals kept the window full",
					rateLimitCount(tierMinuteKey(tenant)))
			}
		})
	}
}

// A tier refusal is not counted on the tier key, on either backend.
func TestTierRefusalIsNotCountedOnTheTierKey(t *testing.T) {
	for _, backend := range []string{"redis", "memory"} {
		for _, check := range tierChecks {
			t.Run(backend+"/"+check.name, func(t *testing.T) {
				withLimiterBackend(t, backend)
				stubDailyCapPasses(t)
				tenant := fmt.Sprintf("cs_tier_unchanged_%s_%s", backend, check.name)
				for i := 0; i < tierTestFreeLimit; i++ {
					if _, ok := request(t, check, tenant); !ok {
						t.Fatalf("request %d refused under the tier limit", i+1)
					}
				}
				for i := 0; i < 10; i++ {
					if _, ok := request(t, check, tenant); ok {
						t.Fatalf("refusal %d admitted over the Free limit", i+1)
					}
					if got := rateLimitCount(tierMinuteKey(tenant)); got != tierTestFreeLimit {
						t.Fatalf("after tier refusal %d the tier key counts %d; want %d", i+1, got, tierTestFreeLimit)
					}
				}
				// The pre-credential window counted every attempt.
				if got := rateLimitCount(tenant); got != tierTestFreeLimit+10 {
					t.Fatalf("the pre-credential window counts %d; want every attempt, %d", got, tierTestFreeLimit+10)
				}
			})
		}
	}
}

// A concurrent burst admits exactly the tier limit: the tier key is admitted
// atomically, so concurrent requests can neither over-admit nor all read a
// count already past the limit and all be refused.
func TestConcurrentBurstAdmitsExactlyTheTierLimit(t *testing.T) {
	for _, backend := range []string{"redis", "memory"} {
		for _, check := range tierChecks {
			t.Run(backend+"/"+check.name, func(t *testing.T) {
				withLimiterBackend(t, backend)
				stubDailyCapPasses(t)
				tenant := fmt.Sprintf("cs_tier_burst_%s_%s", backend, check.name)
				const callers = 64
				var tierAdmitted int64
				var wg sync.WaitGroup
				start := make(chan struct{})
				for i := 0; i < callers; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						if _, ok := request(t, check, tenant); ok {
							atomic.AddInt64(&tierAdmitted, 1)
						}
					}()
				}
				close(start)
				wg.Wait()
				if tierAdmitted != tierTestFreeLimit {
					t.Fatalf("%d of %d concurrent requests admitted by the tier; want exactly %d", tierAdmitted, callers, tierTestFreeLimit)
				}
				if got := rateLimitCount(tierMinuteKey(tenant)); got != tierTestFreeLimit {
					t.Fatalf("the tier key counts %d; want %d", got, tierTestFreeLimit)
				}
			})
		}
	}
}

// THE REGRESSION GUARD for R3's HIGH on the first #5186 design: the
// pre-credential window is the per-credential ceiling, and nothing the tier
// check does may take an attempt out of it. A valid Free credential sending
// 2000 requests in one minute gets exactly 200 past the pre-credential limiter;
// releasing tier refusals from that window let all 2000 through, each costing
// a Postgres credential lookup.
func TestTwoThousandRequestProbeStaysCappedByThePreCredentialWindow(t *testing.T) {
	for _, backend := range []string{"redis", "memory"} {
		for _, check := range tierChecks {
			t.Run(backend+"/"+check.name, func(t *testing.T) {
				withLimiterBackend(t, backend)
				stubDailyCapPasses(t)
				tenant := fmt.Sprintf("cs_tier_probe_%s_%s", backend, check.name)
				var baseAdmitted, tierAdmitted int
				for i := 0; i < 2000; i++ {
					base, tier := request(t, check, tenant)
					if base {
						baseAdmitted++
					}
					if tier {
						tierAdmitted++
					}
				}
				if baseAdmitted != tierTestBaseLimit {
					t.Fatalf("%d of 2000 requests passed the pre-credential limiter; want exactly %d", baseAdmitted, tierTestBaseLimit)
				}
				if got := rateLimitCount(tenant); got != tierTestBaseLimit {
					t.Fatalf("the pre-credential window counts %d; want %d", got, tierTestBaseLimit)
				}
				if tierAdmitted != tierTestFreeLimit {
					t.Fatalf("the tier admitted %d; want %d", tierAdmitted, tierTestFreeLimit)
				}
			})
		}
	}
}

// No Basic credential can be counted on a tier key before its credential is
// checked: the client id ends at the first ':', and every tier key has one.
func TestAPreCredentialClientIDCannotReachATierKey(t *testing.T) {
	for _, user := range []string{tierMinuteKey("cs_victim"), "tier:cs_victim:x"} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":secret")))
		if got := extractClientID(r); strings.Contains(got, ":") || got == tierMinuteKey("cs_victim") {
			t.Fatalf("client id %q from username %q reaches a tier key", got, user)
		}
	}
}

// The admit script trims an entry exactly 60 seconds old (score <= now-60s):
// pinned on its own, as well as the count's bound below.
func TestAdmitTrimsTheEntryExactlyAMinuteOld(t *testing.T) {
	mr, now := withMiniredisLimiter(t)
	ctx := context.Background()
	if err := checkRateLimitRedis(ctx, "cs_tier_trim", 1); err != nil {
		t.Fatalf("admit: %v", err)
	}
	*now = now.Add(59 * time.Second)
	if checkRateLimitRedis(ctx, "cs_tier_trim", 1) == nil {
		t.Fatal("admitted over the limit with the first entry 59s old")
	}
	*now = now.Add(time.Second)
	if err := checkRateLimitRedis(ctx, "cs_tier_trim", 1); err != nil {
		t.Fatalf("refused with the only entry exactly 60s old: the admit script did not trim it: %v", err)
	}
	if m, _ := mr.ZMembers("ratelimit:cs_tier_trim"); len(m) != 1 {
		t.Fatalf("the window holds %d entries; want 1 (the 60s-old entry trimmed)", len(m))
	}
}

// F4: an entry exactly 60 seconds old is trimmed by the admit script, so the
// counts must not include it either.
func TestCountExcludesTheEntryTheAdmitScriptTrims(t *testing.T) {
	_, now := withMiniredisLimiter(t)
	ctx := context.Background()
	if err := checkRateLimitRedis(ctx, "cs_tier_boundary", 10); err != nil {
		t.Fatalf("admit: %v", err)
	}
	*now = now.Add(time.Minute)
	if got := rateLimitCount("cs_tier_boundary"); got != 0 {
		t.Fatalf("rateLimitCount = %d for an entry exactly 60s old; the admit script trims it, want 0", got)
	}
	if got, _, _ := getRateLimitStatusRedis(ctx, "cs_tier_boundary"); got != 0 {
		t.Fatalf("getRateLimitStatusRedis = %d for an entry exactly 60s old; want 0", got)
	}
	*now = now.Add(-time.Second)
	if got := rateLimitCount("cs_tier_boundary"); got != 1 {
		t.Fatalf("rateLimitCount = %d for an entry 59s old; want 1", got)
	}
}

// F4: the counts read the limiter's own clock.
func TestRateLimitCountReadsTheLimitersClock(t *testing.T) {
	_, now := withMiniredisLimiter(t)
	ctx := context.Background()
	if err := checkRateLimitRedis(ctx, "cs_tier_clock", 10); err != nil {
		t.Fatalf("admit: %v", err)
	}
	*now = now.Add(2 * time.Minute)
	if got := rateLimitCount("cs_tier_clock"); got != 0 {
		t.Fatalf("rateLimitCount = %d two limiter-minutes later; it is not reading rateLimitNow", got)
	}
	if got, _, _ := getRateLimitStatusRedis(ctx, "cs_tier_clock"); got != 0 {
		t.Fatalf("getRateLimitStatusRedis = %d two limiter-minutes later; it is not reading rateLimitNow", got)
	}
}
