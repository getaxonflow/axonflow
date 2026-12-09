// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// withMiniredisLimiter points the limiter at a fresh miniredis and a clock the
// test moves; it restores both afterwards.
func withMiniredisLimiter(t *testing.T) (*miniredis.Miniredis, *time.Time) {
	t.Helper()
	mr := miniredis.RunT(t)
	prevClient, prevNow := redisClient, rateLimitNow
	if err := initRedis("redis://" + mr.Addr()); err != nil {
		t.Fatalf("initRedis: %v", err)
	}
	now := time.Now()
	rateLimitNow = func() time.Time { return now }
	t.Cleanup(func() {
		_ = redisClient.Close()
		redisClient, rateLimitNow = prevClient, prevNow
	})
	return mr, &now
}

// A refused request is not counted: a client that keeps retrying while it is
// throttled is admitted again once its admitted requests leave the window.
// Before, every refusal was added to the window, so the retries kept it full
// and the lockout lasted as long as the client kept retrying.
func TestThrottledClientThatRetriesIsAdmittedOnceTheWindowPasses(t *testing.T) {
	mr, now := withMiniredisLimiter(t)
	ctx := context.Background()
	const id, limit = "cs_retry", 3

	for i := 0; i < limit; i++ {
		if err := checkRateLimitRedis(ctx, id, limit); err != nil {
			t.Fatalf("request %d of %d refused: %v", i+1, limit, err)
		}
	}
	// Throttled: it retries every few seconds for most of the minute.
	*now = now.Add(5 * time.Second)
	for i := 0; i < 10; i++ {
		if err := checkRateLimitRedis(ctx, id, limit); err == nil {
			t.Fatalf("retry %d admitted over the limit", i+1)
		}
		*now = now.Add(5 * time.Second)
	}
	if m, _ := mr.ZMembers("ratelimit:" + id); len(m) != limit {
		t.Fatalf("window holds %d entries after the refusals; want only the %d admitted", len(m), limit)
	}
	if got := rateLimitCount(id); got != limit {
		t.Fatalf("rateLimitCount = %d; want %d (refusals are not counted)", got, limit)
	}

	// The admitted requests are now more than a minute old.
	*now = now.Add(15 * time.Second)
	if err := checkRateLimitRedis(ctx, id, limit); err != nil {
		t.Fatalf("a retry after the window passed was refused: %v (the refusals kept the window full)", err)
	}
}

// Concurrent requests at the limit cannot all read the same count and all be
// admitted: exactly limit are admitted and counted, the rest refused.
func TestConcurrentRequestsAtTheLimitAdmitExactlyTheLimit(t *testing.T) {
	mr, _ := withMiniredisLimiter(t)
	const id, limit, callers = "cs_burst", 10, 64

	var admitted int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if checkRateLimitRedis(context.Background(), id, limit) == nil {
				atomic.AddInt64(&admitted, 1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if admitted != limit {
		t.Fatalf("%d of %d concurrent requests admitted; want exactly %d", admitted, callers, limit)
	}
	if m, _ := mr.ZMembers("ratelimit:" + id); len(m) != limit {
		t.Fatalf("window holds %d entries; want %d (one per admitted request, none for refusals)", len(m), limit)
	}
}

// Every caller of the helper shares the rule, whatever its key: the connector
// per-token and per-tenant keys and the connector-pack key recover the same
// way once their window passes.
func TestEveryLimiterKeyRecoversAfterRefusals(t *testing.T) {
	_, now := withMiniredisLimiter(t)
	ctx := context.Background()
	for _, id := range []string{
		connectorTenantMinuteKey("tenant-a"),
		"connector:0123456789abcdef",
		"connectorpack:tenant-a:pack-1",
		"tenant-a",
	} {
		base := *now
		if err := checkRateLimitRedis(ctx, id, 1); err != nil {
			t.Fatalf("%s: first request refused: %v", id, err)
		}
		for i := 0; i < 5; i++ {
			*now = now.Add(10 * time.Second)
			if checkRateLimitRedis(ctx, id, 1) == nil {
				t.Fatalf("%s: a retry was admitted over the limit", id)
			}
		}
		*now = base.Add(61 * time.Second)
		if err := checkRateLimitRedis(ctx, id, 1); err != nil {
			t.Fatalf("%s: refused after the window passed: %v", id, err)
		}
	}
}

// The in-memory fallback counts only admitted requests too, so the count the
// post-auth tier check reads is the same on either path.
func TestInMemoryLimiterDoesNotCountRefusals(t *testing.T) {
	prev := redisClient
	redisClient = nil
	t.Cleanup(func() { redisClient = prev })
	const id, limit = "cs_mem_refusals", 2
	rateLimitMu.Lock()
	delete(rateLimitMap, id)
	rateLimitMu.Unlock()

	for i := 0; i < limit; i++ {
		if err := checkRateLimitRedis(context.Background(), id, limit); err != nil {
			t.Fatalf("request %d refused: %v", i+1, err)
		}
	}
	for i := 0; i < 5; i++ {
		if checkRateLimitRedis(context.Background(), id, limit) == nil {
			t.Fatal("admitted over the limit")
		}
	}
	if got := rateLimitCount(id); got != limit {
		t.Fatalf("rateLimitCount = %d after refusals; want %d", got, limit)
	}
}

// Every window key carries an expiry, set by the same script that admits: the
// connector Redis runs noeviction, so a key left without a TTL is kept for
// ever (master R3 F2 on #5181; deleting the EXPIRE survived every other test).
func TestAnAdmittedRequestLeavesTheWindowKeyWithABoundedTTL(t *testing.T) {
	mr, _ := withMiniredisLimiter(t)
	ctx := context.Background()
	const id, limit = "cs_ttl", 2
	key := "ratelimit:" + id

	if err := checkRateLimitRedis(ctx, id, limit); err != nil {
		t.Fatalf("first request refused: %v", err)
	}
	if ttl := mr.TTL(key); ttl <= 0 || ttl > 2*time.Minute {
		t.Fatalf("after an admit the window key's TTL is %v; want 0 < TTL <= 2m", ttl)
	}
	// Refusals add nothing, and the key keeps the expiry its last admit set.
	_ = checkRateLimitRedis(ctx, id, limit)
	for i := 0; i < 3; i++ {
		if checkRateLimitRedis(ctx, id, limit) == nil {
			t.Fatal("admitted over the limit")
		}
	}
	if ttl := mr.TTL(key); ttl <= 0 || ttl > 2*time.Minute {
		t.Fatalf("after refusals the window key's TTL is %v; want 0 < TTL <= 2m", ttl)
	}
}
