// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/go-redis/redis/v8"
)

// ============================================================
// Redis-Backed Distributed Rate Limiting (Option 3)
// ============================================================

var redisClient *redis.Client

// initRedis initializes the Redis connection pool
func initRedis(redisURL string) error {
	// Parse Redis URL (format: redis://host:port or redis://host:port/db)
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		return fmt.Errorf("failed to parse Redis URL: %w", err)
	}

	// Create Redis client with connection pool
	redisClient = redis.NewClient(opts)

	// Test connection
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := redisClient.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("failed to connect to Redis: %w", err)
	}

	fmt.Printf("✅ Redis connected: %s\n", redisURL)
	return nil
}

// rateLimitNow is the limiter's clock; tests move it to cross the window.
var rateLimitNow = time.Now

// rateLimitMemberPrefix and rateLimitSeq make every window member unique, so
// two requests in the same clock tick (or on two agents) are two entries, not
// one: a collision would undercount and admit past the limit.
var (
	rateLimitMemberPrefix = func() string {
		b := make([]byte, 6)
		if _, err := rand.Read(b); err != nil {
			return fmt.Sprintf("p%d", time.Now().UnixNano())
		}
		return hex.EncodeToString(b)
	}()
	rateLimitSeq uint64
)

// slidingWindowAdmit trims the window, counts it, and adds the request only
// when the count is under the limit, in ONE atomic step. A refused request is
// never added: before, a pipeline added every request and compared afterwards,
// so a client retrying while throttled kept its own window full and stayed
// locked out for as long as it kept retrying. Being atomic, concurrent
// requests at the limit cannot all read the same count and all be admitted.
//
// KEYS[1] the window key; ARGV: 1 the oldest score to drop, 2 this request's
// score, 3 its member, 4 the limit. Returns {admitted 0|1, count before}.
var slidingWindowAdmit = redis.NewScript(`
redis.call('ZREMRANGEBYSCORE', KEYS[1], '0', ARGV[1])
local count = redis.call('ZCARD', KEYS[1])
if count >= tonumber(ARGV[4]) then
  return {0, count}
end
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[3])
redis.call('EXPIRE', KEYS[1], 120)
return {1, count}
`)

// checkRateLimitRedis checks rate limit using Redis with a sliding window.
// Returns an error if the request is refused, nil if it is admitted. Only an
// admitted request is counted in the window.
func checkRateLimitRedis(ctx context.Context, customerID string, limitPerMinute int) error {
	// Zero or less is "no limit", as in the in-memory limiter (#4879 R3).
	if limitPerMinute <= 0 {
		return nil
	}
	if redisClient == nil {
		// Fallback to in-memory rate limiting if Redis unavailable
		return checkRateLimit(customerID, limitPerMinute)
	}

	now := rateLimitNow()
	key := fmt.Sprintf("ratelimit:%s", customerID)
	minScore := now.Add(-time.Minute).Unix()
	member := fmt.Sprintf("%d-%s-%d", now.UnixNano(), rateLimitMemberPrefix, atomic.AddUint64(&rateLimitSeq, 1))

	res, err := slidingWindowAdmit.Run(ctx, redisClient, []string{key},
		minScore, now.Unix(), member, limitPerMinute).Result()
	if err != nil {
		// On Redis error, fall back to in-memory rate limiting and log
		fmt.Printf("Warning: Redis rate limit check failed for %s: %v (falling back to in-memory)\n", customerID, err)
		return checkRateLimit(customerID, limitPerMinute)
	}
	vals, ok := res.([]interface{})
	if !ok || len(vals) != 2 {
		fmt.Printf("Warning: Redis rate limit check for %s returned %v (falling back to in-memory)\n", customerID, res)
		return checkRateLimit(customerID, limitPerMinute)
	}
	admitted, _ := vals[0].(int64)
	count, _ := vals[1].(int64)

	// count is the window before this request: exactly limitPerMinute requests
	// a minute are admitted, as the in-memory limiter does (#4879 R3).
	if admitted != 1 {
		return fmt.Errorf("rate limit exceeded: %d requests/minute (limit: %d)", count, limitPerMinute)
	}
	return nil
}

// rateLimitWindowMin is the ZCOUNT lower bound of the live window at now: the
// admit script trims every score <= now-60s, so a count must EXCLUDE that
// score too, or an entry exactly 60s old is trimmed by one and counted by the
// other (#5183 F4).
func rateLimitWindowMin(now time.Time) string {
	return fmt.Sprintf("(%d", now.Add(-time.Minute).Unix())
}

// rateLimitCount returns the current request count in the sliding window
// WITHOUT incrementing. Used for post-auth tier-specific enforcement
// where the pre-bcrypt path has already incremented the counter.
func rateLimitCount(customerID string) int {
	if redisClient == nil {
		return inMemoryRateLimitCount(customerID)
	}

	ctx := context.Background()
	key := fmt.Sprintf("ratelimit:%s", customerID)
	// The limiter's own clock, as checkRateLimitRedis reads (#5183 F4).
	count, err := redisClient.ZCount(ctx, key, rateLimitWindowMin(rateLimitNow()), "+inf").Result()
	if err != nil {
		// While Redis fails, checkRateLimitRedis counts in memory, so read that
		// count. Reading none let every sessionless MCP call past its tier's
		// per-minute limit for as long as Redis failed (#4261).
		return inMemoryRateLimitCount(customerID)
	}
	return int(count)
}

// inMemoryRateLimitCount reads the in-memory limiter's count for the current
// window without incrementing it.
func inMemoryRateLimitCount(customerID string) int {
	rateLimitMu.RLock()
	defer rateLimitMu.RUnlock()
	entry, exists := rateLimitMap[customerID]
	if !exists || time.Since(entry.ResetTime) > 0 {
		return 0
	}
	return entry.Count
}

// getRateLimitStatusRedis returns current rate limit status from Redis
//
//nolint:unused // Used in tests
func getRateLimitStatusRedis(ctx context.Context, customerID string) (int, time.Time, error) {
	if redisClient == nil {
		count, _, resetTime := getRateLimitStatus(customerID)
		return count, resetTime, nil
	}

	key := fmt.Sprintf("ratelimit:%s", customerID)
	now := rateLimitNow()

	// Count requests in current window (the bound the admit script trims at)
	count, err := redisClient.ZCount(ctx, key, rateLimitWindowMin(now), "+inf").Result()
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("failed to get rate limit status: %w", err)
	}

	// Rate limit resets at the start of next minute
	resetTime := now.Truncate(time.Minute).Add(time.Minute)

	return int(count), resetTime, nil
}

// getRateLimitStatsRedis retrieves detailed rate limit statistics for monitoring
//
//nolint:unused // Used in tests
func getRateLimitStatsRedis(ctx context.Context, customerID string, duration time.Duration) (*RateLimitStats, error) {
	if redisClient == nil {
		return nil, fmt.Errorf("redis not initialized")
	}

	key := fmt.Sprintf("ratelimit:%s", customerID)
	now := time.Now()
	startTime := now.Add(-duration)

	// Get all timestamps in the duration window
	timestamps, err := redisClient.ZRangeByScore(ctx, key, &redis.ZRangeBy{
		Min: fmt.Sprintf("%d", startTime.Unix()),
		Max: "+inf",
	}).Result()

	if err != nil {
		return nil, fmt.Errorf("failed to get rate limit stats: %w", err)
	}

	return &RateLimitStats{
		CustomerID:   customerID,
		RequestCount: len(timestamps),
		WindowStart:  startTime,
		WindowEnd:    now,
		Duration:     duration,
	}, nil
}

// RateLimitStats represents rate limit statistics
type RateLimitStats struct {
	CustomerID   string
	RequestCount int
	WindowStart  time.Time
	WindowEnd    time.Time
	Duration     time.Duration
}

// flushRateLimitRedis removes all rate limit data for a customer (admin operation)
//
//nolint:unused // Used in tests
func flushRateLimitRedis(ctx context.Context, customerID string) error {
	if redisClient == nil {
		return fmt.Errorf("redis not initialized")
	}

	key := fmt.Sprintf("ratelimit:%s", customerID)
	if err := redisClient.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to flush rate limit data: %w", err)
	}

	return nil
}

// closeRedis closes the Redis connection (cleanup on shutdown)
func closeRedis() error {
	if redisClient != nil {
		return redisClient.Close()
	}
	return nil
}
