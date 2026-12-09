// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"
)

// failedAuthBackends runs a test against the in-memory window and against
// Redis (miniredis, which runs the same Lua script), so both branches of the
// limiter are under test (#5177 N3).
func failedAuthBackends(t *testing.T, run func(t *testing.T)) {
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			previous := redisClient
			t.Cleanup(func() { redisClient = previous; hostedFailedAuths.reset() })
			hostedFailedAuths.reset()
			redisClient = nil
			if backend == "redis" {
				mr := miniredis.RunT(t)
				client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
				t.Cleanup(func() { _ = client.Close() })
				redisClient = client
			}
			run(t)
		})
	}
}

// N1: the reservation is atomic. 100 concurrent reservations against a budget
// of 20 get exactly 20 slots; a released slot can be taken again.
func TestFailedAuthReservationIsAtomic(t *testing.T) {
	failedAuthBackends(t, func(t *testing.T) {
		ctx := context.Background()
		var granted atomic.Int32
		var wg sync.WaitGroup
		slots := make(chan *hostedFailedAuthReservation, 100)
		for i := 0; i < 100; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if slot, ok := reserveHostedFailedAuth(ctx, "cs_attacked", 20); ok {
					granted.Add(1)
					slots <- slot
				}
			}()
		}
		wg.Wait()
		close(slots)
		if got := granted.Load(); got != 20 {
			t.Fatalf("%d of 100 concurrent reservations were granted, budget 20", got)
		}
		if _, ok := reserveHostedFailedAuth(ctx, "cs_attacked", 20); ok {
			t.Fatal("a reservation past the budget was granted")
		}
		if _, ok := reserveHostedFailedAuth(ctx, "cs_other", 20); !ok {
			t.Fatal("one client id's failures spent another's budget")
		}
		releaseHostedFailedAuth(ctx, <-slots)
		if _, ok := reserveHostedFailedAuth(ctx, "cs_attacked", 20); !ok {
			t.Fatal("a released slot was not given back")
		}
		if _, ok := reserveHostedFailedAuth(ctx, "cs_attacked", 0); !ok {
			t.Fatal("a zero budget must mean no limit, as the other limiters read it")
		}
		if redisClient != nil {
			if ttl := redisClient.PTTL(ctx, hostedFailedAuthKey("cs_attacked")).Val(); ttl <= 0 {
				t.Fatalf("the Redis window key has no expiry (%v)", ttl)
			}
		}
	})
}

// withCountingValidator replaces the credential check with one that counts
// its calls, takes a little time (as bcrypt does, so concurrent requests
// overlap), and answers the secret "right" with rightErr (every other secret
// is ErrInvalidSecret). A test passes a non-counting error for "right" when
// it only needs to see the check reached: a nil answer would go on to the
// activity worker, which needs a database.
func withCountingValidator(t *testing.T, rightErr error) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	previous := validateCommunityRegistrationFn
	validateCommunityRegistrationFn = func(_ context.Context, _ *sql.DB, _, secret string) error {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		if secret == "right" {
			return rightErr
		}
		return ErrInvalidSecret
	}
	t.Cleanup(func() { validateCommunityRegistrationFn = previous })
	return &calls
}

func failedAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT", "20") // the failure budget
	// The pre-credential ceiling, raised by the Free floor, stays far above
	// the 100 requests below, so only the failure budget can refuse them.
	t.Setenv("COMMUNITY_SAAS_MINUTE_LIMIT_FREE", "1000")
}

func authAttempt(clientID, secret string) *CommunitySaasAuthError {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/billing/status", nil)
	r.SetBasicAuth(clientID, secret)
	_, err := validateCommunitySaasAuth(r)
	return err
}

// N1, end to end through the auth path: 100 concurrent wrong secrets against
// a budget of 20 run at most 20 comparisons; the rest are refused before one.
func TestConcurrentWrongSecretsRunAtMostTheBudgetOfComparisons(t *testing.T) {
	failedAuthBackends(t, func(t *testing.T) {
		failedAuthEnv(t)
		calls := withCountingValidator(t, nil)
		var refusedBefore, unauthorized atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 100; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				err := authAttempt("cs_attacked", fmt.Sprintf("wrong-%d", i))
				switch {
				case err != nil && err.StatusCode == http.StatusTooManyRequests:
					refusedBefore.Add(1)
				case err != nil && err.StatusCode == http.StatusUnauthorized:
					unauthorized.Add(1)
				}
			}(i)
		}
		wg.Wait()
		if got := calls.Load(); got > 20 {
			t.Fatalf("%d comparisons ran for 100 concurrent wrong secrets, budget 20", got)
		}
		if unauthorized.Load() != calls.Load() || refusedBefore.Load() != 100-calls.Load() {
			t.Fatalf("401s=%d 429s=%d comparisons=%d", unauthorized.Load(), refusedBefore.Load(), calls.Load())
		}
	})
}

// N2: wrong guesses against a known cs_ id cannot lock out the tenant. A
// secret the match cache proved correct still reaches the credential check
// with the budget spent; a secret never proven does not.
func TestAProvenSecretPassesAFailedAuthLockout(t *testing.T) {
	failedAuthBackends(t, func(t *testing.T) {
		failedAuthEnv(t)
		calls := withCountingValidator(t, ErrRegistrationDisabled)
		hash, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		previous := communitySecretMatches
		communitySecretMatches = newSecretMatchCache()
		t.Cleanup(func() { communitySecretMatches = previous })
		if !communitySecretMatches.secretMatchesHash("cs_victim", string(hash), "right") {
			t.Fatal("setup: the right secret did not match")
		}
		for i := 0; i < 30; i++ {
			authAttempt("cs_victim", fmt.Sprintf("guess-%d", i))
		}
		if got := calls.Load(); got != 20 {
			t.Fatalf("%d comparisons for 30 sequential wrong secrets, want the budget of 20", got)
		}
		if err := authAttempt("cs_victim", "never-proven"); err == nil || err.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("an unproven secret with the budget spent = %+v, want refused before comparing", err)
		}
		before := calls.Load()
		if err := authAttempt("cs_victim", "right"); err != nil && err.StatusCode == http.StatusTooManyRequests && calls.Load() == before {
			t.Fatalf("the tenant's proven secret was locked out by wrong guesses: %+v", err)
		}
		if calls.Load() != before+1 {
			t.Fatal("the proven secret did not reach the credential check")
		}
	})
}

// A refusal that compared nothing (here: the database is down) gives its slot
// back, so an outage cannot spend a tenant's budget.
func TestAnUncountedRefusalReleasesItsSlot(t *testing.T) {
	failedAuthBackends(t, func(t *testing.T) {
		failedAuthEnv(t)
		previous := validateCommunityRegistrationFn
		validateCommunityRegistrationFn = func(context.Context, *sql.DB, string, string) error { return ErrDatabaseUnavailable }
		t.Cleanup(func() { validateCommunityRegistrationFn = previous })
		for i := 0; i < 40; i++ {
			if err := authAttempt("cs_outage", "s"); err != nil && err.StatusCode == http.StatusTooManyRequests {
				t.Fatalf("attempt %d refused by the failure budget during an outage", i+1)
			}
		}
	})
}

// The in-memory window slides, and cycling client ids cannot grow it without
// bound: expired ids are swept once it reaches the sweep size.
func TestFailedAuthWindowSlidesAndIsSwept(t *testing.T) {
	set := &hostedFailedAuthWindowSet{byID: map[string][]hostedFailedAuthSlot{}}
	past := time.Now().Add(-2 * hostedFailedAuthWindow)
	for i := 0; i < 3; i++ {
		set.reserve("cs_a", fmt.Sprint(i), 3, past)
	}
	if !set.reserve("cs_a", "now", 3, time.Now()) {
		t.Fatal("failures older than the window still count")
	}
	for i := 0; i < hostedFailedAuthSweepAt; i++ {
		set.reserve(fmt.Sprintf("cs_%d", i), "m", 1, past)
	}
	set.reserve("cs_live", "m", 1, time.Now())
	if len(set.byID) > 2 {
		t.Fatalf("after a sweep the set holds %d ids, want only the live ones", len(set.byID))
	}
}

// Only a comparison that ran and did not match is a failure; registration
// states and database errors never reach bcrypt and must not lock a tenant out.
func TestOnlyAnInvalidSecretCountsAsAFailedComparison(t *testing.T) {
	for err, counted := range map[error]bool{
		ErrInvalidSecret:          true,
		ErrRegistrationNotFound:   false,
		ErrRegistrationExpired:    false,
		ErrRegistrationTerminated: false,
		ErrRegistrationDisabled:   false,
		ErrDatabaseUnavailable:    false,
	} {
		if got := hostedFailedAuthCounts(err); got != counted {
			t.Errorf("%v counted = %v, want %v", err, got, counted)
		}
	}
}
