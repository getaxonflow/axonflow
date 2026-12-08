// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis/v8"
)

// #5177 (master ruling F4, round-2 N1): a per-client-id budget of FAILED
// credential comparisons, enforced in front of bcrypt.
//
// The pre-credential limiter's ceiling is raised to a credential's effective
// burst times hostedPreAuthBurstMultiple (hostedPreAuthMinuteLimit), up to 4x
// a grant's 30,000/min. That ceiling is
// keyed by the client id, which is not a secret (a cs_ id), so on its own it
// would let anyone who knows a granted tenant's id spend its burst on bcrypt
// comparisons of wrong secrets: about 6.7 cores at cost 12. Capping the raise
// instead would throttle the tenant's own traffic.
//
// So every comparison first RESERVES a slot in the client id's failure budget
// (the base COMMUNITY_SAAS_MINUTE_LIMIT, never a raised ceiling), atomically:
// the trim, the count, the refusal and the add are one step (one Lua script in
// Redis, one critical section in memory), so concurrent requests cannot all
// pass a check that a later record would have closed (master's N1: 200
// concurrent wrong secrets against a budget of 20 were all admitted when the
// check and the record were ~400ms of bcrypt apart). A comparison that fails
// keeps its slot; a success, and any error that is not a failed comparison
// (unknown, expired or terminated registration, database error), gives it
// back. So at most budget bcrypt comparisons of wrong secrets run per client
// id per minute, and an outage cannot lock a tenant out.
//
// A presented secret the match cache already proved correct for the tenant
// (hostedKnownGoodSecret, an HMAC lookup, no bcrypt) bypasses the budget, so
// an attacker who knows only the cs_ id cannot lock out an active tenant
// (round-2 N2).

const hostedFailedAuthWindow = time.Minute

// hostedFailedAuthLimit is the failure budget per client id per minute: the
// base pre-credential ceiling, never a plan's raised one.
func hostedFailedAuthLimit() int {
	return positiveMinuteLimit("COMMUNITY_SAAS_MINUTE_LIMIT", 200)
}

// hostedFailedAuthCounts reports whether a credential check's error is a
// failed comparison: one that ran bcrypt and did not match.
func hostedFailedAuthCounts(err error) bool {
	return errors.Is(err, ErrInvalidSecret)
}

func hostedFailedAuthKey(clientID string) string {
	return "authfail:" + strings.TrimSpace(clientID)
}

// hostedFailedAuthReservation is one reserved slot. Keep it on a failed
// comparison; release it otherwise.
type hostedFailedAuthReservation struct {
	clientID string
	member   string
	inRedis  bool
}

// hostedFailedAuthReserveScript trims the window, refuses at the budget, and
// otherwise adds the member, as one atomic step. Scores are milliseconds.
var hostedFailedAuthReserveScript = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
if redis.call('ZCARD', key) >= limit then
  return 0
end
redis.call('ZADD', key, now, ARGV[4])
redis.call('PEXPIRE', key, window * 2)
return 1
`)

func hostedFailedAuthMember() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// reserveHostedFailedAuth reserves one slot of clientID's failure budget.
// ok is false when the budget is spent: refuse before comparing anything.
// A limit of zero or less means no budget is enforced.
func reserveHostedFailedAuth(ctx context.Context, clientID string, limit int) (*hostedFailedAuthReservation, bool) {
	if limit <= 0 {
		return nil, true
	}
	res := &hostedFailedAuthReservation{clientID: strings.TrimSpace(clientID), member: hostedFailedAuthMember()}
	if redisClient != nil {
		now := time.Now().UnixMilli()
		got, err := hostedFailedAuthReserveScript.Run(ctx, redisClient, []string{hostedFailedAuthKey(clientID)},
			now, hostedFailedAuthWindow.Milliseconds(), limit, res.member).Int()
		if err == nil {
			res.inRedis = true
			return res, got == 1
		}
		// Redis unavailable: this task's in-memory window still bounds it.
	}
	return res, hostedFailedAuths.reserve(res.clientID, res.member, limit, time.Now())
}

// releaseHostedFailedAuth gives a reserved slot back: the comparison succeeded
// or never ran.
func releaseHostedFailedAuth(ctx context.Context, res *hostedFailedAuthReservation) {
	if res == nil {
		return
	}
	if res.inRedis {
		_ = redisClient.ZRem(ctx, hostedFailedAuthKey(res.clientID), res.member).Err()
		return
	}
	hostedFailedAuths.release(res.clientID, res.member)
}

// hostedFailedAuthWindowSet is the in-memory sliding window, per client id.
// Bounded: a sweep drops every expired id once the map grows, so cycling
// random client ids cannot grow it without bound.
type hostedFailedAuthWindowSet struct {
	mu   sync.Mutex
	byID map[string][]hostedFailedAuthSlot
}

type hostedFailedAuthSlot struct {
	at     time.Time
	member string
}

const hostedFailedAuthSweepAt = 10000

var hostedFailedAuths = &hostedFailedAuthWindowSet{byID: map[string][]hostedFailedAuthSlot{}}

func hostedFailedAuthLive(slots []hostedFailedAuthSlot, now time.Time) []hostedFailedAuthSlot {
	cutoff := now.Add(-hostedFailedAuthWindow)
	i := 0
	for i < len(slots) && !slots[i].at.After(cutoff) {
		i++
	}
	return slots[i:]
}

// reserve trims, counts, refuses at the budget, or adds: under one lock.
func (s *hostedFailedAuthWindowSet) reserve(clientID, member string, limit int, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byID) >= hostedFailedAuthSweepAt {
		for id, slots := range s.byID {
			if len(hostedFailedAuthLive(slots, now)) == 0 {
				delete(s.byID, id)
			}
		}
	}
	slots := hostedFailedAuthLive(s.byID[clientID], now)
	if len(slots) >= limit {
		if len(slots) == 0 {
			delete(s.byID, clientID)
		} else {
			s.byID[clientID] = slots
		}
		return false
	}
	s.byID[clientID] = append(slots, hostedFailedAuthSlot{at: now, member: member})
	return true
}

func (s *hostedFailedAuthWindowSet) release(clientID, member string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slots := s.byID[clientID]
	for i, slot := range slots {
		if slot.member == member {
			slots = append(slots[:i:i], slots[i+1:]...)
			break
		}
	}
	if len(slots) == 0 {
		delete(s.byID, clientID)
		return
	}
	s.byID[clientID] = slots
}

func (s *hostedFailedAuthWindowSet) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID = map[string][]hostedFailedAuthSlot{}
}
