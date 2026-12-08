// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"log"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// THE COST OF RE-CHECKING A CREDENTIAL ON EVERY MCP REQUEST (#4770).
//
// A Community SaaS credential is checked by a bcrypt comparison of about
// 400 ms. Every request on an MCP session now re-validates its credential, so
// that comparison is remembered here. What is remembered is ONLY its result,
// "this secret does / does not match this stored hash", which is a pure
// function of the two: it cannot go stale. Everything that can change is read
// on every request, before the comparison, by validateCommunityRegistration:
// the registration row (disabled, terminated, expired, the paid lifetime), the
// device credential row (an owner's revocation deletes it), and the paid gate
// in validateCommunitySaasAuth. So a revoked credential, a rotated secret (a
// new stored hash is a new key) and an ended entitlement are all observed at
// the next request; the TTL below bounds memory, not revocation.
//
// The key is an HMAC, under a key drawn per process, of the tenant, the stored
// hash and the FULL presented secret, never the username alone: two
// credentials sharing a username are two entries, and an entry names no
// secret a memory dump could replay.
//
// A FLOOD OF WRONG SECRETS CANNOT PUSH OUT REAL CREDENTIALS (#4772 review). A
// match and a mismatch are kept in separate maps. A full map evicts a random
// tenth of its entries (Go's map order is random), never all of them. The
// mismatch map is smaller, and holds at most secretMismatchPerTenant entries
// for one tenant: the legitimate mismatch is a device credential compared with
// its registration's own hash first, one per device, and anything beyond a few
// per tenant is guessing, which is answered by bcrypt every time (behind the
// per-minute limiter that runs before it).
const (
	secretMatchTTL           = 15 * time.Minute
	secretMatchMaxEntries    = 50000
	secretMismatchMaxEntries = 5000
	secretMismatchPerTenant  = 8
)

type secretMatchCache struct {
	mu         sync.Mutex
	key        []byte
	matches    map[[sha256.Size]byte]secretMatchEntry
	mismatches map[[sha256.Size]byte]secretMatchEntry
	// proven holds (tenant, secret) pairs a comparison proved correct within
	// secretMatchTTL, keyed without the stored hash so it can be read before
	// the registration is looked up (#5177 N2: a proven secret bypasses the
	// failed-authentication budget). It grants nothing by itself: the full
	// check still runs.
	proven map[[sha256.Size]byte]secretMatchEntry
	// mismatchesByTenant counts the mismatch entries each tenant holds, and
	// mismatchKeys lists them (at most secretMismatchPerTenant per tenant), so
	// a tenant at its cap gives back its expired entries at once rather than
	// when the whole map fills.
	mismatchesByTenant map[string]int
	mismatchKeys       map[string]map[[sha256.Size]byte]struct{}
	// compare is the comparison the cache remembers: bcrypt in production, a
	// cheap stand-in in a test that drives tens of thousands of entries.
	compare func(storedHash, secret string) bool
	// now is the clock: time.Now in production, a test's own to move.
	now func() time.Time
}

type secretMatchEntry struct {
	tenantID string
	expires  time.Time
}

var communitySecretMatches = newSecretMatchCache()

func newSecretMatchCache() *secretMatchCache {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatalf("[CSAAS-AUTH] FATAL: crypto/rand.Read failed: %v", err)
	}
	return &secretMatchCache{
		key:                key,
		matches:            map[[sha256.Size]byte]secretMatchEntry{},
		mismatches:         map[[sha256.Size]byte]secretMatchEntry{},
		proven:             map[[sha256.Size]byte]secretMatchEntry{},
		mismatchesByTenant: map[string]int{},
		mismatchKeys:       map[string]map[[sha256.Size]byte]struct{}{},
		compare: func(storedHash, secret string) bool {
			return bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(secret)) == nil
		},
		now: time.Now,
	}
}

func (c *secretMatchCache) entryKey(tenantID, storedHash, secret string) [sha256.Size]byte {
	m := hmac.New(sha256.New, c.key)
	for _, part := range []string{tenantID, storedHash, secret} {
		m.Write([]byte(part))
		m.Write([]byte{0})
	}
	var out [sha256.Size]byte
	copy(out[:], m.Sum(nil))
	return out
}

// provenKey is the proven index's key: an HMAC of the tenant and the secret,
// domain-separated from entryKey.
func (c *secretMatchCache) provenKey(tenantID, secret string) [sha256.Size]byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte("proven\x00"))
	for _, part := range []string{tenantID, secret} {
		m.Write([]byte(part))
		m.Write([]byte{0})
	}
	var out [sha256.Size]byte
	copy(out[:], m.Sum(nil))
	return out
}

// provenGood reports whether a comparison proved secret correct for tenantID
// within secretMatchTTL. An HMAC lookup: no bcrypt, no database.
func (c *secretMatchCache) provenGood(tenantID, secret string) bool {
	k := c.provenKey(tenantID, secret)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.proven[k]
	if !ok {
		return false
	}
	if !now.Before(e.expires) {
		delete(c.proven, k)
		return false
	}
	return true
}

// markProven records a proven (tenant, secret) pair. Caller holds c.mu.
func (c *secretMatchCache) markProven(tenantID, secret string, now time.Time) {
	c.makeRoom(c.proven, secretMatchMaxEntries, now, false)
	c.proven[c.provenKey(tenantID, secret)] = secretMatchEntry{tenantID: tenantID, expires: now.Add(secretMatchTTL)}
}

// secretMatchesHash reports whether secret matches the bcrypt storedHash,
// remembering the answer for secretMatchTTL.
func (c *secretMatchCache) secretMatchesHash(tenantID, storedHash, secret string) bool {
	k := c.entryKey(tenantID, storedHash, secret)
	now := c.now()
	c.mu.Lock()
	if e, ok := c.matches[k]; ok {
		if now.Before(e.expires) {
			c.markProven(tenantID, secret, now)
			c.mu.Unlock()
			return true
		}
		delete(c.matches, k) // expired: reclaimed at once
	}
	if e, ok := c.mismatches[k]; ok {
		if now.Before(e.expires) {
			c.mu.Unlock()
			return false
		}
		c.dropMismatch(k, e) // expired: its tenant's slot is free again
	}
	c.mu.Unlock()
	matches := c.compare(storedHash, secret)
	entry := secretMatchEntry{tenantID: tenantID, expires: now.Add(secretMatchTTL)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if matches {
		c.makeRoom(c.matches, secretMatchMaxEntries, now, false)
		c.matches[k] = entry
		c.markProven(tenantID, secret, now)
		return true
	}
	if c.mismatchesByTenant[tenantID] >= secretMismatchPerTenant {
		// A tenant at its cap first gives back whatever of its share expired.
		for tk := range c.mismatchKeys[tenantID] {
			if te, ok := c.mismatches[tk]; ok && !now.Before(te.expires) {
				c.dropMismatch(tk, te)
			}
		}
		if c.mismatchesByTenant[tenantID] >= secretMismatchPerTenant {
			return false // not remembered: this tenant already holds its share
		}
	}
	c.makeRoom(c.mismatches, secretMismatchMaxEntries, now, true)
	if _, had := c.mismatches[k]; !had {
		c.mismatchesByTenant[tenantID]++
		if c.mismatchKeys[tenantID] == nil {
			c.mismatchKeys[tenantID] = map[[sha256.Size]byte]struct{}{}
		}
		c.mismatchKeys[tenantID][k] = struct{}{}
	}
	c.mismatches[k] = entry
	return false
}

// dropMismatch removes one mismatch entry and keeps the per-tenant count and
// key list in step.
func (c *secretMatchCache) dropMismatch(k [sha256.Size]byte, e secretMatchEntry) {
	delete(c.mismatches, k)
	if keys := c.mismatchKeys[e.tenantID]; keys != nil {
		delete(keys, k)
		if len(keys) == 0 {
			delete(c.mismatchKeys, e.tenantID)
		}
	}
	if c.mismatchesByTenant[e.tenantID]--; c.mismatchesByTenant[e.tenantID] <= 0 {
		delete(c.mismatchesByTenant, e.tenantID)
	}
}

// makeRoom makes space for one entry in a full map: expired entries go first,
// then a random tenth. countTenants keeps mismatchesByTenant in step.
func (c *secretMatchCache) makeRoom(m map[[sha256.Size]byte]secretMatchEntry, max int, now time.Time, countTenants bool) {
	if len(m) < max {
		return
	}
	drop := func(k [sha256.Size]byte, e secretMatchEntry) {
		if countTenants {
			c.dropMismatch(k, e)
			return
		}
		delete(m, k)
	}
	for k, e := range m {
		if !now.Before(e.expires) {
			drop(k, e)
		}
	}
	for k, e := range m {
		if len(m) < max-max/10 {
			break
		}
		drop(k, e)
	}
}
