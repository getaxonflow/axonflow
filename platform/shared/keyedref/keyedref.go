// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package keyedref renders keyed references: "<tag>:<key-id>:<hex>", where
// hex is an HMAC-SHA256 under a deployment key held outside the database.
//
// A keyed reference replaces a stored plain hash wherever the hashed value is
// short or guessable (a request fingerprint, an event id, a voice clip's
// sample digest, a caller's request key): an unkeyed SHA-256 of such a value
// is reversible by enumeration or confirmable by anyone holding a candidate.
//
// The key id is part of the reference, so rotation is by id: a stored
// reference names the key that wrote it, a lookup recomputes under exactly
// that key, and a reference whose key is no longer configured is reported as
// unverifiable rather than as a mismatch.
//
// First consumers: the Hosted meter (agent/hosted_meter_key.go, whose bytes
// are pinned by TestHostedMeterFingerprintIsByteIdenticalToItsGolden) and the
// voice intake's audio_ref and request_key_ref (ADR-075).
package keyedref

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrShape: the value is not "<key-id>:<base64 secret>" with a valid id.
// ErrSecret: the secret is not base64, or shorter than the caller's minimum.
var (
	ErrShape  = errors.New("keyedref: key must be <key-id>:<base64 secret>")
	ErrSecret = errors.New("keyedref: key secret is not base64 of enough bytes")
)

// idPattern bounds the id to eight characters so a reference with a 48-hex
// body fits a VARCHAR(64) column (the Hosted meter's request_fingerprint).
var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,7}$`)

// Key is one keyed-reference key.
type Key struct {
	id     string
	secret []byte
}

// Parse reads "<key-id>:<base64 secret>", surrounding whitespace trimmed. The
// secret is standard base64 (padded) or URL-safe base64 (unpadded), in that
// order, and must decode to at least minBytes.
func Parse(raw string, minBytes int) (Key, error) {
	raw = strings.TrimSpace(raw)
	id, encoded, ok := strings.Cut(raw, ":")
	if !ok || !idPattern.MatchString(id) {
		return Key{}, ErrShape
	}
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		secret, err = base64.RawURLEncoding.DecodeString(encoded)
	}
	if err != nil || len(secret) < minBytes {
		return Key{}, ErrSecret
	}
	return Key{id: id, secret: secret}, nil
}

// ID is the key's id, as it appears in every reference it writes.
func (k Key) ID() string { return k.id }

// Sum is the raw HMAC-SHA256 over the chunks, concatenated with nothing
// between them. Ref is the framed form; Sum exists for a caller whose stored
// format predates the framing (the Hosted derived event id).
func (k Key) Sum(chunks ...[]byte) []byte {
	mac := hmac.New(sha256.New, k.secret)
	for _, c := range chunks {
		_, _ = mac.Write(c)
	}
	return mac.Sum(nil)
}

// Ref renders "<tag>:<id>:<hex>" over the parts, each followed by a zero byte
// so no two part lists collide, keeping the first n bytes of the MAC (1..32).
func (k Key) Ref(tag string, n int, parts ...[]byte) string {
	if n < 1 || n > sha256.Size {
		panic(fmt.Sprintf("keyedref: truncation %d outside 1..%d", n, sha256.Size))
	}
	chunks := make([][]byte, 0, 2*len(parts))
	for _, p := range parts {
		chunks = append(chunks, p, []byte{0})
	}
	return tag + ":" + k.id + ":" + hex.EncodeToString(k.Sum(chunks...)[:n])
}

// SecretEquals reports, in constant time, whether b is this key's secret. A
// caller uses it to refuse a reference key that reuses another secret.
func (k Key) SecretEquals(b []byte) bool {
	return len(b) == len(k.secret) && subtle.ConstantTimeCompare(b, k.secret) == 1
}

// KeyIDOf returns the key id a reference carries under tag, or false when it
// is not a reference of that tag.
func KeyIDOf(ref, tag string) (string, bool) {
	t, rest, ok := strings.Cut(ref, ":")
	if !ok || t != tag {
		return "", false
	}
	id, _, ok := strings.Cut(rest, ":")
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

// Ring is the current key and the retired keys still configured to recompute
// references they wrote. Ids are unique across the ring.
type Ring struct {
	Current Key
	Retired []Key
}

// NewRing checks that no retired key repeats an id already in the ring: two
// keys under one id would make a reference ambiguous.
func NewRing(current Key, retired ...Key) (Ring, error) {
	seen := map[string]bool{current.id: true}
	for _, k := range retired {
		if seen[k.id] {
			return Ring{}, fmt.Errorf("keyedref: key id %q appears twice", k.id)
		}
		seen[k.id] = true
	}
	return Ring{Current: current, Retired: retired}, nil
}

// Keys returns the current key first, then the retired keys.
func (r Ring) Keys() []Key { return append([]Key{r.Current}, r.Retired...) }

// ByID returns the configured key with that id.
func (r Ring) ByID(id string) (Key, bool) {
	for _, k := range r.Keys() {
		if k.id == id {
			return k, true
		}
	}
	return Key{}, false
}

// Verify recomputes a stored reference under the key its id names and reports
// (matches, verifiable). verifiable is false when stored is not a reference of
// this tag or names a key the ring no longer holds: a mismatch against it
// says nothing about whether the referenced value differs.
func (r Ring) Verify(stored, tag string, n int, parts ...[]byte) (matches, verifiable bool) {
	id, ok := KeyIDOf(stored, tag)
	if !ok {
		return false, false
	}
	k, ok := r.ByID(id)
	if !ok {
		return false, false
	}
	return hmac.Equal([]byte(stored), []byte(k.Ref(tag, n, parts...))), true
}
