// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package identity

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The performance-testing heartbeat (ee/platform/load-testing) signs its own
// HS256 user token. Until #5160 that token carried no issuer, so every request
// it made to an enterprise agent was refused UNKNOWN_REALM before any policy
// ran, and the heartbeat read the refusal as a success. The harness now mints
// the token the way the per-user mint does. This test admits the harness's
// exact claim set, its committed fixture, through the agent's own two checks:
// the per-user token rule and the built-in minted realm. The harness test
// TestHeartbeatUserTokenMatchesFixture keeps the fixture equal to what the
// harness signs.

// A neutral organization: the fixture names no real deployment.
const heartbeatOrg = "example-org"

func heartbeatFixtureClaims(t *testing.T) map[string]any {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "platform", "shared", "identity")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root not found")
		}
		dir = parent
	}
	if _, err := os.Stat(filepath.Join(dir, "ee")); errors.Is(err, os.ErrNotExist) {
		// The community mirror carries no ee/ tree and no harness. Only the
		// whole tree's absence skips; a missing fixture under ee/ fails below.
		t.Skip("no ee/ tree (community mirror): the performance-testing harness is not here")
	}
	b, err := os.ReadFile(filepath.Join(dir, "ee", "platform", "load-testing", "testdata", "heartbeat-user-token-claims.json"))
	if err != nil {
		t.Fatalf("the harness fixture is missing: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func heartbeatAdmitter(t *testing.T, claims map[string]any, rev RevocationOracle) *SubjectAdmitter {
	t.Helper()
	iat, ok := claims["iat"].(float64)
	if !ok {
		t.Fatalf("fixture iat = %v", claims["iat"])
	}
	now := time.Unix(int64(iat), 0).UTC()
	reg := NewRealmRegistry()
	src, err := NewBuiltinRealmSource(reg, BuiltinRealmDeployment{HasRevocation: true})
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewSubjectAdmitter(reg, src, WithAdmitterClock(func() time.Time { return now }), WithAdmitterRevocations(rev))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestHeartbeatUserTokenIsAdmitted(t *testing.T) {
	claims := heartbeatFixtureClaims(t)

	// 1. The per-user token rule (agent admitUserToken, fleet validator).
	email, jti, err := CheckMintedUserTokenClaims(claims, heartbeatOrg)
	if err != nil || email != "loadtest@example.local" || jti == "" {
		t.Fatalf("CheckMintedUserTokenClaims = %q %q %v; want the heartbeat's email and a jti", email, jti, err)
	}
	// The organization is bound: the licence of another organization cannot
	// carry this token.
	if _, _, err := CheckMintedUserTokenClaims(claims, "some-customer-org"); err == nil {
		t.Fatal("the heartbeat token was accepted for an organization it was not minted for")
	}

	// 2. Realm admission over the built-in realms, revocation wired (as on an
	// enterprise stack) and the jti not revoked.
	a := heartbeatAdmitter(t, claims, staticRevocations{})
	if adm := admitUser(a, HS256Principal(heartbeatOrg, claims, true, "")); adm.State != AdmissionAccept {
		t.Fatalf("admission = %s %s (%s), want accept", adm.State, adm.Reason, adm.Detail)
	}
	// Authenticated as another organization: refused, never widened.
	if adm := admitUser(a, HS256Principal("some-customer-org", claims, true, "")); adm.State == AdmissionAccept {
		t.Fatal("the heartbeat token was admitted under another organization")
	}
}

// The revocation lookup the jti adds fails closed: an unreachable store
// refuses the request (the run then fails visibly), it does not admit it.
func TestHeartbeatUserTokenFailsClosedWithoutTheRevocationStore(t *testing.T) {
	claims := heartbeatFixtureClaims(t)
	a := heartbeatAdmitter(t, claims, staticRevocations{err: errors.New("store down")})
	adm := admitUser(a, HS256Principal(heartbeatOrg, claims, true, ""))
	if adm.State == AdmissionAccept || adm.Reason != ReasonRevocationUnavailable {
		t.Fatalf("admission = %s %s, want a %s refusal", adm.State, adm.Reason, ReasonRevocationUnavailable)
	}
}

// The token the heartbeat signed before #5160 (no iss/sub/org_id/jti) is
// refused UNKNOWN_REALM, which is exactly what an enterprise agent logged on every
// heartbeat request.
func TestHeartbeatLegacyTokenIsRefusedUnknownRealm(t *testing.T) {
	claims := heartbeatFixtureClaims(t)
	for _, k := range []string{"iss", "sub", "org_id", "jti", "nbf"} {
		delete(claims, k)
	}
	a := heartbeatAdmitter(t, claims, staticRevocations{})
	if adm := admitUser(a, HS256Principal(heartbeatOrg, claims, true, "")); adm.Reason != ReasonUnknownRealm {
		t.Fatalf("legacy token: admission = %s %s, want %s", adm.State, adm.Reason, ReasonUnknownRealm)
	}
}
