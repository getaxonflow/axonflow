// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package license

import "testing"

// #4821 PR-2, expand/contract (master's ruling A): the agent keeps sending
// "Pro" for Hosted Starter on the internal effective-tier header for one
// minor, and the reader accepts both spellings and fails closed to Free.
func TestEffectiveTierHeaderValueKeepsTheLegacyPaidSpelling(t *testing.T) {
	cases := map[Tier]string{
		TierHostedStarter: "Pro",
		TierFree:          "Free",
	}
	for tier, want := range cases {
		if got := EffectiveTierHeaderValue(tier); got != want {
			t.Errorf("EffectiveTierHeaderValue(%q) = %q, want %q", tier, got, want)
		}
	}
}

func TestTierFromEffectiveTierHeaderFailsClosedToFree(t *testing.T) {
	cases := map[string]Tier{
		"Pro":             TierHostedStarter,
		"HostedStarter":   TierHostedStarter,
		"  HostedStarter": TierHostedStarter,
		"Free":            TierFree,
		"Premium":         TierFree,
		"Enterprise":      TierFree,
		"Plus":            TierFree,
		"Professional":    TierFree,
		"hostedstarter":   TierFree,
		"pro":             TierFree,
		"":                TierFree,
	}
	for header, want := range cases {
		if got := TierFromEffectiveTierHeader(header); got != want {
			t.Errorf("TierFromEffectiveTierHeader(%q) = %q, want %q", header, got, want)
		}
	}
}

// Every value the agent can send must read back as the tier it came from, so
// the expand phase loses nothing on the round trip.
func TestEffectiveTierHeaderRoundTrips(t *testing.T) {
	for _, tier := range []Tier{TierFree, TierHostedStarter} {
		if got := TierFromEffectiveTierHeader(EffectiveTierHeaderValue(tier)); got != tier {
			t.Errorf("round trip of %q = %q", tier, got)
		}
	}
}
