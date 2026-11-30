// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http/httptest"
	"testing"

	"axonflow/platform/agent/license"
)

// #4821 PR-2: a Hosted Starter caller reaches the orchestrator with the
// legacy "Pro" on the internal effective-tier header (expand phase), a Free
// caller with "Free", and a caller with no tier with none. A value the client
// sent never survives: it is replaced or removed.
func TestStampEffectiveTierHeader(t *testing.T) {
	cases := []struct {
		name   string
		client *Client
		sent   string
		want   string
	}{
		{"hosted starter sends the legacy value", &Client{EffectiveTier: string(license.TierHostedStarter)}, "", "Pro"},
		{"free sends Free", &Client{EffectiveTier: string(license.TierFree)}, "", "Free"},
		{"a client-sent Enterprise is replaced by the caller's own tier", &Client{EffectiveTier: string(license.TierFree)}, "Enterprise", "Free"},
		{"a client-sent value is removed for a caller with no tier", &Client{}, "HostedStarter", ""},
		{"no client: removed", nil, "Pro", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/v1/decisions", nil)
			if tc.sent != "" {
				r.Header.Set(license.EffectiveTierHeader, tc.sent)
			}
			stampEffectiveTierHeader(r, tc.client)
			if got := r.Header.Get(license.EffectiveTierHeader); got != tc.want {
				t.Fatalf("header = %q, want %q", got, tc.want)
			}
			if n := len(r.Header.Values(license.EffectiveTierHeader)); tc.want != "" && n != 1 {
				t.Fatalf("header carries %d values, want exactly 1", n)
			}
		})
	}
}

// Master's ruling B on #4821: the feature-gate limit_type keeps its wire value
// while the OpenClaw plugin allow-lists it; only the Go name changed.
func TestFeatureGateLimitTypeWireValueIsUnchanged(t *testing.T) {
	if LimitTypeFeatureHostedStarterOnly != "feature_pro_only" {
		t.Fatalf("the feature-gate limit_type on the wire is %q; it must stay feature_pro_only until the OpenClaw flip (#4821 follow-up)", LimitTypeFeatureHostedStarterOnly)
	}
}
