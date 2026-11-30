// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"axonflow/platform/agent/license"
)

// #4821 PR-2 (master R3 on #4872): the effective-tier header the orchestrator
// RECEIVES through proxyAuthMiddleware and the reverse proxy. The orchestrator
// trusts this header to choose the caller's caps (decisions_list_handler.go),
// so a value the client sent must never reach it: the middleware stamps the
// agent's own resolution of the tier, or removes the header for a caller with
// none. The strip in stripClientAssertedProxyHeaders runs only on the
// preflight branch, so this stamp is the one line between a Free tenant and a
// forged "Pro".
func TestProxyForwardsOnlyTheAgentsEffectiveTierToTheOrchestrator(t *testing.T) {
	var mu sync.Mutex
	var received []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, r.Header.Get(license.EffectiveTierHeader))
		if n := len(r.Header.Values(license.EffectiveTierHeader)); n > 1 {
			received[len(received)-1] = "MULTIPLE"
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	upstream := createReverseProxy(target, "orchestrator")

	previousAuth := proxyAuthenticate
	previousDaily := proxyDailyLimitChecker
	t.Cleanup(func() {
		proxyAuthenticate = previousAuth
		proxyDailyLimitChecker = previousDaily
	})
	proxyDailyLimitChecker = func(context.Context, string, int, *sql.DB) error { return nil }

	cases := []struct {
		name   string
		auth   *AuthResult
		forged string
		want   string
	}{
		{"a Free Hosted tenant", &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: "cs_free", OrgID: "cs_free", ClientID: "cs_free",
			Client: &Client{ID: "cs_free", OrgID: "cs_free", TenantID: "cs_free", EffectiveTier: string(license.TierFree)}}, "", "Free"},
		{"a Hosted Starter tenant (the legacy Pro on the wire, expand phase)", &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: "cs_paid", OrgID: "cs_paid", ClientID: "cs_paid",
			Client: &Client{ID: "cs_paid", OrgID: "cs_paid", TenantID: "cs_paid", EffectiveTier: string(license.TierHostedStarter), HostedPaid: true}}, "", "Pro"},
		{"a Free Hosted tenant that forges Pro", &AuthResult{Kind: AuthKindCommunitySaaS, TenantID: "cs_forger", OrgID: "cs_forger", ClientID: "cs_forger",
			Client: &Client{ID: "cs_forger", OrgID: "cs_forger", TenantID: "cs_forger", EffectiveTier: string(license.TierFree)}}, "Pro", "Free"},
		{"a caller with no Hosted tier that sends one (self-hosted)", &AuthResult{Kind: AuthKindCommunity, TenantID: "default", OrgID: "default", ClientID: "default",
			Client: &Client{ID: "default", OrgID: "default", TenantID: "default"}}, "HostedStarter", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := tc.auth
			proxyAuthenticate = func(*http.Request, *AuthHints) (*AuthResult, *AuthError) { return auth, nil }
			mu.Lock()
			received = nil
			mu.Unlock()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/decisions?limit=100", nil)
			if tc.forged != "" {
				req.Header.Set(license.EffectiveTierHeader, tc.forged)
			}
			rr := httptest.NewRecorder()
			proxyAuthMiddleware(upstream.ServeHTTP)(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("the proxied request answered %d: %s", rr.Code, rr.Body.String())
			}
			mu.Lock()
			defer mu.Unlock()
			if len(received) != 1 {
				t.Fatalf("the orchestrator received %d requests, want 1", len(received))
			}
			if received[0] != tc.want {
				t.Fatalf("the orchestrator received %s %q, want %q", license.EffectiveTierHeader, received[0], tc.want)
			}
		})
	}
}
