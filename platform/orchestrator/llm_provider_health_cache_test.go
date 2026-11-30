// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"axonflow/platform/orchestrator/llm"
)

// healthCountingProvider is a provider whose health check is a completion, as
// the Bedrock adapter's and an SDK custom provider's are: each call costs.
type healthCountingProvider struct {
	mu     sync.Mutex
	checks int
	name   string
}

func (p *healthCountingProvider) HealthCheck(ctx context.Context) (*llm.HealthCheckResult, error) {
	p.mu.Lock()
	p.checks++
	p.mu.Unlock()
	return &llm.HealthCheckResult{Status: llm.HealthStatusHealthy, Message: "completion ok", LastChecked: time.Now()}, nil
}

func (p *healthCountingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, error) {
	return &llm.CompletionResponse{Content: "ok", Model: "m"}, nil
}
func (p *healthCountingProvider) Type() llm.ProviderType  { return llm.ProviderTypeBedrock }
func (p *healthCountingProvider) Name() string            { return p.name }
func (p *healthCountingProvider) SupportsStreaming() bool { return false }
func (p *healthCountingProvider) Capabilities() []llm.Capability {
	return []llm.Capability{llm.CapabilityCompletion}
}
func (p *healthCountingProvider) EstimateCost(req llm.CompletionRequest) *llm.CostEstimate {
	return nil
}

func (p *healthCountingProvider) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checks
}

// #4835: two calls within 60s run the provider's health check once, a call
// after 60s runs it again, and two tenants never share a cached result - on
// both the single-provider route and the status route.
func TestLLMProviderHealthIsCachedPerTenantForSixtySeconds(t *testing.T) {
	registry := llm.NewRegistry()
	providers := map[string]*healthCountingProvider{}
	for _, tenant := range []string{"org-a", "org-b"} {
		p := &healthCountingProvider{name: "bedrock-main"}
		providers[tenant] = p
		if err := registry.RegisterProvider("bedrock-main", p, &llm.ProviderConfig{
			Name: "bedrock-main", Type: llm.ProviderTypeBedrock, TenantID: tenant, Enabled: true, Weight: 1,
		}); err != nil {
			t.Fatalf("register %s: %v", tenant, err)
		}
	}
	handler := NewLLMProviderAPIHandler(registry, nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler.providerHealthCache().now = func() time.Time { return clock }
	router := createTestRouter(handler)

	get := func(path, tenant string) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, withTenant(httptest.NewRequest(http.MethodGet, path, nil), tenant))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s as %s = %d: %s", path, tenant, w.Code, w.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	health := "/api/v1/llm-providers/bedrock-main/health"

	first := get(health, "org-a")
	get(health, "org-a")
	clock = clock.Add(59 * time.Second)
	second := get(health, "org-a")
	if got := providers["org-a"].count(); got != 1 {
		t.Fatalf("three health calls within 60s ran the provider's health check %d times, want 1", got)
	}
	if first["health"].(map[string]any)["last_checked"] != second["health"].(map[string]any)["last_checked"] {
		t.Fatalf("a cached answer must carry the time of the check it reports: %v vs %v", first["health"], second["health"])
	}
	get("/api/v1/llm-providers/status", "org-a")
	if got := providers["org-a"].count(); got != 1 {
		t.Fatalf("the status route within 60s ran the health check again (%d)", got)
	}

	// Another tenant's provider of the same name is checked on its own.
	get(health, "org-b")
	if got := providers["org-b"].count(); got != 1 {
		t.Fatalf("org-b's health check ran %d times, want 1 (it must not reuse org-a's entry)", got)
	}
	if got := providers["org-a"].count(); got != 1 {
		t.Fatalf("org-b's call ran org-a's health check (%d)", got)
	}

	// After 60s the next call checks the provider again.
	clock = clock.Add(2 * time.Second)
	get(health, "org-a")
	if got := providers["org-a"].count(); got != 2 {
		t.Fatalf("a call after 60s ran the health check %d times in total, want 2", got)
	}
	clock = clock.Add(61 * time.Second)
	status := get("/api/v1/llm-providers/status", "org-a")
	if got := providers["org-a"].count(); got != 3 {
		t.Fatalf("the status route after 60s ran the health check %d times in total, want 3", got)
	}
	if _, ok := status["providers"].(map[string]any)["bedrock-main"]; !ok {
		t.Fatalf("status did not report the provider: %v", status)
	}
	get("/api/v1/llm-providers/status", "org-a")
	if got := providers["org-a"].count(); got != 3 {
		t.Fatalf("a second status call within 60s ran the health check again (%d)", got)
	}
}

func TestLLMProviderHealthCacheIsBounded(t *testing.T) {
	cache := newLLMProviderHealthCache(time.Minute, 3)
	clock := time.Unix(1000, 0)
	cache.now = func() time.Time { return clock }
	for i, name := range []string{"p1", "p2", "p3", "p4"} {
		clock = clock.Add(time.Duration(i) * time.Second)
		cache.put("org", name, &llm.HealthCheckResult{Status: llm.HealthStatusHealthy})
	}
	if len(cache.entries) != 3 {
		t.Fatalf("cache holds %d entries, want at most 3", len(cache.entries))
	}
	if _, ok := cache.get("org", "p1"); ok {
		t.Fatal("the oldest entry was not evicted when the cache was full")
	}
	if _, ok := cache.get("org", "p4"); !ok {
		t.Fatal("the newest entry is missing")
	}
}
