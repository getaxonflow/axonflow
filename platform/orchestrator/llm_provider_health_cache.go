// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"sync"
	"time"

	"axonflow/platform/orchestrator/llm"
)

// #4835: a provider health check can be a model call. The Bedrock adapter
// (llmadapters/bedrock_adapter.go) and an SDK custom provider (llm/sdk/sdk.go)
// answer HealthCheck by running a completion, so polling
// GET /api/v1/llm-providers/{name}/health or /status ran up model cost on the
// tenant's credential once per request. Those routes are admin, not metered
// governed work, so the result is cached per tenant per provider: within the
// TTL a caller gets the stored result, whose last_checked says when the
// provider was actually checked.

const (
	llmProviderHealthCacheTTL     = 60 * time.Second
	llmProviderHealthCacheMaxSize = 4096
)

type llmProviderHealthEntry struct {
	result *llm.HealthCheckResult
	at     time.Time
}

// llmProviderHealthCache is a small bounded TTL cache keyed by tenant and
// provider name. now is injectable for tests.
type llmProviderHealthCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxSize int
	now     func() time.Time
	entries map[llmProviderHealthKey]llmProviderHealthEntry
}

type llmProviderHealthKey struct {
	tenantID string
	provider string
}

func newLLMProviderHealthCache(ttl time.Duration, maxSize int) *llmProviderHealthCache {
	return &llmProviderHealthCache{
		ttl: ttl, maxSize: maxSize, now: time.Now,
		entries: make(map[llmProviderHealthKey]llmProviderHealthEntry),
	}
}

func (c *llmProviderHealthCache) get(tenantID, provider string) (*llm.HealthCheckResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := llmProviderHealthKey{tenantID, provider}
	entry, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if c.now().Sub(entry.at) >= c.ttl {
		delete(c.entries, key)
		return nil, false
	}
	copied := *entry.result
	return &copied, true
}

func (c *llmProviderHealthCache) put(tenantID, provider string, result *llm.HealthCheckResult) {
	if result == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	key := llmProviderHealthKey{tenantID, provider}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		// Bounded: drop what has expired, then the oldest entry if still full.
		var oldestKey llmProviderHealthKey
		var oldestAt time.Time
		for k, e := range c.entries {
			if now.Sub(e.at) >= c.ttl {
				delete(c.entries, k)
				continue
			}
			if oldestAt.IsZero() || e.at.Before(oldestAt) {
				oldestKey, oldestAt = k, e.at
			}
		}
		if len(c.entries) >= c.maxSize {
			delete(c.entries, oldestKey)
		}
	}
	copied := *result
	c.entries[key] = llmProviderHealthEntry{result: &copied, at: now}
}

// providerHealthCache returns the handler's cache, created on first use so a
// handler built as a struct literal has one too.
func (h *LLMProviderAPIHandler) providerHealthCache() *llmProviderHealthCache {
	h.healthCacheOnce.Do(func() {
		if h.healthCache == nil {
			h.healthCache = newLLMProviderHealthCache(llmProviderHealthCacheTTL, llmProviderHealthCacheMaxSize)
		}
	})
	return h.healthCache
}

// cachedProviderHealth answers a provider OWNED by tenantID from the cache, or
// runs its health check once and caches the result.
func (h *LLMProviderAPIHandler) cachedProviderHealth(ctx context.Context, tenantID, name string) (*llm.HealthCheckResult, error) {
	cache := h.providerHealthCache()
	if result, ok := cache.get(tenantID, name); ok {
		return result, nil
	}
	result, err := h.registry.HealthCheckSingle(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	cache.put(tenantID, name, result)
	return result, nil
}
