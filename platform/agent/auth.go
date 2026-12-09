// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"axonflow/platform/agent/license"
	logutil "axonflow/platform/shared/logger"
	"axonflow/platform/shared/serviceauth"
)

// ClientAuth represents authentication configuration for a known client.
// This structure holds the client's credentials, permissions, and rate limits.
// In production, client configurations should be loaded from the database
// via db_auth.go rather than using the in-memory whitelist.
//
// Fields:
//   - ClientID: Unique identifier for the client
//   - LicenseKey: Ed25519-signed license key (AXON-{payload}.{signature})
//   - Name: Human-readable client name
//   - TenantID: Tenant for multi-tenant isolation
//   - Permissions: List of allowed operations (query, llm, connectors, planning)
//   - RateLimit: Maximum requests per minute
//   - Enabled: Whether the client is active
type ClientAuth struct {
	ClientID    string
	LicenseKey  string
	Name        string
	TenantID    string
	Permissions []string
	RateLimit   int // requests per minute
	Enabled     bool
}

// RateLimitEntry tracks request counts for in-memory rate limiting.
// Each client has an entry that tracks requests within a sliding window.
// When the window expires (1 minute), the counter resets.
type RateLimitEntry struct {
	Count     int
	ResetTime time.Time
	mu        sync.Mutex
}

// Known clients whitelist with their Ed25519-signed license keys.
// In production, this should be loaded from database or config file.
var knownClients = map[string]*ClientAuth{
	"healthcare-demo": {
		ClientID:    "healthcare-demo",
		LicenseKey:  "AXON-eyJ0aWVyIjoiRW50ZXJwcmlzZSIsInRlbmFudF9pZCI6ImhlYWx0aGNhcmUiLCJzZXJ2aWNlX25hbWUiOiJwbGF0Zm9ybSIsInNlcnZpY2VfdHlwZSI6ImJhY2tlbmQtc2VydmljZSIsInBlcm1pc3Npb25zIjpbInF1ZXJ5IiwibGxtIiwiY29ubmVjdG9ycyIsInBsYW5uaW5nIl0sImlzc3VlZF9hdCI6IjIwMjYwMjI2IiwiZXhwaXJlc19hdCI6IjIwMzYwMjI0In0.cEmmt3O6bFgaGJks54nedMa4fu4qqcB0kaKuHqXGTd37Devni3TGIYkV0TBZbk2ps5vCPwuXLY1St0tXcmfJDg",
		Name:        "Healthcare Demo",
		TenantID:    "healthcare_tenant",
		Permissions: []string{"query", "llm", "connectors", "planning"},
		RateLimit:   1000,
		Enabled:     true,
	},
	"ecommerce-demo": {
		ClientID:    "ecommerce-demo",
		LicenseKey:  "AXON-eyJ0aWVyIjoiRW50ZXJwcmlzZSIsInRlbmFudF9pZCI6ImVjb21tZXJjZSIsInNlcnZpY2VfbmFtZSI6InBsYXRmb3JtIiwic2VydmljZV90eXBlIjoiYmFja2VuZC1zZXJ2aWNlIiwicGVybWlzc2lvbnMiOlsicXVlcnkiLCJsbG0iLCJjb25uZWN0b3JzIl0sImlzc3VlZF9hdCI6IjIwMjYwMjI2IiwiZXhwaXJlc19hdCI6IjIwMzYwMjI0In0.ejI5UBXB0SwPI52x9fE8_EaJKEHjQEmvBemgBikO6DI5iEnSVUVYA-iHu5IzLWjG-B56ni8hFdTCALdP_Hz3CQ",
		Name:        "E-commerce Demo",
		TenantID:    "ecommerce_tenant",
		Permissions: []string{"query", "llm", "connectors"},
		RateLimit:   1000,
		Enabled:     true,
	},
	"client_1": {
		ClientID:    "client_1",
		LicenseKey:  "AXON-eyJ0aWVyIjoiRW50ZXJwcmlzZSIsInRlbmFudF9pZCI6ImNsaWVudDEiLCJzZXJ2aWNlX25hbWUiOiJwbGF0Zm9ybSIsInNlcnZpY2VfdHlwZSI6ImJhY2tlbmQtc2VydmljZSIsInBlcm1pc3Npb25zIjpbInF1ZXJ5IiwibGxtIl0sImlzc3VlZF9hdCI6IjIwMjYwMjI2IiwiZXhwaXJlc19hdCI6IjIwMzYwMjI0In0.BIXc5Q3MALK-UGuCU-fTusTTqQaZkLo43VMi67swHZeZXht5CcAISFJPZYNF6BvqtA56MiyWQs8rQHQGZ2DtAw",
		Name:        "Client 1",
		TenantID:    "tenant_1",
		Permissions: []string{"query", "llm"},
		RateLimit:   500,
		Enabled:     true,
	},
	"client_2": {
		ClientID:    "client_2",
		LicenseKey:  "AXON-eyJ0aWVyIjoiRW50ZXJwcmlzZSIsInRlbmFudF9pZCI6ImNsaWVudDIiLCJzZXJ2aWNlX25hbWUiOiJwbGF0Zm9ybSIsInNlcnZpY2VfdHlwZSI6ImJhY2tlbmQtc2VydmljZSIsInBlcm1pc3Npb25zIjpbInF1ZXJ5IiwibGxtIl0sImlzc3VlZF9hdCI6IjIwMjYwMjI2IiwiZXhwaXJlc19hdCI6IjIwMzYwMjI0In0.T-gsODveLIO8x8PV-YHnohYBXzv5XWqcsGFgSJ_hCkVVEDE3rsmC3DIdkODLIrvZE0hIvFd2gD1w4fqqdEUeCw",
		Name:        "Client 2",
		TenantID:    "tenant_2",
		Permissions: []string{"query", "llm"},
		RateLimit:   500,
		Enabled:     true,
	},
	"loadtest": {
		ClientID:    "loadtest",
		LicenseKey:  "AXON-eyJ0aWVyIjoiRW50ZXJwcmlzZSIsInRlbmFudF9pZCI6ImxvYWR0ZXN0Iiwic2VydmljZV9uYW1lIjoicGxhdGZvcm0iLCJzZXJ2aWNlX3R5cGUiOiJiYWNrZW5kLXNlcnZpY2UiLCJwZXJtaXNzaW9ucyI6WyJxdWVyeSIsImxsbSJdLCJpc3N1ZWRfYXQiOiIyMDI2MDIyNiIsImV4cGlyZXNfYXQiOiIyMDM2MDIyNCJ9.lfjTp6yEA3XR_ag0oE90X7nydp8w98tPhzRSOzJkZ9i6Xu9gUXB1DG9hPl7epTjUIWp-B91l-W4ci_0izTVXAQ",
		Name:        "Load Testing Client",
		TenantID:    "loadtest_tenant",
		Permissions: []string{"query", "llm"},
		RateLimit:   10000,
		Enabled:     true,
	},
}

// In-memory rate limiting (simple implementation for Option 2)
var rateLimitMap = make(map[string]*RateLimitEntry)
var rateLimitMu sync.RWMutex

// validateClientCredentials validates a client using their OAuth2 client credentials.
// The clientSecret is the Ed25519-signed license key sent via Basic auth.
func validateClientCredentials(ctx context.Context, clientID, clientSecret string) (*Client, error) {
	if clientID == "" {
		return nil, fmt.Errorf("client ID required")
	}

	if clientSecret == "" {
		return nil, fmt.Errorf("client secret required")
	}

	// Look up client in whitelist
	clientAuth, exists := knownClients[clientID]
	if !exists {
		return nil, fmt.Errorf("client '%s' not found in whitelist", clientID)
	}

	if !clientAuth.Enabled {
		return nil, fmt.Errorf("client '%s' is disabled", clientID)
	}

	// Verify client secret matches the stored license key
	if clientSecret != clientAuth.LicenseKey {
		return nil, fmt.Errorf("invalid credentials for client '%s'", clientID)
	}

	// Validate license key format with license validation system
	validationResult, err := license.ValidateLicense(ctx, clientSecret)
	if err != nil {
		return nil, fmt.Errorf("license validation failed: %w", err)
	}

	if !validationResult.Valid {
		return nil, fmt.Errorf("license invalid or expired: %s", validationResult.Error)
	}
	if err := refuseOrgLessLicence(validationResult); err != nil {
		return nil, err
	}

	// Check rate limit
	if err := checkRateLimit(clientID, clientAuth.RateLimit); err != nil {
		return nil, err
	}

	// Return authenticated client.
	// ClientID = Basic auth username (v9 ADR-052). TenantID is preserved
	// as the legacy hardcoded scope tag during the v9 compat window so
	// existing data-isolation queries keep matching.
	return &Client{
		ID:            clientAuth.ClientID,
		ClientID:      clientAuth.ClientID,
		Name:          clientAuth.Name,
		OrgID:         validationResult.OrgID, // From license validation
		TenantID:      clientAuth.TenantID,
		Permissions:   clientAuth.Permissions,
		RateLimit:     clientAuth.RateLimit,
		Enabled:       true,
		LicenseTier:   string(validationResult.Tier),
		LicenseExpiry: validationResult.ExpiresAt,
	}, nil
}

// checkRateLimit implements simple in-memory rate limiting
// Returns error if rate limit exceeded
func checkRateLimit(clientID string, limitPerMinute int) error {
	// A limit of zero or less is "no limit" (a client with no RateLimit
	// configured), in both limiters. Before, this one admitted only the first
	// request of each window and the Redis one refused every request (master
	// R3 round 2 on #4879). Hosted limits read from configuration are never
	// non-positive: positiveMinuteLimit falls back to the default.
	if limitPerMinute <= 0 {
		return nil
	}
	now := time.Now()

	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()

	entry, exists := rateLimitMap[clientID]
	if !exists {
		// First request from this client
		rateLimitMap[clientID] = &RateLimitEntry{
			Count:     1,
			ResetTime: now.Add(time.Minute),
		}
		return nil
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()

	// Check if rate limit window has reset
	if now.After(entry.ResetTime) {
		entry.Count = 1
		entry.ResetTime = now.Add(time.Minute)
		return nil
	}

	// Refuse at the limit WITHOUT counting the refusal, as the Redis limiter
	// does: only admitted requests are counted, so rateLimitCount reads the
	// same number on either path.
	if entry.Count >= limitPerMinute {
		return fmt.Errorf("rate limit exceeded: %d requests/minute (limit: %d)", entry.Count, limitPerMinute)
	}
	entry.Count++

	return nil
}

// getRateLimitStatus returns current rate limit status for a client
//
//nolint:unused // Used in tests
func getRateLimitStatus(clientID string) (count int, limit int, resetTime time.Time) {
	rateLimitMu.RLock()
	defer rateLimitMu.RUnlock()

	entry, exists := rateLimitMap[clientID]
	if !exists {
		return 0, 0, time.Time{}
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()

	clientAuth, exists := knownClients[clientID]
	if !exists {
		return entry.Count, 0, entry.ResetTime
	}

	return entry.Count, clientAuth.RateLimit, entry.ResetTime
}

// extractClientSecret extracts the client secret from OAuth2 Basic auth header.
// Format: Authorization: Basic base64(clientId:clientSecret)
//
// The clientSecret is used as the license key for authentication.
// Returns empty string if not found or invalid.
func extractClientSecret(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Basic ") {
		return ""
	}

	encoded := strings.TrimPrefix(authHeader, "Basic ")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}

	// Format: clientId:clientSecret
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) == 2 && parts[1] != "" {
		return parts[1] // clientSecret is the license key
	}

	return ""
}

// extractClientID extracts the client ID from OAuth2 Basic auth header.
// Format: Authorization: Basic base64(clientId:clientSecret)
//
// Returns empty string if not found or invalid.
func extractClientID(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Basic ") {
		return ""
	}

	encoded := strings.TrimPrefix(authHeader, "Basic ")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}

	// Format: clientId:clientSecret
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) >= 1 && parts[0] != "" {
		return parts[0]
	}

	return ""
}

// =============================================================================
// Shared authentication — single entry point for all handlers
// =============================================================================

// CommunitySaasAuthError represents a community-saas authentication failure.
// Callers inspect StatusCode + Message to format an appropriate response for
// their protocol (REST JSON, JSON-RPC, etc.).
type CommunitySaasAuthError struct {
	StatusCode  int
	Code        string
	Message     string
	CheckoutURL string
	TenantID    string
	RetryAfter  string // non-empty → set Retry-After header
	Limit       int    // the per-minute limit a 429 reached; 0 otherwise
	// LimitEnvelope is the at-limit envelope of a plan limit (#5214); nil
	// for every other refusal.
	LimitEnvelope *hostedLimitEnvelope
}

func (e *CommunitySaasAuthError) Error() string { return e.Message }

// validateCommunitySaasAuth is a pure function that validates community-saas
// credentials. It never writes to http.ResponseWriter — callers translate the
// returned error into their own wire format (REST, JSON-RPC, etc.).
//
// This is the single source of truth for community-saas auth logic.
// validateCommunityRegistrationFn is the credential check the auth path runs:
// validateCommunityRegistration in production; a test counts or slows it.
var validateCommunityRegistrationFn = validateCommunityRegistration

func validateCommunitySaasAuth(r *http.Request) (*Client, *CommunitySaasAuthError) {
	// #4766 / ADR-074 decision 3: the public MCP connector's route accepts a
	// bearer access token and only that. The credential is resolved by its own
	// hook (Enterprise build; the Community stub never handles a request) and
	// then passes the SAME entitlement step every Basic credential passes
	// below, so there is one paid gate, not two. Every other route ignores a
	// bearer token, so a connector token authenticates nothing but the
	// connector route.
	if connector, handled, connErr := resolveConnectorBearer(r); handled {
		if connErr != nil {
			return nil, connErr
		}
		enqueueActivityUpdate(authDB, connector.tenantID)
		clientHeader := r.Header.Get("X-Axonflow-Client")
		// The plan-aware pre-credential ceiling of the token's tenant, as on
		// the Basic path (v11.11.0, every-surface audit), never the bare base.
		return communitySaasEntitlement(r, connector.tenantID, string(license.TierFree), clientHeader,
			license.DeriveScopeFromClientHeader(clientHeader), hostedPreAuthMinuteLimit(connector.tenantID, positiveMinuteLimit("COMMUNITY_SAAS_MINUTE_LIMIT", 200)), connector)
	}

	cID := extractClientID(r)
	cSecret := extractClientSecret(r)
	if cID == "" || cSecret == "" {
		// Log the no-credentials 401 so that retry-storm investigations have an
		// attribution path. Pre-#2280 this site returned 401 silently — when a
		// misconfigured customer fires hundreds of unauthenticated requests
		// (#2275 was 716 × 401 / 24h), there was zero record in the agent log,
		// blocking any "which client install is doing this" forensic step.
		//
		// Discriminator prefix `[CSAAS-AUTH]` mirrors `[CSAAS-RL]` so daily-
		// report tooling + CW alarms can attach to a stable selector.
		//
		// IP source: extractClientIP() handles AWS ALB's X-Forwarded-For
		// convention (last entry is the real peer). Naive r.RemoteAddr would
		// record the load-balancer's internal IP, defeating attribution.
		// The same helper is the project convention — see
		// `community_saas_register.go:extractClientIP` for the design notes
		// (single-hop ALB; trust last XFF entry; fall back to RemoteAddr).
		//
		// What we log: path + User-Agent + client IP. All three already
		// appear in ALB access logs — no new exfiltration surface. What we
		// DON'T log: the Authorization header or any partial token-shaped
		// value. Raw request strings go through logutil.Sanitize to defeat
		// log-injection.
		log.Printf("[CSAAS-AUTH] no_credentials path=%q user_agent=%q remote=%s",
			logutil.Sanitize(r.URL.Path),
			logutil.Sanitize(r.Header.Get("User-Agent")),
			logutil.Sanitize(extractClientIP(r)))
		return nil, &CommunitySaasAuthError{
			StatusCode: http.StatusUnauthorized,
			Message:    "Registration required. POST to /api/v1/register to get credentials.",
		}
	}

	// Per-minute rate limit BEFORE bcrypt to prevent CPU exhaustion attacks.
	// The ceiling here is the Pro-tier maximum (200/min); tier-specific
	// enforcement (Free=25/min) runs post-auth in enforceCommunitySaasLimits
	// once the tenant's EffectiveTier is resolved.
	// #5177: on Hosted this ceiling is never below the burst the credential is
	// metered against after authentication (hostedPreAuthMinuteLimit): every
	// credential gets at least 4x the Free burst, and a subscriber or a tenant
	// with a plan grant in force gets 4x its plan's burst, from an in-memory
	// set refreshed periodically; never a per-request read. The 4x leaves room
	// for the requests a plugin sends around each governed call.
	minuteLimit := hostedPreAuthMinuteLimit(cID, positiveMinuteLimit("COMMUNITY_SAAS_MINUTE_LIMIT", 200))
	if err := checkRateLimitRedis(r.Context(), cID, minuteLimit); err != nil {
		// Audit log for the per-minute 429. Pre-fix this site returned
		// the 429 silently (no log emit) — the daily-report's agent-log
		// grep was blind to it. `[CSAAS-RL]` prefix is the discriminator
		// for daily-report tooling + CW alarms across limiter classes.
		// Note: tenant_id isn't resolved yet at this point (the cap fires
		// before bcrypt validation to prevent CPU-exhaustion attacks), so
		// we log client_id only.
		log.Printf("[CSAAS-RL] per_minute client_id=%s limit=%d/min",
			logutil.Sanitize(cID), minuteLimit)
		return nil, &CommunitySaasAuthError{
			StatusCode: http.StatusTooManyRequests,
			Message:    fmt.Sprintf("Rate limit exceeded (%d req/min). Try again shortly.", minuteLimit),
			RetryAfter: "60",
			Limit:      minuteLimit,
		}
	}

	// Validate credentials (bcrypt — ~400ms). Detached context so client
	// disconnect doesn't cause spurious auth failure.
	authCtx, authCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer authCancel()

	// #5177 (F4, N1, N2): failed comparisons have their own budget per client
	// id, at the base ceiling above, so a plan's raised ceiling cannot be spent
	// on bcrypt of wrong secrets (hosted_failed_auth_limit.go). A slot is
	// reserved atomically before the comparison and kept only if it fails. A
	// secret already proven correct for this tenant bypasses the budget, so
	// wrong guesses against a known cs_ id cannot lock the tenant out.
	failedAuthLimit := hostedFailedAuthLimit()
	var failedAuthSlot *hostedFailedAuthReservation
	if !communitySecretMatches.provenGood(cID, cSecret) {
		slot, ok := reserveHostedFailedAuth(r.Context(), cID, failedAuthLimit)
		if !ok {
			log.Printf("[CSAAS-RL] failed_auth client_id=%s limit=%d/min",
				logutil.Sanitize(cID), failedAuthLimit)
			return nil, &CommunitySaasAuthError{
				StatusCode: http.StatusTooManyRequests,
				Message:    fmt.Sprintf("Too many failed authentication attempts (%d/min). Try again shortly.", failedAuthLimit),
				RetryAfter: "60",
				Limit:      failedAuthLimit,
			}
		}
		failedAuthSlot = slot
	}
	err := validateCommunityRegistrationFn(authCtx, authDB, cID, cSecret)
	if !hostedFailedAuthCounts(err) {
		// Success, or a refusal that never compared a secret: not a failure.
		releaseHostedFailedAuth(r.Context(), failedAuthSlot)
	}
	if err != nil {
		log.Printf("[AUTH] community-saas auth failed for tenant %s: %v",
			logutil.Sanitize(cID), err)
		// Differentiate terminated tenants from other auth failures so the client
		// can distinguish "your registration is gone, re-register" from "your
		// secret is wrong". Terminated is permanent (sweep cleared the data);
		// re-trying with the same credentials will never succeed.
		message := "Invalid credentials or registration expired"
		if errors.Is(err, ErrRegistrationTerminated) {
			message = "Registration terminated by retention policy (3-month inactivity or 1-year cap). " +
				"Re-register at POST /api/v1/register."
		}
		return nil, &CommunitySaasAuthError{
			StatusCode: http.StatusUnauthorized,
			Message:    message,
		}
	}

	enqueueActivityUpdate(authDB, cID)

	// ADR-050 §4: derive request scope from X-Axonflow-Client. Absent header
	// defaults to "full" — a caller hitting raw HTTP without identification
	// is by construction a sophisticated user; a plugin-only token paired
	// with that request would correctly reject below.
	clientHeader := r.Header.Get("X-Axonflow-Client")
	scope := license.DeriveScopeFromClientHeader(clientHeader)

	// Every community-saas credential starts at the SaaS Free baseline; an
	// active Hosted Starter subscription promotes it in
	// communitySaasEntitlement. The retired Plugin Pro licence token
	// (X-License-Token) earns nothing and is not read here (#4821): the
	// retiredLicenseTokenNotice middleware strips it and answers a notice.
	effectiveTier := string(license.TierFree)

	return communitySaasEntitlement(r, cID, effectiveTier, clientHeader, scope, minuteLimit, nil)
}

// communitySaasEntitlement is the entitlement step every community-saas
// credential passes once it has resolved to a tenant: the Hosted paid gate,
// the tier promotion a paid subscription earns, the metered-path reservation,
// and the Client the rest of the request sees (OrgID = TenantID = ClientID =
// the tenant). A Basic credential and a connector bearer token reach it the
// same way (#4766), so neither can skip it.
func communitySaasEntitlement(r *http.Request, cID, effectiveTier, clientHeader, scope string,
	minuteLimit int, connector *connectorCredential) (*Client, *CommunitySaasAuthError) {
	hostedPaidFirst := false
	freeAdmitted := false
	var resolvedPlan *hostedPlan
	var reservation *hostedEventReservation
	var handlerMeter *hostedHandlerMeter
	if isHostedGovernanceRequest(r) {
		paidGateApplies, gateErr := hostedPaidGateAppliesToTenant(r.Context(), authDB, cID)
		if gateErr != nil {
			log.Printf("[CSAAS-BILLING] paid rollout lookup failed for tenant %s: %v", logutil.Sanitize(cID), gateErr)
			return nil, &CommunitySaasAuthError{StatusCode: http.StatusServiceUnavailable, Code: "hosted_gate_unavailable", Message: "Hosted entitlement verification is temporarily unavailable."}
		}
		if paidGateApplies && !hostedPaidLaunchReady() {
			return nil, hostedLaunchUnavailableError()
		}
		// #5177: the plan in force says both whether the tenant is paid and
		// what it is metered against (a grant's own allowance, or the
		// fleet-wide Hosted Starter values for a subscription).
		var plan *hostedPlan
		var err error
		if paidGateApplies {
			plan, err = resolveHostedPlan(r.Context(), authDB, cID)
		}
		paid := plan != nil
		if err != nil {
			log.Printf("[CSAAS-BILLING] entitlement lookup failed for tenant %s: %v", logutil.Sanitize(cID), err)
			return nil, &CommunitySaasAuthError{
				StatusCode: http.StatusServiceUnavailable,
				Code:       "hosted_entitlement_unavailable",
				Message:    "Hosted entitlement verification is temporarily unavailable.",
			}
		}
		// #4766: a connector credential for an unpaid tenant is admitted on
		// the connector route by an active connector trial, and by nothing
		// else. The trial is not payment: it earns no Pro promotion and no
		// metered-path reservation here (the connector meters its own calls
		// at tools/call), and a Basic credential never reads it.
		// One pricing decision on every surface (operator rule): with Hosted
		// Free on, a connector credential for an unpaid tenant is governed on
		// Free like a Basic credential; the trial is read only with Free off
		// (the rollback switch restores the trial world).
		connectorTrial := false
		if paidGateApplies && !paid && connector != nil && !hostedFreeEnabled() {
			_, active, trialErr := connectorTrialAllowance(r.Context(), authDB, cID)
			if trialErr != nil {
				log.Printf("[CSAAS-BILLING] connector trial lookup failed for tenant %s: %v", logutil.Sanitize(cID), trialErr)
				return nil, &CommunitySaasAuthError{StatusCode: http.StatusServiceUnavailable, Code: "hosted_entitlement_unavailable",
					Message: "Hosted entitlement verification is temporarily unavailable."}
			}
			connectorTrial = active
		}
		// #5215: with Hosted Free on, a credential with no plan (Basic, or the
		// public MCP connector's) is admitted as Hosted Free instead of 402.
		// With Free off the connector keeps its own trial-or-402 rule.
		freeAdmitted = paidGateApplies && !paid && !connectorTrial && hostedFreeEnabled()
		if paidGateApplies && !paid && !connectorTrial && !freeAdmitted {
			return nil, hostedPaymentRequiredError(cID)
		}
		// A Free governed call is admitted here, where every governed route
		// authenticates, as the paid ledger is below: the Free per-minute
		// limit, then the daily allowance (hostedFreeAdmit). A route that
		// authenticates in its own handler (/api/request, the legacy MCP
		// routes) runs no per-route check. The AuthZEN batch
		// (handler_metered) is admitted by its handler, one event per entry.
		if freeAdmitted && isMeteredHostedGovernanceRequest(r) {
			if refusal := hostedFreeAdmit(r.Context(), cID, 1); refusal != nil {
				return nil, refusal
			}
		}
		if freeAdmitted && hostedMeterClassFor(r.Method, r.URL.Path).handlerMetered() {
			handlerMeter = &hostedHandlerMeter{db: authDB, tenantID: cID, free: true}
		}
		hostedPaidFirst = paidGateApplies && paid
		resolvedPlan = plan
		// Subscription customers need no emailed license token. The database
		// entitlement is bound to the Basic credential's tenant identity.
		if paidGateApplies && paid && effectiveTier == string(license.TierFree) {
			effectiveTier = string(license.TierHostedStarter)
		}
		if paidGateApplies && paid && isMeteredHostedGovernanceRequest(r) {
			burstLimit := minuteLimitForPlan(plan, effectiveTier)
			fingerprint, fingerprintErr := hostedRequestFingerprint(r, nil)
			if fingerprintErr != nil {
				return nil, &CommunitySaasAuthError{StatusCode: http.StatusRequestEntityTooLarge, Code: "hosted_meter_unavailable", Message: "Hosted request could not be safely metered."}
			}
			eventID, eventIDErr := hostedEventID(r)
			if eventIDErr != nil {
				return nil, &CommunitySaasAuthError{StatusCode: http.StatusServiceUnavailable, Code: "hosted_meter_unavailable", Message: "Hosted usage metering is temporarily unavailable."}
			}
			replayPolicy := hostedReplayPolicyForRequest(r)
			allowed, reserveErr := reserveHostedGovernanceEventWithBurst(r.Context(), authDB, cID, eventID, fingerprint, monthlyAllowanceForPlan(plan), int64(burstLimit), replayPolicy)
			if reserveErr != nil {
				return nil, hostedReservationRefusal(reserveErr, cID, burstLimit)
			}
			if allowed && replayPolicy == hostedReplayRefused {
				// A route that runs work always reserves a NEW row when it
				// admits (its replays are refused), so the handler can
				// release it if it refuses before the work runs.
				reservation = &hostedEventReservation{db: authDB, tenantID: cID, eventID: eventID.current}
			}
			if !allowed {
				return nil, hostedMonthlyLimitRefusal(r.Context(), cID, plan)
			}
		}
		// #4835 PR-B: a handler_metered route (AuthZEN) reserves its own
		// events, one per evaluation, so authentication reserves nothing and
		// hands the handler the same decision it would have metered on.
		if paidGateApplies && paid && hostedMeterClassFor(r.Method, r.URL.Path).handlerMetered() {
			handlerMeter = &hostedHandlerMeter{db: authDB, tenantID: cID,
				limit: monthlyAllowanceForPlan(plan), minuteLimit: int64(minuteLimitForPlan(plan, effectiveTier)), plan: plan}
		}
	}

	client := &Client{
		hostedReservation:  reservation,
		hostedHandlerMeter: handlerMeter,
		ID:                 cID,
		ClientID:           cID, // v9 ADR-052: ClientID = credential identity (== Basic Auth username)
		Name:               "Community-SaaS",
		// v9 ADR-052 §"Community-SaaS": OrgID = customer/account/RLS identity =
		// per-customer cs_<uuid> (== ClientID == Basic Auth username). Pre-Phase-6
		// this stamped the shared constant "community-saas", which collapsed every
		// SaaS customer into one RLS row class and made FORCE RLS on B8/B9 a
		// cross-customer data-leak vector. Migration 094 + 100 remap the
		// historical rows; this line stops the write-path from re-introducing
		// the shared value on every new authenticated request.
		OrgID:         cID,
		TenantID:      cID,
		Enabled:       true,
		LicenseTier:   "Community",
		RateLimit:     minuteLimit,
		Permissions:   []string{},
		ClientHeader:  clientHeader,
		Scope:         scope,
		EffectiveTier: effectiveTier,
		HostedPaid:    hostedPaidFirst,
		// #4839: the ledger checked this request's burst (above).
		hostedMeteredByAuth: hostedPaidFirst && isMeteredHostedGovernanceRequest(r),
	}
	client.hostedMeteredRoute = isMeteredHostedGovernanceRequest(r) ||
		hostedMeterClassFor(r.Method, r.URL.Path).handlerMetered()
	client.hostedFree = freeAdmitted
	if hostedPaidFirst {
		client.HostedPlan = resolvedPlan
	}
	if connector != nil {
		client.Name = "Community-SaaS Connector"
		client.ConnectorGrantID = connector.grantID
		client.ConnectorClientFamily = connector.clientFamily
		client.ConnectorMemberEmail = connector.memberEmail
	}
	return client, nil
}

// =============================================================================
// Request Context — Auth-derived tenant identity (RFC 6749 pattern)
// =============================================================================

// authContextKey is a typed key for storing auth-derived identity in request context.
// Using a typed key prevents collisions with other context values.
type authContextKey string

const (
	// ContextKeyTenantID stores the v9 compatibility alias of ClientID in
	// request context.
	//
	// Deprecated: read ClientIDFromContext (or RequestIdentityFromContext)
	// in new code. The key is retained for the v9 compatibility window —
	// see ADR-052 §5 and ADR-053 §Step 2.
	ContextKeyTenantID authContextKey = "auth_tenant_id"
	// ContextKeyOrgID stores the authenticated customer/account org ID
	// (RLS boundary) in request context.
	ContextKeyOrgID authContextKey = "auth_org_id"
	// ContextKeyClientID stores the authenticated API credential/app/
	// service identity in request context — the v9 successor of TenantID.
	ContextKeyClientID authContextKey = "auth_client_id"
	// ContextKeyUserID stores the authenticated human user identity in
	// request context. Empty for service-to-service callers that did not
	// present a user token.
	ContextKeyUserID authContextKey = "auth_user_id"
	// ContextKeyAuthKind stores the AuthKind in request context so handlers
	// behind apiAuthMiddleware can call ResolveUser() with the correct kind.
	ContextKeyAuthKind authContextKey = "auth_kind"
	// ContextKeyAuthResult stores the whole *AuthResult apiAuthMiddleware
	// admitted, for a handler that must hand it to an enforcing seam: the
	// policy-test preview (policyTestHandler, #4253). Re-authenticating there would admit
	// the service principal a second time (Authenticate's admitPrincipal).
	ContextKeyAuthResult authContextKey = "auth_result"
)

// TenantIDFromContext extracts the auth-derived tenant ID from request
// context.
//
// Deprecated: per ADR-052 §5 / ADR-053 §Step 2, new code should call
// ClientIDFromContext (or RequestIdentityFromContext().ClientID). The
// value is preserved as a compatibility alias during the v9 window —
// it is stamped from the same authenticated client identity that
// ClientIDFromContext returns, except on the Enterprise auth path where
// the legacy hardcoded scope tag (Client.TenantID) intentionally remains
// distinct from Client.ID until Phase 1/2 of Epic #2230 classifies each
// row. Returns the empty string when no auth middleware has run.
func TenantIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ContextKeyTenantID).(string); ok {
		return v
	}
	return ""
}

// OrgIDFromContext extracts the auth-derived org ID from request context.
func OrgIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ContextKeyOrgID).(string); ok {
		return v
	}
	return ""
}

// ClientIDFromContext extracts the auth-derived client ID from request context.
func ClientIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ContextKeyClientID).(string); ok {
		return v
	}
	return ""
}

// AuthKindFromContext extracts the auth kind from request context.
// Returns AuthKindEnterprise as default (most restrictive) if not set.
func AuthKindFromContext(ctx context.Context) AuthKind {
	if v, ok := ctx.Value(ContextKeyAuthKind).(AuthKind); ok {
		return v
	}
	return AuthKindEnterprise
}

// authResultFromContext returns the whole authentication result
// apiAuthMiddleware stored. ok is false on a request the middleware did not
// authenticate.
func authResultFromContext(ctx context.Context) (*AuthResult, bool) {
	auth, ok := ctx.Value(ContextKeyAuthResult).(*AuthResult)
	return auth, ok && auth != nil
}

// writeTerminalPreflightResponse answers an OPTIONS request AT the auth
// boundary and returns WITHOUT invoking the wrapped handler.
//
// #3092: both agent auth middlewares used to `next(w, r)` on OPTIONS so that a
// CORS preflight would not be auth-checked. That is only safe if every wrapped
// handler refuses OPTIONS itself, and they did not. `/api/v1/decide`
// (decision_handler.go) and `/v1/chat/completions` (openai_compat_handler.go)
// are both registered `.Methods("POST", "OPTIONS")`, so an OPTIONS carrying a
// POST body ran the full decision engine with EMPTY tenancy, skipped
// enforceCommunitySaasDailyCap and wrote audit_logs rows with no tenant.
//
// Terminating here costs nothing, because a genuine browser preflight never
// reaches this code. rs/cors wraps the entire router (run.go:
// `globalCORS.Handler(globalRouter)`) and answers any OPTIONS that also carries
// Access-Control-Request-Method itself, before the router matches a route
// (github.com/rs/cors@v1.11.1 cors.go:274). What can reach a middleware is
// therefore only a NON-preflight OPTIONS — a request no browser generates — and
// 204 with no body is both the correct answer for it and the safest.
//
// The response deliberately carries no CORS headers of its own: the outer
// rs/cors handler has already applied the configured actual-request policy on
// the way in, and duplicating it here would create a second, drifting source of
// truth for the origin policy.
func writeTerminalPreflightResponse(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

// apiAuthMiddleware authenticates API requests using OAuth2 Client Credentials
// (RFC 6749 Section 4.4) and stores the authenticated identity in request context.
//
// In community mode: no auth required, defaults to "community" tenant.
// In enterprise mode: requires Basic auth, derives tenant from authenticated client.
//
// All downstream handlers read tenant from context via TenantIDFromContext(),
// never from X-Tenant-ID header. If the deprecated X-Tenant-ID header is present,
// a warning is logged but the auth-derived tenant is used.
func apiAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CORS preflight is TERMINATED here, never forwarded (#3092).
		if r.Method == http.MethodOptions {
			writeTerminalPreflightResponse(w)
			return
		}

		// Internal-service auth via headers — used by the customer-portal
		// to call agent endpoints (e.g. /static-policies/effective) without
		// holding a customer license. The portal signs each request with
		// AXONFLOW_INTERNAL_SERVICE_SECRET and supplies the tenant scope it
		// has resolved from the user's session. Authenticate() looks for the
		// signed credentials in `hints` only, so we have to lift them off the
		// request headers ourselves before calling it.
		hints := internalServiceHints(r)

		// Use unified Authenticate() for all deployment modes
		auth, authErr := Authenticate(r, hints)
		if authErr != nil {
			if authErr.Code == "hosted_payment_required" {
				writeHostedPaymentRequired(w, authErr.CheckoutURL, authErr.TenantID)
				return
			}
			if authErr.Code == "hosted_monthly_limit_reached" {
				writeHostedMonthlyLimitReached(w, authErr.LimitEnvelope)
				return
			}
			if writeHostedEventRefusal(w, authErr.Code, authErr.Message) {
				return
			}
			if authErr.RetryAfter != "" {
				w.Header().Set("Retry-After", authErr.RetryAfter)
			}
			writeJSONError(w, authErr.Message, authErr.HTTPStatus)
			return
		}

		tenantID := auth.TenantID
		orgID := auth.OrgID
		clientID := auth.ClientID

		// Populate the telemetry identity container BEFORE the daily-cap
		// check. The check returns 429 + writeRateLimitError on limit hit,
		// terminating the request without falling through to the
		// SetTelemetryTenantID call further down. Pre-fix, 429 responses
		// landed in CloudWatch logs but never produced a row in the
		// telemetry table — observability was blind to the very rejections
		// the table is supposed to count. Setting it here means the
		// telemetry middleware (outer wrap) sees the tenant_id when it
		// reads back the mutable container after the inner handler
		// returns, regardless of whether the path was 200 (handler ran)
		// or 429 (rate-limited). #2011 phase B0.
		SetTelemetryTenantID(r.Context(), tenantID)

		// Community-SaaS daily cap (per-request concern, not in Authenticate).
		// Per ADR-049 §3 + ADR-050 §9 the cap is per-tenant: validateCommunitySaasAuth
		// has already resolved Client.EffectiveTier (Free / Pro / Premium); we
		// look up the tier's `DailyEventQuota` here. The locked numbers per
		// PRD_TENANT_DURABILITY_AND_CLAIM (V1 Plugin Pro umbrella #1958):
		// Free=200, Pro=2,000, Premium=5,000. The legacy
		// `COMMUNITY_SAAS_DAILY_LIMIT` env var is still honored as a
		// fallback for the Free baseline so operators running their own
		// stacks can override without rebuilding (e.g. the perf-testing
		// rig). On limit hit we emit the V1 Plugin Pro structured
		// upgrade envelope (locked shape per umbrella #1958).
		// Per-minute burst + daily cap enforcement for community-SaaS
		// tenants. enforceCommunitySaasDailyCap handles both checks:
		// tier-specific per-minute (Free=25, Pro=200) and daily quota
		// (Free=200, Pro=2000). Same function used by proxyAuthMiddleware.
		if !isHostedBillingManagementPath(r) && enforceCommunitySaasDailyCap(w, auth) {
			return
		}

		// X-Tenant-ID header is deprecated — tenant is derived from auth credentials.
		// Accept and ignore for transition period while SDKs are updated (Phase 2-3).
		// Auth-derived tenant always takes precedence.
		// Skip the warning for internal-service callers (the customer-portal
		// intentionally supplies the tenant scope via X-Tenant-ID and the
		// Authenticate() internal-service path already consumes it).
		if headerTenant := r.Header.Get("X-Tenant-ID"); headerTenant != "" && auth.Kind != AuthKindInternalService {
			log.Printf("[API Auth] DEPRECATED: X-Tenant-ID header '%s' ignored — using auth-derived tenant '%s'. Update your SDK to remove this header.",
				logutil.Sanitize(headerTenant), logutil.Sanitize(tenantID))
		}

		// Store authenticated identity in request context
		ctx := r.Context()
		ctx = context.WithValue(ctx, ContextKeyTenantID, tenantID)
		ctx = context.WithValue(ctx, ContextKeyOrgID, orgID)
		ctx = context.WithValue(ctx, ContextKeyClientID, clientID)
		ctx = context.WithValue(ctx, ContextKeyAuthKind, auth.Kind)
		ctx = context.WithValue(ctx, ContextKeyAuthResult, auth)

		// (Telemetry identity is populated earlier — before the daily-cap
		// check — so that 429 responses also land in the telemetry table.
		// See #2011 phase B0.)

		// Inject identity headers so downstream handlers (e.g. circuit breaker)
		// can read them without context key type coupling across packages.
		// The agent's auth path is authoritative — Set (not Add) so any
		// client-supplied value for these headers is overwritten before
		// the request reaches downstream handlers. The new X-Client-ID
		// is the v9 successor of X-Tenant-ID; both are emitted during
		// the v9 compatibility window per ADR-052 §5 / ADR-053 §Step 2.
		r.Header.Set("X-Tenant-ID", tenantID)
		r.Header.Set("X-Org-ID", orgID)
		r.Header.Set("X-Client-ID", clientID)

		// #4835: an execution route behind this middleware had its Hosted
		// event reserved in Authenticate. Where every outbound call of the
		// handler goes through hostedForwardMarkingTransport (the OpenAI-
		// compatible gateway), a 5xx written before any byte left releases
		// the row. On every other execution route here the row is kept
		// whatever happens: without the marking transport a fault after an
		// outbound call could not be told from one before it, and releasing
		// then would be a free re-run.
		r = r.WithContext(ctx)
		if hostedOutboundCallsAreMarked(r) {
			var release func()
			w, r, release = guardHostedReservation(w, r, auth.Client)
			defer release()
		}

		next.ServeHTTP(w, r)
	})
}

// internalServiceHints lifts the customer-portal's signed internal-service
// credentials off the request headers.
//
// EXTRACTED SO THERE IS ONE DEFINITION, not two. Authenticate() looks for
// signed credentials in `hints` only, so every caller that wants to accept an
// internal-service request has to lift the same three headers - and a second
// hand-rolled copy is how one of them ends up reading a different header name
// or forgetting the tenant scope, which fails OPEN in the direction that
// matters: a request that should have been attributed to the portal's resolved
// tenant instead arrives unattributed.
//
// Returns nil when no internal-service id is present, which is exactly what
// Authenticate() expects for an ordinary caller.
func internalServiceHints(r *http.Request) *AuthHints {
	svcID := r.Header.Get(serviceauth.ServiceIDHeader)
	if svcID == "" {
		return nil
	}
	return &AuthHints{
		ClientID:  svcID,
		UserToken: r.Header.Get(serviceauth.ServiceTokenHeader),
		TenantID:  r.Header.Get("X-Tenant-ID"),
	}
}
