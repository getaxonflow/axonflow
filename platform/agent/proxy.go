// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"axonflow/platform/agent/license"
	sharedidentity "axonflow/platform/shared/identity"
	logutil "axonflow/platform/shared/logger"
	"axonflow/platform/shared/policypath"
	"axonflow/platform/shared/secretenv"
	"axonflow/platform/shared/serviceauth"

	"github.com/gorilla/mux"
)

// proxyTokenGenerator signs proxied requests so the orchestrator can verify
// they came through the Agent gateway (not directly from an external caller).
// Uses the same AXONFLOW_INTERNAL_SERVICE_SECRET shared secret as MCP auth.
//
// #3068: this MUST be initialized before the HTTP server starts accepting
// requests, not lazily when the reverse proxy is constructed. Run() serves
// /health and then registers /api/request (→ forwardToOrchestrator) hundreds of
// lines before NewReverseProxyHandler ran, so a request arriving in that window
// used to send no token. That was harmless when the orchestrator accepted
// unauthenticated calls; now it is a hard 403 on the governed request plane.
// InitProxyTokenGenerator is therefore called at the top of Run(), before the
// serving goroutine is spawned — which also means this variable is written
// exactly once, before any request goroutine can read it.
var proxyTokenGenerator *serviceauth.TokenGenerator

// proxyTokenGeneratorOnce guarantees the single write above happens once even
// if several construction paths call InitProxyTokenGenerator.
var proxyTokenGeneratorOnce sync.Once

// InitProxyTokenGenerator builds the internal-service token generator from
// AXONFLOW_INTERNAL_SERVICE_SECRET. Idempotent and safe to call from any
// initialization path; a no-op after the first call.
//
// secretenv.Get trims trailing whitespace so an SM-resolved secret with a stray
// newline doesn't produce a different HMAC than the receiver computes.
func InitProxyTokenGenerator() {
	proxyTokenGeneratorOnce.Do(func() {
		secret := secretenv.Get(serviceauth.SecretEnvVar)
		if secret == "" {
			log.Printf("[Proxy] [SECURITY] %s is not set — this agent cannot sign internal-service "+
				"requests and the orchestrator will REFUSE every call it makes. Set %s to the same "+
				"value on the agent, the orchestrator and the customer-portal.",
				serviceauth.SecretEnvVar, serviceauth.SecretEnvVar)
			return
		}
		proxyTokenGenerator = serviceauth.NewTokenGenerator(secret, nil)
		log.Printf("[Proxy] Internal service token signing enabled for proxied requests")
	})
}

// proxyDailyLimitChecker is the seam tests use to drive the
// proxyAuthMiddleware daily-cap branch without standing up Redis or a
// live PostgreSQL stack. Production resolves to checkCommunityDailyLimit
// which talks to Redis (primary) with a DB fallback. Unit tests swap
// this for a stub that returns ErrDailyLimitExceeded to assert the 429
// response shape.
var proxyDailyLimitChecker = checkCommunityDailyLimit

const dailyLimitBackendUnavailable = "daily_quota_backend_unavailable"

// enforceCommunitySaasDailyCap applies the per-tenant daily request cap
// for AuthKindCommunitySaaS callers. It returns true after writing either a
// quota 429 or a fail-closed 503 when the quota store cannot be read. It
// returns false for any non-community-saas auth result or when the cap check
// passes, and the caller continues request processing.
//
// Per ADR-049 §3 + ADR-050 §9 the cap is per-tenant:
// validateCommunitySaasAuth has already resolved Client.EffectiveTier
// (Free / Pro / Premium); dailyLimitForTenant looks up the tier's
// DailyEventQuota (Free=200, Pro=1000, Premium=5000 per
// PRD_TENANT_DURABILITY_AND_CLAIM, with the legacy
// COMMUNITY_SAAS_DAILY_LIMIT env honored as a Free-baseline fallback
// for self-hosted operator overrides).
//
// Why this lives in proxy.go and not auth.go: the apiAuthMiddleware in
// auth.go has its own inline copy of the same logic. Plugins and SDKs
// reach the agent via proxy routes (/api/v1/process, /api/v1/audit/*,
// /api/v1/connectors); without this
// mirror the daily cap was effectively un-enforced for the routes that
// matter most to the V1 product story (#1921, surfaced by #1920 E2E
// harness).
func enforceCommunitySaasDailyCap(w http.ResponseWriter, auth *AuthResult) bool {
	if auth == nil || auth.Kind != AuthKindCommunitySaaS {
		return false
	}
	// #4839: a paid Hosted tenant keeps a per-minute ceiling on EVERY
	// authenticated route, at its plan's burst (minuteLimitForTenant reads
	// Client.HostedPlan): audit and admin reads included, which the monthly
	// ledger never meters. The operator's ruling: every call stays
	// rate-limited. Only the daily cap below is skipped for it: the monthly
	// allowance on the metered routes plus this per-minute ceiling on every
	// route is the paid contract.
	paidHosted := auth.Client != nil && auth.Client.HostedPaid
	// A request Authenticate already metered had its burst checked under the
	// ledger lock against the same plan burst, and its event is committed:
	// counting it again here could refuse it after that commit.
	if paidHosted && auth.Client.hostedMeteredByAuth {
		return false
	}
	// #5215 (master R3): likewise, a Hosted Free call on a governed route was
	// admitted in authentication against both the Free per-minute limit and
	// the daily allowance (hostedFreeAdmit); counting its minute again here
	// would halve the limit.
	if auth.Client != nil && auth.Client.hostedFree && auth.Client.hostedMeteredRoute {
		return false
	}

	// The tier's own key, admitted atomically: a refusal is never counted, so
	// a client retrying while refused recovers once its admitted requests
	// leave the window, and the pre-credential window ratelimit:<tenant> keeps
	// every attempt under its own ceiling (#5183).
	perMinute := minuteLimitForTenant(auth.Client)
	if checkRateLimitRedis(context.Background(), tierMinuteKey(auth.TenantID), perMinute) != nil {
		count := rateLimitCount(tierMinuteKey(auth.TenantID))
		tier := "Free"
		if auth.Client != nil && auth.Client.EffectiveTier != "" {
			tier = auth.Client.EffectiveTier
		}
		log.Printf("[CSAAS-RL] per_minute_tier tenant=%s tier=%s count=%d limit=%d/min",
			logutil.Sanitize(auth.TenantID), tier, count, perMinute)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		errBody, _ := json.Marshal(map[string]string{
			"error": fmt.Sprintf("Rate limit exceeded (%d req/min). Try again shortly.", perMinute),
		})
		_, _ = w.Write(errBody)
		return true
	}
	if paidHosted {
		return false
	}

	// #5215: a Hosted Free tenant's other calls (reads, billing) are bounded
	// by the per-minute limit above, never by the daily allowance, which
	// counts governed events only (in authentication).
	if auth.Client != nil && auth.Client.hostedFree {
		return false
	}

	dailyCtx, dailyCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dailyCancel()
	dailyLimit := dailyLimitForTenant(auth.Client)
	if err := proxyDailyLimitChecker(dailyCtx, auth.TenantID, dailyLimit, authDB); errors.Is(err, ErrDailyLimitExceeded) {
		tier := "Free"
		if auth.Client != nil && auth.Client.EffectiveTier != "" {
			tier = auth.Client.EffectiveTier
		}
		writeRateLimitError(w, auth.TenantID, tier, dailyLimit)
		return true
	} else if err != nil {
		log.Printf("[CSAAS-RL] daily_quota_backend_unavailable tenant=%s error=%v",
			logutil.Sanitize(auth.TenantID), err)
		writeJSONError(w, "Daily quota service temporarily unavailable", http.StatusServiceUnavailable)
		return true
	}
	return false
}

// enforceMCPSessionDailyCap is the JSON-RPC analog of
// enforceCommunitySaasDailyCap, called at the top of
// handleMCPToolsCall (umbrella #1958 + #1976 fix). The MCP server path
// at `/api/v1/mcp-server` doesn't go through proxyAuthMiddleware OR
// apiAuthMiddleware — it registers directly on globalRouter — so it
// needs its own cap-enforcement call site to avoid the quota leak that
// #1976 surfaced.
//
// Returns true if the call should be blocked: the helper wrote either the V1
// limit envelope or a JSON-RPC unavailable error, and the caller returns
// without dispatching the tool. Returns false if the call should proceed
// (under-cap or non-SaaS-Plugin caller).
//
// session.tier="" (self-hosted enterprise / internal-service) bypasses
// the cap entirely — the SaaS Plugin daily-cap framework only applies
// to community-saas tenants. Same semantics as the proxy variant.
func enforceMCPSessionDailyCap(w http.ResponseWriter, req *jsonRPCRequest, session *mcpSession) bool {
	return enforceMCPSessionLimits(w, req, session) != ""
}

// enforceMCPSessionLimits is enforceMCPSessionDailyCap naming the refusal:
// LimitTypePerMinute, LimitTypeDailyQuota, dailyLimitBackendUnavailable, or
// "" when the call may proceed. The tools/call deny audit records which
// (#4261).
func enforceMCPSessionLimits(w http.ResponseWriter, req *jsonRPCRequest, session *mcpSession) string {
	if session == nil || session.tier == "" {
		return ""
	}

	// Per-minute burst (#4261, #5183). The tier's limit is counted on its
	// own key (tierMinuteKey), never on ratelimit:<tenant>, the window
	// Authenticate's pre-credential limiter counts every attempt on. Before
	// #4261 a request was counted twice on that one key and a Free tenant
	// (25/min) was refused at about its 13th call; before #5183 the tier
	// read that window, so its refusals stayed counted and a client retrying
	// while refused never recovered. A session no request authenticated is
	// counted the same way.
	perMinute := minuteLimitForSession(session)
	// A connector session's organization budget is its own key, counted
	// here at tools/call across all the tenant's tokens, and answered in the
	// connector's own shape (master R3 round 2 on #4879). Its own key, not
	// the tenant key the Basic path counts before bcrypt, so no
	// unauthenticated attempt can spend it. initialize and tools/list are not
	// counted here; the per-token ceiling bounds them.
	// A Hosted Free connector session is governed exactly like the plain MCP
	// route (one pricing decision on every surface): the tenant's tier key,
	// shared with every Free surface, and the plain per-minute envelope.
	if connectorGrantOf(session) != "" && !session.hostedFree {
		if checkRateLimitRedis(context.Background(), connectorTenantMinuteKey(session.tenantID), perMinute) != nil {
			log.Printf("[CSAAS-RL] connector per_minute_tier tenant=%s tier=%s limit=%d/min",
				logutil.Sanitize(session.tenantID), session.tier, perMinute)
			writeConnectorMinuteLimit(w, req.ID, perMinute)
			return LimitTypePerMinute
		}
	} else if checkRateLimitRedis(context.Background(), tierMinuteKey(session.tenantID), perMinute) != nil {
		// The tier's own key, admitted atomically, as on the REST path
		// (#5183). Authenticate's pre-credential limiter counted this request
		// on ratelimit:<tenant>, which stays the per-credential ceiling and is
		// never read here, so the request is neither counted twice on one key
		// (#4261) nor left counted on the tier key when it is refused.
		log.Printf("[CSAAS-RL] per_minute_tier tenant=%s tier=%s count=%d limit=%d/min",
			logutil.Sanitize(session.tenantID), session.tier, rateLimitCount(tierMinuteKey(session.tenantID)), perMinute)
		writeMinuteRateLimitErrorJSONRPC(w, req.ID, session.tenantID, session.tier, perMinute, 60)
		return LimitTypePerMinute
	}
	if session.client != nil && session.client.HostedPaid {
		return ""
	}
	// A connector call the connector's own meter governs (the Hosted gate
	// applies, so its trial or Hosted Starter allowance runs) is not also
	// answered by the generic daily quota, which counts every request and
	// fired first at the trial's own size with the wrong limit (#4874). When
	// the gate does not apply (gate off, or a tenant outside the cohort) the
	// connector meter does not run, and the daily quota stays the bound
	// (master R3 on #4879). The per-minute limit above applies either way: the
	// connector's bearer path counts the tenant's key as Basic does.
	if session.connectorMetered {
		return ""
	}

	// #5215: a Hosted Free session's daily allowance counts governed events
	// only: check_policy and check_output (session.freeGovernedCall, set per
	// tools/call). Other tools are bounded by the per-minute limit above.
	hostedFree := session.hostedFree
	if hostedFree && !session.freeGovernedCall {
		return ""
	}

	dailyCtx, dailyCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dailyCancel()
	dailyLimit := dailyLimitForTier(session.tier)
	// #5215 (master R3): a Free session reserves its governed call all or
	// none (a refused call counts nothing), after the per-minute check above.
	var err error
	if hostedFree {
		var admitted bool
		admitted, err = hostedFreeDailyReserver(dailyCtx, session.tenantID, 1, hostedFreeDailyEvents(), authDB)
		if err == nil && !admitted {
			writeHostedFreeDailyLimitReachedJSONRPC(w, req.ID, session.tenantID, hostedFreeDailyEvents())
			return LimitTypeDailyQuota
		}
	} else {
		err = proxyDailyLimitChecker(dailyCtx, session.tenantID, dailyLimit, authDB)
	}
	if errors.Is(err, ErrDailyLimitExceeded) {
		writeRateLimitErrorJSONRPC(w, req.ID, session.tenantID, session.tier, dailyLimit)
		return LimitTypeDailyQuota
	} else if err != nil {
		log.Printf("[CSAAS-RL] daily_quota_backend_unavailable tenant=%s error=%v",
			logutil.Sanitize(session.tenantID), err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		if encodeErr := json.NewEncoder(w).Encode(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &jsonRPCError{
				Code:    jsonRPCInternalError,
				Message: "Daily quota service temporarily unavailable",
			},
		}); encodeErr != nil {
			log.Printf("[MCP-Server] Failed to write daily-quota backend error: %v", encodeErr)
		}
		return dailyLimitBackendUnavailable
	}
	return ""
}

// ProxyConfig holds configuration for the reverse proxy
type ProxyConfig struct {
	OrchestratorInternalURL string
	PortalInternalURL       string
}

// ReverseProxyHandler manages reverse proxy routing to backend services
type ReverseProxyHandler struct {
	orchestratorProxy *httputil.ReverseProxy
	portalProxy       *httputil.ReverseProxy
	orchestratorURL   *url.URL
	portalURL         *url.URL
}

// NewReverseProxyHandler creates a new reverse proxy handler for backend services
func NewReverseProxyHandler(config ProxyConfig) (*ReverseProxyHandler, error) {
	handler := &ReverseProxyHandler{}

	// #3068: idempotent — Run() already did this before the HTTP server started.
	// Kept so direct callers (tests, embedders) that construct the proxy without
	// going through Run() still get a signing generator.
	InitProxyTokenGenerator()

	// Parse and configure Orchestrator proxy
	if config.OrchestratorInternalURL != "" {
		orchURL, err := url.Parse(config.OrchestratorInternalURL)
		if err != nil {
			return nil, err
		}
		handler.orchestratorURL = orchURL
		handler.orchestratorProxy = createReverseProxy(orchURL, "orchestrator")
		log.Printf("[Proxy] Orchestrator proxy configured: %s", config.OrchestratorInternalURL)
	}

	// Parse and configure Portal proxy
	if config.PortalInternalURL != "" {
		portalURL, err := url.Parse(config.PortalInternalURL)
		if err != nil {
			return nil, err
		}
		handler.portalURL = portalURL
		handler.portalProxy = createReverseProxy(portalURL, "portal")
		log.Printf("[Proxy] Portal proxy configured: %s", config.PortalInternalURL)
	}

	return handler, nil
}

// createReverseProxy creates a configured httputil.ReverseProxy for a target URL
func createReverseProxy(target *url.URL, serviceName string) *httputil.ReverseProxy {
	// The transport marks an execution route's Hosted reservation forwarded
	// unless the dial failed (#4835); its base is the default transport, as
	// a ReverseProxy with no Transport uses.
	proxy := &httputil.ReverseProxy{Transport: hostedForwardMarkingTransport{}}

	// Rewrite runs after hop-by-hop and caller-supplied forwarding headers are
	// removed, so the internal service token cannot be stripped through a
	// malicious Connection header and forwarding metadata cannot be spoofed.
	proxy.Rewrite = func(req *httputil.ProxyRequest) {
		req.SetURL(target)
		req.SetXForwarded()
		// Preserve original headers that are important for tenant isolation
		// X-Tenant-ID, X-User-ID, Authorization, X-License-Key are already in the request
		// Just ensure Host header is set correctly for the target
		req.Out.Host = target.Host

		// Inject internal service token to prove request came through the Agent gateway.
		// The orchestrator can verify this to reject direct access attempts.
		req.Out.Header.Set("X-Axonflow-Proxy-Auth", serviceauth.GetInternalServiceToken(proxyTokenGenerator))
	}

	// Custom error handler for logging and 502 responses
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("[Proxy] Error proxying to %s: %v (path: %s)", logutil.Sanitize(serviceName), err, logutil.Sanitize(r.URL.Path))
		// Record proxy error for circuit breaker auto-trip (#1176 Phase 2B).
		// X-Client-ID is the v9 identity wire field (ADR-052); X-Tenant-ID
		// is preserved as a compatibility alias and as a circuit-breaker
		// fall-back when an older path hasn't yet been promoted.
		//
		// A connection to an upstream that has never answered is not an error
		// this client caused (#4249 row 5681489141): see upstream_reach.go.
		if circuitBreakerInstance != nil && upstreamErrorCountsAgainstClient(serviceName, err) {
			orgID := r.Header.Get("X-Org-ID")
			tenantID := r.Header.Get("X-Tenant-ID")
			clientID := r.Header.Get("X-Client-ID")
			if clientID == "" {
				clientID = tenantID
			}
			if orgID != "" && tenantID != "" {
				if cbErr := circuitBreakerInstance.RecordError(r.Context(), orgID, tenantID, clientID); cbErr != nil {
					log.Printf("[CircuitBreaker] RecordError (proxy) failed: %v", cbErr)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"Backend service unavailable","service":"` + serviceName + `"}`))
	}

	// Custom ModifyResponse: log, and strip the backend's CORS headers.
	proxy.ModifyResponse = func(resp *http.Response) error {
		log.Printf("[Proxy] %s responded: %d %s (path: %s)", logutil.Sanitize(serviceName), resp.StatusCode, resp.Status, logutil.Sanitize(resp.Request.URL.Path))
		stripBackendCORSHeaders(resp.Header)
		markUpstreamReached(serviceName) // #4249 row 5681489141
		return nil
	}

	return proxy
}

// backendCORSHeaders are the CORS response headers a proxied backend may set
// and that the AGENT must be the only one to answer with.
var backendCORSHeaders = []string{
	"Access-Control-Allow-Origin",
	"Access-Control-Allow-Credentials",
	"Access-Control-Allow-Methods",
	"Access-Control-Allow-Headers",
	"Access-Control-Expose-Headers",
	"Access-Control-Max-Age",
}

// stripBackendCORSHeaders removes the backend's CORS headers from a proxied
// response, so the agent's own CORS middleware is the only thing that sets
// them.
//
// THE BUG THIS CLOSES. The orchestrator runs its own CORS middleware, and
// httputil.ReverseProxy copies upstream response headers on top of whatever
// the agent already wrote. THREE headers were therefore doubled on every
// orchestrator-backed family, not one. Measured through this proxy with a
// backend that sets its own, once with the strip in place and once with it
// neutralised:
//
//	header                            | pre-fix | post-fix
//	----------------------------------+---------+---------
//	Access-Control-Allow-Origin       | x2      | x1
//	Access-Control-Allow-Credentials  | x2      | x1
//	Access-Control-Expose-Headers     | x2      | x1
//	Vary                              | x2      | x2      (see below)
//
// Two of those independently break a browser. Per the Fetch spec a response
// carrying more than one Access-Control-Allow-Origin fails the CORS check
// outright; and the credentials check accepts only the exact byte string
// "true", which "true, true" is not, so CREDENTIALED cross-origin requests
// failed even where the ACAO count had been survivable. Cross-origin BROWSER
// access to every proxied family (policies, audit, plans, budgets,
// executions, the compliance modules) was broken - silently, because a
// server-side client never runs a CORS check and neither does curl.
//
// Stripping rather than de-duplicating is the right rule: ADR-024 makes the
// agent the single entry point, so the edge owns the CORS contract. An
// internal service's opinion about which origins may call it is not the
// answer the browser should be given. It also means the orchestrator's four
// hardcoded `Access-Control-Allow-Origin: *` writes
// (template_api_handlers.go:229,
// unified_execution_handler.go:613 and :662, map_hitl_adapter.go:527) no
// longer reach a browser through this path at all.
//
// VARY IS DELIBERATELY NOT IN THE LIST, so a proxied response can still carry
// `Vary: Origin` twice. That is harmless: per RFC 9110 repeated field lines
// are equivalent to one comma-joined line, and `Origin, Origin` names the
// same single field as `Origin`. It is left alone because Vary is NOT a CORS
// header - a backend may legitimately vary on Accept-Encoding or Accept - and
// stripping it here would discard those. Removing just the `Origin` token
// would assume this proxy is always mounted behind the agent's CORS
// middleware, and de-duplicating properly is impossible from ModifyResponse,
// which sees only the upstream headers and never the ones the middleware
// already wrote to the ResponseWriter. So "the edge owns the CORS contract"
// holds for every header a browser's CORS algorithm reads, and Vary is the
// stated exception.
func stripBackendCORSHeaders(h http.Header) {
	for _, name := range backendCORSHeaders {
		h.Del(name)
	}
}

// ProxyToOrchestrator handles requests that should be proxied to Orchestrator
func (h *ReverseProxyHandler) ProxyToOrchestrator(w http.ResponseWriter, r *http.Request) {
	if h.orchestratorProxy == nil {
		log.Printf("[Proxy] Orchestrator proxy not configured, returning 503")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Orchestrator service not configured"}`))
		return
	}

	start := time.Now()
	log.Printf("[Proxy] Proxying to Orchestrator: %s %s", r.Method, logutil.Sanitize(r.URL.Path))
	h.orchestratorProxy.ServeHTTP(w, r)
	log.Printf("[Proxy] Orchestrator request completed in %v", time.Since(start))
}

// ProxyToPortal handles requests that should be proxied to Portal
func (h *ReverseProxyHandler) ProxyToPortal(w http.ResponseWriter, r *http.Request) {
	if h.portalProxy == nil {
		log.Printf("[Proxy] Portal proxy not configured, returning 503")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Portal service not configured"}`))
		return
	}

	start := time.Now()
	log.Printf("[Proxy] Proxying to Portal: %s %s", r.Method, logutil.Sanitize(r.URL.Path))
	h.portalProxy.ServeHTTP(w, r)
	log.Printf("[Proxy] Portal request completed in %v", time.Since(start))
}

// proxyAuthMiddleware wraps a proxy handler with client credential validation.
// Sets two identity headers for downstream services:
//   - X-Tenant-ID: from clientId in Basic auth (data isolation + client identity)
//   - X-Org-ID: from the cryptographically validated client license payload
//     (client.OrgID, populated by validateViaOrganizations from the signed license).
//
// The client's license is the authoritative source for org identity because the
// Ed25519 signature proves the claim can't be forged — only the license issuer
// holding the signing private key can produce a valid license with any given
// org_id. Trusting the signed claim enables true multi-tenant SaaS: one deployment
// can authenticate many clients, each scoped to their own org_id, without
// cross-contamination.
//
// The deployment ORG_ID env var is still used:
//   - as a fallback in community mode (no license present), and
//   - for the stack's own startup-time license validation (defense in depth:
//     verify the stack was deployed with a boot license matching its env var),
//   - for logging/metrics as a deployment label.
//
// It is NOT the source of truth for per-request org identity.
// gateProxyIdentityHeaders applies the #2896 identity trust gate to the
// client-assertable per-user identity headers (X-User-Email / X-User-ID /
// X-Session-Id) on EVERY route proxied to the orchestrator or portal.
//
// It is deliberately GLOBAL, not per-prefix (#2896 WS1c). The orchestrator
// keys ADR-044 override behavior on these headers on more paths than the two
// WS1b enumerated (/overrides + /workflows) — notably the MAP plan-resume and
// checkpoint-resume planes (/api/v1/plan, workflow checkpoints), where a
// forged X-User-ID is persisted into a resumable checkpoint's actor identity
// and is read back as the actor identity (it keyed the ADR-044 deny→allow
// flip until v11 deleted it, #4252). A per-prefix
// allowlist has now missed a plane twice; gating every proxied route closes
// the class and honors the invariant "gate off ⇒ these headers are ignored
// everywhere" (identity_trust.go).
//
// Gate ON  ⇒ each present header is forwarded sanitized (the deployment has
//
//	declared its identity source trusted; the orchestrator is
//	additionally protected by proxy-auth on the override ingresses).
//
// Gate OFF ⇒ each header is STRIPPED before forwarding, so no proxied route
//
//	can launder a forged per-user identity to the orchestrator; a
//	once-per-process detection warning fires via trustedIdentityHeader.
//
// The auth-derived headers X-Tenant-ID / X-Org-ID / X-Client-ID (set from the
// validated credential just above the call site) and the HMAC proxy-auth
// token (injected in the reverse-proxy Director, after this runs) are NOT
// touched — only the three forgeable per-user identity headers are gated.
// It additionally stamps the advisory X-Axonflow-Identity-Gated marker (#3062)
// when it actually DROPPED a header the caller had sent. Downstream, an
// endpoint that requires per-user identity can then say WHY it has none —
// "your client sent it and this deployment is configured not to trust it" is a
// different problem, with a different fix, from "your client sent nothing".
// The marker is diagnostic only: it selects an error string and nothing else
// (see sharedidentity.HeaderIdentityGated).
func gateProxyIdentityHeaders(r *http.Request) {
	// The marker is ours to stamp, never the client's to assert. Delete any
	// inbound value FIRST — unconditionally, before any early return can be
	// added below — so a governed caller can never pre-seed it through the
	// gateway. It only selects a sentence, but the header-hygiene rule is
	// absolute here: the #2896 census lesson is that "harmless" client-settable
	// headers are exactly the ones that later acquire meaning.
	r.Header.Del(sharedidentity.HeaderIdentityGated)

	// Resolved once, not per header: trustIdentityHeaders() also drives a
	// once-per-process warning latch, and the value cannot change mid-request.
	gateOff := !trustIdentityHeaders()

	dropped := false
	for _, hdr := range []struct {
		name   string
		maxLen int
		// marksIdentity is true only for headers that name a PRINCIPAL, i.e.
		// the ones a downstream identity-required refusal actually reads.
		// X-Session-Id names a conversation, not a person: no endpoint resolves
		// a caller from it, so dropping it is never the reason such an endpoint
		// refused. Marking it would produce a confidently WRONG diagnosis —
		// "your client sent an identity and we removed it" — for a caller who
		// sent no identity at all. Acting on that advice means enabling
		// AXONFLOW_TRUST_IDENTITY_HEADERS, which makes all three forgeable
		// headers trusted on every proxied route (including the ADR-044
		// override-apply planes), and the call still fails. A security-posture
		// relaxation that fixes nothing is strictly worse than the unactionable
		// error #3062 set out to kill, so the trigger set is the READ set.
		marksIdentity bool
	}{
		{identityHeaderUserEmail, maxAttributedEmailLen, true},
		{identityHeaderUserID, maxAttributedUserIDLen, true},
		{identityHeaderSessionID, maxAttributedSessionIDLen, false},
	} {
		// Presence is read BEFORE trustedIdentityHeader so the two reasons a
		// header ends up deleted stay distinguishable: the gate dropped a value
		// the caller sent (marker), versus the caller sent nothing, or sent
		// something that sanitized away under an ON gate (no marker — that is a
		// malformed-input problem, not a configuration one).
		present := strings.TrimSpace(r.Header.Get(hdr.name)) != ""
		if v := trustedIdentityHeader(r, hdr.name, hdr.maxLen); v != "" {
			r.Header.Set(hdr.name, v)
			continue
		}
		if present && gateOff && hdr.marksIdentity {
			dropped = true
		}
		r.Header.Del(hdr.name)
	}

	if dropped {
		r.Header.Set(sharedidentity.HeaderIdentityGated, sharedidentity.IdentityGatedTrue)
	}
}

// stripClientAssertedProxyHeaders removes every tenancy/authority header that
// proxyAuthMiddleware would otherwise overwrite from the validated credential
// before forwarding to the orchestrator.
//
// #3092: the OPTIONS early return sat ABOVE all of that overwriting — the
// X-Tenant-ID / X-Org-ID / X-Client-ID `Set`, gateProxyIdentityHeaders, the
// role/read-scope `Del` and the effective-tier `Del` — while the reverse-proxy
// Director injects a valid internal HMAC proxy-auth token unconditionally. A
// preflight was therefore the one request shape on which a caller could SUPPLY
// tenancy rather than merely omit it, and have the agent vouch for it. That
// falsifies the invariant documented on resolveCallerReadScope
// (orchestrator/read_scope.go, trust rule 2: "the agent strips both headers
// from inbound client traffic on every proxied route"); it
// was not exploitable only because every orchestrator handler independently
// 405s or guards OPTIONS, i.e. it was one route registration away from live.
//
// The scrub is kept even though the caller now terminates the request instead
// of invoking `next`, because "terminate" and "do not launder headers" are two
// separate guarantees and the second must not silently depend on the first. If
// a future edit restores next(w, r) here — the exact edit this function exists
// to survive — the headers are already gone.
//
// Only headers that are UNCONDITIONALLY overwritten or deleted on the
// authenticated path belong here. In particular X-Org-ID is an INPUT on the
// authenticated path (authenticator.go:135 reads it for the internal-service
// credential) and X-User-Email / X-User-ID are inputs to
// gateProxyIdentityHeaders' #3062 "we dropped what you sent" marker — which is
// why this runs on the preflight branch only, after which nothing is read.
func stripClientAssertedProxyHeaders(r *http.Request) {
	headers := []string{
		// Auth-derived tenancy (ADR-052 §5 / ADR-053 §Step 2).
		"X-Tenant-ID",
		"X-Org-ID",
		"X-Client-ID",
		// V1.1 SaaS plugin tier: resolved by the agent from the license lookup.
		"X-Axonflow-Effective-Tier",
		// #3062 diagnostic marker: ours to stamp, never the client's to assert.
		sharedidentity.HeaderIdentityGated,
		// #2896 forgeable per-user identity. On the authenticated path these
		// are trust-gated by gateProxyIdentityHeaders; on a preflight there is
		// no validated identity to gate them against, so they simply go.
		identityHeaderUserEmail,
		identityHeaderUserID,
		identityHeaderSessionID,
	}
	// #2922 / #3241: the trusted-plane role, read-scope and admin-authority
	// headers, from the ONE shared census rather than a literal list that can
	// drift from the authenticated branch below.
	headers = append(headers, sharedidentity.NeverClientAssertableHeaders...)
	for _, h := range headers {
		r.Header.Del(h)
	}
}

// stampEffectiveTierHeader replaces any client-sent effective-tier header
// with the agent's own resolution of the caller's tier, or removes it for a
// caller with none (self-hosted). The value for Hosted Starter is the legacy
// "Pro" for one minor (license.EffectiveTierHeaderValue, #4821 PR-2).
func stampEffectiveTierHeader(r *http.Request, client *Client) {
	r.Header.Del(license.EffectiveTierHeader)
	if client != nil && client.EffectiveTier != "" {
		r.Header.Set(license.EffectiveTierHeader, license.EffectiveTierHeaderValue(license.Tier(client.EffectiveTier)))
	}
}

// proxyAuthenticate is the authentication proxyAuthMiddleware runs. It is
// Authenticate; a test replaces it to drive the rest of the middleware (the
// effective-tier stamp, #4821 PR-2) with a given caller.
var proxyAuthenticate = Authenticate

func proxyAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// CORS preflight is TERMINATED here, never forwarded (#3092). See
		// writeTerminalPreflightResponse (auth.go) for why no genuine browser
		// preflight can reach this point, and stripClientAssertedProxyHeaders
		// for why the scrub runs even though `next` is not called.
		if r.Method == http.MethodOptions {
			stripClientAssertedProxyHeaders(r)
			writeTerminalPreflightResponse(w)
			return
		}

		// Use unified Authenticate() for all deployment modes.
		// This fixes a latent bug: proxyAuthMiddleware previously had no
		// isCommunitySaasMode() branch — community-saas users couldn't use proxy routes.
		auth, authErr := proxyAuthenticate(r, nil)
		if authErr != nil {
			if authErr.Code == "hosted_payment_required" {
				writeHostedPaymentRequired(w, authErr.CheckoutURL, authErr.TenantID)
				return
			}
			if authErr.Code == "hosted_monthly_limit_reached" {
				writeHostedLimitReachedWorkWaits(w, authErr.LimitEnvelope)
				return
			}
			if writeHostedEventRefusal(w, authErr.Code, authErr.Message) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if authErr.RetryAfter != "" {
				w.Header().Set("Retry-After", authErr.RetryAfter)
			}
			w.WriteHeader(authErr.HTTPStatus)
			errBody, _ := json.Marshal(map[string]string{"error": authErr.Message})
			_, _ = w.Write(errBody)
			return
		}

		// #4835: an execution route (process, plan generate/execute/resume,
		// workflow execute, provider test) had its Hosted event reserved in
		// Authenticate. Guard the writer so a 5xx written before any byte
		// left (a dial failure answered 502 by the proxy's ErrorHandler, an
		// unconfigured orchestrator) releases it, and carry the reservation in
		// the context to the proxy transport, which marks it forwarded once
		// the connection is made.
		w, r, releaseReservation := guardHostedReservation(w, r, auth.Client)
		defer releaseReservation()

		// Populate telemetry identity container BEFORE the daily-cap
		// check so the outer telemetry middleware records 429 events
		// alongside 200/4xx events. Same fix as the auth.go path
		// (#2011 phase B0) — the proxy auth path was missed in that PR
		// and surfaced via runtime test on community-saas staging
		// 2026-05-08: the agent.go fix landed but /api/v1/audit/* and
		// other proxy routes still produced 429s that never made it to
		// the telemetry table. The (auth, proxy, mcp) trio of cap-check
		// call sites must each hoist this populate step ahead of the
		// cap-enforcement helper.
		SetTelemetryTenantID(r.Context(), auth.TenantID)

		// Community-SaaS daily cap. See enforceCommunitySaasDailyCap for
		// the per-tenant cap rationale and the ADR pointers. The block
		// is factored out so unit tests can drive it without standing up
		// a real Authenticate path (which requires a live community-saas
		// registrations table).
		if enforceCommunitySaasDailyCap(w, auth) {
			return
		}

		// Set identity headers from authenticated client for downstream services.
		// Set (not Add) so any client-supplied X-Tenant-ID / X-Org-ID /
		// X-Client-ID is overwritten by the auth-derived values before
		// the request reaches the orchestrator. X-Client-ID is the v9
		// successor of X-Tenant-ID (ADR-052 §5 / ADR-053 §Step 2);
		// X-Tenant-ID is preserved as a deprecated alias for the v9
		// compatibility window.
		r.Header.Set("X-Tenant-ID", auth.TenantID)
		r.Header.Set("X-Org-ID", auth.OrgID)
		r.Header.Set("X-Client-ID", auth.ClientID)

		// #2896 WS1c: trust-gate the client-assertable per-user identity
		// headers on EVERY proxied route (not a per-prefix allowlist — that
		// missed the MAP plan-resume / checkpoint-resume override-apply plane
		// twice). Gate on ⇒ forwarded sanitized (trusted deployment); gate
		// off (default) ⇒ stripped, so no proxied route can launder a forged
		// per-user identity to the orchestrator. Runs AFTER the auth-derived
		// X-Tenant-ID/X-Org-ID/X-Client-ID are Set above and BEFORE the
		// reverse-proxy Director injects the proxy-auth token, so neither is
		// affected. See gateProxyIdentityHeaders.
		gateProxyIdentityHeaders(r)

		// #2922: the role/scope/admin-authority trust headers are NEVER
		// client-assertable, on any proxied route — the orchestrator honors
		// them on proxy-auth'd requests (which the Director adds to everything
		// we forward), so forwarding an inbound value would let any governed
		// caller mint tenant-wide read authority or administrative authority.
		// Strip unconditionally (global choke point, per the #2896 census
		// lesson), then re-assert the role below only from a VALIDATED per-user
		// token.
		//
		// Iterates sharedidentity.NeverClientAssertableHeaders rather than
		// naming headers here: this site and stripClientAssertedProxyHeaders
		// kept independent literal lists, which is how a newly-trusted header
		// gets stripped on one branch and forwarded on the other.
		for _, h := range sharedidentity.NeverClientAssertableHeaders {
			r.Header.Del(h)
		}

		// #2922: resolve a presented per-user token on the proxied-API plane so
		// a developer or admin token works identically against the proxied REST
		// reads (/api/v1/audit/*, /api/v1/decisions, /api/v1/overrides) as
		// against the MCP tools. The token is read from X-User-Token ONLY here
		// — NOT Authorization — because on the proxied REST plane Authorization
		// carries the TENANT credential (enterprise JWT / Basic), which
		// Authenticate() already consumed above; re-interpreting a tenant Bearer
		// as a per-user token would 401 every legacy Bearer-authenticated
		// enterprise caller (the MCP plane can read Bearer because there the
		// tenant authenticates via Basic, leaving Authorization free for the
		// per-user token). Enterprise-only (validators are enterprise-gated). A
		// present-but-invalid X-User-Token is REJECTED (fail-closed — the header
		// is unambiguously a per-user token); an absent one leaves the caller at
		// the trust-gated header identity (least-privilege). A validated identity
		// OVERRIDES the header identity so attribution + scoping key on the
		// non-forgeable value.
		if auth.Kind == AuthKindEnterprise {
			if perUserToken := strings.TrimSpace(r.Header.Get("X-User-Token")); perUserToken != "" {
				ensureFleetValidatorsRegistered()
				// #2932: surface a presented-token-but-no-validator misconfig
				// (fail-safe — the token is ignored → least-privilege).
				warnIfTokenWithoutValidator(perUserToken)
				if vid, resolveErr := resolveTokenAdmitted(r.Context(), auth.OrgID, perUserToken); resolveErr != nil {
					// A tier-limit refusal (#3593) is a 402 with its own
					// code, not the 401 an invalid token gets: the token
					// verified and the principal was refused by the ceiling.
					if ref, ok := asTierLimitRefusal(resolveErr); ok {
						writeTierLimitRefusal(w, ref)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					errBody, _ := json.Marshal(map[string]string{"error": fmt.Sprintf("invalid user token: %v", resolveErr)})
					_, _ = w.Write(errBody)
					return
				} else if vid != nil {
					r.Header.Set(identityHeaderUserEmail, vid.Email)
					r.Header.Set(identityHeaderUserID, vid.Email)
					// The email is the validated token's, so its segment
					// membership is established (ADR-067 step 1b). Any inbound
					// marker was stripped with NeverClientAssertableHeaders
					// above; a header identity never gets one.
					if vid.Email != "" {
						r.Header.Set(sharedidentity.HeaderIdentitySource, sharedidentity.IdentitySourceValidatedToken)
					}
					if vid.Role != "" {
						r.Header.Set(sharedidentity.HeaderUserRole, vid.Role)
					}
					// #3075: gateProxyIdentityHeaders may have stamped the
					// advisory X-Axonflow-Identity-Gated marker a few lines up,
					// because under a default-off trust gate it DID drop the
					// X-User-Email this caller sent. The validated token has now
					// restored a per-user identity, so the marker's invariant —
					// "we removed the identity this caller sent, and that is why
					// you have none" — is false from here on. Clear it: a
					// downstream refusal that reads it would otherwise diagnose a
					// gate problem for a request that carries a perfectly good
					// identity, which is the confidently-wrong-diagnosis class
					// #3062 exists to kill. Guarded on a non-empty email because
					// an identity that resolved to no address restores nothing,
					// and there the marker is still the truthful explanation.
					if vid.Email != "" {
						r.Header.Del(sharedidentity.HeaderIdentityGated)
					}
				}
			}
		}

		// V1.1: forward the per-tenant SaaS Plugin tier to the
		// orchestrator. The agent has already resolved it in auth.go (Free,
		// or the paid rung of an active Hosted Starter subscription; the
		// Plugin Pro licence token is retired, #4821); the
		// orchestrator's tier-gated endpoints (decisions_list_handler.go,
		// future V1.2 readers) read this header to apply the right cap.
		// Self-hosted callers leave EffectiveTier empty — the
		// orchestrator falls back to the deployment-wide license tier.
		// Always strip any inbound value first so a malicious caller
		// can't set their own tier on the bare-orchestrator entry path.
		stampEffectiveTierHeader(r, auth.Client)

		// (Telemetry identity is populated earlier — before the
		// daily-cap check — so 429 responses are recorded too. See
		// #2011 phase B0.)

		// Stamp auth identity (TenantID/OrgID/ClientID/AuthKind) into the
		// request context so any in-process downstream handler reached via
		// `next(w, r)` agrees with the four-key shape apiAuthMiddleware
		// writes (auth.go:658-661). Proxy routes forward to a separate
		// process (orchestrator) via headers — the stamp is consistency
		// insurance for any future in-process middleware that wraps next.
		// Sibling of #2319. auth.Client is guaranteed non-nil on every
		// successful Authenticate() return path (authenticator.go:114-249).
		r = r.WithContext(stampAuthContext(r.Context(), auth.Client, auth.Kind))

		next(w, r)
	}
}

// oneDeprecationSignal wraps a proxying handler so that each deprecation header
// (policypath.DeprecationHeaders) reaches the client once.
//
// WHY A WRITER AND NOT ModifyResponse. The agent stamps the response before it
// proxies (policypath.DeprecateLegacyFunc sets the headers on our writer), and
// the orchestrator stamps its own legacy routes; httputil.ReverseProxy then
// copies the upstream's headers onto our writer with Add, after ModifyResponse
// has run. ModifyResponse sees only the upstream's headers, never the ones
// already written here, so it cannot tell a duplicate from the only copy - the
// same limit stripBackendCORSHeaders records for Vary. The writer sees both, at
// the moment the header is written, and keeps one copy (see collapse): for the
// single-valued headers the FIRST, the agent's, which is policypath's own value,
// so the kept value does not depend on the upstream's version. A response that
// carries a header once is untouched.
//
// Unwrap hands http.ResponseController the underlying writer, which is how
// ReverseProxy flushes a streamed body and hijacks an upgrade.
func oneDeprecationSignal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(&oneSignalWriter{ResponseWriter: w}, r)
	}
}

type oneSignalWriter struct {
	http.ResponseWriter
	written bool
}

// collapse leaves one copy of the signal. Deprecation and X-AxonFlow-Removed-In
// are single-valued, so their first value stays. Link is a list (RFC 8288) that
// a route may legitimately extend - a paginated list's rel="next", say - so only
// an exact repeat of a value is dropped there.
func (o *oneSignalWriter) collapse() {
	h := o.Header()
	for _, name := range policypath.DeprecationHeaders() {
		v := h.Values(name)
		if len(v) < 2 {
			continue
		}
		if name != policypath.HeaderLink {
			h.Set(name, v[0])
			continue
		}
		seen := map[string]bool{}
		kept := make([]string, 0, len(v))
		for _, x := range v {
			if !seen[x] {
				seen[x] = true
				kept = append(kept, x)
			}
		}
		h[http.CanonicalHeaderKey(name)] = kept
	}
}

func (o *oneSignalWriter) WriteHeader(code int) {
	o.collapse()
	if code >= 200 {
		o.written = true
	}
	o.ResponseWriter.WriteHeader(code)
}

func (o *oneSignalWriter) Write(b []byte) (int, error) {
	if !o.written {
		o.collapse()
		o.written = true
	}
	return o.ResponseWriter.Write(b)
}

func (o *oneSignalWriter) Unwrap() http.ResponseWriter { return o.ResponseWriter }

// RegisterProxyRoutes registers all proxy routes on the provided router
// This enables Single Entry Point Architecture (ADR-024)
func (h *ReverseProxyHandler) RegisterProxyRoutes(r *mux.Router) {
	// Auth-wrapped proxy handlers
	orchAuth := proxyAuthMiddleware(h.ProxyToOrchestrator)
	portalAuth := proxyAuthMiddleware(h.ProxyToPortal)
	// orchLegacy is orchAuth for the deprecated policy families: each line that
	// uses it wraps it in policypath.DeprecateLegacyFunc, and oneDeprecationSignal
	// keeps the orchestrator's copy of the same stamp from doubling it.
	orchLegacy := oneDeprecationSignal(orchAuth)

	// Routes proxied to Orchestrator (port 8081)
	// Tenant policies. The orchestrator serves both prefixes (#1431); the agent
	// forwards the path verbatim, so the successor needs its own PathPrefix
	// here or it 404s at the single entry point while working on 8081 - the
	// exact asymmetry an alias is supposed to remove. Registered from
	// the shared constants, so the spelling cannot drift from the orchestrator's
	// registration.
	//
	// Only the TENANT family is proxied: the agent serves the system-policy
	// family itself (RegisterStaticPolicyHandlers), which is why this is two
	// explicit lines rather than a loop over policypath.Pairs - the two
	// families are not symmetric here, and a loop would imply they are.
	//
	// The deprecation headers are stamped HERE, at the edge, on every legacy
	// family this agent proxies (#4249 row 5782131269), and by the orchestrator
	// on its own legacy routes too. httputil.ReverseProxy copies the upstream's
	// response headers onto ours with Add, so the two stamps would reach the
	// client twice; oneDeprecationSignal collapses each to one value. Stamping
	// only upstream left the signal unproven at the entry point and let a legacy
	// registration here go unstamped with nothing to catch it.
	r.PathPrefix(policypath.LegacyTenantPolicies).HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")
	r.PathPrefix(policypath.TenantPolicies).HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Typed policy authoring (#3907, ADR-065). The community write path.
	//
	// IT HAS TO BE HERE OR THE ROUTE IS UNREACHABLE, which is not obvious from
	// the orchestrator side: the handler takes the organisation from X-Org-ID
	// and refuses a request without it, and X-Org-ID is stamped HERE, from the
	// cryptographically validated licence. So the orchestrator route and this
	// registration are one surface - without it a caller reaching 8081 directly
	// is refused for want of an organisation, and a caller reaching the gateway
	// gets a 404. It was missing in the first draft of #3907 and the runtime-e2e
	// gate is what asked for the proof that found it.
	r.PathPrefix("/api/v1/typed-policies").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")

	// MCP Process (query processing via orchestrator)
	r.PathPrefix("/api/v1/process").HandlerFunc(orchAuth).Methods("POST", "OPTIONS")

	// Connectors
	r.PathPrefix("/api/v1/connectors").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Cost Controls
	r.PathPrefix("/api/v1/cost").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")
	r.PathPrefix("/api/v1/budgets").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")
	r.PathPrefix("/api/v1/usage").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")
	r.PathPrefix("/api/v1/pricing").HandlerFunc(orchAuth).Methods("GET", "OPTIONS")

	// Multi-Agent Planning (MAP)
	r.PathPrefix("/api/v1/plans").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")
	r.PathPrefix("/api/v1/plan").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Execution Replay
	r.PathPrefix("/api/v1/executions").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")

	// Execution Viewer UI (served by orchestrator)
	r.PathPrefix("/ui/executions").HandlerFunc(orchAuth).Methods("GET", "OPTIONS")

	// Unified Execution Tracking (#1075) — GET for list/stream, POST for cancel
	r.PathPrefix("/api/v1/unified/executions").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")

	// Audit Logs
	r.PathPrefix("/api/v1/audit").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")

	// Plugin Batch 1 (ADR-044 + ADR-043): Session overrides + decision explainability.
	// All plugin + SDK traffic must flow through the agent (never direct to orchestrator)
	// per CLAUDE.md feedback_no_direct_orchestrator. These prefixes route the new
	// platform endpoints through the proxy so plugins can reach them at port 8080.
	//
	// Session overrides are NOT stamped: policypath does not deprecate the family,
	// so a stamp would write nothing. Its v12 posture is #4249 row 5765129339.
	r.PathPrefix("/api/v1/overrides").HandlerFunc(orchAuth).Methods("GET", "POST", "DELETE", "OPTIONS")
	r.PathPrefix("/api/v1/decisions").HandlerFunc(orchAuth).Methods("GET", "OPTIONS")

	// LLM Providers
	r.PathPrefix("/api/v1/llm-providers").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Policy Simulation & Impact Report (Enterprise) — must be before /api/v1/policies.
	// Deprecated families, stamped at the edge as the tenant family above is.
	r.PathPrefix("/api/v1/policies/simulate").HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("POST", "OPTIONS")
	r.PathPrefix("/api/v1/policies/impact-report").HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("POST", "OPTIONS")
	r.PathPrefix("/api/v1/policies/conflicts").HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("POST", "OPTIONS")
	// Dynamic policy CRUD via legacy /api/v1/policies path (orchestrator)
	r.PathPrefix("/api/v1/policies/dynamic").HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("GET", "OPTIONS")
	r.PathPrefix("/api/v1/policies").HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Evidence Export (Enterprise compliance)
	r.PathPrefix("/api/v1/evidence").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")

	// RBI Compliance (India banking) - Enterprise feature
	// The RBI policy-template catalogue is a deprecated family (policypath) that
	// this prefix would otherwise forward unstamped; its own line, ahead of the
	// vertical's, stamps it at the edge like every other proxied family.
	r.PathPrefix(policypath.RBIPolicyTemplates).HandlerFunc(policypath.DeprecateLegacyFunc(orchLegacy)).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")
	r.PathPrefix("/api/v1/rbi").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// SEBI Compliance (India securities) - Enterprise feature
	r.PathPrefix("/api/v1/sebi").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// OJK Compliance (Indonesia) - Enterprise feature
	r.PathPrefix("/api/v1/ojk").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// MAS FEAT Compliance (Singapore) - Enterprise feature
	r.PathPrefix("/api/v1/masfeat").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// EU AI Act Compliance (Europe) - Enterprise feature
	r.PathPrefix("/api/v1/euaiact").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Unified compliance report facade (#3241) - Enterprise feature.
	//
	// Without this the facade had NO product ingress: the portal proxy refuses
	// it until a console page ships, and the agent did not route it, so the
	// only way to reach it was to mint an internal-service token by hand. An
	// endpoint an SDK caller cannot reach is not shipped.
	//
	// No DELETE: the facade serves POST (create), GET (poll) and GET
	// (download) only, and admitting a verb the orchestrator does not route
	// turns a 405 into a 404 on a path we advertise.
	r.PathPrefix("/api/v1/compliance").HandlerFunc(orchAuth).Methods("GET", "POST", "OPTIONS")

	// Workflow Control Plane (#834)
	r.PathPrefix("/api/v1/workflows").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Note: HITL endpoints (/api/v1/hitl/*) are registered directly on the agent
	// by hitl.Handler.RegisterRoutes(), NOT proxied to orchestrator.

	// Webhooks
	r.PathPrefix("/api/v1/webhooks").HandlerFunc(orchAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Media Governance Config
	r.PathPrefix("/api/v1/media-governance").HandlerFunc(orchAuth).Methods("GET", "PUT", "OPTIONS")

	// Routes proxied to Portal (port 8082)
	// Portal Authentication (login, logout, session) — no auth (login flow)
	r.PathPrefix("/api/v1/auth").HandlerFunc(h.ProxyToPortal).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Code Governance
	r.PathPrefix("/api/v1/code-governance").HandlerFunc(portalAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Portal Auth & Management
	r.PathPrefix("/api/v1/portal").HandlerFunc(portalAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	// Git Providers
	r.PathPrefix("/api/v1/git-providers").HandlerFunc(portalAuth).Methods("GET", "POST", "PUT", "DELETE", "OPTIONS")

	log.Println("[Proxy] Registered proxy routes for Single Entry Point Architecture (ADR-024)")
}

// GetProxyConfig returns proxy configuration for internal service communication.
// Priority for each URL:
// 1. Environment variable override (ORCHESTRATOR_URL, PORTAL_URL) - required for ECS/K8s
// 2. Docker auto-detection → container names on axonflow-network
// 3. Fallback to localhost for local development
func GetProxyConfig() ProxyConfig {
	config := ProxyConfig{}

	// Orchestrator URL
	if envURL := os.Getenv("ORCHESTRATOR_URL"); envURL != "" {
		config.OrchestratorInternalURL = envURL
		log.Printf("[Proxy] Using ORCHESTRATOR_URL from env: %s", envURL)
	} else if isRunningInDocker() {
		config.OrchestratorInternalURL = DefaultOrchestratorURL
		log.Printf("[Proxy] Docker detected, using orchestrator: %s", DefaultOrchestratorURL)
	} else {
		config.OrchestratorInternalURL = LocalOrchestratorURL
		log.Printf("[Proxy] Local mode, using orchestrator: %s", LocalOrchestratorURL)
	}

	// Portal URL
	if envURL := os.Getenv("PORTAL_URL"); envURL != "" {
		config.PortalInternalURL = envURL
		log.Printf("[Proxy] Using PORTAL_URL from env: %s", envURL)
	} else if isRunningInDocker() {
		config.PortalInternalURL = DefaultPortalURL
		log.Printf("[Proxy] Docker detected, using portal: %s", DefaultPortalURL)
	} else {
		config.PortalInternalURL = LocalPortalURL
		log.Printf("[Proxy] Local mode, using portal: %s", LocalPortalURL)
	}

	return config
}

// IsProxiedPath returns true if the path should be proxied to a backend service
func IsProxiedPath(path string) bool {
	// Orchestrator paths
	if strings.HasPrefix(path, "/api/v1/process") ||
		strings.HasPrefix(path, policypath.LegacyTenantPolicies) ||
		strings.HasPrefix(path, policypath.TenantPolicies) ||
		strings.HasPrefix(path, "/api/v1/connectors") ||
		strings.HasPrefix(path, "/api/v1/cost") ||
		strings.HasPrefix(path, "/api/v1/budgets") ||
		strings.HasPrefix(path, "/api/v1/usage") ||
		strings.HasPrefix(path, "/api/v1/pricing") ||
		strings.HasPrefix(path, "/api/v1/plans") ||
		strings.HasPrefix(path, "/api/v1/plan") ||
		strings.HasPrefix(path, "/api/v1/executions") ||
		strings.HasPrefix(path, "/api/v1/audit") ||
		strings.HasPrefix(path, "/api/v1/llm-providers") ||
		strings.HasPrefix(path, "/api/v1/euaiact") ||
		strings.HasPrefix(path, "/api/v1/masfeat") ||
		strings.HasPrefix(path, "/api/v1/rbi") ||
		strings.HasPrefix(path, "/api/v1/sebi") ||
		strings.HasPrefix(path, "/api/v1/ojk") ||
		strings.HasPrefix(path, "/api/v1/webhooks") ||
		strings.HasPrefix(path, "/api/v1/media-governance") ||
		strings.HasPrefix(path, "/api/v1/policies/simulate") ||
		strings.HasPrefix(path, "/api/v1/policies/impact-report") ||
		strings.HasPrefix(path, "/api/v1/policies/conflicts") ||
		strings.HasPrefix(path, "/api/v1/compliance") ||
		strings.HasPrefix(path, "/api/v1/evidence") {
		return true
	}

	// Portal paths
	if strings.HasPrefix(path, "/api/v1/auth") ||
		strings.HasPrefix(path, "/api/v1/code-governance") ||
		strings.HasPrefix(path, "/api/v1/portal") ||
		strings.HasPrefix(path, "/api/v1/git-providers") {
		return true
	}

	return false
}
