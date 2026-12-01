// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/base64"
	"log"
	"net/http"
	"sync"
	"unicode/utf8"

	"github.com/rs/cors"

	"axonflow/platform/orchestrator/workflow_control"
	sharedidentity "axonflow/platform/shared/identity"
	logutil "axonflow/platform/shared/logger"
	sharedpolicy "axonflow/platform/shared/policy"
	"axonflow/platform/shared/serviceauth"
)

// The orchestrator is an INTERNAL service (ADR-024 single entry point). Every
// legitimate caller reaches it over a hop that holds
// AXONFLOW_INTERNAL_SERVICE_SECRET and stamps an HMAC-signed
// X-Axonflow-Proxy-Auth token:
//
//   - the Agent reverse proxy       (platform/agent/proxy.go)
//   - the Agent's governed forward  (platform/agent/run.go, /api/v1/process)
//   - the Agent's MCP forwarders    (platform/agent/mcp_server_handler.go)
//   - the customer-portal proxies   (ee/platform/customer-portal/api/*.go)
//
// Before #3068 the orchestrator installed NO authentication middleware at all:
// the only router middlewares were enforceTenantWideAuditExport and
// enforceDomainReadAuthority, which are read-AUTHORITY gates that presuppose an
// authenticated caller. Anything that could route to port 8081 therefore had
// unauthenticated, tenant-selectable read AND write on the governance control
// plane, because X-Tenant-ID — stamped by the agent from a validated credential
// on the intended path — is just a client-supplied header on the direct path.
//
// requireInternalProxyAuth closes that. It is deliberately installed as a
// single choke point wrapping the WHOLE mux rather than as per-route checks:
// a route added tomorrow is protected by default, and no reviewer has to
// re-derive the list of routes that carry tenant data
// ([[feedback_guard_an_invariant_not_the_doors_named]]).

// buildOrchestratorHandler assembles the served handler: the authentication
// gate wraps the mux, and the CORS handler wraps that.
//
// This exists as a named function rather than two inline lines in Run() so the
// WIRING itself is testable. Without it, deleting requireInternalProxyAuth from
// Run() — i.e. reverting the entire fix for #3068 — left every middleware unit
// test passing, because they exercised the middleware in isolation and nothing
// asserted it was actually installed.
//
// Order matters and is asserted in the tests:
//   - the gate is INSIDE the CORS handler, so rs/cors answers browser preflight
//     (which carries no token and must not be refused) before the gate sees it;
//   - the gate is OUTSIDE the mux, so it runs before ANY route match. That
//     covers routes registered by other packages onto the same router, and
//     makes unrouted paths 403 rather than 404, so an unauthenticated caller
//     cannot map which routes exist.
//   - #3817: the synthetic-probe stamp is OUTERMOST, wrapping CORS. The
//     decision-shadow observation sites live inside the dynamic policy engine
//     and receive a context and no request, so the fact has to be on the
//     context before any of this runs. It is deliberately ahead of the auth
//     gate: a request the gate REJECTS produces no comparison, so stamping it
//     costs one context value and changes nothing, while stamping inside the
//     gate would silently miss the exempt paths. It grants nothing and is
//     never read by any admission decision - see
//     sharedidentity.SyntheticProbeMiddleware.
func buildOrchestratorHandler(c *cors.Cors, r http.Handler) http.Handler {
	return sharedidentity.SyntheticProbeMiddleware(c.Handler(requireInternalProxyAuth(r)))
}

// orchestratorAuthExemptPaths enumerates the ONLY paths served without a valid
// internal-service token. Each entry is justified individually; the set is
// matched by exact string equality on the raw request path, so no traversal
// spelling ("/health/../api/v1/policies/dynamic") and no prefix extension
// ("/healthz", "/metrics/tenant") can inherit an exemption.
//
// Every exempt path is deployment-scoped, aggregate-only data. None of them
// reads a tenant-scoped table, accepts a tenant selector, or performs a write.
var orchestratorAuthExemptPaths = map[string]struct{}{
	// Liveness/readiness. The ECS container health check, the ALB target-group
	// health check and axonflow-install's verify.sh all probe this, and none of
	// them holds the shared secret or can mint an HMAC token. healthHandler
	// returns component booleans, the platform version and the capability pins
	// — deployment facts, no tenant data.
	"/health": {},

	// Prometheus scrape targets. The bundled Prometheus container
	// (infrastructure/cloudformation/*: PrometheusTaskDefinition) and
	// platform/observability/json-exporter scrape these on the internal
	// network; neither holds the shared secret. Both emit process/aggregate
	// counters only.
	"/metrics":    {},
	"/prometheus": {},
}

// missingSecretWarnOnce keeps the misconfiguration banner to one line per
// process rather than one line per rejected request.
var missingSecretWarnOnce sync.Once

// requireInternalProxyAuth rejects any request that did not arrive over a hop
// holding AXONFLOW_INTERNAL_SERVICE_SECRET.
//
// There is NO carve-out — not for Community mode, not for any DEPLOYMENT_MODE,
// not for any environment variable. That is deliberate. A mode-keyed carve-out
// is precisely the defect this same change fixes in the portal's admin gate
// (#2287 re-opened via DEPLOYMENT_MODE=enterprise), and no carve-out is needed:
// every shipped topology already provisions the secret on both ends —
// docker-compose.yml (agent :216, orchestrator :323) and
// docker-compose.enterprise.yml (:211/:331/:474) default it,
// axonflow-install/docker-compose.yml requires it (bundle prerequisite G1), and
// both CloudFormation templates set it on every task definition that talks to
// the orchestrator.
//
// Consequently an unset secret is a misconfiguration, not a supported posture,
// and is treated as such: the gate fails CLOSED and says so loudly at first
// request. Standalone `go run ./platform/cmd/orchestrator` needs
// AXONFLOW_INTERNAL_SERVICE_SECRET set to the same value as the agent — the
// same requirement compose has encoded since 2026-02.
//
// Ordering: this wraps the mux and is itself wrapped by the CORS handler
// (run.go), so (a) it runs before ANY route match — including paths that would
// 404, so an unauthenticated caller cannot probe route existence — and (b)
// browser CORS preflight is answered by rs/cors before reaching the gate.
func requireInternalProxyAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, exempt := orchestratorAuthExemptPaths[r.URL.Path]; exempt {
			next.ServeHTTP(w, r)
			return
		}

		// No validator means AXONFLOW_INTERNAL_SERVICE_SECRET is unset, so no
		// token CAN be verified. Deny rather than wave everything through.
		if proxyTokenValidator == nil {
			missingSecretWarnOnce.Do(func() {
				log.Printf("[SECURITY] Orchestrator API is refusing every request: %s is not set, "+
					"so the internal-service token cannot be validated. Set %s to the SAME value on the "+
					"agent, the orchestrator and the customer-portal (minimum %d characters).",
					serviceauth.SecretEnvVar, serviceauth.SecretEnvVar, serviceauth.SecretMinLength)
			})
			sendErrorResponse(w, "Unauthorized: internal-service auth not configured", http.StatusForbidden)
			return
		}

		token := r.Header.Get("X-Axonflow-Proxy-Auth")
		if token == "" {
			log.Printf("[OrchestratorAuthn] BLOCKED: missing proxy auth header for %s %s (direct access attempt)",
				logutil.Sanitize(r.Method), logutil.Sanitize(r.URL.Path))
			sendErrorResponse(w, "Unauthorized: request must be routed through AxonFlow Agent", http.StatusForbidden)
			return
		}

		// HMAC only. ValidateToken rejects the legacy plain-secret spelling and
		// the static serviceauth.TokenFallback constant (both return
		// valid=false), so a caller who merely knows a hard-coded string cannot
		// authenticate — only a holder of the shared secret can, and only
		// inside the replay window (serviceauth.DefaultClockSkew).
		if valid, _, err := proxyTokenValidator.ValidateToken(token); !valid {
			log.Printf("[OrchestratorAuthn] BLOCKED: invalid proxy auth token for %s %s: %v",
				logutil.Sanitize(r.Method), logutil.Sanitize(r.URL.Path), err)
			sendErrorResponse(w, "Unauthorized: invalid proxy authentication", http.StatusForbidden)
			return
		}

		// THE ONE READ OF THE AGENT'S IDENTITY-SOURCE MARKER, and it is here, after
		// the proxy token validated, so no request that did not come through the
		// agent can establish anything (ADR-067 Decision 4 step 1b, #4249 row
		// 5697957634). The agent strips any client-sent value and sets it only for
		// an email a verified token supplied (sharedidentity.HeaderIdentitySource).
		// Carried on the context, not on a request struct: every plane that
		// selects dynamic rows (the route request, the WCP step gate and its
		// checkpoint resume, MAP) hands the fact producer this request's context,
		// and a struct field would be one more thing a JSON body could set.
		ctx := withIdentityEstablished(r.Context(),
			sharedidentity.IdentityIsEstablished(r.Header.Get(sharedidentity.HeaderIdentitySource)))
		// #4724: whether the X-User-Email beside the marker is a reviewer a
		// step gate may check a reviewer clause against (the agent's validated
		// token or the portal's session), read here and only here, after the
		// proxy token validated. It establishes no segment membership.
		ctx = workflow_control.WithReviewerIdentityVerified(ctx,
			sharedidentity.ReviewerIdentityIsVerified(r.Header.Get(sharedidentity.HeaderIdentitySource)))
		ctx = withLLMFailoverDisabled(ctx,
			sharedidentity.DisableLLMFailoverIsAsserted(r.Header.Get(sharedidentity.HeaderDisableLLMFailover)))
		// The Agent's record text (#4726), read here and only here, after the
		// proxy token validated.
		ctx = withForwardedRecordPrompt(ctx, r.Header.Get(sharedidentity.HeaderRecordPrompt))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type forwardedRecordPromptKey struct{}

// agentRecord is what the Agent sent about ONE forwarded query's record
// (sharedidentity.HeaderRecordPrompt, #4726). The zero value is "it sent
// nothing".
type agentRecord struct {
	// text is the record text: the Agent's masked prompt, or the withheld text
	// (the Agent could not mask it, or the carrier was bad).
	text string
	// omittedForSize: the Agent masked the prompt and the result was too long
	// for the header. This process then masks the query itself and marks the
	// row (maskRefusedQueryForRecord).
	omittedForSize bool
	// query is the forwarded query the header was sent with, bound by the
	// handler that decoded the request body (forQuery). What the Agent sent
	// applies to an audit entry of THIS query only: an entry whose query is
	// another text (a step's, a rewritten one) is masked by this process.
	query string
}

// present reports whether the Agent sent anything.
func (a agentRecord) present() bool { return a.text != "" || a.omittedForSize }

// forQuery binds what the Agent sent to the query it was sent with.
func (a agentRecord) forQuery(query string) agentRecord {
	if !a.present() {
		return agentRecord{}
	}
	a.query = query
	return a
}

// appliesTo is what the Agent sent, for an entry recording query: itself when
// query is the forwarded query it was bound to, nothing otherwise.
func (a agentRecord) appliesTo(query string) agentRecord {
	if !a.present() || a.query != query {
		return agentRecord{}
	}
	return a
}

// withForwardedRecordPrompt puts what the Agent sent on the context, decoded.
// The size marker says the Agent's text could not be carried. The withheld
// marker, and a value that does not decode or is not UTF-8, become the
// withheld text: a record never falls back to raw because its carrier was bad.
func withForwardedRecordPrompt(ctx context.Context, header string) context.Context {
	if header == "" {
		return ctx
	}
	record := agentRecord{text: sharedpolicy.PromptWithheldForRecord}
	switch header {
	case sharedidentity.RecordPromptWithheld:
	case sharedidentity.RecordPromptOmittedForSize:
		record = agentRecord{omittedForSize: true}
	default:
		if b, err := base64.RawURLEncoding.DecodeString(header); err == nil && utf8.Valid(b) && len(b) > 0 {
			record.text = string(b)
		}
	}
	return context.WithValue(ctx, forwardedRecordPromptKey{}, record)
}

// forwardedRecordPromptFrom is what the Agent sent about this request's
// record; the zero value when it sent nothing.
func forwardedRecordPromptFrom(ctx context.Context) agentRecord {
	if ctx == nil {
		return agentRecord{}
	}
	record, _ := ctx.Value(forwardedRecordPromptKey{}).(agentRecord)
	return record
}

type llmFailoverDisabledKey struct{}

func withLLMFailoverDisabled(ctx context.Context, disabled bool) context.Context {
	return context.WithValue(ctx, llmFailoverDisabledKey{}, disabled)
}

func llmFailoverDisabledFrom(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	disabled, _ := ctx.Value(llmFailoverDisabledKey{}).(bool)
	return disabled
}

// identityEstablishedKey carries whether the agent vouched that the request's
// X-User-Email came from a verified token.
type identityEstablishedKey struct{}

func withIdentityEstablished(ctx context.Context, established bool) context.Context {
	return context.WithValue(ctx, identityEstablishedKey{}, established)
}

// identityEstablishedFrom reports whether ctx carries the proxy-authenticated
// "validated_token" marker. Anything else, including a context that never
// passed requireInternalProxyAuth (an exempt path, a background context a
// future async hop starts from), is not established: the fail-closed reading,
// under which the caller gets every segment's route restrictions.
func identityEstablishedFrom(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	established, _ := ctx.Value(identityEstablishedKey{}).(bool)
	return established
}

// segmentMembershipEstablished is the ONE rule for whether a request's segment
// membership is established: it is when the request carries no email (the
// anonymous baseline: only unsegmented rows apply, and the caller names nothing
// that could move it) or the agent vouched the email came from a verified token.
// A non-empty email without that is NOT established, whatever the trust gate
// says: a synthesised email reaches here with the gate off too, and applying
// the rule regardless only ever adds rows.
func segmentMembershipEstablished(ctx context.Context, req OrchestratorRequest) bool {
	return req.User.Email == "" || identityEstablishedFrom(ctx)
}
