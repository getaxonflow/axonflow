// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package identity holds the single trust-gate contract for client-asserted
// identity headers (X-User-Email / X-User-ID / X-Session-Id). The platform
// governance planes (#2896) and the gateway adapters (#2889) both read the
// AXONFLOW_TRUST_IDENTITY_HEADERS opt-in through this package so the parse
// semantics can never drift between the PDP and its PEP adapters.
//
// SECURITY INVARIANT (#2896): a trusted identity header may set audit
// ATTRIBUTION fields only (audit_logs.user_email / session_id). It must never
// influence a verdict, an authz decision, policy selection, or tenant/org
// resolution. The gate defaults to OFF — a deployment that has not declared
// its identity source trusted must not trust a forgeable header.
//
// PER-USER TOKEN ENVELOPES + COLLISION RULE (#2941, decided 2026-07-17): the
// per-user token (#2924/#2930) rides exactly TWO ingest envelopes, one per
// plane, by design — the POST /api/v1/decide request-body user_token (the
// caller is a PEP deciding on behalf of an end user) and the X-User-Token
// header on the MCP-server + agent-proxied REST planes (the caller IS the
// user's client). Both feed the same ResolveToken: same claims, validation,
// fail-closed posture, and CanonicalEmail attribution. The allowed ingest
// points are pinned by a census test (platform/agent
// TestUserTokenIngestCensus) — adding a read site or schema field is a
// conscious, reviewed act, never a silent second identity channel. If any
// single endpoint ever needs BOTH envelopes: both-present-and-different ⇒
// REJECT the request (fail-closed). Never resolve the ambiguity with silent
// precedence — per-endpoint precedence rules are how two identity channels
// drift apart. (The legacy MCP-connector and examples tenant-JWT
// json:"user_token" fields are a DIFFERENT credential class, annotated as
// such in the census — do not conflate them with the per-user token.)
package identity

import (
	"os"
	"strings"
)

// EnvVar is the deployment-level opt-in for trusting client-asserted identity
// headers. Default OFF (unset/"false"). Set to the exact string "true" ONLY
// when every hop that can reach this service strips + re-sets the identity
// headers from a validated source (e.g. the Claude Desktop proxy's
// AXONFLOW_LEADER_EMAIL, a JumpCloud-managed plugin identity, or a gateway
// jwtAuth claim).
const EnvVar = "AXONFLOW_TRUST_IDENTITY_HEADERS"

// HeaderIdentityGated is an ADVISORY request header the AxonFlow Agent stamps
// on a proxied request whose client-asserted identity headers it DROPPED
// because the trust gate (EnvVar) is off. It exists so a downstream service
// can tell "the caller sent no identity" apart from "the caller sent one and
// we deliberately removed it" — the two need opposite remediations, and
// conflating them is what made the override 401 unactionable (#3062).
//
// SECURITY: diagnostic ONLY. It must never influence a verdict, an authz
// decision, policy selection, attribution, or tenant/org resolution — the sole
// permitted effect is which human-readable error string a 4xx carries. The
// agent Del()s any inbound value before setting its own (gateProxyIdentityHeaders),
// so a governed caller cannot assert it through the gateway; a caller reaching
// a service directly can, and gains nothing but a different sentence.
const HeaderIdentityGated = "X-Axonflow-Identity-Gated"

// IdentityGatedTrue is the sole recognized HeaderIdentityGated value. Anything
// else (including "1"/"TRUE") is treated as absent, matching Parse's
// exact-match posture — a marker that fails to parse must degrade to the
// generic message, never to a wrong diagnosis.
const IdentityGatedTrue = "true"

// HeaderIdentitySource is the hop marker the AxonFlow Agent sets on a request it
// forwards to the orchestrator, naming where the X-User-Email beside it came
// from (ADR-067 Decision 4, step 1b; #4249 row 5697957634). IdentitySourceValidatedToken
// is the only value that establishes segment membership: absent, "header" or
// any other value means membership is not established, and the orchestrator
// then applies every segment-scoped route row of the organisation.
//
// SECURITY: the agent owns it. It is in NeverClientAssertableHeaders, so both
// proxy strip sites delete any inbound value before the agent sets its own, and
// the agent sets it only where the email came from a verified token (the
// reverse proxy's validated X-User-Token branch, and forwardToOrchestrator for
// an enterprise user token). The orchestrator reads it only on a request whose
// proxy auth validated. Stripping it only narrows (the caller gets every
// segment's restrictions); FORGING it would widen (a header identity would
// select only the segment it names), which is why it is never
// client-assertable.
const HeaderIdentitySource = "X-Axonflow-Identity-Source"

// HeaderDisableLLMFailover is the Agent-owned transport assertion that a
// governed model request must make exactly one provider attempt. It is never a
// caller JSON control: the Agent strips any inbound spelling through
// NeverClientAssertableHeaders, mints it only on the authenticated governed
// model forward, and the Orchestrator reads it only after proxy-auth succeeds.
//
// Keeping this on the trusted hop rather than request context prevents legacy
// /api/v1/process callers from suppressing provider failover by sending a
// platform-owned context key.
const HeaderDisableLLMFailover = "X-Axonflow-Disable-LLM-Failover"

// HeaderRecordPrompt carries, on the Agent's authenticated forward to the
// Orchestrator, the prompt as a RECORD of the request must store it (#4726):
// masked by the Agent's detectors, which include the installed policy packs'
// (an Orchestrator image carries none). The Orchestrator stores it when it
// refuses or fails the forwarded request itself, instead of masking with its
// own, narrower detector set. Its value is one of:
//
//   - base64url (no padding) of the UTF-8 record text;
//   - RecordPromptWithheld: the Agent could not mask the prompt, and the
//     Orchestrator stores the withheld text;
//   - RecordPromptOmittedForSize: the record text exceeds
//     MaxRecordPromptHeaderBytes, and the Orchestrator masks the query with its
//     own detectors and marks the row.
//
// Anything else (a value that does not decode, bytes that are not UTF-8) is
// stored as the withheld text.
//
// Never client-assertable (NeverClientAssertableHeaders): a client's "already
// masked" text must never be stored. Read only after proxy auth validated, and
// never sent to a model provider (the provider clients build their own
// requests).
const HeaderRecordPrompt = "X-Axonflow-Record-Prompt"

// RecordPromptWithheld is HeaderRecordPrompt's value when the Agent could not
// mask the prompt for the record (a value whose extent it cannot state, no
// engine, policies unreadable), or masked it into a text too long for the
// header while one of its pack detectors finds a value in the prompt: the
// Orchestrator stores the withheld text.
// Before round 2 of #4753 it also stood for a text too long for the header,
// so an Orchestrator still stores the withheld text for an older Agent's
// oversized prompt.
const RecordPromptWithheld = "withheld"

// RecordPromptOmittedForSize is HeaderRecordPrompt's value when the Agent
// masked the prompt, the result is too long for the header
// (MaxRecordPromptHeaderBytes) AND no detector the Orchestrator lacks (an
// installed policy pack's) finds a value in the prompt. Nothing was wrong with
// the mask; it could not be carried, and the Orchestrator's own mask loses
// nothing by it. Where a pack detector does find a value, the Agent sends
// RecordPromptWithheld instead, so the Orchestrator never stores its own,
// weaker mask of such a prompt. The Orchestrator then masks the query with its OWN detectors, as
// it did before #4726, and marks the row (policy_details.record_mask) so a
// reader knows the installed packs' detectors did not mask it. The colon is
// outside the base64url alphabet, so the marker can never be an encoded text.
// An Orchestrator older than this marker fails to decode it and stores the
// withheld text.
const RecordPromptOmittedForSize = "omitted:size"

// MaxRecordPromptHeaderBytes bounds HeaderRecordPrompt's encoded value. The
// shipped templates reach the Orchestrator directly (Cloud Map), but a
// deployment may put a proxy on the hop, and an oversized header there fails
// the REQUEST (nginx's default 8 KiB header buffer answers 400; an ALB refuses a
// header over 16 KiB). A record is not worth a failed request, so the bound sits
// well under both, and a longer record text is not carried
// (RecordPromptOmittedForSize).
const MaxRecordPromptHeaderBytes = 4 << 10

// DisableLLMFailoverAsserted is deliberately an exact value. Any other value
// degrades to normal router behavior rather than widening caller control.
const DisableLLMFailoverAsserted = "1"

// DisableLLMFailoverIsAsserted applies the exact trusted-hop parse contract.
func DisableLLMFailoverIsAsserted(headerValue string) bool {
	return headerValue == DisableLLMFailoverAsserted
}

// IdentitySourceValidatedToken is the one HeaderIdentitySource value that
// establishes segment membership.
const IdentitySourceValidatedToken = "validated_token"

// IdentityIsEstablished reports whether a HeaderIdentitySource value establishes
// segment membership. Exact match: anything else, including a different case,
// is not established, so a value that fails to parse degrades to every
// segment's restrictions.
func IdentityIsEstablished(headerValue string) bool {
	return headerValue == IdentitySourceValidatedToken
}

// IdentitySourcePortalSession is the HeaderIdentitySource value the customer
// portal stamps on its own hop to the orchestrator: the X-User-Email beside it
// is the email of the portal session that made the request (#4724). It
// establishes NO segment membership (IdentityIsEstablished stays the one rule
// for that); it only lets a step-gate approval check a reviewer clause.
//
// The trust is the internal service secret's: any holder of it can assert this
// value, exactly as any holder can reach the agent queue's portal hop. The agent
// strips a client-sent HeaderIdentitySource on entry and never sets this value.
const IdentitySourcePortalSession = "portal_session"

// ReviewerIdentityIsVerified reports whether a HeaderIdentitySource value names
// a reviewer identity a step-gate approval may check a reviewer clause against
// (#4724): the agent's validated user token or the portal's session. Exact
// match; anything else, absent included, is not verified.
func ReviewerIdentityIsVerified(headerValue string) bool {
	return headerValue == IdentitySourceValidatedToken || headerValue == IdentitySourcePortalSession
}

// IdentityWasGated reports whether the agent stamped HeaderIdentityGated on
// this request, i.e. the caller DID present per-user identity and the trust
// gate dropped it. Both the header name and the exact-match rule live here so
// the stamping plane (agent) and the reading plane (orchestrator) can never
// drift.
func IdentityWasGated(headerValue string) bool {
	return strings.TrimSpace(headerValue) == IdentityGatedTrue
}

// Parse applies the fail-safe trust-gate parse contract: only the exact
// string "true" (after whitespace trim) opts in. "" and "false" are the
// recognized off states. Anything else returns recognized=false — callers
// MUST treat that as untrusted and log loudly, so a "1"/"TRUE" typo cannot
// silently downgrade the operator's intent without a trace. These are the
// exact semantics the gateway adapters shipped in #2889
// (platform/gateway-adapters/config.go trustIdentityFromEnv).
func Parse(raw string) (trusted, recognized bool) {
	switch strings.TrimSpace(raw) {
	case "true":
		return true, true
	case "", "false":
		return false, true
	default:
		return false, false
	}
}

// FromEnv reads EnvVar and applies Parse. recognized=false means the env var
// held an unrecognized value (treated as untrusted); the caller owns the
// component-prefixed warning log.
func FromEnv() (trusted, recognized bool) {
	return Parse(os.Getenv(EnvVar))
}
