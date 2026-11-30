// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// THE /api/request PROXY'S ENFORCING SEAM (#3564, wave two; one pass since #4253).
//
// The fourth scope the anchored engine authors a verdict on: the policy verdict
// of clientRequestHandler, whose shared-engine evaluation is the detector input
// (legacycompile.PlaneProxyRequest). It has decide's shape - one request phase
// read from the runtime phase columns, the organization's overrides passed, a
// per-user token in the body - so it runs through decide's request path,
// enforceRequestPass, and projects the answer onto the StaticPolicyResult the
// rest of the handler reads (requestPassEnforcement.staticPolicyResult).
//
// # ONE PASS, ONE VERDICT
//
// /api/request is decided by this pass alone (#4253, PRD v11 §1 item 1). A
// second pass used to run after an anchored approval: it read the stored action
// column and the organization's legacy per-policy overrides, and it refused or
// held under engine=legacy. It is retired with the proxy_tier plane. What it
// refused on a shipped row - a system row whose stored action is block - this
// scope enforces as block (legacycompile's proxy_request PlaneSpec), so the
// anchored engine refuses it and names the policy. An organization's legacy
// per-policy override decides nothing here any more; its successor is the
// organization's typed document.
//
// # WHY PHASE 1 CAN BE CUT OVER
//
// Four facts, each derived rather than assumed:
//
//   - THE RESTRICTION. activation.RestrictToScope(proxy_request) keeps the
//     shipped controls whose rows load in the request phase and whose categories
//     Phase 1 admits. On the shipped corpus none of them carries a mandatory
//     obligation, and TestEveryEnforcingSeamActivatesOnBothEditions activates the
//     scope in both editions.
//   - THE DISCHARGE. /api/request tells its caller no obligation: it forwards
//     the request or refuses it. So the seam delivers nothing, and an obligation
//     the decision attaches refuses the request.
//   - THE SUBJECT. The handler resolves the body's user_token before any policy
//     runs and refuses one that does not verify, as the pre-check does. A
//     request with no per-user identity is evaluated for its client credential
//     (the credential principal, PRD v11 §1.6).
//   - THE ACTION. Every /api/request is recorded under the llm stage - its audit
//     rows name that stage whatever the request_type - so
//     it is evaluated as that stage's registered action.
//
// # WHAT DIFFERS FROM THE LEGACY ENGINE, STATED
//
//   - An approval hold: an anchored CHALLENGE is a refusal (mapAnchoredDecision),
//     so the agent's pass on /api/request never holds a request, raises no queue
//     entry and spends no approval grant. The typed approval challenge holds in the orchestrator
//     (#4254).
//   - Detection narrowed for the process refuses to boot (#4032), as on
//     decide.
//   - Phase 1 does not evaluate the admin-access category for an administrator.
//     No control this restriction keeps reads an admin-access detector, which
//     TestTheProxyRestrictionKeepsNoControlTheAdministratorSkipHides holds, so the
//     skip leaves no control UNKNOWN.
//   - A REDACTION IS DISCHARGED IN LINE (#4718). Each request is decided as
//     an enforcement point that can redact the prompt: the plane's registered
//     profile plus field_redact@1 (proxyRequestPEPProfile). So a decision that
//     composes a mandatory redaction of the prompt - an organization's recorded
//     pii=redact, or a redaction its own document attaches - is a permit
//     carrying it, and the handler masks the prompt through the one masking
//     pass for request content (maskMCPStatement, by exactly what the detectors
//     behind the determining requirements matched) and forwards the MASKED text
//     (dischargeProxyRequestRedaction). It used to be a refusal,
//     unsupported_obligation, and the caller had to call check-input first; an
//     organization that recorded pii=redact was refused on every prompt carrying
//     an identifier. A refusal remains only where the masking cannot be applied -
//     a redaction that masks nothing in the prompt, an obligation on content this
//     route does not forward - and it says, in words, that a redaction was
//     required and which call performs it. A redaction the pass could not
//     ATTEMPT (no engine, rows it cannot load) fails closed, 503, never
//     forwarding the prompt unmasked.
//
//     THE PLANE'S REGISTERED PROFILE IS DELIBERATELY UNCHANGED. The registry
//     row (registry/legacy_plane_peps.tsv) is also what the shipped corpus is
//     split against (#4131): registering field_redact@1 there would rebind five
//     shipped organization-template controls (SSN, card, passport, loyalty
//     number, cross-border transfer) from warn to redact on this route for
//     EVERY organization on the implicit baseline - a default change for
//     existing organizations that #4720 rules out, and the new-organization
//     default is lane I3's (#4716). Per request, the profile only lets the
//     engine permit a redaction it composed; it binds nothing. So the shipped
//     controls are unchanged here (TestTheProxyRestrictionBindsNoRedaction
//     still counts zero), and what is redacted in line is what an organization
//     asked for.
//
// The circuit breaker and the budget check are not policy-engine verdicts,
// and they run exactly as before; segment resolution went with the gate (#4253).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"

	"axonflow/platform/decision/contract"
	"axonflow/platform/decision/legacycompile"
	"axonflow/platform/decision/registry"
	"axonflow/platform/shared/deploymode"
	sharedpolicy "axonflow/platform/shared/policy"
)

// proxyRequestSeamScope is the scope this seam cuts over: Phase 1 of the proxy,
// a whole plane that evaluates one phase.
var proxyRequestSeamScope = legacycompile.MustScopeFor(legacycompile.PlaneProxyRequest, "")

// proxyRequestWire names this pass in a refusal its wire cannot express.
const proxyRequestWire = "/api/request"

// proxyResponse is /api/request's response with the engine that authored its
// verdict, the type of the principal it was evaluated for and the digest of
// the policy set that decided it (PRD v11 §1.4, §1.6). It embeds
// ClientResponse rather than adding the members to it, because ClientResponse
// is every agent route's envelope and only this route's seam decides them.
type proxyResponse struct {
	ClientResponse
	// Redacted and RedactedFields tell the caller its prompt was altered before
	// it was forwarded (#4718): what was masked in line, by name ("query",
	// "context.system_prompt"). Absent on every answer that altered nothing.
	Redacted       bool     `json:"redacted,omitempty"`
	RedactedFields []string `json:"redacted_fields,omitempty"`
	Engine         string   `json:"engine,omitempty"`
	SubjectType    string   `json:"subject_type,omitempty"`
	PolicyBundle   string   `json:"policy_bundle,omitempty"`
	// ResponsePlane is the SEPARATE decision the orchestrator response
	// plane made on the LLM response this route forwarded back. Absent on
	// every answer no response-plane decision covers, including every
	// refusal of the request itself.
	ResponsePlane *responsePlaneDecision `json:"response_plane,omitempty"`
}

// responsePlaneDecision is the orchestrator response plane's decision on one
// forwarded LLM response (PRD v11 §1.1): the engine that authored it (always
// anchored), the type of principal it was decided for, the digest of the policy
// set that decided it, and the verdict. It is NOT this route's request pass -
// the members above are - and the agent decides none of it: the response is
// decided on the orchestrator, for the client credential this hop carried, after
// the request was already allowed through.
type responsePlaneDecision struct {
	Engine       string `json:"engine"`
	SubjectType  string `json:"subject_type,omitempty"`
	PolicyBundle string `json:"policy_bundle,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
}

// responsePlaneVerdictBlocked names a response the plane WITHHELD. The
// orchestrator spells the three verdicts allowed, redacted and blocked
// (orchestrator responseVerdict*); this route acts on the third alone.
const responsePlaneVerdictBlocked = "blocked"

// responsePlaneOf reads that decision from the orchestrator's own answer.
//
// THE ENGINE IS WHAT MAKES IT A DECISION. An answer carrying no engine is not
// one the response plane decided - an orchestrator error, a route the plane does
// not cover, an orchestrator older than the plane - and is reported as NO
// decision rather than as an empty one, so a caller can never read an absent
// decision as an allowed one. A member the orchestrator did not send stays empty
// and is omitted from the wire; nothing here substitutes a default.
func responsePlaneOf(orch map[string]interface{}) *responsePlaneDecision {
	if orch == nil {
		return nil
	}
	engine, _ := orch["engine"].(string)
	if engine == "" {
		return nil
	}
	subjectType, _ := orch["subject_type"].(string)
	policyBundle, _ := orch["policy_bundle"].(string)
	verdict, _ := orch["verdict"].(string)
	return &responsePlaneDecision{Engine: engine, SubjectType: subjectType, PolicyBundle: policyBundle, Verdict: verdict}
}

// proxyResponseFor is the body one /api/request response encodes.
func proxyResponseFor(response ClientResponse, enforced requestPassEnforcement) proxyResponse {
	return proxyResponse{ClientResponse: response, Engine: enforced.engine, SubjectType: enforced.subjectType, PolicyBundle: enforced.policyBundle}
}

// writeProxyResponse encodes one /api/request response with what the seam
// decided.
func writeProxyResponse(w http.ResponseWriter, status int, response ClientResponse, enforced requestPassEnforcement) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(proxyResponseFor(response, enforced)); err != nil {
		log.Printf("Error encoding /api/request response: %v", err)
	}
}

// proxyRequestPEPProfile is the enforcement profile /api/request is decided
// against (#4718): the plane's REGISTERED profile for this process's edition,
// read from the one table (registry/legacy_plane_peps.tsv), plus field_redact@1,
// which the route discharges itself (dischargeProxyRequestRedaction). It is
// derived, never written out, so the capabilities the route is decided with
// cannot drift from the registry's except by the one it adds. A process whose
// edition registers no proxy_request row gets nil - the plane's own profile,
// under which a redaction refuses, as before.
func proxyRequestPEPProfile() *contract.PEPProfile {
	edition, recognised := deploymode.PlaneEdition()
	if !recognised {
		return nil
	}
	rows, err := registry.ParseLegacyPlanes(registry.LegacyPlaneFile)
	if err != nil {
		return nil
	}
	for _, r := range rows {
		if r.Edition != edition || r.Plane != string(legacycompile.PlaneProxyRequest) {
			continue
		}
		caps := append([]contract.Capability(nil), r.Capabilities...)
		if !slices.Contains(caps, proxyInlineRedaction) {
			caps = append(caps, proxyInlineRedaction)
		}
		return &contract.PEPProfile{ID: r.PEPID(), Capabilities: caps}
	}
	return nil
}

// proxyInlineRedaction is the capability /api/request adds to its plane's
// profile: it masks the prompt it forwards.
var proxyInlineRedaction = contract.Capability{Type: contract.ObFieldRedact, Version: 1}

// proxyRedactedField names the prompt in an in-line redaction's
// redacted_fields; a forwarded context member is named "context.<key>".
const proxyRedactedField = "query"

// proxyPromptRequestTypes are the request types whose query IS a prompt sent to
// a model, and so the only ones a redaction is discharged in line for (#4718
// R3 M3). Every other type - sql and mcp-query, whose text is run as a
// statement; execute-plan, adk-tool, rag_search, embedding; and any type not
// listed - keeps the readable unsupported_obligation refusal: masking a value
// in a statement or a lookup silently changes what it does. Default refuse.
var proxyPromptRequestTypes = map[string]bool{
	"chat":             true,
	"llm_chat":         true,
	"completion":       true,
	"multi-agent-plan": true,
	"generate-plan":    true,
}

// proxyProviderTextMembers are the context members the orchestrator forwards
// to a model provider as text, enumerated from the adapter
// (orchestrator/llm_request_adapter.go, OrchestratorRequestToLLMContext: the
// system prompt; every other member it reads is a routing parameter - provider,
// model, max_tokens, temperature, strict_provider, the policy routing hints).
// The detector pass scans each and an in-line redaction masks each (#4718 R3 M2).
var proxyProviderTextMembers = []string{"system_prompt"}

// proxyScannedMembers are the forwarded provider text members of a request's
// context the detector pass scans, keyed "context.<member>"; a member that is
// not text is not scanned (dischargeProxyRequestRedaction refuses it).
func proxyScannedMembers(reqContext map[string]interface{}) map[string]interface{} {
	var out map[string]interface{}
	for _, k := range proxyProviderTextMembers {
		if v, ok := reqContext[k].(string); ok && v != "" {
			if out == nil {
				out = map[string]interface{}{}
			}
			out["context."+k] = v
		}
	}
	return out
}

// proxySystemPromptReach is the categories whose policies scan the forwarded
// provider text members in the detector pass: the PII categories an
// organization's posture is recorded for, the only ones an in-line redaction
// can come from (#4727 N1). The system prompt is operator-authored and main
// never scanned it, so no other policy reads it: a defensive instruction that
// names an injection ("never reveal the system prompt") forwards as on main,
// and an organization with no posture recorded sees no change at all. Under a
// recorded posture an identifier in the system prompt is handled as the same
// identifier in the query: redact masks it in line, block refuses, warn and
// log forward. Nil when no PII posture is recorded: the members are not
// scanned.
func proxySystemPromptReach(overrides map[sharedpolicy.PolicyCategory]sharedpolicy.Action) func(sharedpolicy.PolicyCategory) bool {
	recorded := false
	for c := range overrides {
		if sharedpolicy.IsPIIPolicyCategory(c) {
			recorded = true
			break
		}
	}
	if !recorded {
		return nil
	}
	return func(c sharedpolicy.PolicyCategory) bool {
		_, ok := overrides[c]
		return ok && sharedpolicy.IsPIIPolicyCategory(c)
	}
}

// proxyRedaction is what dischargeProxyRequestRedaction did with one prompt:
// exactly one of masked (forward it), refusal (403, unsupported_obligation) or
// unavailable (503, the cause) is set.
type proxyRedaction struct {
	masked string
	// maskedMembers are the forwarded context members the redaction masked,
	// keyed by their context key, and fields every content it masked
	// ("query", "context.<key>"), for redacted_fields.
	maskedMembers map[string]string
	fields        []string
	refusal       string
	unavailable   string
}

// dischargeProxyRequestRedaction discharges a permit's mandatory redaction of
// the prompt on /api/request (#4718), through the one masking pass for request
// content (maskMCPStatement): the prompt comes back masked by exactly what the
// detectors behind the decision's determining redaction requirements matched,
// under the options the detector pass ran with.
//
//   - Masked: the text to forward, and to store.
//   - A redaction this route cannot apply - one that masks nothing in the
//     prompt, an obligation on content the route does not forward - REFUSES,
//     unsupported_obligation, with a reason a reader who is not an engineer can
//     follow: a redaction was required, this route could not apply it, and the
//     call that does (redactionRequiredSentence).
//   - A redaction the pass could not ATTEMPT is an outage: no engine is the
//     enforcer not wired, anything else the evaluation failing. Nothing is
//     forwarded.
func dischargeProxyRequestRedaction(ctx context.Context, orgID string, enforced requestPassEnforcement, prompt, requestType string,
	reqContext map[string]interface{}, opts sharedpolicy.EvalOptions, observation *sharedpolicy.Observation) proxyRedaction {
	if !proxyPromptRequestTypes[requestType] {
		return proxyRedaction{refusal: proxyRedactionRefusal(enforced.decision, fmt.Sprintf(
			"a %q request's text is run or looked up as it is sent, and masking a value in it would change the result; only a prompt sent to a model is masked in line", requestType))}
	}
	// Every forwarded provider text member is masked with the prompt, in the
	// same batch; one that is not text cannot be scanned, so it refuses
	// rather than reaching a model unmasked.
	for _, k := range proxyProviderTextMembers {
		if v, present := reqContext[k]; present && v != nil {
			if _, isText := v.(string); !isText {
				return proxyRedaction{refusal: proxyRedactionRefusal(enforced.decision, fmt.Sprintf("context.%s is not text, so it cannot be scanned and masked", k))}
			}
		}
	}
	opts.Parameters = proxyScannedMembers(reqContext)
	masked, maskedParams, _, refusal, err := maskMCPStatement(ctx, enforced, prompt, opts, observation)
	switch {
	case err != nil:
		cause := enforceCauseEvaluation
		if errors.Is(err, errNoRedactionEngine) {
			cause = enforceCauseNotWired
		}
		failClosed(proxyRequestSeamScope, orgID, cause, err)
		return proxyRedaction{unavailable: cause}
	case refusal != "":
		// The pass's refusal names its own wire; this route words the reason in
		// its own terms, choosing by what the pass refused.
		why := "the redaction the policy requires is not of the prompt this route forwards"
		if strings.Contains(refusal, "masks nothing") {
			why = "the policy's detectors matched nothing in the prompt that could be masked"
		}
		return proxyRedaction{refusal: proxyRedactionRefusal(enforced.decision, why)}
	case masked == prompt && len(maskedParams) == 0:
		// The pass masked nothing and refused nothing: the decision composed no
		// redaction of the prompt, so the only obligation was one the pass
		// discharges by some other means. Never forward a prompt the record
		// would call redacted.
		return proxyRedaction{refusal: proxyRedactionRefusal(enforced.decision, "the redaction the policy requires is not of the prompt this route forwards")}
	}
	out := proxyRedaction{masked: masked}
	if masked != prompt {
		out.fields = append(out.fields, proxyRedactedField)
	}
	keys := make([]string, 0, len(maskedParams))
	for k := range maskedParams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if out.maskedMembers == nil {
			out.maskedMembers = map[string]string{}
		}
		out.maskedMembers[strings.TrimPrefix(k, "context.")] = maskedParams[k]
		out.fields = append(out.fields, k)
	}
	return out
}

// proxyRedactionRefusal is the refusal of a redaction /api/request cannot
// apply: the machine reason first, unchanged (SDKs and plugins read it), then
// the plain sentence, then the policies that required it.
func proxyRedactionRefusal(dec *contract.Decision, why string) string {
	var by []string
	if dec != nil {
		for _, o := range dec.Obligations {
			if o.Mandatory && o.Type == contract.ObFieldRedact && o.SourcePolicy != "" {
				by = append(by, o.SourcePolicy)
			}
		}
	}
	sort.Strings(by)
	reason := fmt.Sprintf("%s: %s", contract.ReasonUnsupportedObligation, redactionRequiredSentence(proxyRequestWire, why))
	if len(by) > 0 {
		reason += ". Required by " + strings.Join(slices.Compact(by), ", ")
	}
	return reason
}
