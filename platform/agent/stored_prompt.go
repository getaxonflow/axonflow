// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// WHAT A MODEL REQUEST'S AUDIT ROW STORES AS ITS PROMPT (#4710).
//
// The audit trail must never become a second copy of the value a policy exists
// to keep away from a model. Every audit_logs row these routes write for a
// model request - the Decision API, the gateway pre-check, /api/request and the
// OpenAI-compatible route - stores its prompt by ONE rule:
//
//   - A request whose prompt was REDACTED stores the prompt as it was masked:
//     the text forwarded to the model on /api/request (dischargeProxyRequestRedaction),
//     the text check-input hands back on the two PDP routes (maskMCPStatement,
//     the one masking pass for request content).
//   - A REFUSED request stores the prompt masked by every detector of the
//     categories the organization's pii posture governs (promptForRecord),
//     whatever action the posture records: nothing was forwarded, and the
//     record keeps what the refusal was about (a SQL statement, a jailbreak)
//     without the identifiers riding in it.
//   - A request ALLOWED without a redaction stores the prompt as it was
//     forwarded, unchanged: under posture warn or unset the model received it as
//     sent, and the record says what the model received.
//
// IT FAILS TOWARDS THE RECORD HOLDING LESS. A prompt that cannot be masked -
// no policy engine installed, its policies unreadable, a redaction cap that
// would leave a span unmasked - is stored as promptWithheldForRecord, never as
// the raw text.
//
// query_hash is the SHA-256 of the stored text (writeDecisionAuditRow), so on a
// masked row it is the hash of the masked prompt. The hash of a raw
// low-entropy identifier, or of a short prompt around one, is reversible by
// enumerating the identifier space; the hash of the masked text has no such
// preimage, because the value is not in it.

import (
	"context"
	"encoding/base64"
	"strings"

	"axonflow/platform/decision/contract"
	sharedidentity "axonflow/platform/shared/identity"
	sharedpolicy "axonflow/platform/shared/policy"
)

// promptWithheldForRecord is what an audit row stores for a prompt whose
// sensitive values could not be masked (sharedpolicy.PromptWithheldForRecord).
const promptWithheldForRecord = sharedpolicy.PromptWithheldForRecord

// promptForRecord is a refused model request's prompt as its audit row stores
// it: sharedpolicy.PromptForRecord, the one implementation the orchestrator's
// audit logger shares.
func promptForRecord(ctx context.Context, prompt string, opts sharedpolicy.EvalOptions, mustMask ...string) string {
	return sharedpolicy.PromptForRecord(ctx, prompt, opts, mustMask...)
}

// forwardRecordText is the record text /api/request sends the Orchestrator
// with a forward (#4726): what a record of this request must store, masked
// with THIS process's detectors, which carry the installed policy packs an
// Orchestrator image does not. The Orchestrator stores it if it refuses or
// fails the request. "" sends nothing, and the Orchestrator then masks the
// query with its own detectors, as it did before #4726.
//
//   - query is the query as forwarded, and evaluation the route's detector pass
//     over the query as the client sent it (nil when detection is disabled or
//     no engine is installed).
//   - redacted: an in-line redaction masked the query for the model. The
//     forwarded text is then not the text the detector pass read; it is masked
//     again for the record, which holds less.
//   - Otherwise, NOTHING IS COMPUTED FOR A PROMPT THE DETECTOR PASS FOUND
//     NOTHING IN (master R3 round 1 finding 1: the record mask as a second pass
//     on every forward doubled this route's policy time). That is sound only
//     because of what sharedpolicy.DetectorPassFoundNothing requires: the pass
//     ran, matched nothing, and EVERY installed pack detector a record masks
//     with ran over exactly this text and accepted nothing. A pack detector the
//     route's category filter or the organization's posture left out of the
//     pass did not run, and then the record text IS computed. What the packs
//     cannot find, this process has no more to say about than the
//     Orchestrator: its fallback masks with the same policy tables and the
//     same registered validators (record_maskers.go), which is the record this
//     process would have sent.
//   - A prompt with a match is masked for the record without running again the
//     detectors the pass already ran over it (PromptForRecordDecided), and sent
//     only when it differs from the forwarded query.
func forwardRecordText(ctx context.Context, query string, opts sharedpolicy.EvalOptions, evaluation *sharedpolicy.RequestResult, redacted bool, mustMask []string) string {
	var record string
	switch {
	case redacted:
		record = promptForRecord(ctx, query, opts)
	case sharedpolicy.DetectorPassFoundNothing(ctx, query, opts, evaluation):
		return ""
	default:
		record = sharedpolicy.PromptForRecordDecided(ctx, query, opts, evaluation, mustMask...)
	}
	if record == query {
		return ""
	}
	// TOO LONG FOR THE HOP (#4753 round 3, master R3 round 2 finding 2). The
	// header then cannot carry the text, and the Orchestrator can only mask the
	// query with its own detectors. That is the record this process would have
	// sent ONLY when no installed pack detector finds a value in the query: if
	// one does, the Orchestrator's mask would store that value raw (a client
	// could force it with a 3 KB prompt), so the record is withheld instead.
	if recordPromptTooLongForHop(record) && sharedpolicy.InstalledDetectorMayMatch(ctx, query, opts, evaluation) {
		return promptWithheldForRecord
	}
	return record
}

// recordPromptTooLongForHop reports whether a record text, encoded, exceeds
// what the hop's header carries.
func recordPromptTooLongForHop(record string) bool {
	return base64.RawURLEncoding.EncodedLen(len(record)) > sharedidentity.MaxRecordPromptHeaderBytes
}

// recordPromptHeaderValue is sharedidentity.HeaderRecordPrompt's value for a
// record text: "" for none (no header), RecordPromptWithheld for a text that
// could not be masked (or that is too long for the hop while holding a value
// only this process's pack detectors find: forwardRecordText),
// RecordPromptOmittedForSize for one too long for a header, and otherwise its
// base64url.
func recordPromptHeaderValue(record string) string {
	switch record {
	case "":
		return ""
	case promptWithheldForRecord:
		return sharedidentity.RecordPromptWithheld
	}
	if recordPromptTooLongForHop(record) {
		return sharedidentity.RecordPromptOmittedForSize
	}
	return base64.RawURLEncoding.EncodeToString([]byte(record))
}

// matchedDetectors are the detectors that matched when a request was decided,
// for the record mask's must-mask check: a value-category match the record pass
// cannot locate withholds the record rather than keeping the value.
func matchedDetectors(observation *sharedpolicy.Observation) []string {
	if observation == nil {
		return nil
	}
	var ids []string
	for _, row := range observation.Rows {
		if row.Ran && row.Matched {
			ids = append(ids, row.PolicyID)
		}
	}
	return ids
}

// promptMatchedDetectors are the detectors that matched the prompt TEXT of an
// evaluation: matchedDetectors less a row whose only match was in a scanned
// parameter (the system prompt, decide's FinCrime parameters), which the
// record's prompt does not contain, so holding the record to it would withhold
// a prompt that could be masked (#4727 N3). A parameter match is the first
// occurrence of its policy only when the prompt did not match it
// (EvaluateRequest keeps the first).
func promptMatchedDetectors(r *sharedpolicy.RequestResult) []string {
	if r == nil {
		return nil
	}
	parameterOnly := map[string]bool{}
	for _, m := range r.MatchedPolicies {
		if strings.HasPrefix(m.FieldPath, "parameter ") {
			parameterOnly[m.PolicyID] = true
		}
	}
	var ids []string
	for _, id := range matchedDetectors(r.Observation) {
		if !parameterOnly[id] {
			ids = append(ids, id)
		}
	}
	return ids
}

// promptForDecisionRecord is the prompt the record of a decided model request
// stores on a route that hands the redaction to its caller (the Decision API,
// the gateway pre-check) or refuses it (the OpenAI-compatible route):
//
//   - refused: promptForRecord;
//   - allowed with a redaction of the request content composed: the prompt
//     masked as check-input hands it back (maskMCPStatement), then masked for
//     the record as well, because nothing on these routes forwards it and a
//     record masked by more than the decision required holds less. A
//     redaction that pass cannot perform falls back to promptForRecord, never
//     to the raw text;
//   - allowed with nothing to redact: the prompt.
//
// mustMask is the detectors that matched the prompt TEXT (the handler's
// recordMustMask, read from the detector pass before any fact is applied): a
// pack that decides from facts (the Korean pack, FinCrime) adds detector rows
// no text contains, and holding the record to those would withhold every row
// such a pack refuses.
func promptForDecisionRecord(ctx context.Context, prompt string, enforced requestPassEnforcement, refused bool, opts sharedpolicy.EvalOptions, observation *sharedpolicy.Observation, mustMask []string) string {
	if refused || enforced.verdict != VerdictAllow {
		return promptForRecord(ctx, prompt, opts, mustMask...)
	}
	if !composesRequestRedaction(enforced) {
		return prompt
	}
	masked, _, _, refusal, err := maskMCPStatement(ctx, enforced, prompt, opts, observation)
	if err != nil || refusal != "" {
		return promptForRecord(ctx, prompt, opts, mustMask...)
	}
	return promptForRecord(ctx, masked, opts)
}

// composesRequestRedaction reports whether an allowed pass's decision carries a
// mandatory redaction of the content it evaluated.
func composesRequestRedaction(enforced requestPassEnforcement) bool {
	if enforced.decision == nil {
		return false
	}
	for _, o := range enforced.decision.Obligations {
		if o.Mandatory && o.Type == contract.ObFieldRedact && dischargesAsRequestContent(o.Target) {
			return true
		}
	}
	return false
}

// modelRequestRecordPlanes are the audit planes whose rows record a model
// request's prompt, and so the planes queryForDecisionRecord masks: the
// Decision API (and its AuthZEN surface), the gateway pre-check, /api/request
// and the OpenAI-compatible route. The MCP planes record a tool statement and
// mask it on their own seam.
var modelRequestRecordPlanes = map[string]bool{
	PlaneDecision:         true,
	PlaneAccessEvaluation: true,
	PlaneGateway:          true,
	PlaneAgent:            true,
	PlaneOpenAICompat:     true,
}

// queryForDecisionRecord is the query one audit_logs row of a model request
// stores, decided at the ONE writer every such row goes through
// (writeDecisionAuditLog), so a handler that did not record a masked prompt
// cannot store a refused one raw (#4710). A row whose prompt the handler
// recorded (promptRecorded), a row of another plane, and a clean allow -
// allowed, carrying no redaction - keep the query they were given. Every other
// row - blocked, error, needs_approval, or an allow carrying a redact_pii
// obligation - stores the prompt masked for the record.
func queryForDecisionRecord(ctx context.Context, orgID, tenantID, verdict string, audit decisionAuditInput) string {
	plane := audit.plane
	if plane == "" {
		plane = PlaneDecision
	}
	if audit.promptRecorded || !modelRequestRecordPlanes[plane] {
		return audit.query
	}
	if canonicalAuditVerdict(verdict) == AuditVerdictAllowed && !obligesRedaction(audit.obligations) {
		return audit.query
	}
	return promptForRecord(ctx, audit.query, sharedpolicy.EvalOptions{
		TenantID: tenantID,
		OrgID:    orgID,
		OrgScope: sharedpolicy.OrgScopePtr(orgID),
	}, audit.recordMustMask...)
}

// obligesRedaction reports whether a row's wire obligations tell its caller to
// redact.
func obligesRedaction(obligations []DecisionObligation) bool {
	for _, o := range obligations {
		if o.Type == ObligationRedactPII {
			return true
		}
	}
	return false
}
