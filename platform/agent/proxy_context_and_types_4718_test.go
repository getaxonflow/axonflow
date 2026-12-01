// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"axonflow/platform/decision/contract"
	sharedpolicy "axonflow/platform/shared/policy"
)

// #4718 R3 M2: EVERY CONTEXT MEMBER THE ORCHESTRATOR FORWARDS TO A PROVIDER AS
// TEXT IS MASKED WITH THE PROMPT. The orchestrator's adapter sends
// context.system_prompt to the model as the system prompt
// (OrchestratorRequestToLLMContext); before this, an in-line redaction masked
// the query and forwarded the system prompt raw, and the row read redacted.
// And M3: the redaction is discharged in line only for a request type whose
// query is a prompt; a statement type refuses, readably, and forwards nothing.

// forwardedContext is the context member of one forwarded body.
func forwardedContext(t *testing.T, body string) map[string]interface{} {
	t.Helper()
	var m struct {
		Context map[string]interface{} `json:"context"`
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("the forwarded body is not JSON: %v\n%s", err, body)
	}
	return m.Context
}

func redactedFieldsOf(t *testing.T, r enfResponse) []string {
	t.Helper()
	var out []string
	if raw, ok := r.body["redacted_fields"]; ok {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("redacted_fields is not a list: %s", raw)
		}
	}
	return out
}

func TestAnInLineRedactionMasksTheForwardedSystemPrompt(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 2)
	values := probeValues(probes)
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)

	t.Run("the query and the system prompt each carry an identifier", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionRedact)
		orch := installRecordingOrchestrator(t)
		rows := captureAuditRows(t)
		r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: "chat", Query: mrsRedactContent(values[0]),
			Context: map[string]interface{}{"system_prompt": "You are serving the customer " + values[1] + " today", "model": "m"}})
		if r.code != http.StatusOK || r.blocked(t) {
			t.Fatalf("got HTTP %d blocked=%v. body=%s", r.code, r.blocked(t), r.raw)
		}
		bodies := orch.received()
		if len(bodies) != 1 {
			t.Fatalf("the model endpoint received %d requests", len(bodies))
		}
		for _, v := range values {
			if strings.Contains(bodies[0], v) {
				t.Fatalf("the model endpoint received the raw value %q: %s", v, bodies[0])
			}
		}
		sp, _ := forwardedContext(t, bodies[0])["system_prompt"].(string)
		if !strings.Contains(sp, "You are serving the customer") || !strings.Contains(sp, "today") {
			t.Fatalf("the forwarded system prompt %q lost what was not masked", sp)
		}
		if got := strings.Join(redactedFieldsOf(t, r), ","); got != "query,context.system_prompt" {
			t.Fatalf("the response's redacted_fields %q; want query,context.system_prompt", got)
		}
		if string(r.body["redacted"]) != "true" {
			t.Fatalf("the response does not say the prompt was redacted: %s", r.raw)
		}
		got := rows.all()
		assertNoRowHolds(t, got, values...)
		if len(got) != 1 || string(got[0][auditArgRedactedFields].([]byte)) != `["query","context.system_prompt"]` {
			t.Fatalf("the row's redacted_fields is %v", got)
		}
	})

	t.Run("an identifier only in the system prompt", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionRedact)
		orch := installRecordingOrchestrator(t)
		r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: "chat", Query: "summarise the case",
			Context: map[string]interface{}{"system_prompt": "customer " + values[1]}})
		if r.code != http.StatusOK || r.blocked(t) {
			t.Fatalf("got HTTP %d. body=%s", r.code, r.raw)
		}
		bodies := orch.received()
		if len(bodies) != 1 || strings.Contains(bodies[0], values[1]) || forwardedQuery(t, bodies[0]) != "summarise the case" {
			t.Fatalf("the model endpoint received %v", bodies)
		}
		if got := strings.Join(redactedFieldsOf(t, r), ","); got != "context.system_prompt" {
			t.Fatalf("redacted_fields %q; want context.system_prompt alone", got)
		}
	})

	t.Run("a system prompt that is not text refuses rather than being forwarded", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionRedact)
		orch := installRecordingOrchestrator(t)
		r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: "chat", Query: mrsRedactContent(values[0]),
			Context: map[string]interface{}{"system_prompt": map[string]interface{}{"text": values[1]}}})
		reason := r.str(t, "block_reason")
		if r.code != http.StatusForbidden || !strings.HasPrefix(reason, string(contract.ReasonUnsupportedObligation)+": ") ||
			!strings.Contains(reason, "context.system_prompt is not text") || !strings.Contains(reason, "POST "+requestRedactionEndpoint) {
			t.Fatalf("got HTTP %d reason %q; want the readable refusal naming context.system_prompt", r.code, reason)
		}
		if n := len(orch.received()); n != 0 {
			t.Fatalf("a refused request reached the model endpoint %d time(s)", n)
		}
	})

	t.Run("CONTROL: under warn the system prompt is forwarded as sent", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionWarn)
		orch := installRecordingOrchestrator(t)
		sp := "customer " + values[1]
		r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: "chat", Query: "summarise the case",
			Context: map[string]interface{}{"system_prompt": sp}})
		if r.code != http.StatusOK {
			t.Fatalf("got HTTP %d. body=%s", r.code, r.raw)
		}
		if bodies := orch.received(); len(bodies) != 1 || forwardedContext(t, bodies[0])["system_prompt"] != sp {
			t.Fatalf("the model endpoint received %v; want the system prompt as sent", bodies)
		}
		if _, ok := r.body["redacted"]; ok {
			t.Fatalf("a forward that altered nothing says redacted: %s", r.raw)
		}
	})
}

func TestAnInLineRedactionAppliesOnlyToAPromptRequestType(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	pii := probeValues(probes)[0]
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)

	for _, typ := range []string{"chat", "llm_chat", "completion", "multi-agent-plan", "generate-plan"} {
		t.Run("a prompt type is masked and forwarded: "+typ, func(t *testing.T) {
			proxyRedactWorld(t, probes, nil, DetectionActionRedact)
			orch := installRecordingOrchestrator(t)
			r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: typ, Query: mrsRedactContent(pii)})
			if r.code != http.StatusOK || r.blocked(t) {
				t.Fatalf("got HTTP %d. body=%s", r.code, r.raw)
			}
			if bodies := orch.received(); len(bodies) != 1 || strings.Contains(bodies[0], pii) {
				t.Fatalf("the model endpoint received %v", bodies)
			}
		})
	}
	for _, typ := range []string{"sql", "mcp-query", "execute-plan", "adk-tool", "rag_search", "embedding", "a-type-nobody-registered"} {
		t.Run("a statement or unknown type refuses and forwards nothing: "+typ, func(t *testing.T) {
			proxyRedactWorld(t, probes, nil, DetectionActionRedact)
			orch := installRecordingOrchestrator(t)
			r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: typ, Query: "SELECT * FROM cases WHERE note = '" + pii + "'"})
			reason := r.str(t, "block_reason")
			if r.code != http.StatusForbidden || !strings.HasPrefix(reason, string(contract.ReasonUnsupportedObligation)+": ") ||
				!strings.Contains(reason, "only a prompt sent to a model is masked in line") || !strings.Contains(reason, "POST "+requestRedactionEndpoint) {
				t.Fatalf("got HTTP %d reason %q; want the readable refusal", r.code, reason)
			}
			if n := len(orch.received()); n != 0 {
				t.Fatalf("a refused %s request reached the orchestrator %d time(s)", typ, n)
			}
		})
	}
}

// With no policy engine for the WHOLE request (#4718 R3 minor 4), no detector
// runs, every detector-reading control is unknown, and the anchored engine
// refuses the request before any redaction: 403 unknown_constraint, nothing
// forwarded. (dischargeProxyRequestRedaction's 503 for an engine lost BETWEEN
// the detector pass and the discharge is a function-level fail-direction guard,
// TestADischargeThePassCannotAttemptFailsClosedAndOneThatMasksNothingRefuses.)
func TestWithNoPolicyEngineTheRouteRefusesUnknownAndForwardsNothing(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	proxyRedactWorld(t, probes, nil, DetectionActionRedact)
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(nil)
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
	orch := installRecordingOrchestrator(t)
	r := enfProxy(t, enfOrgPublished, enfMintUserToken(t, enfOrgPublished, enfUser), mrsRedactContent(probeValues(probes)[0]))
	if r.code != http.StatusForbidden || !strings.HasPrefix(r.str(t, "block_reason"), string(contract.ReasonUnknownConstraint)) {
		t.Fatalf("got HTTP %d reason %q; want 403 %s", r.code, r.str(t, "block_reason"), contract.ReasonUnknownConstraint)
	}
	if n := len(orch.received()); n != 0 {
		t.Fatalf("the request reached the orchestrator %d time(s)", n)
	}
}
