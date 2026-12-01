// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	sharedidentity "axonflow/platform/shared/identity"
	sharedpolicy "axonflow/platform/shared/policy"
)

// #4726: THE AGENT FORWARDS ITS RECORD TEXT ON THE TRUSTED HOP. What a record of
// the forwarded request must store, masked with this process's detectors, rides
// the Agent's freshly built forward as HeaderRecordPrompt, so the Orchestrator,
// which carries no installed packs, stores the Agent's mask when it refuses or
// fails the request. The prompt the MODEL receives is not changed by it.

// hopRecorder captures every forwarded request's body and record header.
type hopRecorder struct {
	mu      sync.Mutex
	bodies  []string
	records []string
	present []bool
}

func installHopRecorder(t *testing.T) *hopRecorder {
	t.Helper()
	rec := &hopRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		values := r.Header.Values(sharedidentity.HeaderRecordPrompt)
		rec.mu.Lock()
		rec.bodies = append(rec.bodies, string(b))
		rec.present = append(rec.present, len(values) > 0)
		if len(values) > 0 {
			rec.records = append(rec.records, values[0])
		} else {
			rec.records = append(rec.records, "")
		}
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "result": "forwarded"})
	}))
	t.Cleanup(srv.Close)
	prev := orchestratorURL
	orchestratorURL = srv.URL
	t.Cleanup(func() { orchestratorURL = prev })
	return rec
}

func decodeRecordHeader(t *testing.T, v string) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		t.Fatalf("the record header %q is not base64url: %v", v, err)
	}
	return string(b)
}

func TestTheAgentForwardsItsRecordTextOnTheTrustedHop(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	pii := probeValues(probes)[0]
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)

	t.Run("posture warn: the model gets the prompt as sent, the hop carries it masked for the record", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionWarn)
		hop := installHopRecorder(t)
		prompt := mrsRedactContent(pii)
		r := enfProxy(t, enfOrgPublished, alice, prompt)
		if r.code != http.StatusOK {
			t.Fatalf("HTTP %d. body=%s", r.code, r.raw)
		}
		if len(hop.bodies) != 1 || forwardedQuery(t, hop.bodies[0]) != prompt {
			t.Fatalf("the forward carried %v; want the prompt as sent", hop.bodies)
		}
		if !hop.present[0] {
			t.Fatal("no record text on the hop for a prompt a detector matched")
		}
		record := decodeRecordHeader(t, hop.records[0])
		if strings.Contains(record, pii) || !strings.Contains(record, "order note:") {
			t.Fatalf("the record text %q; want the value masked and the rest kept", record)
		}
		if strings.Contains(hop.bodies[0], hop.records[0]) || strings.Contains(hop.bodies[0], record) {
			t.Fatal("the record text rides the forwarded body, which reaches the model")
		}
	})

	t.Run("posture redact: the hop carries the record of the masked prompt", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionRedact)
		hop := installHopRecorder(t)
		r := enfProxy(t, enfOrgPublished, alice, mrsRedactContent(pii))
		if r.code != http.StatusOK || len(hop.bodies) != 1 {
			t.Fatalf("HTTP %d forwards %d. body=%s", r.code, len(hop.bodies), r.raw)
		}
		if hop.present[0] {
			if record := decodeRecordHeader(t, hop.records[0]); strings.Contains(record, pii) {
				t.Fatalf("the record text holds the raw value: %q", record)
			}
		}
	})

	t.Run("a prompt no detector matched carries no record text", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionWarn)
		hop := installHopRecorder(t)
		runs := sharedpolicy.RecordMaskRuns()
		if r := enfProxy(t, enfOrgPublished, alice, "what is the weather today"); r.code != http.StatusOK {
			t.Fatalf("HTTP %d. body=%s", r.code, r.raw)
		}
		if len(hop.present) != 1 || hop.present[0] {
			t.Fatalf("record text present=%v for a prompt nothing matched", hop.present)
		}
		// Master R3 round 1 finding 1: and no record mask RAN for it.
		if ran := sharedpolicy.RecordMaskRuns() - runs; ran != 0 {
			t.Fatalf("%d record mask(s) ran on the forward of a prompt the detector pass found nothing in", ran)
		}
	})

	t.Run("a client cannot plant the record text: it is not read from the body", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionWarn)
		hop := installHopRecorder(t)
		r := enfProxyRequest(t, enfOrgPublished, alice, ClientRequest{RequestType: "chat", Query: "what is the weather today",
			Context: map[string]interface{}{"recordPrompt": "planted", "record_prompt": "planted"}})
		if r.code != http.StatusOK || len(hop.present) != 1 || hop.present[0] {
			t.Fatalf("HTTP %d record present=%v; a body field must never become the record text", r.code, hop.present)
		}
	})
}

// The forward sets the header from the request's record text; a text too long
// for a header is sent as the size marker and one that could not be masked as
// the withheld marker (two different things to the Orchestrator); nothing is
// set when there is none.
func TestTheForwardEncodesTheRecordTextAndCapsIt(t *testing.T) {
	for _, c := range []struct {
		name, record string
		want         func(t *testing.T, present bool, v string)
	}{
		{"a record text", "masked X*****3", func(t *testing.T, present bool, v string) {
			if !present || decodeRecordHeader(t, v) != "masked X*****3" {
				t.Fatalf("present=%v value=%q", present, v)
			}
		}},
		{"one too long for a header: the size marker, not the withheld one", strings.Repeat("a", sharedidentity.MaxRecordPromptHeaderBytes), func(t *testing.T, present bool, v string) {
			if !present || v != sharedidentity.RecordPromptOmittedForSize {
				t.Fatalf("present=%v value=%q; want the size marker", present, v)
			}
		}},
		{"the longest that fits is carried", strings.Repeat("a", sharedidentity.MaxRecordPromptHeaderBytes/4*3), func(t *testing.T, present bool, v string) {
			if !present || len(v) != sharedidentity.MaxRecordPromptHeaderBytes || len(decodeRecordHeader(t, v)) != sharedidentity.MaxRecordPromptHeaderBytes/4*3 {
				t.Fatalf("present=%v len=%d", present, len(v))
			}
		}},
		{"a prompt that could not be masked: the withheld marker", promptWithheldForRecord, func(t *testing.T, present bool, v string) {
			if !present || v != sharedidentity.RecordPromptWithheld {
				t.Fatalf("present=%v value=%q; want the withheld marker", present, v)
			}
		}},
		{"none", "", func(t *testing.T, present bool, v string) {
			if present {
				t.Fatalf("a header was set with no record text: %q", v)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			hop := installHopRecorder(t)
			req := ClientRequest{RequestType: "chat", Query: "q"}
			req.recordPrompt = c.record
			if _, err := forwardToOrchestrator(req, &User{TenantID: "t", OrgID: "o"}, &Client{ID: "c", OrgID: "o", TenantID: "t"}, false, false); err != nil {
				t.Fatal(err)
			}
			c.want(t, hop.present[0], hop.records[0])
		})
	}
}

// A client can never assert the record text: the header is on the list every
// inbound request is stripped of (TestEveryNeverClientAssertableHeaderIsStripped
// proves the stripping for each listed header), so a client's "already masked"
// text never reaches the hop.
func TestTheRecordTextHeaderIsNeverClientAssertable(t *testing.T) {
	for _, h := range sharedidentity.NeverClientAssertableHeaders {
		if h == sharedidentity.HeaderRecordPrompt {
			return
		}
	}
	t.Fatalf("%s is not in NeverClientAssertableHeaders, so a client could plant the record text", sharedidentity.HeaderRecordPrompt)
}
