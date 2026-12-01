// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// #4809: every event-ID refusal answers 409 with a machine-readable code, so a
// client can tell "send a new event ID" from "you reused an ID".
func TestHostedEventRefusalAnswersAStableCode(t *testing.T) {
	for _, code := range []string{"hosted_event_already_processed", "hosted_event_id_conflict", "hosted_event_id_unverifiable"} {
		w := httptest.NewRecorder()
		if !writeHostedEventRefusal(w, code, "the message") {
			t.Fatalf("%s was not written", code)
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusConflict || body["error"] != code || body["message"] != "the message" {
			t.Fatalf("%s answered %d %v", code, w.Code, body)
		}
	}
	for _, code := range []string{"", "hosted_monthly_limit_reached", "hosted_payment_required", "hosted_meter_unavailable"} {
		w := httptest.NewRecorder()
		if writeHostedEventRefusal(w, code, "m") || w.Body.Len() != 0 {
			t.Fatalf("%q must be left to its own writer", code)
		}
	}
}

func TestMCPEventIDUnverifiableSaysSoAndNotADifferentRequest(t *testing.T) {
	w := httptest.NewRecorder()
	writeMCPEventIDUnverifiable(w, "req-1")
	var resp jsonRPCResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusConflict || resp.Error == nil || resp.Error.Message != hostedEventIDUnverifiableMessage {
		t.Fatalf("unverifiable answered %d %+v", w.Code, resp.Error)
	}
}
