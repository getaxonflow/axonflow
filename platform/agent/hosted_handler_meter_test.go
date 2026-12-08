// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"axonflow/platform/decision/contract"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// hostedHandlerMeteredRoutes lists every census pattern classed
// handler_metered (#4835 PR-B) - routes whose handler, not authentication,
// reserves the Hosted events. Each one has a test here that its handler
// reserves before it evaluates; the census shape check refuses a
// handler_metered entry that is not listed.
var hostedHandlerMeteredRoutes = map[string]bool{
	authzenHandlerPath: true, // TestAuthZENHandlerReservesBeforeItEvaluates
}

func TestHostedHandlerMeteredRoutesAreListed(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range hostedRouteCensus {
		if e.class == hostedClassHandlerMetered {
			seen[e.pattern] = true
		}
	}
	for pattern := range hostedHandlerMeteredRoutes {
		if !seen[pattern] {
			t.Errorf("%s is listed as handler_metered but the census does not class it so", pattern)
		}
	}
	if !seen[authzenHandlerPath] {
		t.Fatalf("POST %s is not handler_metered in the census", authzenHandlerPath)
	}
	// Authentication must not ALSO reserve for it: that would count the
	// request once more than its entries.
	req := httptest.NewRequest(http.MethodPost, authzenHandlerPath, nil)
	if isMeteredHostedGovernanceRequest(req) {
		t.Fatal("authentication reserves for the AuthZEN route as well as its handler")
	}
}

func TestHostedEventKeyEntrySuffix(t *testing.T) {
	setReplayMeterKeys(t, "k1", "")
	short, err := hostedEventKeyOf("req-1")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range 64 {
		k, err := short.entry(i)
		if err != nil {
			t.Fatal(err)
		}
		want := "req-1#" + strconv.Itoa(i)
		if k.current != want || len(k.alternates) != 0 {
			t.Fatalf("entry %d of a short id = %+v, want %q", i, k, want)
		}
		if seen[k.current] {
			t.Fatalf("entry %d repeats an id", i)
		}
		seen[k.current] = true
	}
	// 254 bytes: the suffix passes the column, so the suffixed id is keyed.
	edge, _ := hostedEventKeyOf(strings.Repeat("n", hostedEventIDMaxBytes-1))
	e0, _ := edge.entry(0)
	e1, _ := edge.entry(1)
	if !strings.HasPrefix(e0.current, "hk:k1:") || len(e0.current) > hostedEventIDMaxBytes || e0.current == e1.current {
		t.Fatalf("entries of a 254-byte id = %q, %q; want two distinct keyed ids within the column", e0.current, e1.current)
	}
	// A long id is already keyed; the suffix follows the keyed form.
	long, _ := hostedEventKeyOf(strings.Repeat("l", hostedEventIDMaxBytes+10))
	l3, _ := long.entry(3)
	if l3.current != long.current+"#3" {
		t.Fatalf("entry 3 of a long id = %q, want %q", l3.current, long.current+"#3")
	}
	// During a rotation the previous key's candidate is suffixed too.
	setReplayMeterKeys(t, "k2", "k1")
	rotated, _ := hostedEventKeyOf(strings.Repeat("l", hostedEventIDMaxBytes+10))
	r3, _ := rotated.entry(3)
	if len(r3.alternates) != 1 || r3.alternates[0] != l3.current {
		t.Fatalf("entry 3 after a rotation = %+v; want the k1 form %q as its alternate", r3, l3.current)
	}
}

// pluralOfThree is a plural envelope of three entries sharing a base.
const pluralOfThree = `{"evaluations":{"subject":` + okSubject + `,"action":` + okAction + `,"resource":` + okResource +
	`,"evaluations":[{"context":{"args":{"query":"a"}}},{"context":{"args":{"query":"b"}}},{"context":{"args":{"query":"c"}}}]}}`

func TestAuthZENMeterEventsOnePerEntry(t *testing.T) {
	setReplayMeterKeys(t, "k1", "")
	env := pluralOfThree
	events := authzenEventsFor(t, env, "batch-1")
	if len(events) != 3 {
		t.Fatalf("a plural envelope of three = %d events, want 3", len(events))
	}
	fps := map[string]bool{}
	for i, ev := range events {
		if want := "batch-1#" + strconv.Itoa(i); ev.id.current != want {
			t.Fatalf("entry %d id = %q, want %q", i, ev.id.current, want)
		}
		fps[ev.fingerprint.current] = true
	}
	if len(fps) != 3 {
		t.Fatalf("the three entries share a fingerprint: %v", fps)
	}
	again := authzenEventsFor(t, env, "batch-1")
	for i := range events {
		if again[i].fingerprint.current != events[i].fingerprint.current {
			t.Fatalf("entry %d's fingerprint is not stable across a replay", i)
		}
	}
	single := authzenEventsFor(t, singularEnvelope(t, okSubject, okAction, okResource, okContext), "single-1")
	if len(single) != 1 || single[0].id.current != "single-1" {
		t.Fatalf("a singular envelope = %+v; want one event under the request id, no suffix", single)
	}
}

func authzenEventsFor(t *testing.T, body, eventID string) []hostedBatchEvent {
	t.Helper()
	parsed, decErr := contract.DecodeAuthZENEnvelope([]byte(body))
	if decErr != nil {
		t.Fatal(decErr)
	}
	mapped, mapErr := mapEnvelope(parsed)
	if mapErr != nil {
		t.Fatalf("map: %v", mapErr)
	}
	req := httptest.NewRequest(http.MethodPost, authzenHandlerPath, nil)
	req.Header.Set("X-Axonflow-Event-ID", eventID)
	events, err := authzenMeterEvents(req, mapped, parsed.Evaluations != nil)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// decideRunsTotal sums axonflow_decision_requests_total over every label:
// one increment per handleDecide run.
func decideRunsTotal(t *testing.T) float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 256)
	go func() { decideRequests.Collect(ch); close(ch) }()
	total := 0.0
	for m := range ch {
		var out dto.Metric
		if err := m.Write(&out); err != nil {
			t.Fatal(err)
		}
		total += out.GetCounter().GetValue()
	}
	return total
}

// The handler reserves BEFORE it evaluates: with a meter that cannot reserve
// (no database), a batch of three is refused 503 and no decide runs, so no
// decision audit row can be written. The control, the same envelope with no
// meter (self-hosted, or the gate not applying), runs decide once per entry.
func TestAuthZENHandlerReservesBeforeItEvaluates(t *testing.T) {
	setReplayMeterKeys(t, "k1", "")
	env := pluralOfThree

	before := decideRunsTotal(t)
	control := authzenForTest(t, env, nil)
	if control.Code != http.StatusOK {
		t.Fatalf("control: the unmetered batch = %d %s", control.Code, control.Body.String())
	}
	if got := decideRunsTotal(t) - before; got != 3 {
		t.Fatalf("control: decide ran %v times for three entries, want 3", got)
	}

	auth := &AuthResult{Kind: AuthKindCommunitySaaS, OrgID: "cs_meter", TenantID: "cs_meter", ClientID: "cs_meter",
		Client: &Client{ID: "cs_meter", ClientID: "cs_meter", OrgID: "cs_meter", TenantID: "cs_meter", Enabled: true,
			hostedHandlerMeter: &hostedHandlerMeter{tenantID: "cs_meter", limit: 10}}}
	req := httptest.NewRequest(http.MethodPost, authzenHandlerPath, bytes.NewBufferString(env))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Axonflow-Event-ID", "refused-batch")
	req = req.WithContext(context.WithValue(req.Context(), ContextKeyAuthResult, auth))
	before = decideRunsTotal(t)
	rr := httptest.NewRecorder()
	handleAuthZENEvaluation(rr, req)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "metering is temporarily unavailable") {
		t.Fatalf("a batch the meter could not reserve = %d %s; want 503 hosted metering unavailable", rr.Code, rr.Body.String())
	}
	if got := decideRunsTotal(t) - before; got != 0 {
		t.Fatalf("decide ran %v times for a batch the meter refused; the reservation must come first", got)
	}
}

func TestHostedMeterRefusalShapesMatchAuthentication(t *testing.T) {
	for _, tc := range []struct {
		err        error
		allowed    bool
		status     int
		code       string
		retryAfter string
	}{
		{errHostedEventIDConflict, false, http.StatusConflict, "hosted_event_id_conflict", ""},
		{errHostedEventIDUnverifiable, false, http.StatusConflict, "hosted_event_id_unverifiable", ""},
		{errHostedMinuteLimitReached, false, http.StatusTooManyRequests, "", "60"},
		{nil, false, http.StatusTooManyRequests, "hosted_monthly_limit_reached", ""},
	} {
		refusal := hostedMonthlyLimitRefusal(context.Background(), "cs_x", nil)
		if tc.err != nil {
			refusal = hostedReservationRefusal(tc.err, "cs_x", 25)
		}
		rr := httptest.NewRecorder()
		writeHostedMeterRefusal(rr, refusal)
		if rr.Code != tc.status {
			t.Fatalf("%v: status %d, want %d", tc.err, rr.Code, tc.status)
		}
		if tc.code != "" {
			var body map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body["error"] != tc.code {
				t.Fatalf("%v: body %s, want error %q", tc.err, rr.Body.String(), tc.code)
			}
		}
		if got := rr.Header().Get("Retry-After"); got != tc.retryAfter {
			t.Fatalf("%v: Retry-After %q, want %q", tc.err, got, tc.retryAfter)
		}
	}
}
