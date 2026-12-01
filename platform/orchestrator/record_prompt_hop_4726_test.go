// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gorilla/mux"

	sharedidentity "axonflow/platform/shared/identity"
	sharedpolicy "axonflow/platform/shared/policy"
	"axonflow/platform/shared/policy/policytest"
)

// #4726: ONE DETECTOR SET FOR BOTH PROCESSES' RECORDS. The Agent masks a
// forwarded prompt for the record with its detectors (the installed packs'
// included) and carries the text on the trusted hop
// (sharedidentity.HeaderRecordPrompt); this process stores it when it refuses or
// fails the forward itself.

// agentRecordFor is what the handler binds for a forward of query that
// carried the Agent's record text.
func agentRecordFor(query, text string) agentRecord {
	return agentRecord{text: text}.forQuery(query)
}

// recordTestEngine installs this process's own engine: an SSN detector and
// nothing else, so it carries no pack and cannot see a demat account or a
// voter ID.
func recordTestEngine(t *testing.T) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mock.MatchExpectationsInOrder(false)
	for i := 0; i < 64; i++ {
		rows := sqlmock.NewRows(policytest.LoaderCols())
		rows = policytest.SystemPolicyRow(rows, "1", "rm_ssn", "pii-us", `\d{3}-\d{2}-\d{4}`, "high", "both", "warn", 90)
		mock.ExpectQuery("SELECT").WillReturnRows(rows)
	}
	policytest.ScopedTxPlumbing(mock, 64)
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(sharedpolicy.NewUnifiedPolicyEngine(db, sharedpolicy.EngineConfig{CacheTTL: time.Hour}, nil))
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
}

func recordTestLogger() *AuditLogger {
	return &AuditLogger{auditQueue: make(chan *AuditEntry, 10), shutdownChan: make(chan struct{})}
}

func recordTestRequest(query string, record agentRecord) OrchestratorRequest {
	return OrchestratorRequest{RequestID: "r", Query: query, RequestType: "chat", record: record,
		User: UserContext{ID: 1, TenantID: "org-h"}, Client: ClientContext{ID: "c", OrgID: "org-h"}}
}

// The record text reaches a request only through the proxy-authenticated hop,
// decoded; the size marker says it was not carried; a carrier that is withheld
// or malformed becomes the withheld text.
func TestTheAgentsRecordTextReachesARequestOnlyThroughTheAuthenticatedHop(t *testing.T) {
	withAuthnValidator(t)
	var got agentRecord
	reached := false
	r := mux.NewRouter()
	r.PathPrefix("/").HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reached, got = true, forwardedRecordPromptFrom(req.Context())
		w.WriteHeader(http.StatusOK)
	})
	h := requireInternalProxyAuth(r)
	send := func(token, header string, set bool) int {
		reached, got = false, agentRecord{}
		req := httptest.NewRequest("POST", "/api/v1/process", nil)
		if token != "" {
			req.Header.Set("X-Axonflow-Proxy-Auth", token)
		}
		if set {
			req.Header.Set(sharedidentity.HeaderRecordPrompt, header)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	masked := "voter EPIC X********3 needs a summary"
	withheld := agentRecord{text: sharedpolicy.PromptWithheldForRecord}
	for _, c := range []struct {
		name, header string
		set          bool
		want         agentRecord
	}{
		{"the Agent's text, decoded", base64.RawURLEncoding.EncodeToString([]byte(masked)), true, agentRecord{text: masked}},
		{"the withheld marker: it could not be masked", sharedidentity.RecordPromptWithheld, true, withheld},
		{"the size marker: masked, not carried", sharedidentity.RecordPromptOmittedForSize, true, agentRecord{omittedForSize: true}},
		{"a value that is not base64url", "%%%not-base64%%%", true, withheld},
		{"bytes that are not UTF-8", base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe}), true, withheld},
		{"no header: nothing", "", false, agentRecord{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if code := send(validAuthnToken(), c.header, c.set); code != http.StatusOK || !reached || got != c.want {
				t.Fatalf("HTTP %d reached=%v got %+v; want %+v", code, reached, got, c.want)
			}
		})
	}
	t.Run("without the proxy token the request is refused before anything reads the header", func(t *testing.T) {
		if code := send("", base64.RawURLEncoding.EncodeToString([]byte(masked)), true); code != http.StatusForbidden || reached {
			t.Fatalf("HTTP %d reached=%v; want 403, not reached", code, reached)
		}
	})
	t.Run("the size marker can never be an encoded text", func(t *testing.T) {
		if _, err := base64.RawURLEncoding.DecodeString(sharedidentity.RecordPromptOmittedForSize); err == nil {
			t.Fatalf("%q decodes as base64url, so a record text could collide with it", sharedidentity.RecordPromptOmittedForSize)
		}
	})
}

// A refused or failed forward stores the Agent's record text, where this
// process's own engine (no pack) cannot see the value; an allowed one stores
// the query as forwarded and ignores it.
func TestARefusedForwardStoresTheAgentsRecordText(t *testing.T) {
	recordTestEngine(t)
	const raw = "summarise the case for voter EPIC XYZ9876543"
	const record = "summarise the case for voter EPIC X********3"
	logger := recordTestLogger()
	req := recordTestRequest(raw, agentRecordFor(raw, record))

	logger.LogBlockedRequest(context.Background(), req, &PolicyEvaluationResult{Allowed: false}, nil)
	logger.LogFailedRequest(context.Background(), req, errString("provider rejected input: "+raw))
	allowed := logger.LogSuccessfulRequest(context.Background(), req, "ok", &PolicyEvaluationResult{Allowed: true}, &ProviderInfo{Provider: "p", Model: "m"})

	n := 0
	for len(logger.auditQueue) > 0 {
		e := <-logger.auditQueue
		if e == allowed {
			continue
		}
		n++
		if e.Query != record || e.QueryHash != hashQuery(record) {
			t.Fatalf("entry stores %q hash %q; want the Agent's record text and its hash", e.Query, e.QueryHash)
		}
		if strings.Contains(e.ErrorMessage, "XYZ9876543") {
			t.Fatalf("the error text keeps the value the Agent masked: %q", e.ErrorMessage)
		}
		if _, marked := e.PolicyDetails[recordMaskDetailKey]; marked {
			t.Fatalf("a row that stores the Agent's text is marked as masked by this process only: %v", e.PolicyDetails)
		}
	}
	if n != 2 {
		t.Fatalf("saw %d refused/failed entries; want 2", n)
	}
	if allowed == nil || allowed.Query != raw {
		t.Fatalf("the allowed entry stores %+v; want the query as forwarded", allowed)
	}
}

// Master R3 round 1 finding 4: this process's own mask runs over the Agent's
// text before it is stored, so the record is never weaker than the one this
// process would have computed alone.
func TestTheOrchestratorsOwnMaskRunsOverTheAgentsRecordText(t *testing.T) {
	recordTestEngine(t)
	logger := recordTestLogger()
	const raw = "ssn 123-45-6789 x"
	// An Agent text that still holds a value this process detects.
	req := recordTestRequest(raw, agentRecordFor(raw, "ssn 123-45-6789 y"))
	logger.LogBlockedRequest(context.Background(), req, &PolicyEvaluationResult{Allowed: false}, nil)
	e := <-logger.auditQueue
	if strings.Contains(e.Query, "123-45-6789") {
		t.Fatalf("the stored record keeps a value this process's own mask finds: %q", e.Query)
	}
	if !strings.HasPrefix(e.Query, "ssn ") || !strings.HasSuffix(e.Query, " y") {
		t.Fatalf("the stored record is %q; want the Agent's text with the SSN masked", e.Query)
	}
	if e.QueryHash != hashQuery(e.Query) {
		t.Fatalf("query_hash %q is not the stored text's", e.QueryHash)
	}

	t.Run("where this process's mask cannot run, the record is withheld, as with no Agent text", func(t *testing.T) {
		prev := sharedpolicy.GetGlobalEngine()
		sharedpolicy.SetGlobalEngine(nil)
		t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
		logger.LogBlockedRequest(context.Background(), req, &PolicyEvaluationResult{Allowed: false}, nil)
		if e := <-logger.auditQueue; e.Query != sharedpolicy.PromptWithheldForRecord {
			t.Fatalf("with no engine the record is %q; want the withheld text", e.Query)
		}
	})
	t.Run("the Agent's withheld text is stored as it is", func(t *testing.T) {
		req := recordTestRequest(raw, agentRecordFor(raw, sharedpolicy.PromptWithheldForRecord))
		logger.LogFailedRequest(context.Background(), req, errString("provider rejected: "+raw))
		e := <-logger.auditQueue
		if e.Query != sharedpolicy.PromptWithheldForRecord || strings.Contains(e.ErrorMessage, "123-45-6789") {
			t.Fatalf("query %q error %q; want the withheld text and no value", e.Query, e.ErrorMessage)
		}
	})
}

// Master R3 round 1 finding 5: the Agent's text applies only to the entry
// whose query is the forwarded one. A struct copy of the request carrying
// another query is masked by this process.
func TestTheAgentsRecordTextAppliesOnlyToTheForwardedQuery(t *testing.T) {
	recordTestEngine(t)
	logger := recordTestLogger()
	const raw = "summarise the demat IN30012345678901 holding"
	const record = "summarise the demat I**************1 holding"
	req := recordTestRequest(raw, agentRecordFor(raw, record))

	step := req
	step.Query = "a different step query with SSN 123-45-6789"
	logger.LogBlockedRequest(context.Background(), step, &PolicyEvaluationResult{Allowed: false}, nil)
	e := <-logger.auditQueue
	if e.Query == record || strings.Contains(e.Query, "demat") {
		t.Fatalf("an entry of another query stores the forwarded query's record text: %q", e.Query)
	}
	if strings.Contains(e.Query, "123-45-6789") || !strings.Contains(e.Query, "a different step query") {
		t.Fatalf("the entry stores %q; want its own query, masked by this process", e.Query)
	}

	t.Run("a record text never bound to a query applies to none", func(t *testing.T) {
		unbound := recordTestRequest(raw, agentRecord{text: record})
		logger.LogBlockedRequest(context.Background(), unbound, &PolicyEvaluationResult{Allowed: false}, nil)
		if e := <-logger.auditQueue; e.Query == record {
			t.Fatalf("an unbound record text was stored: %q", e.Query)
		}
	})
	t.Run("the forwarded query's own entry stores it", func(t *testing.T) {
		logger.LogBlockedRequest(context.Background(), req, &PolicyEvaluationResult{Allowed: false}, nil)
		if e := <-logger.auditQueue; e.Query != record {
			t.Fatalf("the forwarded query's entry stores %q; want %q", e.Query, record)
		}
	})
	t.Run("the handler binds what the Agent sent to the decoded query", func(t *testing.T) {
		if got := (agentRecord{text: record}).forQuery(raw); got.query != raw || got.appliesTo(raw).text != record || got.appliesTo(raw+" ").present() {
			t.Fatalf("forQuery/appliesTo: %+v", got)
		}
		if (agentRecord{}).forQuery(raw).present() {
			t.Fatal("nothing sent became something by binding")
		}
	})
}

// Master R3 round 1 finding 6: a record text too long for the hop. The size
// marker makes this process mask the query itself, as before #4726, and mark
// the row; the withheld marker (the Agent could not mask it) stores the
// withheld text.
func TestARecordTextTooLongForTheHopFallsBackToThisProcesssMaskAndMarksTheRow(t *testing.T) {
	recordTestEngine(t)
	logger := recordTestLogger()
	const raw = "long prompt with SSN 123-45-6789 and demat IN30012345678901"

	t.Run("omitted for size: own mask, row marked", func(t *testing.T) {
		req := recordTestRequest(raw, agentRecord{omittedForSize: true}.forQuery(raw))
		logger.LogFailedRequest(context.Background(), req, errString("provider failed"))
		e := <-logger.auditQueue
		if e.Query == sharedpolicy.PromptWithheldForRecord {
			t.Fatal("the record is the withheld text; this process can mask the query itself")
		}
		if strings.Contains(e.Query, "123-45-6789") || !strings.Contains(e.Query, "long prompt with SSN") {
			t.Fatalf("the record is %q; want the query masked by this process", e.Query)
		}
		if e.PolicyDetails[recordMaskDetailKey] != recordMaskOrchestratorOnly || e.PolicyDetails[recordMaskDetailKey+"_reason"] != recordMaskOverHopLimit {
			t.Fatalf("the row is not marked: policy_details %v", e.PolicyDetails)
		}
		if e.QueryHash != hashQuery(e.Query) {
			t.Fatalf("query_hash %q is not the stored text's", e.QueryHash)
		}
	})
	t.Run("omitted for size on a blocked entry keeps its other policy details", func(t *testing.T) {
		req := recordTestRequest(raw, agentRecord{omittedForSize: true}.forQuery(raw))
		logger.LogBlockedRequest(context.Background(), req, &PolicyEvaluationResult{Allowed: false}, nil)
		e := <-logger.auditQueue
		if e.PolicyDetails[recordMaskDetailKey] != recordMaskOrchestratorOnly || len(e.PolicyDetails) < 3 {
			t.Fatalf("policy_details %v; want the mark beside the entry's own details", e.PolicyDetails)
		}
	})
	t.Run("withheld because it cannot be masked: the withheld text, no mark", func(t *testing.T) {
		req := recordTestRequest(raw, agentRecordFor(raw, sharedpolicy.PromptWithheldForRecord))
		logger.LogFailedRequest(context.Background(), req, errString("provider failed"))
		e := <-logger.auditQueue
		if e.Query != sharedpolicy.PromptWithheldForRecord {
			t.Fatalf("the record is %q; want the withheld text", e.Query)
		}
		if _, marked := e.PolicyDetails[recordMaskDetailKey]; marked {
			t.Fatalf("a withheld row is marked as masked by this process: %v", e.PolicyDetails)
		}
	})
	t.Run("an allowed entry is not marked", func(t *testing.T) {
		req := recordTestRequest(raw, agentRecord{omittedForSize: true}.forQuery(raw))
		e := logger.LogSuccessfulRequest(context.Background(), req, "ok", &PolicyEvaluationResult{Allowed: true}, &ProviderInfo{Provider: "p", Model: "m"})
		<-logger.auditQueue
		if _, marked := e.PolicyDetails[recordMaskDetailKey]; marked || e.Query != raw {
			t.Fatalf("allowed entry: query %q details %v", e.Query, e.PolicyDetails)
		}
	})
}

// With this process's own engine installed and able to mask nothing of the
// pack-only value, an error that echoes the forwarded prompt stores the Agent's
// record text in place of the echo; the engine's own mask still runs on the
// rest of the error (here an SSN it does detect).
func TestAnErrorEchoingTheForwardedPromptStoresTheAgentsRecordText(t *testing.T) {
	recordTestEngine(t)
	const raw = "summarise the demat IN30012345678901 holding"
	const record = "summarise the demat IN************01 holding"
	logger := recordTestLogger()
	req := recordTestRequest(raw, agentRecordFor(raw, record))
	logger.LogFailedRequest(context.Background(), req, errString(`provider rejected "`+raw+`" for account 123-45-6789`))
	e := <-logger.auditQueue
	if strings.Contains(e.Query, "IN30012345678901") || strings.Contains(e.ErrorMessage, "IN30012345678901") {
		t.Fatalf("the entry keeps the pack-only value: query %q error %q", e.Query, e.ErrorMessage)
	}
	if !strings.Contains(e.ErrorMessage, record) || strings.Contains(e.ErrorMessage, "123-45-6789") {
		t.Fatalf("the error text is %q; want the echo replaced by the record text and the SSN masked by this process", e.ErrorMessage)
	}
}

// Master R3 round 1 finding 2: EVERY shape in which an error can echo the
// forwarded prompt. The reviewer's table, with the reviewer's inputs: a value
// only the Agent's pack detects must be in no stored error text, however the
// provider quoted it. Where the value can be removed the rest of the error is
// kept; where it cannot be told (a truncated or re-encoded value) the error
// text is withheld.
func TestNoEchoShapeKeepsAValueTheRecordMaskedInTheErrorText(t *testing.T) {
	recordTestEngine(t)
	const value = "IN30012345678901"
	const raw = "summarise the \"demat\" IN30012345678901 holding\nfor Mr Rao"
	const record = "summarise the \"demat\" I**************1 holding\nfor Mr Rao"
	escaped, _ := json.Marshal(raw)
	for _, c := range []struct {
		name, errText string
		withheld      bool
		keeps         string
	}{
		{"exact", "provider rejected: " + raw, false, "provider rejected: " + record},
		{"json-escaped", `provider rejected: {"input":` + string(escaped) + `}`, false, `provider rejected: {"input":"summarise the \"demat\" ` + recordErrorRedaction + ` holding`},
		{"truncated at 40, the value whole", "provider rejected: " + raw[:40] + "...", false, "provider rejected: summarise the \"demat\" " + recordErrorRedaction},
		{"lower-cased", "provider rejected: " + strings.ToLower(raw), false, "provider rejected: summarise the \"demat\" " + recordErrorRedaction + " holding"},
		{"whitespace-collapsed", "provider rejected: " + strings.Join(strings.Fields(raw), " "), false, recordErrorRedaction + " holding for Mr Rao"},
		{"fragment", "invalid token near '" + value + "'", false, "invalid token near '" + recordErrorRedaction + "'"},
		{"truncated inside the value: a prefix", "provider rejected: " + raw[:30] + "...", true, ""},
		{"truncated inside the value: a suffix", "invalid input ending ..." + value[8:] + " holding", true, ""},
		{"the value with a unicode escape", `provider rejected: {"input":"\u0049N30012345678901"}`, true, ""},
		// Both ends escaped: no six bytes at either end of the value are present
		// as written, so only the de-escaped comparison sees it.
		{"the value with both ends unicode-escaped", `provider rejected: {"input":"\u0049\u004e3001234567890\u0031"}`, true, ""},
		{"an error that does not echo the prompt is kept", "provider said: quota exceeded for model m", false, "provider said: quota exceeded for model m"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logger := recordTestLogger()
			logger.LogFailedRequest(context.Background(), recordTestRequest(raw, agentRecordFor(raw, record)), errString(c.errText))
			e := <-logger.auditQueue
			if e.Query != record || e.QueryHash != hashQuery(record) {
				t.Fatalf("query %q hash %q; want the Agent's record text and its hash", e.Query, e.QueryHash)
			}
			norm := normaliseForRecordComparison(e.ErrorMessage)
			if strings.Contains(norm, strings.ToLower(value)) || strings.Contains(norm, strings.ToLower(value[:8])) || strings.Contains(norm, strings.ToLower(value[8:])) {
				t.Fatalf("the stored error text keeps the pack-only value or a fragment of it: %q", e.ErrorMessage)
			}
			if c.withheld != (e.ErrorMessage == sharedpolicy.ErrorWithheldForRecord) {
				t.Fatalf("the stored error text is %q; withheld want %v", e.ErrorMessage, c.withheld)
			}
			if !c.withheld && !strings.Contains(e.ErrorMessage, c.keeps) {
				t.Fatalf("the stored error text is %q; want it to keep %q", e.ErrorMessage, c.keeps)
			}
		})
	}

	t.Run("the Agent sent nothing: the error text is left to this process's own path", func(t *testing.T) {
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(raw, agentRecord{}), errString("invalid token near '"+value+"' for 123-45-6789"))
		e := <-logger.auditQueue
		if !strings.Contains(e.ErrorMessage, value) || strings.Contains(e.ErrorMessage, "123-45-6789") {
			t.Fatalf("the error text is %q; want this process's own mask only (the SSN), as before", e.ErrorMessage)
		}
	})
	t.Run("a truncated value made of short runs is seen by its first six bytes", func(t *testing.T) {
		// No run of letters and digits in it is four long, and squeezed it is
		// shorter than a fragment: only the value's own leading bytes show it.
		const q = "the code a.b.c.d is set"
		const rec = "the code ******* is set"
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(q, agentRecordFor(q, rec)), errString("unexpected input near a.b.c. at offset 9"))
		if e := <-logger.auditQueue; e.ErrorMessage != sharedpolicy.ErrorWithheldForRecord {
			t.Fatalf("the stored error text is %q; want it withheld", e.ErrorMessage)
		}
	})
	t.Run("a value with punctuation around it in the prompt is found bare in the error", func(t *testing.T) {
		const q = `check ("IN30012345678901"), please`
		const rec = `check ("I**************1"), please`
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(q, agentRecordFor(q, rec)), errString("bad account in30012345678901 given"))
		if e := <-logger.auditQueue; e.ErrorMessage != "bad account "+recordErrorRedaction+" given" {
			t.Fatalf("the stored error text is %q", e.ErrorMessage)
		}
	})
	t.Run("an assigned secret masked to the end of its line", func(t *testing.T) {
		const q = "use client_secret=\"correct horse battery\" now\nand summarise"
		const rec = "use [REDACTED:sensitive-data]\nand summarise"
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(q, agentRecordFor(q, rec)), errString(`unexpected word 'battery"' after HORSE; and summarise failed`))
		e := <-logger.auditQueue
		if strings.Contains(strings.ToLower(e.ErrorMessage), "battery") || strings.Contains(strings.ToLower(e.ErrorMessage), "horse") {
			t.Fatalf("the stored error text keeps part of the secret: %q", e.ErrorMessage)
		}
		if !strings.Contains(e.ErrorMessage, "and summarise failed") {
			t.Fatalf("the stored error text is %q; want what the record did not mask kept", e.ErrorMessage)
		}
	})
}

func TestTheAlignmentNamesExactlyTheTokensTheRecordMasked(t *testing.T) {
	for _, c := range []struct {
		name, forwarded, record string
		want                    []string
	}{
		{"one value", "the demat IN30012345678901 holding", "the demat I**************1 holding", []string{"IN30012345678901"}},
		{"nothing masked", "the demat holding", "the demat holding", nil},
		{"a repeated word, masked once", "token: alpha beta\nplease check alpha", "[REDACTED:sensitive-data]\nplease check alpha", []string{"token:", "alpha", "beta"}},
		{"the withheld text: every token", "alpha four beta", sharedpolicy.PromptWithheldForRecord, []string{"alpha", "four", "beta"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, within := recordMaskedTokens(c.forwarded, c.record)
			if !within || strings.Join(got, "|") != strings.Join(c.want, "|") {
				t.Fatalf("masked tokens %q within=%v; want %q", got, within, c.want)
			}
		})
	}
	t.Run("past the alignment's table bound every token between the common ends is masked", func(t *testing.T) {
		a := strings.Repeat("word ", 3000) + "SECRETVALUE tail"
		b := strings.Repeat("other ", 3000) + "tail"
		got, within := recordMaskedTokens("head "+a, "head "+b)
		if !within || len(got) != 3001 || got[3000] != "SECRETVALUE" {
			t.Fatalf("the bound dropped a masked token: %d tokens within=%v", len(got), within)
		}
	})
	t.Run("more masked tokens than the budget is reported, not scanned", func(t *testing.T) {
		got, within := recordMaskedTokens(strings.Repeat("word ", recordErrorMaxMaskedTokens+1), sharedpolicy.PromptWithheldForRecord)
		if within || len(got) != recordErrorMaxMaskedTokens+1 {
			t.Fatalf("%d tokens within=%v; want over the budget", len(got), within)
		}
	})
}

// Master R3 round 2, finding 4: the error text is cleaned whenever the stored
// prompt differs from the query, whoever masked it. On a path with no Agent
// text (the shortcut, a route with no Agent hop) this process's own mask
// changes the prompt, and an error that echoes the value in a shape its
// detector does not match must not keep it.
func TestAnErrorEchoIsCleanedWhereverTheStoredPromptWasMasked(t *testing.T) {
	recordTestEngine(t)
	const q = "ssn 123-45-6789 please"
	for _, c := range []struct {
		name, errText string
		raws          []string
		withheld      bool
		keeps         string
	}{
		{"the value with spaces for hyphens", "bad: 123 45 6789", []string{"123 45 6789", "6789"}, true, ""},
		{"the value with a unicode escape inside it", `bad: 123-4\u0035-6789`, []string{"6789"}, true, ""},
		{"the value as its detector matches it, in a partial echo: this process's mask handles it", "bad ssn 123-45-6789 given", []string{"123-45-6789"}, false, "bad ssn "},
		{"an exact echo", "bad: " + q, []string{"123-45-6789"}, false, "bad: ssn "},
		{"no echo", "connection reset by peer", nil, false, "connection reset by peer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logger := recordTestLogger()
			logger.LogFailedRequest(context.Background(), recordTestRequest(q, agentRecord{}), errString(c.errText))
			e := <-logger.auditQueue
			if strings.Contains(e.Query, "123-45-6789") {
				t.Fatalf("the plant needs this process's own mask to change the prompt: %q", e.Query)
			}
			for _, raw := range c.raws {
				if strings.Contains(e.ErrorMessage, raw) {
					t.Fatalf("the stored error text keeps %q: %q", raw, e.ErrorMessage)
				}
			}
			if c.withheld != (e.ErrorMessage == sharedpolicy.ErrorWithheldForRecord) || !strings.Contains(e.ErrorMessage, c.keeps) {
				t.Fatalf("the stored error text is %q; withheld want %v, keeping %q", e.ErrorMessage, c.withheld, c.keeps)
			}
		})
	}
	t.Run("where this process cannot mask at all, the prompt is withheld and its words leave the error text", func(t *testing.T) {
		prev := sharedpolicy.GetGlobalEngine()
		sharedpolicy.SetGlobalEngine(nil)
		t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(q, agentRecord{}), errString(`provider 400: {"input":"ssn 123-45-6789 please"} was rejected`))
		e := <-logger.auditQueue
		if e.Query != sharedpolicy.PromptWithheldForRecord || strings.Contains(e.ErrorMessage, "6789") {
			t.Fatalf("query %q error %q; want the withheld prompt and no value in the error text", e.Query, e.ErrorMessage)
		}
	})
	t.Run("a prompt this process masked nothing in leaves the error text alone", func(t *testing.T) {
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest("summarise the report", agentRecord{}), errString("the report could not be read"))
		if e := <-logger.auditQueue; e.ErrorMessage != "the report could not be read" {
			t.Fatalf("the stored error text is %q", e.ErrorMessage)
		}
	})
}

// The echo shapes of master R3 round 2's table, with its inputs, pinned by
// outcome: replaced, withheld, or (the documented limits) kept raw.
func TestTheEchoShapesBeyondTheFirstTable(t *testing.T) {
	recordTestEngine(t)
	const v = "IN30012345678901"
	prompt := `please summarise the "demat" account ` + v + ` holding for the client`
	record := `please summarise the "demat" account IN**************01 holding for the client`
	j, _ := json.Marshal(prompt)
	jj, _ := json.Marshal(string(j))
	const replaced, withheld, raw = "replaced", "withheld", "RAW (documented limit)"
	for _, c := range []struct{ name, errText, want string }{
		{"URL-encoded", "bad input: " + url.QueryEscape(prompt), replaced},
		{"HTML-escaped", "bad input: " + html.EscapeString(prompt), replaced},
		{"double JSON escaping", "outer: " + string(jj), replaced},
		{"upper case", "bad input: " + strings.ToUpper(prompt), replaced},
		{"the value in single quotes and parentheses", `('` + v + `')`, replaced},
		{"split across a line wrap", "bad input: account IN300123\n45678901 holding", withheld},
		{"split across a wrap and a hyphen", "bad input: account IN300123-\n   45678901 holding", withheld},
		{"spaced every four characters", "IN30 0123 4567 8901", withheld},
		{"percent-encoded in part", "%49%4E30012345678901", withheld},
		{"a 6-character prefix", "near 'IN3001'", withheld},
		{"a 5-character prefix", "near 'IN300'", raw},
		{"a 10-character fragment from the middle", "near '0012345678'", raw},
		{"reversed", "10987654321003NI", raw},
		{"base64 of the prompt", "bad input b64: " + base64.StdEncoding.EncodeToString([]byte(prompt)), raw},
	} {
		t.Run(c.name, func(t *testing.T) {
			logger := recordTestLogger()
			logger.LogFailedRequest(context.Background(), recordTestRequest(prompt, agentRecordFor(prompt, record)), errString(c.errText))
			e := <-logger.auditQueue
			got := raw
			switch {
			case e.ErrorMessage == sharedpolicy.ErrorWithheldForRecord:
				got = withheld
			case e.ErrorMessage != c.errText && strings.Contains(e.ErrorMessage, recordErrorRedaction) && !strings.Contains(strings.ToUpper(e.ErrorMessage), v):
				got = replaced
			}
			if got != c.want {
				t.Fatalf("stored %q: %s; want %s", e.ErrorMessage, got, c.want)
			}
		})
	}
}

// Master R3 round 2, finding 1: the error-text cleaning is linear in its
// inputs and bounded, where the first version cost 97 s for 1 MB. Each case is
// measured over the whole record step (the bound on what the entry keeps, the
// record mask, the cleaning), best of three, and must stay under 50 ms and
// 20 MB allocated.
func TestTheErrorTextCleaningIsLinearAndBounded(t *testing.T) {
	recordTestEngine(t)
	const maxTime, maxAlloc = 50 * time.Millisecond, 20 << 20
	words := func(n int) string {
		var sb strings.Builder
		for i := 0; sb.Len() < n; i++ {
			fmt.Fprintf(&sb, "word%06d ", i)
		}
		return sb.String()
	}
	measure := func(name string, run func() string) {
		t.Helper()
		best, alloc, out := time.Duration(1<<62), uint64(0), ""
		for i := 0; i < 3; i++ {
			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			start := time.Now()
			out = run()
			d := time.Since(start)
			runtime.ReadMemStats(&m1)
			if d < best {
				best, alloc = d, m1.TotalAlloc-m0.TotalAlloc
			}
		}
		t.Logf("COST %-74s %10v %6.2f MB  -> %d B stored, withheld=%v", name, best.Round(time.Microsecond), float64(alloc)/1e6, len(out), out == sharedpolicy.ErrorWithheldForRecord)
		// The time bound is a bound on an ordinary build. The race detector
		// multiplies the cost of every memory access, so under it only the
		// allocation bound, which it does not change, is asserted.
		if (best > maxTime && !raceDetectorOn) || alloc > maxAlloc {
			t.Errorf("%s: %v and %.1f MB; the bound is %v and %d MB", name, best, float64(alloc)/1e6, maxTime, maxAlloc>>20)
		}
	}
	step := func(query string, record agentRecord, errText string) func() string {
		return func() string {
			// enqueueEntry's sequence: the processing cap, the mask and the
			// cleaning, then the stored bound.
			capped, preCut := capErrorTextForProcessing(errText)
			e := &AuditEntry{Query: query, QueryHash: hashQuery(query), PolicyDecision: "error", TenantID: "org-h", OrgID: "org-h",
				ErrorMessage: capped, record: record}
			maskRefusedQueryForRecord(e)
			return boundedStoredErrorText(e.ErrorMessage, preCut)
		}
	}
	for _, n := range []int{64 << 10, 256 << 10, 1 << 20} {
		p := `password="abc ` + words(n)
		j, _ := json.Marshal(p)
		measure(fmt.Sprintf("the Agent sent `withheld`, %4d KB prompt, the error echoes it JSON-escaped", n>>10),
			step(p, agentRecordFor(p, sharedpolicy.PromptWithheldForRecord), "provider 400: "+string(j)))
	}
	// The largest error text processed in full: just inside the cleaning's
	// budget, every token a value the record masked, echoed comma-joined.
	{
		p := words(recordErrorTextMax / 2)
		toks := strings.Fields(p)
		rec := strings.Repeat("* ", len(toks))
		echo := strings.Join(toks, ",")
		for len(echo) > recordErrorTextMax-20 {
			echo = echo[:len(echo)/2]
		}
		measure(fmt.Sprintf("the whole record step: a %d KB error text inside the budget, every value in it masked", len(echo)>>10),
			step(p, agentRecordFor(p, strings.TrimSpace(rec)), "provider 400: "+echo))
	}
	// The cleaning alone, on inputs the entry bound has not cut.
	for _, n := range []int{64 << 10, 512 << 10, 1<<20 - 1<<10} {
		p := words(n)
		mid := len(p) / 2
		forwarded := p[:mid] + "IN30012345678901 " + p[mid:]
		record := p[:mid] + "IN**************01 " + p[mid:]
		j, _ := json.Marshal(forwarded)
		echo := "provider 400: " + string(j)
		measure(fmt.Sprintf("cleaning alone: one value masked in a %4d KB prompt, a %d KB echo", n>>10, len(echo)>>10),
			func() string { return errorTextForRecord(echo, forwarded, record) })
		measure(fmt.Sprintf("cleaning alone: one value masked in a %4d KB prompt, the echo cut to the entry bound", n>>10),
			func() string { return errorTextForRecord(boundedAuditErrorText(echo), forwarded, record) })
		// Every other token masked: no common prefix or suffix, the alignment's worst case.
		toks := strings.Fields(p)
		for i := range toks {
			if i%2 == 0 {
				toks[i] = "****"
			}
		}
		measure(fmt.Sprintf("cleaning alone: every other token of a %4d KB prompt masked (alignment worst case)", n>>10),
			func() string {
				return errorTextForRecord(boundedAuditErrorText(echo), "Z "+p, "Y "+strings.Join(toks, " ")+" Q")
			})
	}
	// The largest inputs that are actually scanned: as many masked tokens as the
	// budget admits, against an error text of the entry bound.
	p := words(recordErrorMaxMaskedTokens * 11)
	p = strings.Join(strings.Fields(p)[:recordErrorMaxMaskedTokens], " ")
	measure("cleaning alone: the masked-token budget in full, every token masked, an unrelated error of the entry bound",
		func() string {
			return errorTextForRecord(strings.Repeat("upstream html error page <div>x</div> ", auditErrorTextMax/38), p, sharedpolicy.PromptWithheldForRecord)
		})
	measure("cleaning alone: the alignment's table at its bound (511 x 511 tokens, nothing in common)",
		func() string {
			return errorTextForRecord("unrelated", strings.Repeat("aaaa ", 511), strings.Repeat("bbbb ", 511))
		})
}

// What an audit entry keeps of an error text is bounded, and a budget that is
// exceeded withholds the error text without scanning it.
func TestTheErrorTextAnEntryKeepsIsBoundedAndABudgetWithholds(t *testing.T) {
	recordTestEngine(t)
	// Spaced, so the cut lands between tokens (an unbroken run longer than the
	// cut-back window is withheld: below).
	long := strings.Repeat("é ", auditErrorTextMax)
	got := boundedAuditErrorText(long)
	if len(got) > auditErrorTextMax || !strings.HasSuffix(got, auditErrorTextTruncated) || !strings.HasPrefix(got, "é") {
		t.Fatalf("bounded to %d bytes ending %q", len(got), got[len(got)-50:])
	}
	if strings.ContainsRune(strings.TrimSuffix(got, auditErrorTextTruncated), '�') {
		t.Fatal("the cut split a character")
	}
	if got := boundedAuditErrorText(strings.Repeat("é", auditErrorTextMax)); got != sharedpolicy.ErrorWithheldForRecord {
		t.Fatalf("an unbroken run past the bound is kept as %.40q; want the withheld text", got)
	}
	if got := boundedAuditErrorText(strings.Repeat(`{"a":"b"},`, auditErrorTextMax)); !strings.HasSuffix(got, `"b"},`+auditErrorTextTruncated) && !strings.HasSuffix(got, `{"`+auditErrorTextTruncated) && !strings.HasSuffix(got, `":"`+auditErrorTextTruncated) {
		t.Fatalf("a text with no whitespace is cut at a run's start: ends %q", got[len(got)-60:])
	}
	if short := "provider failed"; boundedAuditErrorText(short) != short {
		t.Fatal("a short error text was changed")
	}
	logger := recordTestLogger()
	logger.LogFailedRequest(context.Background(), recordTestRequest("summarise the report", agentRecord{}), errString(strings.Repeat("x", 1<<20)))
	if e := <-logger.auditQueue; len(e.ErrorMessage) > auditErrorTextMax {
		t.Fatalf("the entry keeps %d bytes of error text; the bound is %d", len(e.ErrorMessage), auditErrorTextMax)
	}

	const forwarded, record = "the demat IN30012345678901 holding", "the demat I**************1 holding"
	for name, c := range map[string]struct{ errText, forwarded, record string }{
		"a prompt over the size budget":        {"provider failed", forwarded + strings.Repeat(" x", recordErrorPromptMax/2), record},
		"an error text over the size budget":   {strings.Repeat("x", recordErrorTextMax+1), forwarded, record},
		"more masked tokens than the budget":   {"provider failed", strings.Repeat("word ", recordErrorMaxMaskedTokens+1), sharedpolicy.PromptWithheldForRecord},
		"a stored prompt over the size budget": {"provider failed", forwarded, record + strings.Repeat(" x", recordErrorPromptMax/2)},
	} {
		if got := errorTextForRecord(c.errText, c.forwarded, c.record); got != sharedpolicy.ErrorWithheldForRecord {
			t.Fatalf("%s: stored %q; want the withheld text", name, got[:min(len(got), 60)])
		}
	}
	if got := errorTextForRecord("provider failed", forwarded, record); got != "provider failed" {
		t.Fatalf("within every budget an unrelated error is kept; got %q", got)
	}
}

// Master R3 round 3, findings 2 and 3: the 16 KiB cut never leaves the leading
// bytes of a value, and the error text an entry stores, after the cleaning
// (whose `[REDACTED]` is longer than a short value), is within the bound too.
func TestTheCutErrorTextKeepsNoLeadingBytesOfAValueAndTheStoredTextIsBounded(t *testing.T) {
	recordTestEngine(t)
	cutAt := auditErrorTextMax - len(auditErrorTextTruncated)
	for _, value := range []string{"IN30012345678901", "123-45-6789"} {
		for keep := 1; keep <= 5; keep++ {
			pad := strings.Repeat("ab ", cutAt)[:cutAt-keep]
			got := boundedAuditErrorText(pad + value + " tail " + strings.Repeat("z", 100))
			if len(got) > auditErrorTextMax || !strings.HasSuffix(got, auditErrorTextTruncated) {
				t.Fatalf("%s, %d bytes before the cut: %d bytes, ends %q", value, keep, len(got), got[len(got)-60:])
			}
			body := strings.TrimSuffix(got, auditErrorTextTruncated)
			if strings.HasSuffix(strings.TrimRight(body, " "), value[:keep]) {
				t.Fatalf("%s, %d bytes before the cut: the cut text ends with %q", value, keep, body[len(body)-12:])
			}
		}
	}
	if got := boundedAuditErrorText(strings.Repeat("ab ", 3) + "short"); got != "ab ab ab short" {
		t.Fatalf("a short error text was changed: %q", got)
	}

	t.Run("an echo cut inside a masked value stores no fragment of it", func(t *testing.T) {
		const value = "IN30012345678901"
		for keep := 1; keep <= 5; keep++ {
			pad := strings.Repeat("ab ", cutAt)[:cutAt-keep]
			raw := pad + value + " holding"
			record := pad + "I**************1 holding"
			logger := recordTestLogger()
			logger.LogFailedRequest(context.Background(), recordTestRequest(raw, agentRecordFor(raw, record)), errString(raw))
			e := <-logger.auditQueue
			if strings.Contains(strings.TrimSuffix(e.ErrorMessage, auditErrorTextTruncated), value[:keep]+auditErrorTextTruncated) ||
				strings.HasSuffix(strings.TrimRight(strings.TrimSuffix(e.ErrorMessage, auditErrorTextTruncated), " "), value[:keep]) {
				t.Fatalf("%d leading bytes of the value at the cut: stored error ends %q", keep, e.ErrorMessage[max(0, len(e.ErrorMessage)-60):])
			}
		}
	})

	t.Run("the stored error text is bounded after the cleaning", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < recordErrorMaxMaskedTokens; i++ {
			fmt.Fprintf(&sb, "w%04d ", i)
		}
		prompt := strings.TrimSpace(sb.String())
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(prompt, agentRecordFor(prompt, sharedpolicy.PromptWithheldForRecord)), errString("provider echoed: "+strings.ReplaceAll(prompt, " ", ",")))
		e := <-logger.auditQueue
		if len(e.ErrorMessage) > auditErrorTextMax {
			t.Fatalf("the stored error text is %d bytes; the bound is %d", len(e.ErrorMessage), auditErrorTextMax)
		}
		if e.ErrorMessage != sharedpolicy.ErrorWithheldForRecord && !strings.Contains(e.ErrorMessage, recordErrorRedaction) {
			t.Fatalf("the plant needs the cleaning to have replaced values: %.120q", e.ErrorMessage)
		}
	})
}

// Master R3 round 4, finding 2: wherever the bound falls on a value the
// record masked - in minified JSON with no whitespace near it, or between the
// parts of a spaced value - the stored error text keeps no byte of it. Every
// offset from two bytes before each value to two after it.
func TestTheBoundNeverStoresAPartOfAMaskedValueAtAnyOffset(t *testing.T) {
	recordTestEngine(t)
	limit := auditErrorTextMax - len(auditErrorTextTruncated)
	store := func(prompt, record, errText string) string {
		logger := recordTestLogger()
		logger.LogFailedRequest(context.Background(), recordTestRequest(prompt, agentRecordFor(prompt, record)), errString(errText))
		return (<-logger.auditQueue).ErrorMessage
	}
	cases := 0
	for _, v := range []string{"xxx=123-45-6789", "123-45-6789", "123 45 6789", "IN30012345678901", "1623 9588 2521 3167"} {
		prompt := "please pay " + v + " today"
		record := "please pay " + strings.Repeat("*", len(v)) + " today"
		for _, filler := range []string{`{"a":"b"},`, "word ", "x"} {
			for k := -2; k <= len(v)+2; k++ { // k bytes of v lie before the bound
				start := limit - k
				pre := strings.Repeat(filler, start/len(filler)+1)[:start]
				errText := pre + v + " " + strings.Repeat("tail ", 2000)
				got := store(prompt, record, errText)
				cases++
				if len(got) > auditErrorTextMax {
					t.Fatalf("%q filler %q offset %d: %d bytes stored", v, filler, k, len(got))
				}
				// No padding, marker or withheld text holds a digit. A digit
				// stored is a byte of the value, allowed only inside a mask
				// (`1*********9`: a detector's mask keeps its ends).
				for i := 0; i < len(got); i++ {
					if got[i] < '0' || got[i] > '9' {
						continue
					}
					if (i > 0 && got[i-1] == '*') || (i+1 < len(got) && got[i+1] == '*') {
						continue
					}
					t.Fatalf("%q filler %q offset %d: the stored error keeps %q", v, filler, k, got[max(0, i-10):min(len(got), i+20)])
				}
			}
		}
	}
	t.Logf("%d placements checked", cases)
}

// A text cut for processing is never stored with its cut tail: if the
// processing shrank it to within the stored bound, it is withheld.
func TestAnErrorTextCutForProcessingNeverStoresItsCutTail(t *testing.T) {
	long := strings.Repeat("ab ", auditErrorTextProcessMax) + "IN30012345678901"
	capped, preCut := capErrorTextForProcessing(long)
	if !preCut || len(capped) != auditErrorTextProcessMax {
		t.Fatalf("capped to %d bytes, cut %v; want %d and true", len(capped), preCut, auditErrorTextProcessMax)
	}
	if got := boundedStoredErrorText("provider failed near IN300", true); got != sharedpolicy.ErrorWithheldForRecord {
		t.Fatalf("a pre-cut text shrunk within the bound is stored as %q", got)
	}
	if got := boundedStoredErrorText("provider failed", false); got != "provider failed" {
		t.Fatalf("a short text not cut for processing is changed: %q", got)
	}
	if got := boundedStoredErrorText(capped, true); len(got) > auditErrorTextMax || !strings.HasSuffix(got, auditErrorTextTruncated) {
		t.Fatalf("a pre-cut text over the bound: %d bytes", len(got))
	}
}
