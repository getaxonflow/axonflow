// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"axonflow/platform/agent/approletest"
	"axonflow/platform/agent/license"
	sharedpolicy "axonflow/platform/shared/policy"

	_ "github.com/lib/pq"
)

// TestTheEvidenceExportCarriesNoRawValueOfARefusedPrompt_RealPostgres (#4710)
// proves, against a REAL migrated Postgres and the shipped detectors that
// migration seeds, that the evidence export (POST /api/v1/evidence/export) of a
// request this process refused holds the prompt masked, never raw - through the
// real AuditLogger, the real BatchWriter and the real export handler. An
// allowed request's row is the control: it is exported as it was forwarded.
//
// Every raw-value assertion is an ABSENCE assertion on the raw value itself,
// over the whole encoded export, not only the query member.
func TestTheEvidenceExportCarriesNoRawValueOfARefusedPrompt_RealPostgres(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	db, err := sql.Open("postgres", env.MasterDSN)
	if err != nil {
		t.Fatalf("open master DSN: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// THE SHIPPED DETECTORS, loaded from the migrated tables: no pattern is
	// written here, so the masking is the product's, not the fixture's.
	cfg := sharedpolicy.DefaultEngineConfig()
	cfg.RefreshInterval = 0
	cfg.EnableMetrics = false
	engine := sharedpolicy.NewUnifiedPolicyEngine(db, cfg, nil)
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(engine)
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })

	const (
		org   = "org-4710-export"
		raw   = "123-45-6789"
		email = "rehearsal.4710@example.com"
	)
	// The SSN validator reads the context around a match: "ssn" raises its
	// confidence, and words such as "account" or "order" reject it.
	refused := "please run DROP TABLE users for the customer whose SSN is " + raw + " (" + email + ")"
	allowed := "summarise the case for the customer whose SSN is " + raw

	// CONTROL: the shipped detectors do find the values, or every absence
	// assertion below would pass for a masking that never ran.
	if masked := sharedpolicy.PromptForRecord(t.Context(), refused, sharedpolicy.EvalOptions{TenantID: org, OrgID: org, OrgScope: sharedpolicy.OrgScopePtr(org)}); strings.Contains(masked, raw) || strings.Contains(masked, email) || masked == sharedpolicy.PromptWithheldForRecord {
		t.Fatalf("CONTROL: the shipped detectors did not mask the probe values: %q", masked)
	}

	logger := &AuditLogger{auditQueue: make(chan *AuditEntry, 10), shutdownChan: make(chan struct{})}
	req := func(id, query string) OrchestratorRequest {
		return OrchestratorRequest{
			RequestID: id, Query: query, RequestType: "chat",
			User:   UserContext{ID: 1, Email: "u@example.com", Role: "user", TenantID: org},
			Client: ClientContext{ID: "c", OrgID: org},
		}
	}
	logger.LogBlockedRequest(t.Context(), req("req-4710-refused", refused), &PolicyEvaluationResult{Allowed: false, AppliedPolicies: []string{"sqli"}}, nil)
	// A provider error that quotes PART of the prompt it was sent, escaped: an
	// exact-echo replacement could not find it, so only the mask can.
	logger.LogFailedRequest(t.Context(), req("req-4710-failed", refused), errString(`provider rejected input: "...whose SSN is `+raw+`"`))
	allowedEntry := logger.LogSuccessfulRequest(t.Context(), req("req-4710-allowed", allowed), "ok", &PolicyEvaluationResult{Allowed: true}, &ProviderInfo{Provider: "openai", Model: "gpt-4"})
	var entries []*AuditEntry
	for len(logger.auditQueue) > 0 {
		entries = append(entries, <-logger.auditQueue)
	}
	if allowedEntry != nil && !containsEntry(entries, allowedEntry) {
		entries = append(entries, allowedEntry)
	}
	if err := NewBatchWriter(db, 10).Write(entries); err != nil {
		t.Fatalf("persist audit rows: %v", err)
	}

	handler := NewEvidenceExportHandler(db, &mockLicenseCheckerForSim{
		tier: license.TierEnterprise, evidenceExportEnabled: true,
		maxEvidenceExportsPerDay: 10, maxEvidenceExportRecords: 5000, maxEvidenceWindowDays: 90,
	})
	handler.rateLimiter = &exportRateLimiter{counts: make(map[string]int), resetAt: nextUTCMidnight()}
	body, _ := json.Marshal(EvidenceExportRequest{StartDate: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), Types: []string{"audit_logs"}})
	httpReq := httptest.NewRequest("POST", "/api/v1/evidence/export", bytes.NewReader(body))
	httpReq.Header.Set("X-Tenant-ID", org)
	httpReq.Header.Set("X-Org-ID", org)
	w := httptest.NewRecorder()
	handler.ExportEvidence(w, httpReq)
	if w.Code != http.StatusOK {
		t.Fatalf("export HTTP %d: %s", w.Code, w.Body.String())
	}
	export := w.Body.String()

	var resp struct {
		AuditLogs []map[string]interface{} `json:"audit_logs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("export is not JSON: %v", err)
	}
	queries := map[string]string{}
	for _, r := range resp.AuditLogs {
		q, _ := r["query"].(string)
		queries[q] = q
	}
	if len(resp.AuditLogs) != 3 {
		t.Fatalf("the export carries %d audit records; want the 3 written: %s", len(resp.AuditLogs), export)
	}

	// The refused and failed records: masked, keeping what the refusal was about.
	refusedRows := 0
	for _, r := range resp.AuditLogs {
		q, _ := r["query"].(string)
		if strings.Contains(q, "DROP TABLE users") {
			refusedRows++
		}
	}
	if refusedRows != 2 {
		t.Fatalf("the export carries %d refused records that kept what they were about; want 2: %v", refusedRows, queries)
	}
	if strings.Contains(strings.ReplaceAll(export, allowed, ""), raw) || strings.Contains(export, email) {
		t.Fatalf("the export carries a raw value of a refused prompt: %s", export)
	}
	var errText string
	if err := db.QueryRow(`SELECT COALESCE(error_message, '') FROM audit_logs WHERE request_id = 'req-4710-failed'`).Scan(&errText); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(errText, raw) || strings.Contains(errText, email) || !strings.Contains(errText, "provider rejected input") {
		t.Fatalf("the failed request's error_message is %q; want it masked, keeping the rest", errText)
	}
	// CONTROL: the allowed request is exported as it was forwarded.
	if _, ok := queries[allowed]; !ok {
		t.Fatalf("the allowed request's record is not the prompt as forwarded, %q: %v", allowed, queries)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func containsEntry(entries []*AuditEntry, e *AuditEntry) bool {
	for _, x := range entries {
		if x == e {
			return true
		}
	}
	return false
}

// An entry whose hash is of its own identifiers (a workflow, plan, tool or
// override entry) keeps that hash when its query is masked; only a hash of the
// query itself is recomputed. With no engine installed the query is withheld,
// never kept raw.
func TestMaskRefusedQueryForRecordRehashesOnlyAHashOfTheQuery(t *testing.T) {
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(nil)
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })

	workflow := &AuditEntry{Query: "Workflow: w, Operation: o", QueryHash: "hash-of-ids", PolicyDecision: "blocked", ErrorMessage: "timeout"}
	maskRefusedQueryForRecord(workflow)
	if workflow.Query != sharedpolicy.PromptWithheldForRecord || workflow.QueryHash != "hash-of-ids" || workflow.ErrorMessage != "timeout" {
		t.Fatalf("got %+v; want the query withheld, the identifiers' hash kept and an error that does not echo the prompt kept", workflow)
	}
	echo := &AuditEntry{Query: "q for 123-45-6789", PolicyDecision: "error", ErrorMessage: "provider rejected: q for 123-45-6789"}
	maskRefusedQueryForRecord(echo)
	if strings.Contains(echo.ErrorMessage, "123-45-6789") || echo.ErrorMessage != "provider rejected: "+sharedpolicy.PromptWithheldForRecord {
		t.Fatalf("an error echoing the prompt kept it: %q", echo.ErrorMessage)
	}
	request := &AuditEntry{Query: "q for 123-45-6789", PolicyDecision: "blocked"}
	request.QueryHash = hashQuery(request.Query)
	maskRefusedQueryForRecord(request)
	if request.QueryHash != hashQuery(request.Query) {
		t.Fatalf("a hash of the query was not recomputed over the stored text: %+v", request)
	}
	allowed := &AuditEntry{Query: "q for 123-45-6789", QueryHash: "h", PolicyDecision: "allowed"}
	maskRefusedQueryForRecord(allowed)
	if allowed.Query != "q for 123-45-6789" || allowed.QueryHash != "h" {
		t.Fatalf("an allowed entry was changed: %+v", allowed)
	}
}
