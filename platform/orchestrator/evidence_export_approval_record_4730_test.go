// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"axonflow/platform/agent"
	"axonflow/platform/agent/approletest"
	"axonflow/platform/agent/hitl/queue"
	"axonflow/platform/agent/license"
	sharedpolicy "axonflow/platform/shared/policy"

	_ "github.com/lib/pq"
)

// TestTheDefaultEvidenceExportCarriesNoRawValueOfAnApprovalRecord_RealPostgres
// (#4730): against a real migrated Postgres, read as the application role
// (NOBYPASSRLS), with the shipped detectors, the DEFAULT evidence export - the
// one that includes hitl_approvals - holds no raw value of an approval's text:
// not for a row the live writer wrote (masked at write), and not for a row an
// earlier build left raw that the stored-row command has not rewritten yet
// (masked at export by the same transform). The absence is asserted over the
// whole encoded bundle.
func TestTheDefaultEvidenceExportCarriesNoRawValueOfAnApprovalRecord_RealPostgres(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	db, err := sql.Open("postgres", env.AppRoleDSN)
	if err != nil {
		t.Fatalf("open the application role's DSN: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	approletest.AssertCurrentUser(t, db, "axonflow_app_role")

	cfg := sharedpolicy.DefaultEngineConfig()
	cfg.RefreshInterval = 0
	cfg.EnableMetrics = false
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(sharedpolicy.NewUnifiedPolicyEngine(db, cfg, nil))
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })

	const (
		org     = "org-4730-export"
		ssn     = "123-45-6789"
		aadhaar = "234567890123"
		secret  = "sk-live-abcdef1234567890abcdef1234"
	)
	raws := []string{ssn, aadhaar, secret}
	text := "refund the customer whose SSN is " + ssn + ", Aadhaar " + aadhaar + ", using api_key=" + secret

	// A row the live writer writes.
	if _, _, _, err := queue.Insert(t.Context(), db, queue.Params{
		RequestID: uuid.New(), OrgID: org, TenantID: org, ClientID: "c", OriginalQuery: "live: " + text, RequestType: "llm_chat",
		TriggeredPolicyID: "pol", TriggeredPolicyName: "pol", TriggerReason: "a person approves refunds", Severity: "high",
		Status: "pending", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("the live writer: %v", err)
	}
	// A row an earlier build left raw.
	if err := agent.WithOrgScope(t.Context(), db, org, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO hitl_approval_queue (request_id, org_id, tenant_id, client_id, original_query, request_type,
			triggered_policy_id, triggered_policy_name, trigger_reason, severity, status, expires_at)
			VALUES ($1, $2, $2, 'c', $3, 'llm_chat', 'pol', 'pol', 'reason', 'high', 'pending', now() + interval '1 hour')`,
			uuid.New(), org, "old: "+text)
		return err
	}); err != nil {
		t.Fatalf("seed the old row: %v", err)
	}
	// PREMISE: the old row IS raw in the table, or its absence from the export
	// proves nothing about the export.
	var rawRows int
	if err := agent.WithOrgScope(t.Context(), db, org, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM hitl_approval_queue WHERE original_query LIKE '%' || $1 || '%'`, ssn).Scan(&rawRows)
	}); err != nil || rawRows != 1 {
		t.Fatalf("PREMISE: %d rows hold the raw SSN (%v); want exactly the old row (the live writer's must already be masked)", rawRows, err)
	}

	handler := NewEvidenceExportHandler(db, &mockLicenseCheckerForSim{
		tier: license.TierEnterprise, evidenceExportEnabled: true,
		maxEvidenceExportsPerDay: 10, maxEvidenceExportRecords: 5000, maxEvidenceWindowDays: 90,
	})
	handler.rateLimiter = &exportRateLimiter{counts: make(map[string]int), resetAt: nextUTCMidnight()}
	// NO types: the default set.
	body, _ := json.Marshal(EvidenceExportRequest{StartDate: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)})
	httpReq := httptest.NewRequest("POST", "/api/v1/evidence/export", bytes.NewReader(body)).WithContext(context.Background())
	httpReq.Header.Set("X-Tenant-ID", org)
	httpReq.Header.Set("X-Org-ID", org)
	w := httptest.NewRecorder()
	handler.ExportEvidence(w, httpReq)
	if w.Code != http.StatusOK {
		t.Fatalf("export HTTP %d: %s", w.Code, w.Body.String())
	}
	export := w.Body.String()
	var resp struct {
		HITLApprovals []map[string]interface{} `json:"hitl_approvals"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the export is not JSON: %v", err)
	}
	if len(resp.HITLApprovals) != 2 {
		t.Fatalf("the default export carries %d approval records; want the 2 written: %s", len(resp.HITLApprovals), export)
	}
	kept := 0
	for _, r := range resp.HITLApprovals {
		if q, _ := r["original_query"].(string); strings.Contains(q, "refund the customer whose SSN is") {
			kept++
		}
	}
	if kept != 2 {
		t.Fatalf("%d exported approvals kept what they were about; want both (masked, not withheld): %s", kept, export)
	}
	for _, raw := range raws {
		if strings.Contains(export, raw) {
			t.Fatalf("THE DEFAULT EXPORT CARRIES THE RAW VALUE %q: %s", raw, export)
		}
	}
}
