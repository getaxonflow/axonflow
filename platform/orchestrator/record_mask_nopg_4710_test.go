// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	sharedpolicy "axonflow/platform/shared/policy"
	"axonflow/platform/shared/policy/policytest"
)

// The orchestrator's record mask WITHOUT Postgres (#4710 R3 minor 5): a policy
// engine over an in-memory loader, the real AuditLogger. A refused and a failed
// request's entries hold neither an identifier nor a credential, in the query or
// in an error that quotes the prompt in part; an allowed entry is stored as
// forwarded.
func TestTheOrchestratorMasksARefusedEntryWithoutPostgres(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mock.MatchExpectationsInOrder(false)
	for i := 0; i < 16; i++ {
		rows := sqlmock.NewRows(policytest.LoaderCols())
		rows = policytest.SystemPolicyRow(rows, "1", "rm_ssn", "pii-us", `\d{3}-\d{2}-\d{4}`, "high", "both", "warn", 90)
		rows = policytest.SystemPolicyRow(rows, "2", "rm_api_key", "sensitive-data", `(?i)\b\w*[_-]?api[_-]?key\s*[=:]`, "high", "both", "warn", 80)
		rows = policytest.SystemPolicyRow(rows, "3", "rm_sqli", "security-sqli", `DROP\s+TABLE`, "high", "both", "block", 100)
		mock.ExpectQuery("SELECT").WillReturnRows(rows)
	}
	policytest.ScopedTxPlumbing(mock, 16)
	engine := sharedpolicy.NewUnifiedPolicyEngine(db, sharedpolicy.EngineConfig{CacheTTL: time.Hour}, nil)
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(engine)
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })

	logger := &AuditLogger{auditQueue: make(chan *AuditEntry, 10), shutdownChan: make(chan struct{})}
	req := func(id, q string) OrchestratorRequest {
		return OrchestratorRequest{RequestID: id, Query: q, RequestType: "chat",
			User: UserContext{ID: 1, Email: "u@example.com", Role: "user", TenantID: "org-rm"}, Client: ClientContext{ID: "c", OrgID: "org-rm"}}
	}
	refused := "please DROP TABLE users for SSN 123-45-6789 with api_key=sk-live-abc123def456"
	logger.LogBlockedRequest(context.Background(), req("r-blocked", refused), &PolicyEvaluationResult{Allowed: false}, nil)
	logger.LogFailedRequest(context.Background(), req("r-failed", refused), errString(`provider rejected: "...SSN 123-45-6789"`))
	allowed := logger.LogSuccessfulRequest(context.Background(), req("r-allowed", "summarise SSN 123-45-6789"), "ok",
		&PolicyEvaluationResult{Allowed: true}, &ProviderInfo{Provider: "p", Model: "m"})

	var entries []*AuditEntry
	for len(logger.auditQueue) > 0 {
		entries = append(entries, <-logger.auditQueue)
	}
	seen := 0
	for _, e := range entries {
		if e.RequestID == "r-allowed" {
			continue
		}
		seen++
		for _, raw := range []string{"123-45-6789", "sk-live-abc123def456"} {
			if strings.Contains(e.Query, raw) || strings.Contains(e.ErrorMessage, raw) {
				t.Fatalf("entry %s holds %q: query %q error %q", e.RequestID, raw, e.Query, e.ErrorMessage)
			}
		}
		if !strings.Contains(e.Query, "DROP TABLE users") {
			t.Fatalf("entry %s lost the statement its refusal was about: %q", e.RequestID, e.Query)
		}
	}
	if seen != 2 {
		t.Fatalf("saw %d refused/failed entries; want 2", seen)
	}
	if allowed == nil || allowed.Query != "summarise SSN 123-45-6789" {
		t.Fatalf("the allowed entry is %+v; want the query as forwarded", allowed)
	}
}
