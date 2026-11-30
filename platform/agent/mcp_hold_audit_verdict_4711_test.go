// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"os"
	"regexp"
	"strings"
	"testing"

	sharedaudit "axonflow/platform/shared/audit"
)

// A hold is one word on every route (#4711): the canonical needs_approval the
// decide route already records, never a new verdict; everything else the
// request pass refuses is blocked.
func TestAHeldCallsAuditVerdictIsTheCanonicalNeedsApproval(t *testing.T) {
	if got := mcpRefusalAuditVerdict(approvalHoldResult{pending: &pendingApproval{ApprovalID: "a", Status: "pending"}}); got != sharedaudit.DecisionNeedsApproval {
		t.Fatalf("a call waiting for a person is recorded %q; want %q", got, sharedaudit.DecisionNeedsApproval)
	}
	if got := mcpRefusalAuditVerdict(approvalHoldResult{pending: &pendingApproval{ApprovalID: "a", Status: "approved"}}); got != sharedaudit.DecisionNeedsApproval {
		t.Fatalf("a call whose approval waits for its retry is recorded %q; want %q", got, sharedaudit.DecisionNeedsApproval)
	}
	for _, outcome := range []string{"", "approval_unqueued", reasonApprovalRejected, reasonApprovalExpired, reasonApprovalConsumed,
		reasonBoundInputChanged, reasonApprovalNotFound, reasonApprovalReviewerExcluded, reasonApprovalReviewerUnattributed} {
		if got := mcpRefusalAuditVerdict(approvalHoldResult{outcome: outcome, approvalID: "a"}); got != sharedaudit.DecisionBlocked {
			t.Fatalf("a refusal (%q) with nobody to wait for is recorded %q; want %q", outcome, got, sharedaudit.DecisionBlocked)
		}
	}
	if !sharedaudit.IsCanonical(mcpRefusalAuditVerdict(approvalHoldResult{pending: &pendingApproval{}})) {
		t.Fatal("the hold's verdict is not in the canonical decision vocabulary")
	}
}

// Every MCP route that can hold writes its refusal row through
// mcpRefusalAuditVerdict. The census reads the source: each call of
// enforceMCPRequestHolding that passes a hold is in a function that records
// the refusal with the hold's verdict, and no other holding call exists.
func TestEveryHoldingMCPRouteRecordsItsRefusalWithTheHoldsVerdict(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	holding := regexp.MustCompile(`(?s)held := enforceMCPRequestHolding\(`)
	sites := 0
	for file, want := range map[string]int{"mcp_handler.go": 3, "mcp_server_handler.go": 1} {
		src := read(file)
		n := len(holding.FindAllString(src, -1))
		if n != want {
			t.Fatalf("%s holds on %d call sites; this census knows %d - a new holding route must record its hold with mcpRefusalAuditVerdict and be counted here", file, n, want)
		}
		sites += n
	}
	// The two connector routes refuse through refuseMCPConnectorRequest; the
	// two statement routes write their refusal row themselves.
	seam := read("mcp_request_enforcing_seam.go")
	if !strings.Contains(seam, "emit(mcpRefusalAuditVerdict(held),") || strings.Contains(seam, "emit(mcpVerdictBlocked,") {
		t.Fatal("refuseMCPConnectorRequest does not record its refusal with the hold's verdict")
	}
	if n := strings.Count(read("mcp_handler.go"), "refuseMCPConnectorRequest(ctx, w, requestEnforced, held,"); n != 2 {
		t.Fatalf("%d connector routes refuse through refuseMCPConnectorRequest with their hold; want 2", n)
	}
	for _, file := range []string{"mcp_handler.go", "mcp_server_handler.go"} {
		if n := strings.Count(read(file), "writeExplainableAuditLogAs(ctx, usageDB, mcpRefusalAuditVerdict(held),"); n != 1 {
			t.Fatalf("%s records %d statement-route refusals with the hold's verdict; want 1", file, n)
		}
	}
	if sites != 4 {
		t.Fatalf("%d holding call sites; want 4", sites)
	}
}
