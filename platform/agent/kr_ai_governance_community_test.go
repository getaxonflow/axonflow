//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"strings"
	"testing"

	sharedpolicy "axonflow/platform/shared/policy"
)

// #4706: a Community build refuses the kr-ai-governance pack by name, and its
// stub resolver covers nothing, whatever the request declares.
func TestACommunityBuildCarriesNoKoreanPack(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "")
	t.Setenv(EnvPolicyPacks, "kr-ai-governance")
	if _, err := loadInstalledPolicyPacks(); err == nil || !strings.Contains(err.Error(), "community build") {
		t.Fatalf("loadInstalledPolicyPacks() = %v; want the Community refusal", err)
	}
	if err := installKRAIGovernance(nil); err != nil {
		t.Fatalf("installKRAIGovernance(nil) = %v", err)
	}
	obs := &sharedpolicy.Observation{Rows: []sharedpolicy.DetectorFact{{PolicyID: "kr_ai_applicability_review", Ran: true, Matched: false}}}
	var rec decisionPackRecord
	packs, resolved, got, err := resolveKRAIGovernancePolicy(context.Background(), "org", "tenant", DecisionStageTool,
		DecisionTarget{Type: "tool", Server: "payments-service", Tool: "payments-service.authorize_top_up"},
		map[string]interface{}{"kr_ai_governance": map[string]interface{}{"jurisdiction": "KR"}}, obs, &rec)
	if packs != nil || resolved || got != obs || err != nil || rec != (decisionPackRecord{}) {
		t.Fatalf("resolveKRAIGovernancePolicy = %v, %v, %v, %v; want nothing resolved and the observation untouched", packs, resolved, got, err)
	}
}
