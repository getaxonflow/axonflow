//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	sharedpolicy "axonflow/platform/shared/policy"
)

// #4708: NOTHING OF THE PREPAID PAYMENT RISK PACK IS USABLE ON A COMMUNITY
// BUILD. The pack name is refused at boot, the install and boot hooks do
// nothing, the stub resolver covers nothing whatever the request declares or
// targets (so nothing is decided by the pack and nothing is stored), and the
// build carries none of the fact producer's code.
func TestACommunityBuildCarriesNoPrepaidPaymentRiskPack(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "")
	t.Setenv(EnvPolicyPacks, "prepaid-payment-risk")
	// The pins an Enterprise operator would set change nothing here.
	t.Setenv("AXONFLOW_PREPAID_PAYMENT_RISK_EXPECTED_VERSION", "1")
	t.Setenv("AXONFLOW_PREPAID_PAYMENT_RISK_PROFILE_FILE", filepath.Join(t.TempDir(), "profile.json"))
	if _, err := loadInstalledPolicyPacks(); err == nil || !strings.Contains(err.Error(), "community build") {
		t.Fatalf("loadInstalledPolicyPacks() = %v; want the Community refusal", err)
	}
	if err := installPolicyPacks(); err == nil || !strings.Contains(err.Error(), "community build") {
		t.Fatalf("installPolicyPacks() = %v; want the Community refusal", err)
	}
	if err := installPrepaidPaymentRisk(nil); err != nil {
		t.Fatalf("installPrepaidPaymentRisk(nil) = %v", err)
	}
	if err := instantiatePrepaidPaymentRiskAtBoot(); err != nil {
		t.Fatalf("instantiatePrepaidPaymentRiskAtBoot() = %v", err)
	}
	event := map[string]interface{}{"prepaid_payment": map[string]interface{}{
		"version": float64(1), "event_type": "top_up_attempt", "idempotency_key": "event:top_1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
	}}
	for _, tool := range []string{"authorize_top_up", "authorize_card", "request_refund", "correct_balance", "record_payment_outcome", "unknown"} {
		for _, stage := range []string{DecisionStageTool, DecisionStageAgent, DecisionStageLLM} {
			obs := &sharedpolicy.Observation{Rows: []sharedpolicy.DetectorFact{{PolicyID: "prepaid_risk_facts_review", Ran: true, Matched: false}}}
			// A nil database: the stub must not reach for a store.
			packs, resolved, got, err := resolvePrepaidPaymentRiskPolicy(context.Background(), nil, "org", "tenant", stage,
				DecisionTarget{Type: "tool", Server: "prepaid-payments", Tool: "prepaid-payments." + tool}, event, obs)
			if packs != nil || resolved || got != obs || err != nil || len(got.Rows) != 1 {
				t.Fatalf("%s at %s: resolvePrepaidPaymentRiskPolicy = %v, %v, %v, %v; want nothing resolved and the observation untouched", tool, stage, packs, resolved, got, err)
			}
			// And the whole resolver chain resolves nothing for it either.
			if packs, resolved, got, err := resolveOutcomeModulePolicy(context.Background(), nil, "org", "tenant", stage,
				DecisionTarget{Type: "tool", Server: "prepaid-payments", Tool: "prepaid-payments." + tool}, event, obs, moduleDecideCall{}); packs != nil || resolved || got != obs || err != nil {
				t.Fatalf("%s at %s: the resolver chain resolved a prepaid target on a Community build: %v %v %v", tool, stage, packs, resolved, err)
			}
		}
	}
}

// prepaidEnterpriseTagged is the community sync's own definition of an
// Enterprise-only Go source, byte for byte (#3574,
// tests/regression-test-required/enterprise_tag_regex_single_definition_test.sh):
// a file it matches is deleted from the mirror, which is the property the test
// below asserts for the fact producer.
var prepaidEnterpriseTagged = regexp.MustCompile(`(?m)^//go:build enterprise|^// \+build enterprise`)

// The fact producer's package carries nothing but its name on a Community
// build: every file but doc.go is behind the enterprise tag.
func TestTheCommunityBuildCarriesOnlyThePrepaidPackagesName(t *testing.T) {
	entries, err := os.ReadDir("prepaidrisk")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("prepaidrisk", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		checked++
		tagged := prepaidEnterpriseTagged.Match(raw)
		if e.Name() == "doc.go" {
			if tagged || strings.Contains(string(raw), "func ") || strings.Contains(string(raw), "import") {
				t.Fatalf("doc.go must be the untagged package clause and nothing else")
			}
			continue
		}
		if !tagged {
			t.Errorf("prepaidrisk/%s is not behind the enterprise build tag", e.Name())
		}
	}
	if checked < 4 {
		t.Fatalf("checked %d files; the package directory was not read", checked)
	}
}
