// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql/driver"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/policypack"
)

// moduleIdentityRow is one hosted_outcome_module_identity row for module, valid
// for its resolver's usable() unless grantActive is false (a revoked or
// expired grant reads back grant_active=false with a reason).
func moduleIdentityRow(module, capability, policy, schema, artifact, artifactSHA string, grantActive bool) []driver.Value {
	reason := ""
	if !grantActive {
		reason = "grant_revoked"
	}
	return []driver.Value{
		module, "11111111-1111-1111-1111-111111111111", grantActive, reason,
		"m", "a", "case-workflows-image", "r", "s",
		capability, "1.0", "c",
		true, "", policy, "1.0",
		schema, artifact, artifactSHA,
		module + ".health", "1", "h",
		module + ".readiness", "1", "rd",
		"rev", "k", "ks", "kr", "td", int64(1), "tds", "hosted",
		true, "",
	}
}

var moduleIdentityColumns = []string{"module_id", "grant_id", "grant_active", "grant_reason", "manifest_sha256", "artifact_set_sha256",
	"runtime_artifact_name", "runtime_artifact_sha256", "sbom_sha256", "capability_id", "capability_version", "capability_schema_sha256",
	"policy_active", "policy_reason", "policy_id", "policy_version", "policy_schema_sha256", "policy_artifact_name", "policy_artifact_sha256",
	"health_procedure_id", "health_procedure_version", "health_schema_sha256", "readiness_procedure_id", "readiness_procedure_version",
	"readiness_schema_sha256", "manifest_revocation_id", "trust_root_key_id", "trust_root_key_sha256", "trust_root_key_ref",
	"trust_document_id", "trust_document_sequence", "trust_document_sha256", "deployment_mode", "eligibility_active", "eligibility_reason"}

func expectModuleIdentity(mock sqlmock.Sqlmock, row []driver.Value) {
	mock.ExpectBegin()
	for i := 0; i < 3; i++ {
		mock.ExpectExec("set_config").WillReturnResult(sqlmock.NewResult(0, 0))
	}
	mock.ExpectQuery("hosted_outcome_module_identity").WillReturnRows(sqlmock.NewRows(moduleIdentityColumns).AddRow(row...))
	mock.ExpectCommit()
}

func fakeInstalledPack(id string) *activation.InstalledPack {
	return &activation.InstalledPack{Pack: &policypack.Pack{Source: policypack.Source{ID: id, Version: 1}}, Digest: "sha256:" + id}
}

// #4742: the Hosted module approval mark comes from the loaded grant, on
// community-saas, on the module pack alone; a revoked grant yields no pack and
// so no mark; any other deployment mode yields the pack unmarked.
func TestHostedModuleApprovalMarkComesOnlyFromTheLoadedGrant(t *testing.T) {
	savedPE, savedSR, savedDep := instantiatedPaymentExceptionPack, instantiatedSupportRefundPack, instantiatedDeploymentPolicyPacks
	t.Cleanup(func() {
		instantiatedPaymentExceptionPack, instantiatedSupportRefundPack, instantiatedDeploymentPolicyPacks = savedPE, savedSR, savedDep
	})
	instantiatedPaymentExceptionPack = fakeInstalledPack("payment-exception")
	instantiatedSupportRefundPack = fakeInstalledPack("support-refund")
	instantiatedDeploymentPolicyPacks = []activation.InstalledPack{*fakeInstalledPack("fincrime")}

	type resolver struct {
		name, module string
		row          func(active bool) []driver.Value
		resolve      func(*testing.T, sqlmock.Sqlmock) ([]activation.InstalledPack, error)
	}
	resolvers := []resolver{
		{"payment-exception", "payment-exception", func(a bool) []driver.Value {
			return moduleIdentityRow(paymentExceptionModuleID, paymentExceptionCapabilityID, paymentExceptionPolicyID,
				paymentExceptionPolicySchema, paymentExceptionPolicyArtifact, paymentExceptionPolicyArtifactSHA, a)
		}, nil},
		{"support-refund", "support-refund", func(a bool) []driver.Value {
			return moduleIdentityRow(supportRefundModuleID, supportRefundCapabilityID, supportRefundPolicyID,
				supportRefundPolicySchema, supportRefundPolicyArtifact, supportRefundPolicyArtifactSHA, a)
		}, nil},
	}
	run := func(t *testing.T, r resolver, active bool) ([]activation.InstalledPack, error) {
		t.Helper()
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		expectModuleIdentity(mock, r.row(active))
		if r.module == "payment-exception" {
			packs, _, err := activePaymentExceptionPolicy(context.Background(), db, "org-1", "tenant-1")
			return packs, err
		}
		packs, _, err := activeSupportRefundPolicy(context.Background(), db, "org-1", "tenant-1")
		return packs, err
	}
	marks := func(packs []activation.InstalledPack) map[string]bool {
		out := map[string]bool{}
		for _, p := range packs {
			out[p.Pack.Source.ID] = p.HostedModuleApproval
		}
		return out
	}

	for _, r := range resolvers {
		t.Run(r.name+" on community-saas with an active grant: module pack marked, nothing else", func(t *testing.T) {
			t.Setenv("DEPLOYMENT_MODE", "community-saas")
			packs, err := run(t, r, true)
			if err != nil {
				t.Fatal(err)
			}
			m := marks(packs)
			if !m[r.module] {
				t.Fatalf("the %s pack is not marked: %v", r.module, m)
			}
			if m["fincrime"] {
				t.Fatal("a deployment-wide pack carries the Hosted module approval mark")
			}
			if instantiatedPaymentExceptionPack.HostedModuleApproval || instantiatedSupportRefundPack.HostedModuleApproval {
				t.Fatal("the process-wide instantiated pack was marked in place")
			}
		})
		t.Run(r.name+" on community-saas with a revoked grant: no pack, so no mark", func(t *testing.T) {
			t.Setenv("DEPLOYMENT_MODE", "community-saas")
			packs, err := run(t, r, false)
			if err == nil || packs != nil {
				t.Fatalf("a revoked grant resolved packs %v (err %v)", marks(packs), err)
			}
		})
		t.Run(r.name+" on enterprise: the pack is unmarked", func(t *testing.T) {
			t.Setenv("DEPLOYMENT_MODE", "enterprise")
			packs, err := run(t, r, true)
			if err != nil {
				t.Fatal(err)
			}
			if marks(packs)[r.module] {
				t.Fatal("the module pack is marked off community-saas")
			}
		})
	}
}

// #4742 R3 m3: the Hosted module approval scope the deciding engine carried is
// recorded on the decision's audit row, as policy ids only. It is on every
// decision such an engine makes; a decision by an engine without the scope
// records none.
func TestTheHostedModuleApprovalScopeIsRecordedOnTheDecisionAuditRow(t *testing.T) {
	scope := []string{"pack:payment-exception:payment__exception__retry__stepup"}
	with := buildDecisionAuditDetails("dec-4742", DecisionStageTool, scope, nil, nil, false,
		decisionAuditInput{clientID: "hosted_outcome_service", requestID: "req-4742", plane: PlaneDecision,
			hostedModuleApprovalScope: scope})
	got, ok := with["hosted_module_approval_scope"].([]string)
	if !ok || len(got) != 1 || got[0] != scope[0] {
		t.Fatalf("hosted_module_approval_scope = %#v, want %v", with["hosted_module_approval_scope"], scope)
	}
	without := buildDecisionAuditDetails("dec-4742b", DecisionStageTool, nil, nil, nil, false,
		decisionAuditInput{clientID: "gw", requestID: "req-4742b", plane: PlaneDecision})
	if _, present := without["hosted_module_approval_scope"]; present {
		t.Fatal("a decision by an engine that carries no scope records a hosted_module_approval_scope")
	}
}
