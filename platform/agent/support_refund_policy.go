// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"

	"axonflow/platform/agent/rls"
	"axonflow/platform/decision/activation"
	sharedpolicy "axonflow/platform/shared/policy"
)

const (
	supportRefundModuleID          = "support_refund"
	supportRefundCapabilityID      = "support_refund.workflow"
	supportRefundCapabilityVersion = "1.0"
	supportRefundPolicyID          = "support_refund.issue_approval"
	supportRefundPolicyVersion     = "1.0"
	supportRefundPolicySchema      = "59ba84db8e7d3788dfc3a11149fd027340e8d33ff4a3bc15c032fc223e3db5d7"
	supportRefundPolicyArtifact    = "support-refund-policy-document.json"
	supportRefundPolicyArtifactSHA = "a66b1698521de773b12c36e620d167dcd9c8f5326ce0c68fc25a1f8034c1f070"
	supportRefundActivationFact    = "support_refund_activation_block"
	supportRefundIssueFact         = "support_refund_issue_stepup"
	// The one tool target the support-refund resolver claims.
	supportRefundTargetServer = "support-ops"
	supportRefundTargetTool   = "support-ops.issue_refund"
)

var supportRefundEvidenceDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var supportRefundCurrency = regexp.MustCompile(`^[A-Z]{3}$`)

type supportRefundModuleIdentity paymentExceptionModuleIdentity

func (i supportRefundModuleIdentity) usable() bool {
	return i.grantActive && i.grantID != "" && i.grantReason == "" &&
		i.moduleID == supportRefundModuleID &&
		i.capabilityID == supportRefundCapabilityID &&
		i.capabilityVersion == supportRefundCapabilityVersion &&
		i.policyActive && i.policyReason == "" &&
		i.policyID == supportRefundPolicyID && i.policyVersion == supportRefundPolicyVersion &&
		i.policySchemaSHA256 == supportRefundPolicySchema &&
		i.policyArtifactName == supportRefundPolicyArtifact &&
		i.policyArtifactSHA256 == supportRefundPolicyArtifactSHA &&
		i.manifestSHA256 != "" && i.artifactSetSHA256 != "" &&
		i.runtimeArtifactName == "case-workflows-image" && i.runtimeArtifactSHA256 != "" &&
		i.sbomSHA256 != "" && i.capabilitySchemaSHA256 != "" &&
		i.healthID == "support_refund.health" && i.healthVersion != "" && i.healthSchemaSHA256 != "" &&
		i.readinessID == "support_refund.readiness" && i.readinessVersion != "" && i.readinessSchemaSHA256 != "" &&
		i.manifestRevocationID != "" && i.trustRootKeyID != "" && i.trustRootKeySHA256 != "" &&
		i.trustRootKeyRef != "" && i.trustDocumentID != "" &&
		(i.deploymentMode == "hosted" || i.deploymentMode == "self_hosted") &&
		i.eligibilityActive && i.eligibilityReason == "" &&
		i.trustDocumentSequence > 0 && i.trustDocumentSHA256 != ""
}

func loadSupportRefundModuleIdentity(ctx context.Context, db *sql.DB, orgID, tenantID string) (supportRefundModuleIdentity, error) {
	var out supportRefundModuleIdentity
	if db == nil {
		return out, errors.New("support refund module identity store is unavailable")
	}
	err := rls.WithOrgAndTenantScope(ctx, db, orgID, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT module_id, coalesce(grant_id::text, ''), grant_active,
			coalesce(grant_reason, ''), coalesce(manifest_sha256, ''), coalesce(artifact_set_sha256, ''),
			coalesce(runtime_artifact_name, ''), coalesce(runtime_artifact_sha256, ''), coalesce(sbom_sha256, ''),
			coalesce(capability_id, ''), coalesce(capability_version, ''), coalesce(capability_schema_sha256, ''),
			policy_active, coalesce(policy_reason, ''), coalesce(policy_id, ''), coalesce(policy_version, ''),
			coalesce(policy_schema_sha256, ''), coalesce(policy_artifact_name, ''), coalesce(policy_artifact_sha256, ''),
			coalesce(health_procedure_id, ''), coalesce(health_procedure_version, ''), coalesce(health_schema_sha256, ''),
			coalesce(readiness_procedure_id, ''), coalesce(readiness_procedure_version, ''), coalesce(readiness_schema_sha256, ''),
			coalesce(manifest_revocation_id, ''), coalesce(trust_root_key_id, ''), coalesce(trust_root_key_sha256, ''),
			coalesce(trust_root_key_ref, ''), coalesce(trust_document_id, ''), coalesce(trust_document_sequence, 0),
			coalesce(trust_document_sha256, ''), coalesce(deployment_mode, ''),
			eligibility_active, coalesce(eligibility_reason, '')
			FROM hosted_outcome_module_identity($1)`, supportRefundModuleID).Scan(
			&out.moduleID, &out.grantID, &out.grantActive, &out.grantReason,
			&out.manifestSHA256, &out.artifactSetSHA256, &out.runtimeArtifactName,
			&out.runtimeArtifactSHA256, &out.sbomSHA256, &out.capabilityID,
			&out.capabilityVersion, &out.capabilitySchemaSHA256, &out.policyActive,
			&out.policyReason, &out.policyID, &out.policyVersion, &out.policySchemaSHA256,
			&out.policyArtifactName, &out.policyArtifactSHA256, &out.healthID,
			&out.healthVersion, &out.healthSchemaSHA256, &out.readinessID,
			&out.readinessVersion, &out.readinessSchemaSHA256, &out.manifestRevocationID,
			&out.trustRootKeyID, &out.trustRootKeySHA256, &out.trustRootKeyRef,
			&out.trustDocumentID, &out.trustDocumentSequence, &out.trustDocumentSHA256,
			&out.deploymentMode, &out.eligibilityActive, &out.eligibilityReason,
		)
	})
	if err != nil {
		return out, fmt.Errorf("resolve signed support refund module identity: %w", err)
	}
	return out, nil
}

func activeSupportRefundPolicy(ctx context.Context, db *sql.DB, orgID, tenantID string) ([]activation.InstalledPack, supportRefundModuleIdentity, error) {
	var identity supportRefundModuleIdentity
	if instantiatedSupportRefundPack == nil {
		return nil, identity, errors.New("support refund policy pack is not installed")
	}
	identity, err := loadSupportRefundModuleIdentity(ctx, db, orgID, tenantID)
	if err != nil {
		return nil, identity, err
	}
	if !identity.usable() {
		return nil, identity, errors.New("signed support refund module and policy identity is unavailable")
	}
	packs := append([]activation.InstalledPack(nil), instantiatedDeploymentPolicyPacks...)
	packs = append(packs, hostedModuleApprovalPack(*instantiatedSupportRefundPack))
	return packs, identity, nil
}

func exactSupportRefund(orgID, tenantID, stage string, target DecisionTarget, requestContext map[string]interface{}) (bool, bool) {
	if stage != DecisionStageTool || target.Type != "tool" || target.Server != supportRefundTargetServer || target.Tool != supportRefundTargetTool {
		return false, false
	}
	v, ok := requestContext["refund_action"].(map[string]interface{})
	if !ok || v["version"] != float64(1) {
		return true, false
	}
	for _, key := range []string{"case_id", "order_id", "payment_id", "customer_id", "idempotency_key", "currency", "evidence_version", "requester_id", "action", "refund_destination"} {
		value, stringOK := v[key].(string)
		if !stringOK || strings.TrimSpace(value) == "" || value != strings.TrimSpace(value) {
			return true, false
		}
	}
	if !supportRefundCurrency.MatchString(v["currency"].(string)) ||
		!supportRefundEvidenceDigest.MatchString(v["evidence_version"].(string)) {
		return true, false
	}
	if v["action"] != "issue_refund" ||
		v["refund_destination"] != "original_payment_method:"+v["payment_id"].(string) {
		return true, false
	}
	amount, amountOK := v["amount_minor"].(float64)
	if !amountOK || amount <= 0 || amount > float64(1<<53-1) || math.Trunc(amount) != amount {
		return true, false
	}
	// Organization and tenant are supplied by the authenticated delegation,
	// not by the body. If a client redundantly supplies them, they must agree;
	// they can never select a different module projection.
	for key, expected := range map[string]string{"organization_id": orgID, "tenant_id": tenantID} {
		if supplied, present := v[key]; present {
			value, stringOK := supplied.(string)
			if !stringOK || value != expected {
				return true, false
			}
		}
	}
	return true, true
}

func applySupportRefundFacts(observation *sharedpolicy.Observation, invalid, issue bool) *sharedpolicy.Observation {
	return withPackDetectorFacts(observation, []string{supportRefundActivationFact, supportRefundIssueFact},
		map[string]bool{supportRefundActivationFact: invalid, supportRefundIssueFact: issue})
}

// withPackDetectorFacts states a pack's named algorithmic facts on an
// observation: every detector in ids, in that order, as run with the value
// matched gives it, replacing whatever the detector layer reported for those
// ids and keeping every other row. The input observation is not modified.
func withPackDetectorFacts(observation *sharedpolicy.Observation, ids []string, matched map[string]bool) *sharedpolicy.Observation {
	if observation == nil {
		observation = &sharedpolicy.Observation{}
	}
	owned := make(map[string]bool, len(ids))
	for _, id := range ids {
		owned[id] = true
	}
	rows := make([]sharedpolicy.DetectorFact, 0, len(observation.Rows)+len(ids))
	for _, row := range observation.Rows {
		if !owned[row.PolicyID] {
			rows = append(rows, row)
		}
	}
	for _, id := range ids {
		rows = append(rows, sharedpolicy.DetectorFact{PolicyID: id, Ran: true, Matched: matched[id]})
	}
	return &sharedpolicy.Observation{Rows: rows, CapabilityScoped: observation.CapabilityScoped}
}

func resolveSupportRefundPolicy(ctx context.Context, db *sql.DB, orgID, tenantID, stage string, target DecisionTarget, requestContext map[string]interface{}, observation *sharedpolicy.Observation) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, error) {
	targeted, valid := exactSupportRefund(orgID, tenantID, stage, target, requestContext)
	if !targeted {
		return nil, false, observation, nil
	}
	packs, _, err := activeSupportRefundPolicy(ctx, db, orgID, tenantID)
	if err != nil {
		return nil, true, observation, err
	}
	return packs, true, applySupportRefundFacts(observation, !valid, valid), nil
}

// resolveOutcomeModulePolicy routes only the exact module action to its own
// tenant-scoped signed policy projection. A body cannot select a module: the
// authenticated tool target is the only router and each resolver independently
// validates the exact action binding.
func resolveOutcomeModulePolicy(ctx context.Context, db *sql.DB, orgID, tenantID, stage string, target DecisionTarget, requestContext map[string]interface{}, observation *sharedpolicy.Observation, call moduleDecideCall) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, error) {
	packs, resolved, observed, err := resolveOutcomeModuleOwner(ctx, db, orgID, tenantID, stage, target, requestContext, observation, call)
	if err != nil {
		return packs, resolved, observed, err
	}
	// #4707: the voice-risk-signal pack is an overlay, not a target owner. On a
	// target its operator profile gates, it is added beside whatever decides
	// the request above (or the deployment's packs), and can only add controls.
	return applyVoiceRiskSignalOverlay(ctx, db, orgID, tenantID, stage, target, requestContext, packs, resolved, observed, call)
}

// moduleDecideCall is what of the decide request, beyond its target and
// context, a per-request pack binds to (#4707): the query, which with the
// target and context is the request a voice risk signal is bound to, and the
// approval the request names for the approval hold to spend.
type moduleDecideCall struct {
	query      string
	approvalID string
	// clientID and callerEmail are the caller's identifiers the approval
	// hold's separation of duties excludes from approving its own call.
	clientID    string
	callerEmail string
	// replay is filled by the voice risk signal overlay when its answer
	// stands on an approval's one replay; the decide handler claims it on the
	// final allow (claimVoiceRiskSignalReplay). Nil on every other route.
	replay *voiceRiskReplayClaim
	// packRecord is filled by a fact-deciding pack's resolver with what the
	// pack decided, for the decide audit row (K3: the kr-ai-governance pack's
	// use case, outcome and reason codes). Nil on routes that record nothing.
	packRecord *decisionPackRecord
}

// decisionPackRecord is one pack's decision record for the decide audit row's
// policy_details, under key. A resolver that covers the request sets it; the
// decide handler copies it into the row. Empty key: nothing to record.
type decisionPackRecord struct {
	key   string
	value interface{}
}

// voiceRiskClaimOutcome is what claiming a replay came to. Every outcome but
// claimed (and none, for a request that relied on no replay) refuses the
// request, each under its own reason code.
type voiceRiskClaimOutcome int

const (
	voiceRiskClaimNone voiceRiskClaimOutcome = iota
	voiceRiskClaimed
	voiceRiskClaimUsed
	voiceRiskClaimSelfApproved
	voiceRiskClaimUnavailable
	voiceRiskClaimUnattributed
)

// voiceRiskClaimRefusal is what a claim outcome makes of the final allow: the
// reason code and reason when it refuses. Only none (the request relied on no
// replay) and claimed let the allow stand; every other outcome refuses,
// including one added later without a case of its own here (fail closed).
func voiceRiskClaimRefusal(o voiceRiskClaimOutcome) (code, reason string, refused bool) {
	switch o {
	case voiceRiskClaimNone, voiceRiskClaimed:
		return "", "", false
	case voiceRiskClaimUsed:
		return "voice_risk_replay_used", "voice risk signal: the approval's one replay past its signal's expiry was already used", true
	case voiceRiskClaimSelfApproved:
		return "voice_risk_replay_self_approved", "voice risk signal: the approval the replay stands on was given by the caller itself", true
	case voiceRiskClaimUnavailable:
		return "voice_risk_replay_unavailable", "voice risk signal: the approval replay could not be claimed, so the request is refused", true
	case voiceRiskClaimUnattributed:
		return "voice_risk_replay_unattributed", "voice risk signal: the approval replay cannot be claimed for a request with no admitted principal", true
	default:
		return "voice_risk_replay_unknown_outcome", "voice risk signal: the approval replay claim came to an outcome this agent does not know, so the request is refused", true
	}
}

// resolveOutcomeModuleOwner is the pack that owns the request's target, if
// any: the first resolver that claims it decides which packs apply.
func resolveOutcomeModuleOwner(ctx context.Context, db *sql.DB, orgID, tenantID, stage string, target DecisionTarget, requestContext map[string]interface{}, observation *sharedpolicy.Observation, call moduleDecideCall) ([]activation.InstalledPack, bool, *sharedpolicy.Observation, error) {
	if packs, resolved, observed, err := resolvePaymentExceptionPolicy(ctx, db, orgID, tenantID, stage, target, requestContext, observation); resolved || err != nil {
		return packs, resolved, observed, err
	}
	if packs, resolved, observed, err := resolveSupportRefundPolicy(ctx, db, orgID, tenantID, stage, target, requestContext, observation); resolved || err != nil {
		return packs, resolved, observed, err
	}
	// #4708: the prepaid-payment-risk pack, for the organization and tenant its
	// operator profile activates, on the prepaid-payments tool targets.
	if packs, resolved, observed, err := resolvePrepaidPaymentRiskPolicy(ctx, db, orgID, tenantID, stage, target, requestContext, observation); resolved || err != nil {
		return packs, resolved, observed, err
	}
	// #4706: the kr-ai-governance pack, for the organization, tenant and tool
	// targets its operator profile activates.
	return resolveKRAIGovernancePolicy(ctx, orgID, tenantID, stage, target, requestContext, observation, call.packRecord)
}
