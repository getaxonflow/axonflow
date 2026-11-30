//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"axonflow/platform/decision/activation"
	sharedpolicy "axonflow/platform/shared/policy"
)

// #4707: NOTHING OF THE VOICE RISK SIGNAL PACK IS USABLE ON A COMMUNITY BUILD.
// The pack name is refused at boot, the install and boot hooks do nothing, the
// overlay passes every decision through exactly as it came (so nothing is
// decided by the pack and nothing is stored), and the build carries none of the
// fact producer's, adapter's or harness's code.
func TestACommunityBuildCarriesNoVoiceRiskSignalPack(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "")
	t.Setenv(EnvPolicyPacks, "voice-risk-signal")
	t.Setenv("AXONFLOW_VOICE_RISK_SIGNAL_EXPECTED_VERSION", "1")
	t.Setenv("AXONFLOW_VOICE_RISK_SIGNAL_PROFILE_FILE", filepath.Join(t.TempDir(), "profile.json"))
	if _, err := loadInstalledPolicyPacks(); err == nil || !strings.Contains(err.Error(), "community build") {
		t.Fatalf("loadInstalledPolicyPacks() = %v; want the Community refusal", err)
	}
	if err := installVoiceRiskSignal(nil); err != nil {
		t.Fatalf("installVoiceRiskSignal(nil) = %v", err)
	}
	if err := instantiateVoiceRiskSignalAtBoot(); err != nil {
		t.Fatalf("instantiateVoiceRiskSignalAtBoot() = %v", err)
	}
	signal := map[string]interface{}{"voice_risk_signal": map[string]interface{}{"version": float64(1), "status": "suspect"}}
	in := []activation.InstalledPack{{}}
	for _, resolved := range []bool{false, true} {
		for _, stage := range []string{DecisionStageTool, DecisionStageAgent, DecisionStageLLM} {
			obs := &sharedpolicy.Observation{Rows: []sharedpolicy.DetectorFact{{PolicyID: "voice_risk_step_up_required", Ran: true, Matched: false}}}
			packs, gotResolved, got, err := applyVoiceRiskSignalOverlay(context.Background(), nil, "org", "tenant", stage,
				DecisionTarget{Type: "tool", Server: "payments", Tool: "payments.transfer"}, signal, in, resolved, obs, moduleDecideCall{})
			if len(packs) != 1 || gotResolved != resolved || got != obs || err != nil || len(got.Rows) != 1 {
				t.Fatalf("%s resolved=%t: the overlay = %v, %v, %v, %v; want everything passed through", stage, resolved, packs, gotResolved, got, err)
			}
			if packs, r, got, err := resolveOutcomeModulePolicy(context.Background(), nil, "org", "tenant", stage,
				DecisionTarget{Type: "tool", Server: "payments", Tool: "payments.transfer"}, signal, obs, moduleDecideCall{}); packs != nil || r || got != obs || err != nil {
				t.Fatalf("%s: the resolver chain resolved a voice-gated target on a Community build: %v %v %v", stage, packs, r, err)
			}
		}
	}
}

// voiceEnterpriseTagged is the community sync's own definition of an
// Enterprise-only Go source, byte for byte (#3574,
// tests/regression-test-required/enterprise_tag_regex_single_definition_test.sh).
var voiceEnterpriseTagged = regexp.MustCompile(`(?m)^//go:build enterprise|^// \+build enterprise`)

// The fact producer's package and its adapter and harness subpackages carry
// nothing but their names on a Community build: every Go file but each doc.go
// is behind the enterprise tag.
func TestTheCommunityBuildCarriesOnlyTheVoicePackageNames(t *testing.T) {
	checked := 0
	err := filepath.WalkDir("voicerisk", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		tagged := voiceEnterpriseTagged.Match(raw)
		if d.Name() == "doc.go" {
			if tagged || strings.Contains(string(raw), "func ") || strings.Contains(string(raw), "import") {
				t.Errorf("%s must be the untagged package clause and nothing else", path)
			}
			return nil
		}
		if !tagged {
			t.Errorf("%s is not behind the enterprise build tag", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 8 {
		t.Fatalf("checked %d files; the package directories were not read", checked)
	}
}
