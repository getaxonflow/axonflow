//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"path/filepath"
	"testing"
)

// #4851 R3: a Community build loads no module packs and ignores
// AXONFLOW_POLICY_PACK_DIR, exactly as before the setting existed, even when it
// names something that is not a directory.
func TestACommunityBuildIgnoresThePolicyPackDirSetting(t *testing.T) {
	prev := policyPackDir
	t.Cleanup(func() { policyPackDir = prev })
	policyPackDir = defaultPolicyPackDir
	for _, v := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		t.Setenv(EnvPolicyPackDir, v)
		t.Setenv("ENVIRONMENT", "production")
		if err := resolvePolicyPackDir(); err != nil {
			t.Fatalf("%s: a Community build refused: %v", v, err)
		}
		if policyPackDir != defaultPolicyPackDir {
			t.Fatalf("%s: a Community build moved the directory to %q", v, policyPackDir)
		}
	}
}
