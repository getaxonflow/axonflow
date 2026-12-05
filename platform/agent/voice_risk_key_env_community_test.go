//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"strings"
	"testing"
)

// #4984 review S2: Community has no voice pack, so a voice mode A key set on
// it would sit unused; startup refuses it by name.
func TestCommunityRefusesAVoiceKey(t *testing.T) {
	for _, n := range []string{envVoiceSignalSigningKey, envVoiceSignalSigningKeyID, envVoiceAudioRefKey, envVoiceAudioRefKeysRetired} {
		t.Setenv(n, "")
	}
	if err := installVoiceRiskSignal(nil); err != nil {
		t.Fatalf("no key: %v", err)
	}
	t.Setenv(envVoiceAudioRefKey, "r1:abc")
	if err := installVoiceRiskSignal(nil); err == nil || !strings.Contains(err.Error(), envVoiceAudioRefKey) {
		t.Fatalf("a key on Community: %v", err)
	}
}
