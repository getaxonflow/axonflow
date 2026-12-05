// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"fmt"
	"os"
	"strings"
)

// The voice mode A key variables (ADR-075 sections 5 and 6). Declared in
// both editions so a key that is set where it cannot be used refuses
// startup everywhere, not only where the voice pack is installed.
const (
	envVoiceSignalSigningKey    = "AXONFLOW_VOICE_SIGNAL_SIGNING_KEY"
	envVoiceSignalSigningKeyID  = "AXONFLOW_VOICE_SIGNAL_SIGNING_KEY_ID"
	envVoiceAudioRefKey         = "AXONFLOW_VOICE_AUDIO_REF_KEY"
	envVoiceAudioRefKeysRetired = "AXONFLOW_VOICE_AUDIO_REF_KEYS_RETIRED"
	// envVoiceAudioRefKeysNext is the incoming reference key during a
	// rotation (#4995): lookup-only, like a retired key, so every replica
	// can see claims written under it before any replica writes with it.
	envVoiceAudioRefKeysNext = "AXONFLOW_VOICE_AUDIO_REF_KEYS_NEXT"
)

// refuseUnusedVoiceKeys refuses startup when any voice key variable is set
// but nothing here can use it (why: no voice pack installed, or an edition
// without mode A). A configured key that silently does nothing looks like a
// working deployment and is a custody liability. The Hosted boot refusal of
// these variables (ADR-075 section 6) is phase 3's and runs whatever this
// says.
func refuseUnusedVoiceKeys(why string) error {
	var set []string
	for _, name := range []string{envVoiceSignalSigningKey, envVoiceSignalSigningKeyID, envVoiceAudioRefKey, envVoiceAudioRefKeysRetired, envVoiceAudioRefKeysNext} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return nil
	}
	return fmt.Errorf("voice-risk-signal: %s is set but %s; unset it", strings.Join(set, ", "), why)
}
