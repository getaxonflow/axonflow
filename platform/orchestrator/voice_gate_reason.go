// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

// voiceGatePlaneUnsupported is the reason this process gives for a WCP or MAP
// step it denies because the step names a voice-gated target (#4786, ADR-075
// section 9). Declared in both editions because the step seams are; it equals
// voicerisk.ReasonPlaneUnsupported (pinned by a test).
const voiceGatePlaneUnsupported = "voice_gate_plane_unsupported"
