// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// voiceGatePlaneUnsupported is the reason a plane other than the Decision API
// gives for a voice-gated target it holds or refuses (#4786, ADR-075 section
// 9). Declared in both editions because the planes' seams are; it equals
// voicerisk.ReasonPlaneUnsupported (pinned by a test).
const voiceGatePlaneUnsupported = "voice_gate_plane_unsupported"
