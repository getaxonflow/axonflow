// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1
//
//go:build transcribe_testtranscriber

package main

// THE TEST TRANSCRIBER, linked only into a runtime suite's image (ADR-077
// T3a-3, runtime-e2e/4976_process_audio). The orchestrator image is built with
// this tag only when its Dockerfile's EXTRA_GO_TAGS says so, and no release or
// deploy path sets it (tests/regression-test-required/
// orchestrator_test_transcriber_never_ships_test.sh). A build without the tag
// has no "test" transcriber class: the seam refuses MEDIA_AUDIO_TRANSCRIBER_TYPE
// =test at boot there.
import _ "axonflow/platform/shared/transcribe/testtranscriber"
