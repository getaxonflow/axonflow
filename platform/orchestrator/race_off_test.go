// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

//go:build !race

package orchestrator

// raceDetectorOn reports that the test binary was built with -race, under
// which a wall-clock bound measured without it does not apply.
const raceDetectorOn = false
