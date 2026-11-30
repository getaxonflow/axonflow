//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Command voice-risk-reference is the voice risk signal's reference adapter
// and evaluation harness (#4707). The pack is an Enterprise add-on, so a
// Community build of this command only says so and exits non-zero.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "voice-risk-reference: the voice-risk-signal policy pack is an Enterprise add-on; build with -tags enterprise")
	os.Exit(2)
}
