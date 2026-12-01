//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Command kr-ai-evidence exports kr-ai-governance evidence bundles (#4706). The
// pack is an Enterprise add-on, so a Community build of this command only says
// so and exits non-zero.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "kr-ai-evidence: the kr-ai-governance policy pack is an Enterprise add-on; build with -tags enterprise")
	os.Exit(2)
}
