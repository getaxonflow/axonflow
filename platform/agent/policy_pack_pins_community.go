//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// A Community build ships no policy packs (#4854), so it pins none.
var shippedPolicyPackPins = map[string]shippedPackPin{}
