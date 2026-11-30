// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// This file is identical apart from its build constraint between platform/ and
// ee/ (license_pair_byte_identity_test.sh): platform/ serves both build tags;
// the ee twin sits in an enterprise-only package.

package license

import "strings"

// EffectiveTierHeader carries a Hosted caller's tier from the agent to the
// orchestrator over the internal hop (proxy.go, mcp_server_handler.go). The
// agent strips any value a client sends, so only the agent sets it.
const EffectiveTierHeader = "X-Axonflow-Effective-Tier"

// legacyHostedStarterHeaderValue is what the agent sends on
// EffectiveTierHeader for Hosted Starter while the rename from "Pro" is in
// its EXPAND phase (#4821 PR-2, master's ruling A). An orchestrator of the
// previous release reads only Free, Pro and Premium there, and maps every
// other value to the deployment tier (Enterprise caps on the Hosted fleet),
// so a mixed fleet during a deploy must keep seeing "Pro". The contract phase
// (the agent sends "HostedStarter") is the next minor's follow-up.
const legacyHostedStarterHeaderValue = "Pro"

// EffectiveTierHeaderValue renders t for EffectiveTierHeader.
func EffectiveTierHeaderValue(t Tier) string {
	if t == TierHostedStarter {
		return legacyHostedStarterHeaderValue
	}
	return string(t)
}

// TierFromEffectiveTierHeader reads a non-empty EffectiveTierHeader value.
// Both spellings of the paid rung are accepted ("HostedStarter", and "Pro"
// from an agent of this release or the previous one). Anything else is Free:
// the header names a Hosted caller, so an unrecognised value fails closed to
// the lowest Hosted tier, never to the deployment's own tier.
func TierFromEffectiveTierHeader(v string) Tier {
	switch strings.TrimSpace(v) {
	case string(TierHostedStarter), legacyHostedStarterHeaderValue:
		return TierHostedStarter
	default:
		return TierFree
	}
}
