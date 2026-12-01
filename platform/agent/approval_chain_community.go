//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import "context"

// chainMCPRequestVerdict is a no-op on the Community build: the MCP request
// routes' signed-chain records (#4714) are an Enterprise surface, as the
// approval hold they record is. The Community MCP routes chain nothing, as
// before #4714.
func chainMCPRequestVerdict(context.Context, mcpChainVerdict) {}
