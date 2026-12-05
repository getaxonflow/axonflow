//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
)

// The kr-ai-governance pack is Enterprise only (#4706); a Community build has
// no pack and no activations to publish (K3).
func publishKRAIGovernanceAtBoot(context.Context, *sql.DB) {}

func krAIGovernancePublicationHealth() interface{} { return nil }
