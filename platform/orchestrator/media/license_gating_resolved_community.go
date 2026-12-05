// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1
//
//go:build !enterprise

package media

import "axonflow/platform/agent/license"

// InstallResolvedTier is a no-op on a Community build: the AWS Marketplace
// licence source is Enterprise-only and never resolves here.
func InstallResolvedTier(license.Tier) {}
