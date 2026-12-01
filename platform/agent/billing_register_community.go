//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"database/sql"

	"github.com/gorilla/mux"
)

// RegisterBillingWebhook is a community-edition no-op. The Stripe webhook
// maintains Hosted subscription state, which exists only on the hosted
// service; community self-hosted deployments don't receive Stripe webhooks. The symbol exists so platform/agent/run.go can
// call it unconditionally regardless of build tag.
func RegisterBillingWebhook(_ *mux.Router, _ *sql.DB) {}

// RegisterHostedBillingRoutes is a community self-hosted no-op. Hosted
// checkout and entitlement state exist only on try.getaxonflow.com.
func RegisterHostedBillingRoutes(_ *mux.Router, _ *sql.DB) {}
