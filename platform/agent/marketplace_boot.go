// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	logutil "axonflow/platform/shared/logger"
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"axonflow/platform/shared/licence/awsmp"
	"axonflow/platform/shared/licence/clientkey"
	"axonflow/platform/shared/licence/lapsegate"
)

// envBootstrapClientKey carries the stack-generated bootstrap client key
// (GenerateSecretString, injected from Secrets Manager). One-shot: see
// clientkey.EnsureBootstrapKey.
const envBootstrapClientKey = "AXONFLOW_BOOTSTRAP_CLIENT_KEY"

// marketplaceRuntime is the process's live AWS Marketplace licence, nil on
// every other licence source. Atomic: it is stored during boot while the early
// /health listener (initServerImmediately) is already serving.
var marketplaceRuntime atomic.Pointer[awsmp.Runtime]

// marketplaceDeploymentDB runs the two database steps of a Marketplace boot,
// after migrations and the organization row (ADR-076 §1a, §1b). Each failure
// is fatal: the pin refuses a changed ORG_ID, and a bootstrap key that cannot
// be written leaves the buyer with no way to connect a client.
func marketplaceDeploymentDB(db *sql.DB, orgID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := clientkey.PinDeploymentOrg(ctx, db, orgID); err != nil {
		log.Fatalf("❌ AWS Marketplace: %v", err)
	}
	secret := os.Getenv(envBootstrapClientKey)
	if secret == "" {
		log.Printf("[licence] AWS Marketplace: %s is not set; no bootstrap client key is issued (create an agent:client key in the Portal)", envBootstrapClientKey)
		return
	}
	inserted, err := clientkey.EnsureBootstrapKey(ctx, db, orgID, secret)
	if err != nil {
		log.Fatalf("❌ AWS Marketplace: %v", err)
	}
	if inserted {
		log.Printf("[licence] AWS Marketplace: bootstrap client key issued for %s (one-shot; rotate it through the Portal)", orgID)
	}
}

// marketplaceLapseState adapts the runtime's lapse state to the gate.
func marketplaceLapseState(rt *awsmp.Runtime) lapsegate.State {
	return func() (bool, string) {
		snap := rt.Snapshot()
		return !snap.GovernedWorkAllowed(), string(snap.State)
	}
}

// marketplaceClientRefusal is the one answer every refused client gets on the
// AWS Marketplace source (ADR-076 §1b, R3 N1-d): unknown, revoked, expired,
// wrong scope, wrong organization and a licence-shaped secret read alike. It
// is a 401 carrying JSON-RPC -32001 on MCP, which every plugin denies.
func marketplaceClientRefusal() *AuthError {
	return &AuthError{
		Code: "invalid_credentials",
		Message: "Authentication failed: invalid_credentials. This deployment authenticates clients with " +
			"Portal-issued API keys carrying the agent:client scope (Basic auth: <org id>:<API key>), not a licence key.",
		HTTPStatus: http.StatusUnauthorized,
	}
}

// authenticateMarketplaceClient decides a Basic clientId:clientSecret pair on
// the AWS Marketplace source against the Portal's agent:client keys.
func authenticateMarketplaceClient(ctx context.Context, clientID, clientSecret string) (*Client, *AuthError) {
	if authDB == nil {
		log.Printf("[AUTH] AWS Marketplace client auth: no database handle")
		return nil, &AuthError{Code: "auth_lookup_failed", Message: "Authentication is temporarily unavailable", HTTPStatus: http.StatusInternalServerError}
	}
	if strings.HasPrefix(clientSecret, "AXON-") {
		log.Printf("[AUTH] AWS Marketplace client auth refused for %q: a licence-shaped secret", logutil.Sanitize(clientID))
		return nil, marketplaceClientRefusal()
	}
	key, err := clientkey.Authenticate(ctx, authDB, clientID, clientSecret, getDeploymentOrgID(), time.Now())
	if err != nil {
		var ref *clientkey.Refusal
		if errors.As(err, &ref) && ref.Reason == "lookup_failed" {
			// 500, not 503: the MCP plane answers a 503 auth error with
			// -32603, which the self-hosted plugins let through (#4988).
			log.Printf("[AUTH] AWS Marketplace client auth: key lookup failed: %v", ref.Cause)
			return nil, &AuthError{Code: "auth_lookup_failed", Message: "Authentication is temporarily unavailable", HTTPStatus: http.StatusInternalServerError}
		}
		reason := "unknown"
		if ref != nil {
			reason = ref.Reason
		}
		log.Printf("[AUTH] AWS Marketplace client auth refused for %q: %s", logutil.Sanitize(clientID), reason)
		return nil, marketplaceClientRefusal()
	}
	keyRef := "pk_" + clientkey.HashKey(clientSecret)[:16]
	return &Client{
		ID:          clientID,
		ClientID:    keyRef, // ADR-052 §5: the credential identity, never the org
		Name:        "agent:client " + keyRef,
		OrgID:       key.OrgID,
		TenantID:    clientID,
		Permissions: []string{"query", "llm"},
		RateLimit:   1000,
		Enabled:     true,
		LicenseTier: "Enterprise",
		APIKeyID:    keyRef,
	}, nil
}
