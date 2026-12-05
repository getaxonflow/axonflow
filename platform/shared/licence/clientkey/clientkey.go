// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package clientkey is how an AWS Marketplace in-VPC deployment authenticates
// SDKs, plugins and gateway adapters, and pins its organization (ADR-076 §1a,
// §1b; PR E1b). Such a deployment holds no signed licence to use as a client
// password, so clients present a Portal-issued API key carrying the
// agent:client scope.
//
// This package is the decision and the database calls (migration
// enterprise/177). Wiring it into the agent's authenticator and boot path is
// E1c, together with the single licence_lapsed writer, so that a lapsed
// deployment answers a valid key with 402 and never 401 (the self-hosted
// Claude Code plugin treats a 401 as a 5-minute pause, which is fail-open).
package clientkey

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ScopeAgentClient is the one scope that lets a Portal key authenticate to the
// agent's governed API. A key without it stays a Portal-API key.
const ScopeAgentClient = "agent:client"

// AllowedPortalScopes is the closed list the Portal accepts when a key is
// created: the scopes already in use (the server defaults and the Portal UI's
// create dialog) plus agent:client. Anything else is refused at creation.
var AllowedPortalScopes = []string{
	"read:policies", "write:logs", // server defaults (customer-portal/api/keys.go)
	"read:license", "read:nodes", "write:nodes", "read:usage", "write:usage", // Portal UI dialog
	ScopeAgentClient,
}

// ValidateScopes returns an error naming the first scope outside
// AllowedPortalScopes.
func ValidateScopes(scopes []string) error {
	allowed := make(map[string]bool, len(AllowedPortalScopes))
	for _, s := range AllowedPortalScopes {
		allowed[s] = true
	}
	for _, s := range scopes {
		if !allowed[s] {
			return fmt.Errorf("scope %q is not a Portal API key scope; allowed: %s", s, strings.Join(AllowedPortalScopes, ", "))
		}
	}
	return nil
}

// HashKey is the stored form of a key: hex SHA-256 of the whole string,
// identical to the Portal's hashAPIKey.
func HashKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ErrInvalidCredentials is the ONE error a client ever sees from this package.
// Unknown, revoked, expired, wrong scope and wrong organization are all this
// error, so there is no oracle on whether a clientId is the deployment's
// organization or whether a key exists (ADR-076 §1b, R3 N1-d).
var ErrInvalidCredentials = errors.New("invalid_credentials")

// Refusal carries the reason for the log. Its Error() is always
// ErrInvalidCredentials' text and it unwraps to it, so a caller that renders
// err.Error() to a client cannot leak the reason.
type Refusal struct {
	// Reason is for the log only: unknown, revoked, expired, scope,
	// org_mismatch, not_deployment_org, lookup_failed, empty.
	Reason string
	// Cause is the underlying error for lookup_failed (the database), for
	// the caller's log. It is never part of Error() and never unwrapped.
	Cause error
}

func (r *Refusal) Error() string { return ErrInvalidCredentials.Error() }
func (r *Refusal) Unwrap() error { return ErrInvalidCredentials }

func refuse(reason string) error { return &Refusal{Reason: reason} }

// Querier is the subset of *sql.DB this package uses.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Key is an authenticated client key.
type Key struct {
	OrgID  string
	Scopes []string
}

// Authenticate decides a Basic clientId:clientSecret pair against the Portal
// keys. It accepts only when the key exists, is not revoked, is not expired at
// now, carries agent:client, and belongs to the organization named by clientID
// which is also the deployment's organization. Every refusal is
// ErrInvalidCredentials (wrapped in a *Refusal with the reason).
//
// A lookup failure (the database) is also a refusal here; the caller decides
// whether to answer 503 by inspecting Refusal.Reason == "lookup_failed".
func Authenticate(ctx context.Context, db Querier, clientID, secret, deploymentOrg string, now time.Time) (*Key, error) {
	if clientID == "" || secret == "" || deploymentOrg == "" {
		return nil, refuse("empty")
	}
	var (
		orgID     string
		scopesRaw []byte
		expiresAt sql.NullTime
		revokedAt sql.NullTime
	)
	err := db.QueryRowContext(ctx, `SELECT org_id, scopes, expires_at, revoked_at FROM agent_lookup_portal_api_key($1)`,
		HashKey(secret)).Scan(&orgID, &scopesRaw, &expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, refuse("unknown")
	}
	if err != nil {
		return nil, &Refusal{Reason: "lookup_failed", Cause: err}
	}
	if revokedAt.Valid {
		return nil, refuse("revoked")
	}
	if expiresAt.Valid && !now.Before(expiresAt.Time) {
		return nil, refuse("expired")
	}
	var scopes []string
	if len(scopesRaw) > 0 {
		if json.Unmarshal(scopesRaw, &scopes) != nil {
			return nil, refuse("scope")
		}
	}
	hasAgent := false
	for _, s := range scopes {
		if s == ScopeAgentClient {
			hasAgent = true
		}
	}
	if !hasAgent {
		return nil, refuse("scope")
	}
	if orgID != clientID {
		return nil, refuse("org_mismatch")
	}
	if orgID != deploymentOrg {
		return nil, refuse("not_deployment_org")
	}
	return &Key{OrgID: orgID, Scopes: scopes}, nil
}

// bootstrapSecretShape is the stack-generated bootstrap secret:
// GenerateSecretString with ExcludePunctuation and at least 43 characters
// (>= 192 bits from [A-Za-z0-9]), so it survives env, Basic auth and shells.
var bootstrapSecretShape = regexp.MustCompile(`^[A-Za-z0-9]{43,128}$`)

// EnsureBootstrapKey issues the bootstrap key at most once per deployment,
// ever. It returns whether this call issued it. The database function claims a
// durable issuance marker (deployment_bootstrap_key) before inserting, so:
//   - a revoked bootstrap key stays revoked across restarts;
//   - a CHANGED secret (edited or rotated in Secrets Manager) issues nothing:
//     the marker, not the secret's hash, is the identity of the issuance;
//   - concurrent first boots all succeed, exactly one issuing.
//
// The organization row must already exist (foreign key). Rotation is a new
// agent:client key minted in the Portal by an org admin, then revoking the
// bootstrap key. Issuing another bootstrap key needs an org admin to re-arm it
// explicitly (portal_rearm_bootstrap_key).
func EnsureBootstrapKey(ctx context.Context, db Querier, orgID, secret string) (bool, error) {
	if orgID == "" {
		return false, errors.New("bootstrap key: organization is empty")
	}
	if !bootstrapSecretShape.MatchString(secret) {
		return false, errors.New("bootstrap key: the secret must be 43-128 characters of A-Z, a-z, 0-9 (GenerateSecretString with ExcludePunctuation)")
	}
	prefix := secret[:8] + "..."
	var inserted bool
	if err := db.QueryRowContext(ctx, `SELECT agent_insert_bootstrap_key($1, $2, $3)`, orgID, HashKey(secret), prefix).Scan(&inserted); err != nil {
		return false, fmt.Errorf("bootstrap key: %w", err)
	}
	return inserted, nil
}

// OrgPinMismatch is the refusal when the deployment's ORG_ID differs from the
// organization pinned at first boot.
type OrgPinMismatch struct {
	Pinned, Got string
}

func (e *OrgPinMismatch) Error() string {
	return fmt.Sprintf("this deployment's organization is pinned to %q but ORG_ID is %q: changing it would hide every existing row under row-level security. "+
		"Set the stack's OrganizationID to %q (also when restoring a snapshot into a new stack)", e.Pinned, e.Got, e.Pinned)
}

// PinDeploymentOrg pins orgID on first boot and refuses, with *OrgPinMismatch,
// any later boot whose ORG_ID differs from the pin (ADR-076 §1a).
func PinDeploymentOrg(ctx context.Context, db Querier, orgID string) error {
	if orgID == "" {
		return errors.New("organization pin: ORG_ID is empty")
	}
	var pinned sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT agent_pin_deployment_org($1)`, orgID).Scan(&pinned); err != nil {
		return fmt.Errorf("organization pin: %w", err)
	}
	if !pinned.Valid || pinned.String == "" {
		return errors.New("organization pin: the database returned no pinned organization")
	}
	if pinned.String != orgID {
		return &OrgPinMismatch{Pinned: pinned.String, Got: orgID}
	}
	return nil
}
