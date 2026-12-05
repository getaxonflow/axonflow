// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package portallapse is the customer portal's side of the AWS Marketplace
// licence (ADR-076 §7, PR E1c-2): the portal resolves the licence like the
// agent and orchestrator, and when the licence has lapsed it serves READ-ONLY
// - audit reads and exports, licence status, sign-in - rather than nothing,
// so a buyer's own records stay reachable while they renew.
//
// Two ways into read-only:
//   - running: the portal booted entitled and the licence later lapsed (the
//     lapse state machine says governed work is refused);
//   - booting: a REPLACED portal task cannot check out a lapsed entitlement
//     (AWS: no new instances after the contract ends). With
//     AXONFLOW_PORTAL_LAPSED_READ_ONLY=true, and only on a deployment that
//     booted on the Marketplace source before, it boots read-only instead of
//     refusing. That carve-out sunsets 90 days after it was first entered
//     (enterprise/178 keeps the first-entry time across restarts).
//
// The switch is the operator's call (default off in the template until the
// operator decides); off, a replaced portal task refuses like any other
// process and the route to the data is LicenceTransitionMode=community.
package portallapse

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"axonflow/platform/shared/licence/awsmp"
	"axonflow/platform/shared/licence/lapsegate"
)

// EnvReadOnly is the operator switch for the boot-time carve-out.
const EnvReadOnly = "AXONFLOW_PORTAL_LAPSED_READ_ONLY"

// Sunset is how long a lapsed portal may keep booting read-only.
const Sunset = 90 * 24 * time.Hour

// Querier is the subset of *sql.DB used here.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Portal is the portal's licence posture.
type Portal struct {
	// Runtime is the live Marketplace licence when the portal booted entitled.
	Runtime *awsmp.Runtime
	// bootReadOnly is set when the portal booted through the carve-out.
	bootReadOnly bool
	since        time.Time
}

// ReadOnly reports whether mutating requests are refused now.
func (p *Portal) ReadOnly() bool {
	if p == nil {
		return false
	}
	if p.bootReadOnly {
		return true
	}
	return p.Runtime != nil && !p.Runtime.Snapshot().GovernedWorkAllowed()
}

// Boot resolves the portal's licence. It returns (nil, nil) on every source
// other than AWS Marketplace (the key path: nothing changes). Errors are fatal
// for the caller.
func Boot(ctx context.Context, env awsmp.Env, db Querier, now func() time.Time) (*Portal, error) {
	rt, err := awsmp.Boot(ctx, env)
	return decide(ctx, rt, err, env(EnvReadOnly) == "true", db, now)
}

// decide is Boot after the licence boot, injectable for tests.
func decide(ctx context.Context, rt *awsmp.Runtime, bootErr error, switchOn bool, db Querier, now func() time.Time) (*Portal, error) {
	if bootErr == nil {
		if rt == nil {
			return nil, nil
		}
		// Entitled (again): a renewal restarts any earlier carve-out clock.
		var cleared bool
		if err := db.QueryRowContext(ctx, `SELECT portal_clear_lapsed_read_only()`).Scan(&cleared); err != nil {
			log.Printf("[licence] portal: could not clear the lapsed read-only clock: %v", err)
		}
		go rt.Run(context.Background())
		return &Portal{Runtime: rt}, nil
	}
	var e *awsmp.Error
	if !errors.As(bootErr, &e) || e.Class != awsmp.ClassNotEntitled || !switchOn {
		return nil, bootErr
	}
	var since sql.NullTime
	if err := db.QueryRowContext(ctx, `SELECT portal_lapsed_read_only_since()`).Scan(&since); err != nil {
		return nil, fmt.Errorf("%w; and the lapsed read-only carve-out could not be checked: %v", bootErr, err)
	}
	if !since.Valid {
		return nil, fmt.Errorf("%w; the lapsed read-only carve-out applies only to a deployment that booted on the AWS Marketplace licence source before", bootErr)
	}
	if !now().Before(since.Time.Add(Sunset)) {
		return nil, fmt.Errorf("%w; the portal's lapsed read-only carve-out began %s and ended after 90 days. Renew on AWS Marketplace, or set LicenceTransitionMode=community", bootErr, since.Time.Format("2006-01-02"))
	}
	log.Printf("[licence] ERROR portal booting READ-ONLY: the AWS Marketplace licence has lapsed (%v). Audit reads and exports stay available until %s. Renew on AWS Marketplace.",
		e.Message, since.Time.Add(Sunset).Format("2006-01-02"))
	return &Portal{bootReadOnly: true, since: since.Time}, nil
}

// Middleware refuses mutating requests while the portal is read-only, with the
// lapse gate's object-shaped 402. Reads, CORS preflight, sign-in and sign-out,
// and the audit/evidence read POSTs stay served.
func (p *Portal) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.ReadOnly() || allowedReadOnly(r) {
			next.ServeHTTP(w, r)
			return
		}
		lapsegate.Write(w, r)
	})
}

func allowedReadOnly(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	p := r.URL.Path
	if signInPOSTs[p] || strings.HasPrefix(p, "/auth/saml/") || strings.HasPrefix(p, "/auth/oidc/") {
		return true
	}
	if reducesAccess(r) {
		return true
	}
	return lapsegate.Exempt(r)
}

// accessReducing are the writes that only TAKE AWAY access: revoking an API
// key, a user token or a SCIM token, removing a role or the owner, SCIM
// deprovisioning, and changing or resetting a password. A lapse never blocks
// them (R3 #4993 S1): a buyer winding down must still be able to lock things.
var accessReducing = []struct {
	method string
	path   *regexp.Regexp
}{
	{http.MethodDelete, regexp.MustCompile(`^/api/v1/keys/[^/]+$`)},
	{http.MethodDelete, regexp.MustCompile(`^/api/v1/users/[^/]+/roles/[^/]+$`)},
	{http.MethodDelete, regexp.MustCompile(`^/api/v1/scim/tokens/[^/]+$`)},
	{http.MethodDelete, regexp.MustCompile(`^/api/v1/admin/organizations/[^/]+/user-tokens$`)},
	{http.MethodDelete, regexp.MustCompile(`^/api/v1/admin/organizations/[^/]+/owner$`)},
	{http.MethodDelete, regexp.MustCompile(`^/scim/v2/(Users|Groups)/[^/]+$`)},
	{http.MethodPost, regexp.MustCompile(`^/api/v1/auth/(change-password|reset-password)$`)},
}

var scimUserPath = regexp.MustCompile(`^/scim/v2/Users/[^/]+$`)

func reducesAccess(r *http.Request) bool {
	for _, a := range accessReducing {
		if r.Method == a.method && a.path.MatchString(r.URL.Path) {
			return true
		}
	}
	// SCIM PATCH is deprovisioning only when every operation sets active to
	// false; any other PATCH (which could re-activate or widen) stays refused.
	return r.Method == http.MethodPatch && scimUserPath.MatchString(r.URL.Path) && scimDeactivationOnly(r)
}

// scimDeactivationOnly reads the body (and puts it back) and reports whether
// it is a SCIM PatchOp whose operations all set active to false.
func scimDeactivationOnly(r *http.Request) bool {
	if r.Body == nil {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	r.Body = io.NopCloser(bytes.NewReader(b))
	if err != nil {
		return false
	}
	var patch struct {
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if json.Unmarshal(b, &patch) != nil || len(patch.Operations) == 0 {
		return false
	}
	for _, op := range patch.Operations {
		if !strings.EqualFold(op.Op, "replace") {
			return false
		}
		switch {
		case strings.EqualFold(op.Path, "active"):
			var v bool
			if json.Unmarshal(op.Value, &v) != nil || v {
				return false
			}
		case op.Path == "":
			var v map[string]json.RawMessage
			if json.Unmarshal(op.Value, &v) != nil || len(v) != 1 {
				return false
			}
			var active bool
			raw, ok := v["active"]
			if !ok || json.Unmarshal(raw, &active) != nil || active {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// signInPOSTs are the sign-in and sign-out writes a read-only portal still
// serves, so a buyer can get to their audit records. Password changes, Hosted
// sign-up and device linking are not among them.
var signInPOSTs = map[string]bool{
	"/api/v1/auth/login":  true,
	"/api/v1/auth/logout": true,
}
