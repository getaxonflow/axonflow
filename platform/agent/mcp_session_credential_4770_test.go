// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"fmt"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"

	"axonflow/platform/agent/approletest"
)

// #4770: EVERY REQUEST ON AN MCP SESSION RE-CHECKS ITS CREDENTIAL. A session
// id is a handle to a session's state, never a credential: a request that
// carries only the id is refused 401; a credential for another tenant is
// refused; a revoked credential or an ended entitlement ends the session at the
// next request; a request that re-presents the credential keeps working.

// csaasRegistrations serves the Community SaaS registration lookup
// (csaas_auth_lookup) from a table a test edits between requests: the
// registration's secret, and whether it is disabled or expired.
type csaasRegistration struct {
	hash     string
	disabled bool
	expired  bool
}

func csaasAuthWorld(t *testing.T, regs map[string]*csaasRegistration) {
	t.Helper()
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	mdb, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherRegexp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mdb.Close() })
	mock.MatchExpectationsInOrder(false)
	prev := authDB
	authDB = mdb
	t.Cleanup(func() { authDB = prev })
	for tenant, reg := range regs {
		for i := 0; i < 60; i++ {
			expires := time.Now().Add(24 * time.Hour)
			if reg.expired {
				expires = time.Now().Add(-time.Hour)
			}
			var disabled interface{}
			if reg.disabled {
				disabled = time.Now()
			}
			mock.ExpectQuery(`FROM csaas_auth_lookup`).WithArgs(tenant).WillReturnRows(
				sqlmock.NewRows([]string{"secret_hash", "expires_at", "disabled_at", "terminated_at", "org_id"}).
					AddRow(reg.hash, expires, disabled, nil, tenant))
			if reg.expired {
				mock.ExpectQuery(`csaas_paid_auth_lookup`).WithArgs(tenant).WillReturnRows(sqlmock.NewRows([]string{"paid"}).AddRow(false))
			}
		}
	}
}

func bcryptOf(t *testing.T, secret string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func basicOf(user, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret))
}

// openSession initializes an MCP session with the credential and returns its id.
func openSession(t *testing.T, authz string) string {
	t.Helper()
	w := mcpServerPost(t, setupMCPServerRouter(), "initialize", "init-4770",
		map[string]interface{}{"protocolVersion": "2025-03-26", "clientInfo": map[string]interface{}{"name": "t", "version": "1"}},
		"Authorization", authz)
	id := w.Header().Get(mcpSessionHeaderKey)
	if w.Code != http.StatusOK || id == "" {
		t.Fatalf("initialize answered HTTP %d with session %q: %s", w.Code, id, w.Body.String())
	}
	t.Cleanup(func() {
		mcpSessionsMu.Lock()
		delete(mcpSessions, id)
		mcpSessionsMu.Unlock()
	})
	return id
}

func onSession(t *testing.T, sessionID string, headers ...string) int {
	t.Helper()
	w := mcpServerPost(t, setupMCPServerRouter(), "tools/list", "list-4770", nil, append([]string{mcpSessionHeaderKey, sessionID}, headers...)...)
	return w.Code
}

func TestEveryRequestOnAnMCPSessionReChecksItsCredential(t *testing.T) {
	const tenantA, secretA = "cs_4770_tenant_a", "secret-a-4770"
	const tenantB, secretB = "cs_4770_tenant_b", "secret-b-4770"
	regs := map[string]*csaasRegistration{tenantA: {hash: bcryptOf(t, secretA)}, tenantB: {hash: bcryptOf(t, secretB)}}
	csaasAuthWorld(t, regs)
	session := openSession(t, basicOf(tenantA, secretA))

	t.Run("a request that re-presents the credential keeps working", func(t *testing.T) {
		if code := onSession(t, session, "Authorization", basicOf(tenantA, secretA)); code != http.StatusOK {
			t.Fatalf("HTTP %d; want 200", code)
		}
	})
	t.Run("the session id alone is refused 401", func(t *testing.T) {
		if code := onSession(t, session); code != http.StatusUnauthorized {
			t.Fatalf("HTTP %d; want 401: a session id is not a credential", code)
		}
	})
	t.Run("another tenant's valid credential is refused", func(t *testing.T) {
		if code := onSession(t, session, "Authorization", basicOf(tenantB, secretB)); code != http.StatusUnauthorized {
			t.Fatalf("HTTP %d; want 401: the credential is not the session's", code)
		}
	})
	t.Run("the same username with another secret is refused (no cache by username)", func(t *testing.T) {
		if code := onSession(t, session, "Authorization", basicOf(tenantA, "not-the-secret")); code != http.StatusUnauthorized {
			t.Fatalf("HTTP %d; want 401: a cached match for one secret must not admit another", code)
		}
	})
	t.Run("the session still works after the refusals", func(t *testing.T) {
		if code := onSession(t, session, "Authorization", basicOf(tenantA, secretA)); code != http.StatusOK {
			t.Fatalf("HTTP %d; want 200", code)
		}
	})
}

func TestARevokedCredentialEndsItsSessionAtTheNextRequest(t *testing.T) {
	const tenant, secret = "cs_4770_revoked", "secret-revoked-4770"
	reg := &csaasRegistration{hash: bcryptOf(t, secret)}
	csaasAuthWorld(t, map[string]*csaasRegistration{tenant: reg})
	session := openSession(t, basicOf(tenant, secret))
	if code := onSession(t, session, "Authorization", basicOf(tenant, secret)); code != http.StatusOK {
		t.Fatalf("PREMISE: HTTP %d before the revocation", code)
	}
	reg.disabled = true
	csaasAuthWorld(t, map[string]*csaasRegistration{tenant: reg})
	if code := onSession(t, session, "Authorization", basicOf(tenant, secret)); code != http.StatusUnauthorized {
		t.Fatalf("HTTP %d after the registration was disabled; want 401 at the next request", code)
	}
}

func TestAnEndedEntitlementEndsItsSessionAtTheNextRequest(t *testing.T) {
	const tenant, secret = "cs_4770_lapsed", "secret-lapsed-4770"
	reg := &csaasRegistration{hash: bcryptOf(t, secret)}
	csaasAuthWorld(t, map[string]*csaasRegistration{tenant: reg})
	session := openSession(t, basicOf(tenant, secret))
	if code := onSession(t, session, "Authorization", basicOf(tenant, secret)); code != http.StatusOK {
		t.Fatalf("PREMISE: HTTP %d before the lapse", code)
	}
	// The registration's lifetime ends and no paid subscription carries it.
	reg.expired = true
	csaasAuthWorld(t, map[string]*csaasRegistration{tenant: reg})
	if code := onSession(t, session, "Authorization", basicOf(tenant, secret)); code != http.StatusUnauthorized {
		t.Fatalf("HTTP %d after the entitlement ended; want 401 at the next request", code)
	}
}

// The comparison cache is keyed on the full credential and the stored hash:
// two secrets under one username are two entries, a rotated secret (a new
// stored hash) is a new key, and a wrong secret is never admitted by a right
// one's entry.
func TestTheSecretMatchCacheIsKeyedOnTheFullCredential(t *testing.T) {
	c := newSecretMatchCache()
	hash := bcryptOf(t, "right")
	if !c.secretMatchesHash("cs_x", hash, "right") || !c.secretMatchesHash("cs_x", hash, "right") {
		t.Fatal("the right secret does not match (or its cached answer changed)")
	}
	if c.secretMatchesHash("cs_x", hash, "wrong") {
		t.Fatal("a wrong secret under the same username matched")
	}
	rotated := bcryptOf(t, "new")
	if c.secretMatchesHash("cs_x", rotated, "right") {
		t.Fatal("the old secret matched the rotated hash")
	}
	if c.secretMatchesHash("cs_y", hash, "wrong") {
		t.Fatal("a wrong secret matched under another tenant")
	}
	if n := len(c.matches) + len(c.mismatches); n != 4 {
		t.Fatalf("%d entries; want one per (tenant, hash, secret)", n)
	}
}

// cacheCredentialedSession caches a session the way initialize builds one:
// through the authentication its credential passes, so a test's later
// request on it re-presents that credential (#4770). It returns the
// Authorization value to send.
func cacheCredentialedSession(t *testing.T, sessionID, tenant, secret string) string {
	t.Helper()
	csaasAuthWorld(t, map[string]*csaasRegistration{tenant: {hash: bcryptOf(t, secret)}})
	authz := basicOf(tenant, secret)
	req, _ := http.NewRequest("POST", "/api/v1/mcp-server", nil)
	req.Header.Set("Authorization", authz)
	s, err := buildMCPSession(req)
	if err != nil || s == nil {
		t.Fatalf("PREMISE: the credential does not authenticate: %v", err)
	}
	now := time.Now()
	s.id, s.createdAt, s.lastUsed, s.authenticatedThisRequest = sessionID, now, now, false
	cacheMCPSession(t, s)
	return authz
}

// The same rules on a real Postgres, as the application role (no superuser,
// no BYPASSRLS), through the registration table and its security-definer
// lookup: the session keeps working while its credential is valid, and the
// next request after a revocation, a rotated secret or the end of the
// registration's lifetime is refused.
func TestEveryRequestOnAnMCPSessionReChecksItsCredential_RealPostgres(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	owner, err := sql.Open("postgres", env.MasterDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	app, err := sql.Open("postgres", env.AppRoleDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	approletest.AssertCurrentUser(t, app, "axonflow_app_role")
	t.Setenv("DEPLOYMENT_MODE", "community-saas")
	prev := authDB
	authDB = app
	t.Cleanup(func() { authDB = prev })

	register := func(tenant, secret string) {
		t.Helper()
		if _, err := owner.Exec(`INSERT INTO community_saas_registrations (tenant_id, secret_hash, secret_prefix, org_id, expires_at)
			VALUES ($1, $2, $3, $1, now() + interval '1 day')`, tenant, bcryptOf(t, secret), secret[:8]); err != nil {
			t.Fatalf("register %s: %v", tenant, err)
		}
	}
	const a, secretA = "cs_4770_pg_a", "secret-pg-a-4770"
	const b, secretB = "cs_4770_pg_b", "secret-pg-b-4770"
	register(a, secretA)
	register(b, secretB)

	session := openSession(t, basicOf(a, secretA))
	steps := []struct {
		name  string
		setup string
		authz []string
		want  int
	}{
		{"the credential re-presented keeps the session working", "", []string{"Authorization", basicOf(a, secretA)}, http.StatusOK},
		{"the session id alone is refused", "", nil, http.StatusUnauthorized},
		{"another tenant's valid credential is refused", "", []string{"Authorization", basicOf(b, secretB)}, http.StatusUnauthorized},
		{"the same username with another secret is refused", "", []string{"Authorization", basicOf(a, "secret-pg-a-wrong")}, http.StatusUnauthorized},
		{"still working after the refusals", "", []string{"Authorization", basicOf(a, secretA)}, http.StatusOK},
		{"a rotated secret ends the session for the old one", `UPDATE community_saas_registrations SET secret_hash = '` + bcryptOf(t, "secret-pg-a-rotated") + `' WHERE tenant_id = '` + a + `'`, []string{"Authorization", basicOf(a, secretA)}, http.StatusUnauthorized},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			if s.setup != "" {
				if _, err := owner.Exec(s.setup); err != nil {
					t.Fatal(err)
				}
			}
			if code := onSession(t, session, s.authz...); code != s.want {
				t.Fatalf("HTTP %d; want %d", code, s.want)
			}
		})
	}

	// A disabled registration (the operator's revocation) and a registration
	// whose lifetime ended, each on a session of its own.
	for _, c := range []struct{ name, tenant, secret, revoke string }{
		{"a disabled registration ends its session", "cs_4770_pg_disabled", "secret-pg-disabled", `UPDATE community_saas_registrations SET disabled_at = now() WHERE tenant_id = $1`},
		{"an ended registration lifetime ends its session", "cs_4770_pg_lapsed", "secret-pg-lapsed", `UPDATE community_saas_registrations SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1`},
	} {
		t.Run(c.name, func(t *testing.T) {
			register(c.tenant, c.secret)
			s := openSession(t, basicOf(c.tenant, c.secret))
			if code := onSession(t, s, "Authorization", basicOf(c.tenant, c.secret)); code != http.StatusOK {
				t.Fatalf("PREMISE: HTTP %d before", code)
			}
			if _, err := owner.Exec(c.revoke, c.tenant); err != nil {
				t.Fatal(err)
			}
			if code := onSession(t, s, "Authorization", basicOf(c.tenant, c.secret)); code != http.StatusUnauthorized {
				t.Fatalf("HTTP %d at the next request; want 401", code)
			}
		})
	}
}

// A request on a session is counted ONCE by the per-minute limiter: its
// authentication (Authenticate) counts it, and the session's view says so, so
// the tools/call limit reads the count rather than taking it again (#4261). A
// Free tenant (25/min) is not refused at about its 13th call on a session.
// CONTROL: the limit still binds.
func TestARequestOnASessionIsCountedOnceByTheMinuteLimit(t *testing.T) {
	pinMinuteLimits(t)
	const tenant, secret = "cs_4770_rate", "secret-rate-4770"
	useRateLimitKey(t, tenant)
	stubDailyChecker(t, func(context.Context, string, int, *sql.DB) error { return nil })
	csaasAuthWorld(t, map[string]*csaasRegistration{tenant: {hash: bcryptOf(t, secret)}})
	authz := basicOf(tenant, secret)
	session := openSession(t, authz) // counted: 1
	call := func(i int) int {
		w := mcpServerPost(t, setupMCPServerRouter(), "tools/call", fmt.Sprintf("rate-%d", i),
			map[string]interface{}{"name": "check_policy", "arguments": map[string]interface{}{"connector_type": "rte", "statement": "ls"}},
			mcpSessionHeaderKey, session, "Authorization", authz)
		return w.Code
	}
	for i := 1; i <= 18; i++ { // counted: 2..19, well under 25
		if code := call(i); code == http.StatusTooManyRequests {
			t.Fatalf("call %d on the session was refused 429; a request is counted twice", i)
		}
	}
	refused := false
	for i := 19; i <= 24 && !refused; i++ { // counted: 20..25... the limit binds past 25
		refused = call(i) == http.StatusTooManyRequests
	}
	for i := 25; i <= 30 && !refused; i++ {
		refused = call(i) == http.StatusTooManyRequests
	}
	if !refused {
		t.Fatal("CONTROL: 31 requests in a minute were never refused; the limiter is not live in this test")
	}
}

// A FLOOD OF WRONG SECRETS CANNOT PUSH OUT A REAL CREDENTIAL (#4772 review).
// Mismatches live in their own smaller map, at most a few per tenant, so tens
// of thousands of wrong secrets, under one username or under many, leave a
// legitimate match cached; and a full map evicts a fraction, never everything.
func TestAFloodOfWrongSecretsCannotPushOutARealCredential(t *testing.T) {
	c := newSecretMatchCache()
	compared := 0
	c.compare = func(storedHash, secret string) bool { compared++; return secret == "right" }
	if !c.secretMatchesHash("cs_real", "h", "right") {
		t.Fatal("PREMISE: the right secret does not match")
	}
	for i := 0; i < 20000; i++ { // one username, many secrets
		c.secretMatchesHash("cs_real", "h", fmt.Sprintf("guess-%d", i))
	}
	for i := 0; i < 40000; i++ { // many usernames
		c.secretMatchesHash(fmt.Sprintf("cs_flood_%d", i), "h", "wrong")
	}
	if len(c.matches) != 1 {
		t.Fatalf("%d match entries after the flood; a mismatch must never take a place in the match map", len(c.matches))
	}
	if len(c.mismatches) > secretMismatchMaxEntries {
		t.Fatalf("%d mismatch entries; the map is capped at %d", len(c.mismatches), secretMismatchMaxEntries)
	}
	if c.mismatchesByTenant["cs_real"] > secretMismatchPerTenant {
		t.Fatalf("one username holds %d mismatch entries; want at most %d", c.mismatchesByTenant["cs_real"], secretMismatchPerTenant)
	}
	before := compared
	if !c.secretMatchesHash("cs_real", "h", "right") || compared != before {
		t.Fatalf("after the flood the real credential cost %d comparison(s); want it still cached", compared-before)
	}
	// The per-tenant count stays in step with the map.
	total := 0
	for _, n := range c.mismatchesByTenant {
		total += n
	}
	if total != len(c.mismatches) {
		t.Fatalf("per-tenant counts sum to %d, the map holds %d", total, len(c.mismatches))
	}
}

func TestAFullMatchMapEvictsAFractionNotEverything(t *testing.T) {
	c := newSecretMatchCache()
	c.compare = func(string, string) bool { return true }
	for i := 0; i < secretMatchMaxEntries+1; i++ {
		c.secretMatchesHash(fmt.Sprintf("cs_%d", i), "h", "s")
	}
	if n := len(c.matches); n > secretMatchMaxEntries || n < secretMatchMaxEntries*8/10 {
		t.Fatalf("%d match entries after one insert past the cap of %d; want a fraction evicted, not all", n, secretMatchMaxEntries)
	}
}

// A VALID credential for another identity than the session's is refused 401
// with its own message, so the client knows to open a session rather than fix
// its credential; an INVALID credential keeps the plain authentication refusal.
func TestAValidCredentialForAnotherIdentityIsToldToReinitialize(t *testing.T) {
	const tenantA, secretA = "cs_4770_msg_a", "secret-msg-a"
	const tenantB, secretB = "cs_4770_msg_b", "secret-msg-b"
	csaasAuthWorld(t, map[string]*csaasRegistration{tenantA: {hash: bcryptOf(t, secretA)}, tenantB: {hash: bcryptOf(t, secretB)}})
	session := openSession(t, basicOf(tenantA, secretA))
	answer := func(authz string) (int, string) {
		w := mcpServerPost(t, setupMCPServerRouter(), "tools/list", "msg-4770", nil, mcpSessionHeaderKey, session, "Authorization", authz)
		var body struct {
			Error *struct{ Message string } `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if body.Error == nil {
			return w.Code, ""
		}
		return w.Code, body.Error.Message
	}
	if code, msg := answer(basicOf(tenantB, secretB)); code != http.StatusUnauthorized || msg != "credential does not match this session; re-initialize" {
		t.Fatalf("another tenant's valid credential: HTTP %d %q; want 401 with the re-initialize message", code, msg)
	}
	if code, msg := answer(basicOf(tenantA, "not-the-secret")); code != http.StatusUnauthorized || msg != "Authentication required" {
		t.Fatalf("a wrong secret: HTTP %d %q; want 401 Authentication required", code, msg)
	}
	if code, _ := answer(basicOf(tenantA, secretA)); code != http.StatusOK {
		t.Fatalf("CONTROL: the session's own credential: HTTP %d; want 200", code)
	}
}

// An expired mismatch gives its tenant's slot back at once (#4772 final
// check): a tenant whose eight mismatch entries expired is not held at its cap
// until the whole map fills, so a device credential (compared against its
// registration's hash first) is cached again instead of paying bcrypt on every
// request. The same holds for an expired match.
func TestAnExpiredEntryGivesItsTenantsSlotBackAtOnce(t *testing.T) {
	c := newSecretMatchCache()
	clock := time.Now()
	c.now = func() time.Time { return clock }
	compared := 0
	c.compare = func(storedHash, secret string) bool { compared++; return secret == "right" }
	for i := 0; i < secretMismatchPerTenant; i++ {
		c.secretMatchesHash("cs_device", "registration-hash", fmt.Sprintf("device-%d", i))
	}
	c.secretMatchesHash("cs_device", "h", "right")
	if c.mismatchesByTenant["cs_device"] != secretMismatchPerTenant {
		t.Fatalf("PREMISE: the tenant holds %d mismatch entries; want its cap %d", c.mismatchesByTenant["cs_device"], secretMismatchPerTenant)
	}
	clock = clock.Add(secretMatchTTL + time.Minute)
	// A new device mismatch is cached at once (the tenant's expired share is
	// given back), and a repeat of it runs no comparison.
	c.secretMatchesHash("cs_device", "registration-hash", "device-new")
	before := compared
	if c.secretMatchesHash("cs_device", "registration-hash", "device-new") || compared != before {
		t.Fatalf("a repeat of the new device mismatch ran %d comparison(s); want it cached once the expired slots were reclaimed", compared-before)
	}
	// An expired match is reclaimed on its next read and comes back fresh.
	if !c.secretMatchesHash("cs_device", "h", "right") {
		t.Fatal("the right secret no longer matches")
	}
	before = compared
	if !c.secretMatchesHash("cs_device", "h", "right") || compared != before {
		t.Fatal("the refreshed match was not cached")
	}
	// An expired mismatch read again is reclaimed and re-cached: its tenant's
	// count does not grow past the entries it holds.
	c.secretMatchesHash("cs_device", "registration-hash", "device-new")
	if c.mismatchesByTenant["cs_device"] != len(c.mismatchKeys["cs_device"]) {
		t.Fatalf("the tenant's count %d and key list %d disagree", c.mismatchesByTenant["cs_device"], len(c.mismatchKeys["cs_device"]))
	}
	total := 0
	for _, n := range c.mismatchesByTenant {
		total += n
	}
	if total != len(c.mismatches) {
		t.Fatalf("per-tenant counts sum to %d, the map holds %d", total, len(c.mismatches))
	}
}
