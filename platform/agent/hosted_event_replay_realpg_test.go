// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// #4809: an exact replay of an admitted event ID was admitted before both
// limits and never counted, so one event ID ran /api/request without limit,
// past the per-minute limit, and in every later month. These tests drive the
// reservation against real PostgreSQL with migrations 189 and 191 applied and
// the session role set to the non-superuser, non-BYPASSRLS app role, so the
// grants (SELECT, INSERT, DELETE; no UPDATE) and the tenant RLS policy are the
// production ones.

const replayTenant = "cs_replay_a"

type replayFixture struct {
	t  *testing.T
	db *sql.DB
}

func newReplayFixture(t *testing.T) *replayFixture {
	t.Helper()
	if os.Getenv("TEST_PG_INTEGRATION") != "1" {
		t.Skip("set TEST_PG_INTEGRATION=1 to run real-PG integration tests (requires docker)")
	}
	setReplayMeterKeys(t, "k1", "")
	pgURL, cleanup := startPostgresContainer(t)
	t.Cleanup(cleanup)
	db, err := sql.Open("postgres", pgURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// One connection, so the session role set below applies to every
	// transaction the reservation opens.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, stmt := range []string{
		`CREATE ROLE axonflow_app_role NOLOGIN NOSUPERUSER NOBYPASSRLS`,
		`CREATE ROLE axonflow_platform_admin NOLOGIN NOSUPERUSER BYPASSRLS`,
		`GRANT axonflow_app_role, axonflow_platform_admin TO CURRENT_USER`,
		`CREATE TABLE community_saas_registrations (tenant_id VARCHAR(255) PRIMARY KEY)`,
		`INSERT INTO community_saas_registrations (tenant_id) VALUES ('cs_replay_a'), ('cs_replay_b')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	applyMigrationFile(t, db, "../../migrations/community-saas/189_hosted_subscriptions.sql")
	applyMigrationFile(t, db, "../../migrations/community-saas/191_hosted_billing_rls.sql")
	f := &replayFixture{t: t, db: db}
	f.asApp()
	return f
}

func setReplayMeterKeys(t *testing.T, current, previous string) {
	t.Helper()
	key := func(id string) string {
		return id + ":" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(id, 40)[:40]))
	}
	t.Setenv(hostedMeterKeyEnv, key(current))
	if previous == "" {
		t.Setenv(hostedMeterPreviousKeyEnv, "")
	} else {
		t.Setenv(hostedMeterPreviousKeyEnv, key(previous))
	}
}

func (f *replayFixture) asApp() {
	f.t.Helper()
	if _, err := f.db.Exec(`SET ROLE axonflow_app_role`); err != nil {
		f.t.Fatal(err)
	}
	var super, bypass bool
	if err := f.db.QueryRow(`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypass); err != nil {
		f.t.Fatal(err)
	}
	if super || bypass {
		f.t.Fatalf("reservation must run as a non-superuser, non-BYPASSRLS role (super=%v bypass=%v)", super, bypass)
	}
}

// admin runs stmt outside the app role (the test's own setup and back-dating).
func (f *replayFixture) admin(stmt string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(`RESET ROLE`); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.Exec(stmt, args...); err != nil {
		f.t.Fatalf("admin %q: %v", stmt, err)
	}
	f.asApp()
}

func (f *replayFixture) rows(where string, args ...any) int {
	f.t.Helper()
	if _, err := f.db.Exec(`RESET ROLE`); err != nil {
		f.t.Fatal(err)
	}
	defer f.asApp()
	var n int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM hosted_governance_events WHERE `+where, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *replayFixture) reserve(id, body string, limit, minute int64, policy hostedReplayPolicy) (bool, error) {
	f.t.Helper()
	key, err := hostedEventKeyOf(id)
	if err != nil {
		f.t.Fatal(err)
	}
	fp, err := hostedMeterFingerprintOf([]byte("POST"), []byte("/api/request"), []byte(body))
	if err != nil {
		f.t.Fatal(err)
	}
	return reserveHostedGovernanceEventWithBurst(context.Background(), f.db, replayTenant, key, fp, limit, minute, policy)
}

func (f *replayFixture) mustAdmit(label, id, body string, limit, minute int64, policy hostedReplayPolicy) {
	f.t.Helper()
	ok, err := f.reserve(id, body, limit, minute, policy)
	if err != nil || !ok {
		f.t.Fatalf("%s: reserve(%q) = %v, %v; want admitted", label, id, ok, err)
	}
}

func TestHostedExecutionReplayIsRefusedAndANewEventIDIsMeteredRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmit("first", "exec-1", "prompt", 5, 0, hostedReplayRefused)
	for i := range 3 {
		ok, err := f.reserve("exec-1", "prompt", 5, 0, hostedReplayRefused)
		if ok || !errors.Is(err, errHostedEventAlreadyProcessed) {
			t.Fatalf("replay %d of an executed event = %v, %v; want errHostedEventAlreadyProcessed", i, ok, err)
		}
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 1 {
		t.Fatalf("refused replays changed the meter: rows = %d, want 1", got)
	}
	// The client's retry with a NEW event ID after the 409 is a new, metered
	// event (master on #4809).
	f.mustAdmit("retry with a new id", "exec-2", "prompt", 5, 0, hostedReplayRefused)
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 2 {
		t.Fatalf("a new event id after the 409 was not metered: rows = %d, want 2", got)
	}
	// Above the limit the replay is still refused, never run.
	f.mustAdmit("third", "exec-3", "prompt", 3, 0, hostedReplayRefused)
	if ok, err := f.reserve("exec-4", "prompt", 3, 0, hostedReplayRefused); ok || err != nil {
		t.Fatalf("new event above the limit = %v, %v; want refused", ok, err)
	}
	if ok, err := f.reserve("exec-1", "prompt", 3, 0, hostedReplayRefused); ok || !errors.Is(err, errHostedEventAlreadyProcessed) {
		t.Fatalf("replay above the limit = %v, %v; want errHostedEventAlreadyProcessed", ok, err)
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 3 {
		t.Fatalf("rows above the limit = %d, want 3 (the refused new event leaves none)", got)
	}
}

func TestHostedExecutionReplayIsRefusedOnEveryExecutingRoute(t *testing.T) {
	post := func(path string) *http.Request { return httptest.NewRequest(http.MethodPost, path, nil) }
	for _, path := range []string{"/api/request", "/mcp/resources/query", "/mcp/tools/execute"} {
		if got := hostedReplayPolicyForRequest(post(path)); got != hostedReplayRefused {
			t.Fatalf("%s replay policy = %v, want hostedReplayRefused", path, got)
		}
	}
	for _, path := range []string{"/api/policy/pre-check", "/api/v1/decide", "/api/v1/mcp/check-input", "/api/v1/mcp/check-output"} {
		if got := hostedReplayPolicyForRequest(post(path)); got != hostedReplayIdempotent {
			t.Fatalf("%s replay policy = %v, want hostedReplayIdempotent", path, got)
		}
	}
	// The seven routes metered before #4835 stay metered; the census
	// (hosted_route_census_test.go) covers every other route.
	for _, path := range []string{"/api/request", "/api/policy/pre-check", "/api/v1/decide",
		"/api/v1/mcp/check-input", "/api/v1/mcp/check-output", "/mcp/resources/query", "/mcp/tools/execute"} {
		if !isMeteredHostedGovernanceRequest(post(path)) {
			t.Fatalf("%s is no longer metered; update this census", path)
		}
	}
}

func TestHostedEvaluationReplayIsIdempotentUnderTheLimitRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmit("first", "eval-1", "check", 5, 0, hostedReplayIdempotent)
	for i := range 20 {
		f.mustAdmit(fmt.Sprintf("replay %d", i), "eval-1", "check", 5, 0, hostedReplayIdempotent)
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 1 {
		t.Fatalf("an idempotent replay wrote a row: rows = %d, want 1", got)
	}
	ok, err := f.reserve("eval-1", "changed", 5, 0, hostedReplayIdempotent)
	if ok || !errors.Is(err, errHostedEventIDConflict) {
		t.Fatalf("changed-body replay = %v, %v; want errHostedEventIDConflict", ok, err)
	}
}

func TestHostedEvaluationReplayIsRefusedOnceTheAllowanceIsUsedRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmit("first", "eval-1", "check", 2, 0, hostedReplayIdempotent)
	f.mustAdmit("second", "eval-2", "check", 2, 0, hostedReplayIdempotent)
	if ok, err := f.reserve("eval-3", "check", 2, 0, hostedReplayIdempotent); ok || err != nil {
		t.Fatalf("new event at the limit = %v, %v; want refused", ok, err)
	}
	// The month's allowance is used: the replay is refused like any request.
	if ok, err := f.reserve("eval-1", "check", 2, 0, hostedReplayIdempotent); ok || err != nil {
		t.Fatalf("replay with the allowance used = %v, %v; want refused (false, nil)", ok, err)
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 2 {
		t.Fatalf("rows = %d, want 2", got)
	}
}

func TestHostedEvaluationReplayGoesThroughTheMinuteLimitRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmit("first", "burst-1", "check", 100, 2, hostedReplayIdempotent)
	f.mustAdmit("replay inside the limit", "burst-1", "check", 100, 2, hostedReplayIdempotent)
	f.mustAdmit("second", "burst-2", "check", 100, 2, hostedReplayIdempotent)
	ok, err := f.reserve("burst-1", "check", 100, 2, hostedReplayIdempotent)
	if ok || !errors.Is(err, errHostedMinuteLimitReached) {
		t.Fatalf("replay past the minute limit = %v, %v; want errHostedMinuteLimitReached", ok, err)
	}
	// Outside the minute window the replay is admitted again.
	f.admin(`UPDATE hosted_governance_events SET occurred_at = NOW() - INTERVAL '2 minutes' WHERE tenant_id = $1`, replayTenant)
	f.mustAdmit("replay after the window", "burst-1", "check", 100, 2, hostedReplayIdempotent)
}

func TestHostedReplayAcrossAMonthBoundaryIsANewEventOfTheNewMonthRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	lastMonth := `date_trunc('month', NOW()) - INTERVAL '3 days'`
	f.mustAdmit("october event", "month-1", "check", 1, 0, hostedReplayIdempotent)
	f.admin(`UPDATE hosted_governance_events SET occurred_at = `+lastMonth+` WHERE tenant_id = $1 AND event_id = 'month-1'`, replayTenant)

	// Counts against the new month.
	f.mustAdmit("november replay", "month-1", "check", 1, 0, hostedReplayIdempotent)
	if got := f.rows(`tenant_id = $1 AND event_id = 'month-1' AND occurred_at >= date_trunc('month', NOW())`, replayTenant); got != 1 {
		t.Fatalf("a cross-month replay was not counted in the new month (rows this month = %d)", got)
	}
	if ok, err := f.reserve("month-2", "check", 1, 0, hostedReplayIdempotent); ok || err != nil {
		t.Fatalf("the cross-month replay did not use the new month's allowance: new event = %v, %v", ok, err)
	}

	// Refused over the new month's limit, and the earlier row is kept as it was.
	f.admin(`DELETE FROM hosted_governance_events WHERE tenant_id = $1`, replayTenant)
	f.mustAdmit("october event", "month-3", "check", 1, 0, hostedReplayIdempotent)
	f.admin(`UPDATE hosted_governance_events SET occurred_at = `+lastMonth+` WHERE tenant_id = $1`, replayTenant)
	f.mustAdmit("november event", "month-4", "check", 1, 0, hostedReplayIdempotent)
	if ok, err := f.reserve("month-3", "check", 1, 0, hostedReplayIdempotent); ok || err != nil {
		t.Fatalf("cross-month replay over the new month's limit = %v, %v; want refused", ok, err)
	}
	if got := f.rows(`tenant_id = $1 AND event_id = 'month-3' AND occurred_at < date_trunc('month', NOW())`, replayTenant); got != 1 {
		t.Fatalf("a refused cross-month replay lost or re-dated the earlier row (rows = %d)", got)
	}

	// An executing route never runs it, in any month.
	if ok, err := f.reserve("month-3", "check", 10, 0, hostedReplayRefused); ok || !errors.Is(err, errHostedEventAlreadyProcessed) {
		t.Fatalf("cross-month execution replay = %v, %v; want errHostedEventAlreadyProcessed", ok, err)
	}
}

func TestHostedReplayOfARowNoConfiguredKeyWroteIsUnverifiableRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	// Written before the keyed fingerprint: an untagged hash.
	f.admin(`INSERT INTO hosted_governance_events (tenant_id, event_id, request_fingerprint) VALUES ($1, 'pre-keyed', repeat('a', 64))`, replayTenant)
	// Written under k0, whose _PREVIOUS slot has since been cleared.
	setReplayMeterKeys(t, "k0", "")
	f.mustAdmit("under k0", "rotated", "check", 10, 0, hostedReplayIdempotent)
	setReplayMeterKeys(t, "k1", "")
	for _, id := range []string{"pre-keyed", "rotated"} {
		for _, policy := range []hostedReplayPolicy{hostedReplayIdempotent, hostedReplayRefused} {
			if ok, err := f.reserve(id, "check", 10, 0, policy); ok || !errors.Is(err, errHostedEventIDUnverifiable) {
				t.Fatalf("%s (policy %v) = %v, %v; want errHostedEventIDUnverifiable", id, policy, ok, err)
			}
		}
	}
	// With k0 back as the previous key the row is comparable again: the same
	// request is a replay and a different one is a true conflict.
	setReplayMeterKeys(t, "k1", "k0")
	f.mustAdmit("replay under the previous key", "rotated", "check", 10, 0, hostedReplayIdempotent)
	if ok, err := f.reserve("rotated", "other", 10, 0, hostedReplayIdempotent); ok || !errors.Is(err, errHostedEventIDConflict) {
		t.Fatalf("different request under a configured key = %v, %v; want errHostedEventIDConflict", ok, err)
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 2 {
		t.Fatalf("rows = %d, want 2", got)
	}
}

func TestHostedEventIDsOverTheColumnWidthAreKeyedNotTruncatedRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	prefix := strings.Repeat("p", hostedEventIDMaxBytes)
	longA, longB := prefix+"-request-a", prefix+"-request-b"
	f.mustAdmit("long a", longA, "check-a", 10, 0, hostedReplayIdempotent)
	// Under truncation B was A's row with a different body: a false conflict.
	f.mustAdmit("long b", longB, "check-b", 10, 0, hostedReplayIdempotent)
	if got := f.rows(`tenant_id = $1 AND event_id LIKE 'hk:k1:%' AND length(event_id) <= 255`, replayTenant); got != 2 {
		t.Fatalf("long ids were not stored as two keyed ids: rows = %d", got)
	}
	f.mustAdmit("long a replay", longA, "check-a", 10, 0, hostedReplayIdempotent)
	// A rotation keeps a long id's row reachable through the previous key.
	setReplayMeterKeys(t, "k2", "k1")
	f.mustAdmit("long a replay after rotation", longA, "check-a", 10, 0, hostedReplayIdempotent)
	if ok, err := f.reserve(longA, "check-a", 10, 0, hostedReplayRefused); ok || !errors.Is(err, errHostedEventAlreadyProcessed) {
		t.Fatalf("long id execution replay after rotation = %v, %v; want errHostedEventAlreadyProcessed", ok, err)
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 2 {
		t.Fatalf("rows after the rotation = %d, want 2", got)
	}
}

func TestHostedEventIDsWithinTheColumnWidthStayByteIdenticalRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	exact := strings.Repeat("e", hostedEventIDMaxBytes)
	fp, err := hostedMeterFingerprintOf([]byte("POST"), []byte("/api/request"), []byte("check"))
	if err != nil {
		t.Fatal(err)
	}
	// A row as a pre-#4809 build wrote it: the raw id.
	f.admin(`INSERT INTO hosted_governance_events (tenant_id, event_id, request_fingerprint) VALUES ($1, $2, $3), ($1, 'short-legacy', $3)`,
		replayTenant, exact, fp.current)
	for _, id := range []string{exact, "short-legacy"} {
		key, err := hostedEventKeyOf(id)
		if err != nil || key.current != id || len(key.alternates) != 0 {
			t.Fatalf("hostedEventKeyOf(%d bytes) = %+v, %v; want the id itself", len(id), key, err)
		}
		f.mustAdmit("legacy row replay", id, "check", 10, 0, hostedReplayIdempotent)
	}
	if got := f.rows(`tenant_id = $1`, replayTenant); got != 2 {
		t.Fatalf("a legacy row did not match its replay: rows = %d, want 2", got)
	}
}

func TestHostedRefusedNewEventLeavesNoRowSoItsRetryIsNewRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmit("first", "r-1", "prompt", 1, 0, hostedReplayRefused)
	if ok, err := f.reserve("r-2", "prompt", 1, 0, hostedReplayRefused); ok || err != nil {
		t.Fatalf("over the limit = %v, %v; want refused", ok, err)
	}
	if got := f.rows(`tenant_id = $1 AND event_id = 'r-2'`, replayTenant); got != 0 {
		t.Fatalf("a refused new event left a row")
	}
	f.admin(`DELETE FROM hosted_governance_events WHERE tenant_id = $1 AND event_id = 'r-1'`, replayTenant)
	f.mustAdmit("retry after room frees", "r-2", "prompt", 1, 0, hostedReplayRefused)
}

// #4809 (master R3 Low 2): the reservation of a route that runs work is
// released only when the handler refuses with a service fault before the
// orchestrator answered. A policy refusal (4xx) and anything after the
// forward keep it.
func TestHostedReservationIsReleasedOnlyForAnUnrunServiceFaultRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	run := func(id string, status int, forwarded bool) int {
		t.Helper()
		f.mustAdmit("reserve "+id, id, "prompt", 10, 0, hostedReplayRefused)
		res := &hostedEventReservation{db: f.db, tenantID: replayTenant, eventID: id}
		w, release := res.guard(context.Background(), httptest.NewRecorder())
		if forwarded {
			res.markForwarded()
		}
		w.WriteHeader(status)
		release()
		return f.rows(`tenant_id = $1 AND event_id = $2`, replayTenant, id)
	}
	if got := run("svc-503", http.StatusServiceUnavailable, false); got != 0 {
		t.Fatalf("a 503 before the forward kept the reservation (rows=%d)", got)
	}
	if got := run("svc-500", http.StatusInternalServerError, false); got != 0 {
		t.Fatalf("a 500 before the forward kept the reservation (rows=%d)", got)
	}
	if got := run("policy-403", http.StatusForbidden, false); got != 1 {
		t.Fatalf("a policy refusal released the reservation (rows=%d); a decision was made", got)
	}
	if got := run("after-forward-502", http.StatusBadGateway, true); got != 1 {
		t.Fatalf("a fault after the orchestrator answered released the reservation (rows=%d)", got)
	}
	if got := run("ok-200", http.StatusOK, true); got != 1 {
		t.Fatalf("a served request released its reservation (rows=%d)", got)
	}
	// The released event's retry under the same id is a new reservation.
	f.mustAdmit("retry after release", "svc-503", "prompt", 10, 0, hostedReplayRefused)
}
