// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// #4835 PR-B: a multi-evaluation request (AuthZEN's plural envelope) is N
// governed events for N entries, reserved in ONE transaction, all or none.
// These tests drive reserveHostedGovernanceEventBatch against real PostgreSQL
// as the app role (newReplayFixture), so the grants and the RLS policy are the
// production ones.

// batchEvents builds the events of a batch the way the AuthZEN handler does:
// entry i under base + "#<i>", each fingerprinted over its own body.
func (f *replayFixture) batchEvents(base string, bodies ...string) []hostedBatchEvent {
	f.t.Helper()
	key, err := hostedEventKeyOf(base)
	if err != nil {
		f.t.Fatal(err)
	}
	events := make([]hostedBatchEvent, 0, len(bodies))
	for i, body := range bodies {
		id, err := key.entry(i)
		if err != nil {
			f.t.Fatal(err)
		}
		fp, err := hostedMeterFingerprintOf([]byte("POST"), []byte(authzenHandlerPath), []byte("authzen-evaluation"), []byte(body))
		if err != nil {
			f.t.Fatal(err)
		}
		events = append(events, hostedBatchEvent{id: id, fingerprint: fp})
	}
	return events
}

func (f *replayFixture) reserveBatch(base string, limit, minute int64, bodies ...string) (bool, error) {
	f.t.Helper()
	return reserveHostedGovernanceEventBatch(context.Background(), f.db, replayTenant, f.batchEvents(base, bodies...), limit, minute)
}

func (f *replayFixture) mustAdmitBatch(label, base string, limit, minute int64, bodies ...string) {
	f.t.Helper()
	if ok, err := f.reserveBatch(base, limit, minute, bodies...); !ok || err != nil {
		f.t.Fatalf("%s: reserveBatch(%q, %d entries) = %v, %v; want admitted", label, base, len(bodies), ok, err)
	}
}

func (f *replayFixture) tenantRows() int {
	f.t.Helper()
	return f.rows(`tenant_id = $1`, replayTenant)
}

func TestHostedBatchOfNNewEntriesInsertsNRowsRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmitBatch("batch of three", "az-1", 10, 0, "e0", "e1", "e2")
	if got := f.tenantRows(); got != 3 {
		t.Fatalf("a batch of three inserted %d rows, want 3 (one event per entry)", got)
	}
	for i := range 3 {
		id := fmt.Sprintf("az-1#%d", i)
		if got := f.rows(`tenant_id = $1 AND event_id = $2`, replayTenant, id); got != 1 {
			t.Fatalf("entry %d is not stored under %q (rows=%d)", i, id, got)
		}
	}
	// The request's own id holds no row: every entry carries its suffix.
	if got := f.rows(`tenant_id = $1 AND event_id = 'az-1'`, replayTenant); got != 0 {
		t.Fatalf("the unsuffixed request id holds %d rows", got)
	}
}

func TestHostedReplayedBatchInsertsNothingAndIsAdmittedRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmitBatch("first", "az-r", 10, 0, "e0", "e1", "e2")
	for i := range 5 {
		f.mustAdmitBatch(fmt.Sprintf("replay %d", i), "az-r", 10, 0, "e0", "e1", "e2")
	}
	if got := f.tenantRows(); got != 3 {
		t.Fatalf("replays of a batch wrote rows: %d, want 3", got)
	}
}

func TestHostedMixedBatchInsertsOnlyItsNewEntriesRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmitBatch("two entries", "az-m", 10, 0, "e0", "e1")
	// The same request id, the first two entries unchanged, two more added.
	f.mustAdmitBatch("four entries", "az-m", 10, 0, "e0", "e1", "e2", "e3")
	if got := f.tenantRows(); got != 4 {
		t.Fatalf("a mixed batch stored %d rows, want 4 (two replays, two new)", got)
	}
}

func TestHostedBatchCrossingTheAllowanceInsertsNoneRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmit("an earlier single event", "single-1", "check", 5, 0, hostedReplayIdempotent)
	f.mustAdmitBatch("two entries", "az-a", 5, 0, "e0", "e1")
	// Three rows used of five: a batch of three would make six.
	if ok, err := f.reserveBatch("az-b", 5, 0, "e0", "e1", "e2"); ok || err != nil {
		t.Fatalf("a batch past the allowance = %v, %v; want refused (false, nil)", ok, err)
	}
	if got := f.rows(`tenant_id = $1 AND event_id LIKE 'az-b#%'`, replayTenant); got != 0 {
		t.Fatalf("a refused batch kept %d of its rows; it is all or none", got)
	}
	if got := f.tenantRows(); got != 3 {
		t.Fatalf("rows after the refused batch = %d, want 3", got)
	}
	// Two still fit.
	f.mustAdmitBatch("a batch that fits", "az-c", 5, 0, "e0", "e1")
	if got := f.tenantRows(); got != 5 {
		t.Fatalf("rows after the fitting batch = %d, want 5", got)
	}
	// Exactly at the allowance, a batch of this month's replays is refused,
	// like a single replay.
	if ok, err := f.reserveBatch("az-c", 5, 0, "e0", "e1"); ok || err != nil {
		t.Fatalf("a replay-only batch with the allowance used = %v, %v; want refused (false, nil)", ok, err)
	}
	if got := f.tenantRows(); got != 5 {
		t.Fatalf("a refused replay changed the meter: %d rows", got)
	}
}

func TestHostedBatchWithAConflictingEntryIsRefusedWholeRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmitBatch("first", "az-x", 10, 0, "e0", "e1")
	// Entry 1 changed under the same id; entries 2 and 3 are new.
	ok, err := f.reserveBatch("az-x", 10, 0, "e0", "CHANGED", "e2", "e3")
	if ok || !errors.Is(err, errHostedEventIDConflict) {
		t.Fatalf("a batch with a changed entry = %v, %v; want errHostedEventIDConflict", ok, err)
	}
	if got := f.tenantRows(); got != 2 {
		t.Fatalf("a refused conflicting batch inserted rows: %d, want 2", got)
	}
	// A stored value no configured key wrote is unverifiable, for the whole batch.
	f.admin(`INSERT INTO hosted_governance_events (tenant_id, event_id, request_fingerprint) VALUES ($1, 'az-u#1', repeat('a', 64))`, replayTenant)
	ok, err = f.reserveBatch("az-u", 10, 0, "e0", "e1", "e2")
	if ok || !errors.Is(err, errHostedEventIDUnverifiable) {
		t.Fatalf("a batch with an untagged stored entry = %v, %v; want errHostedEventIDUnverifiable", ok, err)
	}
	if got := f.tenantRows(); got != 3 {
		t.Fatalf("a refused unverifiable batch inserted rows: %d, want 3", got)
	}
}

func TestHostedBatchGoesThroughTheMinuteWindowRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	f.mustAdmitBatch("two entries", "az-w", 100, 3, "e0", "e1")
	// Two rows in the window, burst three: two new rows would make four.
	ok, err := f.reserveBatch("az-w2", 100, 3, "e0", "e1")
	if ok || !errors.Is(err, errHostedMinuteLimitReached) {
		t.Fatalf("a batch past the minute window = %v, %v; want errHostedMinuteLimitReached", ok, err)
	}
	if got := f.tenantRows(); got != 2 {
		t.Fatalf("a batch refused by the minute window kept rows: %d, want 2", got)
	}
	f.mustAdmitBatch("one entry fits", "az-w3", 100, 3, "e0")
	// The window is full: a batch of replays alone is refused like a single replay.
	ok, err = f.reserveBatch("az-w", 100, 3, "e0", "e1")
	if ok || !errors.Is(err, errHostedMinuteLimitReached) {
		t.Fatalf("a replay-only batch with the window full = %v, %v; want errHostedMinuteLimitReached", ok, err)
	}
	f.admin(`UPDATE hosted_governance_events SET occurred_at = NOW() - INTERVAL '2 minutes' WHERE tenant_id = $1`, replayTenant)
	f.mustAdmitBatch("after the window", "az-w2", 100, 3, "e0", "e1")
}

func TestHostedBatchReplayFromAnEarlierMonthIsReDatedRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	lastMonth := `date_trunc('month', NOW()) - INTERVAL '3 days'`
	thisMonth := `occurred_at >= date_trunc('month', NOW())`
	f.mustAdmitBatch("october batch", "az-mo", 3, 0, "e0", "e1")
	f.admin(`UPDATE hosted_governance_events SET occurred_at = `+lastMonth+` WHERE tenant_id = $1`, replayTenant)
	// Two replays of last month's entries and one new entry: three events of
	// this month, so the allowance of three is used.
	f.mustAdmitBatch("november batch", "az-mo", 3, 0, "e0", "e1", "e2")
	if got := f.rows(`tenant_id = $1 AND event_id LIKE 'az-mo#%' AND `+thisMonth, replayTenant); got != 3 {
		t.Fatalf("last month's replayed entries were not re-dated: rows this month = %d, want 3", got)
	}
	if got := f.tenantRows(); got != 3 {
		t.Fatalf("re-dating duplicated rows: %d, want 3", got)
	}
	if ok, err := f.reserveBatch("az-mo-new", 3, 0, "e0"); ok || err != nil {
		t.Fatalf("the re-dated replays did not use this month's allowance: new batch = %v, %v", ok, err)
	}

	// Over this month's limit the re-dated replay is refused, and last
	// month's row stays as it was.
	f.admin(`DELETE FROM hosted_governance_events WHERE tenant_id = $1`, replayTenant)
	f.mustAdmitBatch("october batch", "az-old", 1, 0, "e0")
	f.admin(`UPDATE hosted_governance_events SET occurred_at = `+lastMonth+` WHERE tenant_id = $1`, replayTenant)
	f.mustAdmit("november event", "single-nov", "check", 1, 0, hostedReplayIdempotent)
	if ok, err := f.reserveBatch("az-old", 1, 0, "e0"); ok || err != nil {
		t.Fatalf("a re-dated replay over this month's limit = %v, %v; want refused", ok, err)
	}
	if got := f.rows(`tenant_id = $1 AND event_id = 'az-old#0' AND occurred_at < date_trunc('month', NOW())`, replayTenant); got != 1 {
		t.Fatalf("a refused re-dated replay lost or moved last month's row (rows = %d)", got)
	}
}

func TestHostedBatchEntryIDsStayWithinTheColumnAndDistinctRealPostgres(t *testing.T) {
	f := newReplayFixture(t)
	for _, base := range []string{
		strings.Repeat("s", 200),                      // short: stored as <id>#<i>
		strings.Repeat("n", hostedEventIDMaxBytes-1),  // 254 bytes: the suffix passes the column
		strings.Repeat("l", hostedEventIDMaxBytes+40), // long: already keyed
	} {
		bodies := make([]string, 12)
		for i := range bodies {
			bodies[i] = fmt.Sprintf("e%d", i)
		}
		f.admin(`DELETE FROM hosted_governance_events WHERE tenant_id = $1`, replayTenant)
		f.mustAdmitBatch(fmt.Sprintf("%d-byte id", len(base)), base, 100, 0, bodies...)
		if got := f.rows(`tenant_id = $1 AND length(event_id) <= 255`, replayTenant); got != len(bodies) {
			t.Fatalf("%d-byte id: %d distinct entry rows within the column, want %d", len(base), got, len(bodies))
		}
		// Where the suffixed id passes the column it is itself keyed (hk:),
		// otherwise it ends in its suffix.
		want11 := 1
		if len(base) <= hostedEventIDMaxBytes && len(base)+len("#11") > hostedEventIDMaxBytes {
			want11 = 0
			if got := f.rows(`tenant_id = $1 AND event_id LIKE 'hk:k1:%'`, replayTenant); got != len(bodies) {
				t.Fatalf("%d-byte id: the suffixed ids past the column were not keyed (hk rows = %d)", len(base), got)
			}
		}
		if got := f.rows(`tenant_id = $1 AND event_id LIKE '%#11'`, replayTenant); got != want11 {
			t.Fatalf("%d-byte id: rows ending in #11 = %d, want %d", len(base), got, want11)
		}
		f.mustAdmitBatch("its replay", base, 100, 0, bodies...)
		if got := f.tenantRows(); got != len(bodies) {
			t.Fatalf("%d-byte id: the replay wrote rows: %d", len(base), got)
		}
	}
	// A rotation keeps a batch's entries reachable through the previous key.
	long := strings.Repeat("r", hostedEventIDMaxBytes+1)
	f.admin(`DELETE FROM hosted_governance_events WHERE tenant_id = $1`, replayTenant)
	f.mustAdmitBatch("under k1", long, 100, 0, "e0", "e1")
	setReplayMeterKeys(t, "k2", "k1")
	f.mustAdmitBatch("replay under k2 with k1 previous", long, 100, 0, "e0", "e1")
	if got := f.tenantRows(); got != 2 {
		t.Fatalf("a batch replayed after a rotation wrote rows: %d, want 2", got)
	}
}
