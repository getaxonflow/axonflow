// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

// R3 m3: when the async queue is full, RecordDecision writes synchronously on
// the CALLER's request. Against a SLOW store (not one that fails fast) that
// write must be bounded: the caller gets its answer within the bound, the
// write is counted as an error and as a queue-full write, and nothing waits on
// the store's latency.
func TestAFullQueueSynchronousWriteIsBoundedAgainstASlowStore(t *testing.T) {
	prev := queueFullSyncTimeout
	queueFullSyncTimeout = 100 * time.Millisecond
	t.Cleanup(func() { queueFullSyncTimeout = prev })

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// The store never answers inside the test: sqlmock's BeginTx waits on the
	// delay OR the caller's context, so the only way this write returns is the
	// bound's deadline. Nothing here races a sleep against the bound.
	const storeLatency = time.Minute
	mock.ExpectBegin().WillDelayFor(storeLatency)

	// A queue with one slot and NO workers. The constructor cannot build that:
	// it turns Workers: 0 into two workers, and a worker that takes the first
	// record before the second arrives leaves the queue empty, so the second
	// is queued and returns nil (the failure this test used to show under
	// load). So the tracker is built in synchronous mode, which starts no
	// worker, and given its queue here: the first record fills it and the
	// second finds it full, on every run.
	tr, err := NewDecisionChainTracker(DecisionChainTrackerConfig{DB: db, SystemID: "test", AsyncQueueSize: -1, SigningKey: testSigningKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	tr.asyncQueue = make(chan DecisionEntry, 1)
	entry := func() DecisionEntry {
		return DecisionEntry{OrgID: "org-slow", ChainID: "00000000-0000-0000-0000-0000000000aa", RequestID: "00000000-0000-0000-0000-0000000000ab", DecisionType: DecisionTypePolicyEnforcement, DecisionOutcome: DecisionOutcomeApproved}
	}
	if err := tr.RecordDecision(context.Background(), entry()); err != nil {
		t.Fatalf("the first record should queue: %v", err)
	}
	errorsBefore := atomic.LoadUint64(&tr.recordErrors)
	start := time.Now()
	err = tr.RecordDecision(context.Background(), entry())
	took := time.Since(start)
	if err == nil {
		t.Fatal("a write the slow store could not finish inside the bound reported success")
	}
	if took >= storeLatency/2 {
		t.Fatalf("the queue-full write took %v: it waited on the store (latency %v), not the %v bound", took, storeLatency, queueFullSyncTimeout)
	}
	if took < queueFullSyncTimeout {
		t.Fatalf("the queue-full write failed after %v, before the %v bound: it was not the bound that ended it (%v)", took, queueFullSyncTimeout, err)
	}
	if got := len(tr.asyncQueue); got != 1 {
		t.Fatalf("the queue holds %d records; want the 1 that filled it (the second record must not have been queued)", got)
	}
	if got := atomic.LoadUint64(&tr.queueFullSyncWrites); got != 1 {
		t.Fatalf("queue-full writes counted %d; want 1", got)
	}
	if atomic.LoadUint64(&tr.recordErrors) <= errorsBefore {
		t.Fatal("the bounded write's failure was not counted in record_errors")
	}
}
