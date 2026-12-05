// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"testing"
	"time"
)

// F6 (master R3 on #5060): the voice route scans several readings of one
// transcript (as written, two normalized forms, any dropped segment). Each
// reading must not write a policy_violations row or a policy evaluation entry
// of its own: one spoken value would be counted several times in a table
// regulator exports read. A NoRecord scope scans without recording; the
// default (the image path) records as it always has.
func TestANoRecordScanFindsButRecordsNothing(t *testing.T) {
	for _, noRecord := range []bool{false, true} {
		pols := []CompiledPolicy{ssnPolicy(ActionBlock, ActionRedact)}
		e, q := recordingEngine(pols)
		e.config.EnableMetrics = true
		org := "test-org"
		e.cache.Set("test-tenant", &org, pols)
		scope := TextPIIScope{OrgID: "test-org", TenantID: "test-tenant", Source: "voice:transcript", NoRecord: noRecord}
		matches, err := ScanTextPII(context.Background(), e, scope, "my number is 123-45-6789")
		if err != nil || len(matches) != 1 || matches[0].PolicyID != "sys_pii_ssn_test" {
			t.Fatalf("NoRecord=%v: the scan found %+v (%v)", noRecord, matches, err)
		}
		// RecordEvaluation runs on a goroutine: wait for the recording scan's
		// entry, and give a NoRecord scan the same time to write one.
		var v, ev int
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			q.mu.Lock()
			v, ev = len(q.violations), len(q.evaluations)
			q.mu.Unlock()
			if ev > 0 || (noRecord && time.Until(deadline) < 1500*time.Millisecond) {
				break
			}
		}
		if noRecord && (v != 0 || ev != 0) {
			t.Errorf("a NoRecord scan recorded %d violation(s) and %d evaluation(s)", v, ev)
		}
		if !noRecord && (v != 1 || ev != 1) {
			t.Errorf("premise: a recording scan wrote %d violation(s) and %d evaluation(s), want 1 and 1", v, ev)
		}
	}
}
