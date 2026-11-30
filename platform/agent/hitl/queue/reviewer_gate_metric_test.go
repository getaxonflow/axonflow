// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func gathered(t *testing.T, name string) bool {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == name {
			return true
		}
	}
	return false
}

// R3 round 1, m6: the refusal counter is registered by the Enterprise wiring
// only. Importing this package (as the Community agent does) exposes no
// axonflow_hitl_review_refused_total series; RegisterReviewMetrics does.
func TestTheRefusalCounterIsRegisteredOnlyByTheEnterpriseWiring(t *testing.T) {
	const name = "axonflow_hitl_review_refused_total"
	RecordReviewRefused("approved", RefusalNotEligible) // an observation, so a registered vec would gather
	if gathered(t, name) {
		t.Fatal("the counter is registered by importing the package; it must wait for RegisterReviewMetrics")
	}
	RegisterReviewMetrics()
	RegisterReviewMetrics() // idempotent
	t.Cleanup(func() { prometheus.Unregister(reviewRefusedTotal) })
	if !gathered(t, name) {
		t.Fatal("RegisterReviewMetrics did not register the counter")
	}
}
