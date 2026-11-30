// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http/httptest"
	"testing"
)

// hostedDeprecatedEvaluationRoutes is a ROUTE TABLE (refcensus RouteTable,
// #4289): each row names a deprecated policy route that evaluates (the policy
// tests and the orchestrator's simulation family, removed in v12.0.0 by #4289
// and #4258), its method, and the class the Hosted census gives it while it is
// served. Every reference to a deprecated route in this file is such a row.
var hostedDeprecatedEvaluationRoutes = []struct {
	method, path string
	class        hostedMeterClass
}{
	{"POST", "/api/policies/test", hostedClassEvaluation},
	{"POST", "/api/v1/static-policies/test", hostedClassEvaluation},
	{"POST", "/api/v1/system-policies/test", hostedClassEvaluation},
	{"POST", "/api/v1/policies/simulate", hostedClassEvaluation},
	{"POST", "/api/v1/policies/simulate/batch", hostedClassEvaluation},
	{"POST", "/api/v1/policies/impact-report", hostedClassEvaluation},
	{"POST", "/api/v1/policies/conflicts", hostedClassEvaluation},
}

// #4835 PR-B: the deprecated evaluation routes are metered as evaluation (an
// exact replay is answered again) for as long as they are served.
func TestHostedDeprecatedEvaluationRoutesAreMetered(t *testing.T) {
	for _, row := range hostedDeprecatedEvaluationRoutes {
		if got := hostedMeterClassFor(row.method, row.path); got != row.class {
			t.Errorf("%s %s = %q, want %q", row.method, row.path, got, row.class)
		}
		req := httptest.NewRequest(row.method, row.path, nil)
		if !isMeteredHostedGovernanceRequest(req) || hostedReplayPolicyForRequest(req) != hostedReplayIdempotent {
			t.Errorf("%s %s is not metered as an evaluation (an exact replay answered again)", row.method, row.path)
		}
	}
}
