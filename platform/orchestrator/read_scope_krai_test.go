// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"net/http"
	"net/http/httptest"
	"testing"

	sharedidentity "axonflow/platform/shared/identity"
)

// TestKRAI_BasePathMatchesTheExportClassConstant guards read_scope.go's copy of
// the Korean AI governance evidence route prefix (K3). The copy exists because
// read_scope.go compiles in both editions and cannot import the
// Enterprise-tagged krai package; a copy that drifts would silently un-gate the
// routes. The Enterprise half, against the literals the module registers, is
// read_scope_krai_enterprise_test.go.
func TestKRAI_BasePathMatchesTheExportClassConstant(t *testing.T) {
	const want = "/api/v1/krai"
	if kraiBasePath != want {
		t.Fatalf("kraiBasePath = %q, want %q", kraiBasePath, want)
	}
}

// TestKRAIRoutesAreGatedAsAWholeTenantExport pins that the prefix is IN the
// export class the middleware consults, and that it does not reach a
// neighbour sharing the prefix string.
func TestKRAIRoutesAreGatedAsAWholeTenantExport(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/api/v1/krai/dashboard", true},
		{"/api/v1/krai/flows", true},
		{"/api/v1/krai/oversight", true},
		{"/api/v1/krai/anything-added-later", true},
		{"/api/v1/krai", true},
		{"/api/v1/kraisomethingelse", false},
		{"/api/v1/audit/search", false},
	}
	for _, tc := range cases {
		if got := isTenantWideAuditExportPath(tc.path); got != tc.want {
			t.Errorf("isTenantWideAuditExportPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestKRAIHasNoPollShapeCarveOut: the module has no viewer-facing route, so it
// takes the whole prefix; the facade's poll carve-out must not match it.
func TestKRAIHasNoPollShapeCarveOut(t *testing.T) {
	for _, p := range []string{"/api/v1/krai/dashboard", "/api/v1/krai/flows", "/api/v1/krai/oversight"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		if !isTenantWideAuditExportRequest(req) {
			t.Errorf("GET %s is not treated as a whole-tenant export request, so the admin gate does not apply to it", p)
		}
		if complianceReportPollShape(req) {
			t.Errorf("the compliance report poll carve-out matches %s", p)
		}
	}
}

// TestKRAIRoutesRefuseANonAdminTenantUser is master R3 F5 on #5047: the reads
// are organization-wide by design and visible to organization administrators
// only. A tenant user without admin authority is refused 403 before the
// handler runs, and an administrator reaches every route.
func TestKRAIRoutesRefuseANonAdminTenantUser(t *testing.T) {
	for _, p := range []string{"/api/v1/krai/dashboard", "/api/v1/krai/flows", "/api/v1/krai/oversight"} {
		t.Run(p, func(t *testing.T) {
			h, called := complianceGateHarness(t)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, nonAdminViewer(t, http.MethodGet, p))
			if w.Code != http.StatusForbidden || *called {
				t.Fatalf("non-admin GET %s: got %d called=%v, want 403 and the handler never ran", p, w.Code, *called)
			}

			h, called = complianceGateHarness(t)
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.Header.Set("X-Axonflow-Proxy-Auth", validProxyToken(t))
			req.Header.Set(sharedidentity.HeaderUserRole, "admin")
			w = httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK || !*called {
				t.Fatalf("admin GET %s: got %d called=%v, want 200 and the handler ran", p, w.Code, *called)
			}
		})
	}
}
