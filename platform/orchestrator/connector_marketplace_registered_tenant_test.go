// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"axonflow/platform/connectors/registry"

	"github.com/gorilla/mux"
)

// TestTenancyIsAuthenticated mirrors resolveTenantID: a stamped header is an
// authenticated tenancy, a body value is not, and the shared-tenant sentinel
// in a header does not count.
func TestTenancyIsAuthenticated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"no header", nil, false},
		{"X-Tenant-ID", map[string]string{"X-Tenant-ID": "acme"}, true},
		{"X-Org-ID", map[string]string{"X-Org-ID": "acme"}, true},
		{"shared sentinel in X-Tenant-ID", map[string]string{"X-Tenant-ID": "*"}, false},
		{"shared sentinel in both", map[string]string{"X-Tenant-ID": "*", "X-Org-ID": "*"}, false},
		{"empty header value", map[string]string{"X-Tenant-ID": ""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/connectors/postgresql/install", nil)
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			if got := tenancyIsAuthenticated(r); got != tc.want {
				t.Fatalf("tenancyIsAuthenticated = %v, want %v", got, tc.want)
			}
			// The two functions must agree: an authenticated tenancy is
			// exactly one resolveTenantID does not take from the body.
			if fromBody := resolveTenantID(r, "body-tenant") == "body-tenant"; fromBody == tc.want {
				t.Fatalf("resolveTenantID took the tenancy from the body = %v while tenancyIsAuthenticated = %v", fromBody, tc.want)
			}
		})
	}
}

// TestMarketplaceInstallRefusesAnUnregisteredBodyTenant_RealPG: with the
// foreign key to `customers` gone (#4717, core/197), a connector install whose
// tenancy comes from the request body is refused 409 unless that tenant is a
// registered organization, and nothing is written. Runs as axonflow_app_role.
func TestMarketplaceInstallRefusesAnUnregisteredBodyTenant_RealPG(t *testing.T) {
	env := prC2Setup(t)

	master, err := sql.Open("postgres", env.MasterDSN)
	if err != nil {
		t.Fatalf("open master: %v", err)
	}
	defer func() { _ = master.Close() }()
	appRole, err := sql.Open("postgres", env.AppRoleDSN)
	if err != nil {
		t.Fatalf("open app role: %v", err)
	}
	defer func() { _ = appRole.Close() }()

	if _, err := master.Exec(`INSERT INTO organizations (org_id, name, license_key, tier) VALUES ('mkt-registered', 'Registered', 'lk', 'Enterprise')`); err != nil {
		t.Fatalf("seed organization: %v", err)
	}

	for _, tc := range []struct {
		tenant string
		want   bool
	}{{"mkt-registered", true}, {"mkt-ghost", false}} {
		got, err := marketplaceTenantIsRegistered(t.Context(), appRole, tc.tenant)
		if err != nil {
			t.Fatalf("marketplaceTenantIsRegistered(%q): %v", tc.tenant, err)
		}
		if got != tc.want {
			t.Errorf("marketplaceTenantIsRegistered(%q) = %v, want %v", tc.tenant, got, tc.want)
		}
	}

	originalDB, originalRegistry := usageDB, connectorRegistry
	usageDB, connectorRegistry = appRole, registry.NewRegistry()
	defer func() { usageDB, connectorRegistry = originalDB, originalRegistry }()

	install := func(tenantInBody string, headers map[string]string) *httptest.ResponseRecorder {
		body := `{"name":"orders","tenant_id":"` + tenantInBody + `","options":{"host":"db.internal","port":5432,"database":"app"},"credentials":{"username":"u","password":"p"}}`
		req := httptest.NewRequest(http.MethodPost, "/connectors/postgresql/install", bytes.NewBufferString(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req = mux.SetURLVars(req, map[string]string{"id": "postgresql"})
		w := httptest.NewRecorder()
		installConnectorHandler(w, req)
		return w
	}
	rowsFor := func(tenant string) int {
		var n int
		if err := master.QueryRow(`SELECT COUNT(*) FROM connector_configs WHERE tenant_id = $1 OR org_id = $1`, tenant).Scan(&n); err != nil {
			t.Fatalf("count rows for %s: %v", tenant, err)
		}
		return n
	}

	t.Run("an unregistered tenant named only in the body is refused 409 and nothing is written", func(t *testing.T) {
		w := install("mkt-ghost", nil)
		if w.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409; body=%s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `tenant_id \"mkt-ghost\" is not a registered organization`) {
			t.Errorf("body %s does not give the reason", w.Body.String())
		}
		if n := rowsFor("mkt-ghost"); n != 0 {
			t.Errorf("a refused install left %d connector_configs rows", n)
		}
	})

	// Past the check, the handler persists the row and then registers the
	// connector, which connects to a host that does not exist here; it then
	// removes the row again and answers "Failed to install connector". That
	// sentence is therefore the evidence that the tenancy check let the
	// request through to the write.
	pastTheCheck := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code == http.StatusConflict || w.Code == http.StatusNotFound || w.Code == http.StatusBadRequest {
			t.Fatalf("status = %d, want the request to pass the tenancy check; body=%s", w.Code, w.Body.String())
		}
		if w.Code != http.StatusOK && !strings.Contains(w.Body.String(), "Failed to install connector") {
			t.Fatalf("status = %d body=%s: the request did not reach the write", w.Code, w.Body.String())
		}
	}

	t.Run("a registered organization named in the body passes the check", func(t *testing.T) {
		pastTheCheck(t, install("mkt-registered", nil))
	})

	t.Run("an authenticated tenancy is not subject to the body check", func(t *testing.T) {
		// The agent stamped X-Tenant-ID; the body's value is ignored.
		pastTheCheck(t, install("mkt-ghost", map[string]string{"X-Tenant-ID": "mkt-stamped"}))
		if n := rowsFor("mkt-ghost"); n != 0 {
			t.Errorf("the body tenant got %d rows although a header named the tenancy", n)
		}
	})
}
