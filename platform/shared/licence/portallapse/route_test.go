// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package portallapse

import (
	"os"
	"strings"
	"testing"

	"axonflow/platform/shared/mirrortree"
)

// Every access-reducing exemption corresponds to a route the customer portal
// registers (R3 #4993): the registration literal is found in the portal source
// and the exemption's pattern matches that route with its variables filled.
func TestAccessReducingExemptionsAreRegisteredPortalRoutes(t *testing.T) {
	const portal = "../../../../ee/platform/customer-portal/"
	// The mirror rule (platform/shared/mirrortree): the tree is classified by
	// mirrortree.Classify, a checkout missing ee/ that is not the mirror FAILS,
	// the mirror leaves out only what the sync strips, and a non-empty check
	// over what remains is asserted there.
	// Here the portal source is all under ee/, so on the mirror only the
	// pattern half runs: every example must still match an exemption.
	kind, kerr := mirrortree.Classify("../../../..")
	if kerr != nil {
		t.Fatal(kerr)
	}
	patternsChecked := 0
	cases := []struct {
		file, literal, example string
	}{
		{"main.go", `apiRouter.HandleFunc("/keys/{keyID}", keysHandler.HandleRevokeAPIKey).Methods("DELETE")`, "/api/v1/keys/3"},
		{"main.go", `apiRouter.HandleFunc("/scim/tokens/{tokenID}"`, "/api/v1/scim/tokens/t"},
		{"main.go", `adminRouter.HandleFunc("/organizations/{org_id}/user-tokens", userTokensHandler.HandleRevokeUserToken).Methods("DELETE")`, "/api/v1/admin/organizations/o/user-tokens"},
		{"main.go", `adminRouter.HandleFunc("/organizations/{org_id}/owner", ownerBootstrapHandler.HandleRevokeOwner).Methods("DELETE")`, "/api/v1/admin/organizations/o/owner"},
		{"main.go", `r.HandleFunc("/api/v1/auth/change-password"`, "/api/v1/auth/change-password"},
		{"main.go", `r.HandleFunc("/api/v1/auth/reset-password"`, "/api/v1/auth/reset-password"},
		{"scim/handlers.go", `router.HandleFunc("/Users/{id}", h.DeleteUser).Methods("DELETE")`, "/scim/v2/Users/u"},
		{"scim/handlers.go", `router.HandleFunc("/Users/{id}", h.PatchUser).Methods("PATCH")`, "/scim/v2/Users/u"},
		{"api/roles/handlers.go", `"/users/{email}/roles/{roleId}"`, "/api/v1/users/a/roles/r"},
	}
	for _, c := range cases {
		if kind == mirrortree.Enterprise {
			b, err := os.ReadFile(portal + c.file)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), c.literal) {
				t.Errorf("%s no longer registers %s", c.file, c.literal)
			}
		}
		patternsChecked++
		matched := scimUserPath.MatchString(c.example)
		for _, a := range accessReducing {
			if a.path.MatchString(c.example) {
				matched = true
			}
		}
		if !matched {
			t.Errorf("no access-reducing exemption matches %s", c.example)
		}
	}
	if patternsChecked == 0 {
		t.Fatal("no case was checked: the guard asserted nothing")
	}
	t.Logf("tree %v: %d exemption patterns checked", kind, patternsChecked)
}
