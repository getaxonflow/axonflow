// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

const (
	ppPack      = "fincrime"
	ppPool      = "fincrime-approvers"
	ppBoundID   = "7f3c2a5e-0000-4000-8000-00000000a001"
	ppBound     = "Group::axonflow-minted:" + ppBoundID
	ppMintedRaw = "Group::axonflow-minted:" + ppPool
	ppHeader    = "Group::axonflow-trusted-header:" + ppPool
)

// ppCtx is a pack hold's row as the agent writes it: the pool instantiated in
// both interactive realms, and the requirement policy id that names the pack.
func ppCtx(requirements interface{}) map[string]interface{} {
	rc := gCtx(ppMintedRaw, ppHeader)
	rc["requirements"] = requirements
	return rc
}

func withPools(t *testing.T, pools map[string]PackPool) *[]string {
	t.Helper()
	var asked []string
	SetPackPoolResolver(func(_ context.Context, orgID, packID string) PackPool {
		asked = append(asked, orgID+"/"+packID)
		return pools[packID]
	})
	t.Cleanup(func() { SetPackPoolResolver(nil) })
	return &asked
}

func TestAPackPoolResolvesThroughTheOrganizationsBinding(t *testing.T) {
	// The directory also holds a group whose id IS the pool's local name: the
	// global-primary-key trap. A pool entry must never be read as that id.
	withMembership(t, map[string][]string{
		gMember:                   {ppBound},
		"other@agency.example":    {"Group::axonflow-minted:clerks"},
		"squatter@agency.example": {ppMintedRaw},
	})
	reqs := []interface{}{"pack:" + ppPack + ":fc_velocity_spike"}
	for _, tc := range []struct {
		name     string
		pool     PackPool
		reviewer string
		want     string
	}{
		{"bound: a member of the bound group", PackPool{Group: ppPool, Status: PackPoolBound, DirectoryGroup: ppBound}, gMember, ""},
		// The trusted-header entry has no membership source, so an outsider of
		// a bound pool is unknown rather than not-eligible (fail closed either way).
		{"bound: an outsider", PackPool{Group: ppPool, Status: PackPoolBound, DirectoryGroup: ppBound}, "other@agency.example", RefusalEligibilityUnknown},
		{"bound: the local name is not a directory id", PackPool{Group: ppPool, Status: PackPoolBound, DirectoryGroup: ppBound}, "squatter@agency.example", RefusalEligibilityUnknown},
		{"unbound: even a member of the would-be group", PackPool{Group: ppPool, Status: PackPoolUnbound}, gMember, RefusalPoolUnbound},
		{"unbound: the local name is not a directory id", PackPool{Group: ppPool, Status: PackPoolUnbound}, "squatter@agency.example", RefusalPoolUnbound},
		{"group missing", PackPool{Group: ppPool, Status: PackPoolGroupMissing}, gMember, RefusalPoolGroupMissing},
		{"binding unreadable", PackPool{Group: ppPool, Status: PackPoolUnknown, Detail: "db down"}, gMember, RefusalEligibilityUnknown},
		{"status left empty reads as unknown", PackPool{Group: ppPool}, gMember, RefusalEligibilityUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := withPools(t, map[string]PackPool{ppPack: tc.pool})
			err := CheckReviewer(context.Background(), "org-pp", gPerson(tc.reviewer), ppCtx(reqs))
			if got := reasonOf(t, err); got != tc.want {
				t.Fatalf("reason %q; want %q (%v)", got, tc.want, err)
			}
			if !reflect.DeepEqual(*asked, []string{"org-pp/" + ppPack}) {
				t.Fatalf("the resolver was asked %v; want the row's org and pack once", *asked)
			}
			if tc.want != "" && strings.Contains((err.(*ReviewerRefusal)).Public(), ppBoundID) {
				t.Fatalf("the public refusal names the bound group: %s", err.(*ReviewerRefusal).Public())
			}
		})
	}
}

func TestAPackHoldWithNoPoolResolverIsRefused(t *testing.T) {
	withMembership(t, map[string][]string{"squatter@agency.example": {ppMintedRaw}})
	SetPackPoolResolver(nil)
	err := CheckReviewer(context.Background(), "org-pp", gPerson("squatter@agency.example"), ppCtx([]string{"pack:" + ppPack + ":x"}))
	if got := reasonOf(t, err); got != RefusalEligibilityUnknown {
		t.Fatalf("reason %q; want %q: with no resolver the pool's local name must not be read as a directory id", got, RefusalEligibilityUnknown)
	}
}

func TestAPackHoldWhosePackIsNotInstalledIsRefused(t *testing.T) {
	withMembership(t, map[string][]string{"squatter@agency.example": {ppMintedRaw}})
	withPools(t, map[string]PackPool{ppPack: {Status: PackPoolUnknown, Detail: "pack not installed"}})
	err := CheckReviewer(context.Background(), "org-pp", gPerson("squatter@agency.example"), ppCtx([]string{"pack:" + ppPack + ":x"}))
	if got := reasonOf(t, err); got != RefusalEligibilityUnknown {
		t.Fatalf("reason %q; want %q: an uninstalled pack's pool name must not be read as a directory id", got, RefusalEligibilityUnknown)
	}
}

func TestARowNamingNoPackIsCheckedAsBefore(t *testing.T) {
	withMembership(t, map[string][]string{gMember: {gGroup}})
	asked := withPools(t, nil)
	rc := gCtx(gGroup)
	rc["requirements"] = []interface{}{"typed:casework-approval"}
	if err := CheckReviewer(context.Background(), "org-pp", gPerson(gMember), rc); err != nil {
		t.Fatalf("a typed requirement's member was refused: %v", err)
	}
	if len(*asked) != 0 {
		t.Fatalf("a row naming no pack asked the pool resolver %v", *asked)
	}
	// A pack that declares no pool (resolver answers no group) adds nothing.
	asked = withPools(t, map[string]PackPool{"no-pool": {}})
	rc["requirements"] = []string{"pack:no-pool:d1"}
	if err := CheckReviewer(context.Background(), "org-pp", gPerson(gMember), rc); err != nil {
		t.Fatalf("a pack with no pool changed the check: %v", err)
	}
}

func TestPackIDsOfRequirements(t *testing.T) {
	got := PackIDsOfRequirements([]string{"pack:sebi:a", "typed:x", "pack:fincrime:b", "pack:fincrime:c", "pack::bad", "pack:nocolon", "pack:kr-ai-governance:d"})
	want := []string{"fincrime", "kr-ai-governance", "sebi"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v; want %v", got, want)
	}
}
