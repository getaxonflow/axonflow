// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"context"
	"sort"
	"strings"
	"sync/atomic"
)

// #4722: a policy pack's approver pool, bound per organization to a directory
// group.
//
// A pack names its pool by a LOCAL group name (pack.json approval_pool.group),
// and policypack.Instantiate writes it as Group::<realm>:<local> once per
// interactive realm. The pack is installed deployment-wide, so that name can
// never be an organization's directory group id (scim_groups.id). An
// organization binds the pool to one of its groups instead
// (policy_pack_pool_bindings, migration enterprise/171), and the gate resolves
// a pack-pool entry through that binding:
//
//   - bound: the reviewer must be a member of the bound directory group;
//   - unbound: no reviewer is admitted (RefusalPoolUnbound);
//   - group missing (deleted, or no longer this organization's): no reviewer
//     is admitted (RefusalPoolGroupMissing), so a deletion never widens a pool;
//   - unknown (the binding could not be read): eligibility unknown.
//
// The local name is never read as a directory id. Which pack a row belongs to
// is read from the row's own `requirements` (the requirement policy ids the
// agent stamped at hold time, policypack.PolicyID: "pack:<id>:<control>"), so
// the resolution is by pack id for every pack, with no per-pack list.

// Refusal reasons a pack pool adds.
const (
	// RefusalPoolUnbound: the pack's approver pool is bound to no directory
	// group in this organization, so no reviewer is eligible yet.
	RefusalPoolUnbound = "approver_pool_unbound"
	// RefusalPoolGroupMissing: the pool's bound group no longer exists in
	// this organization's directory.
	RefusalPoolGroupMissing = "approver_pool_group_missing"
)

// PackPoolStatus is a pack pool's binding state in one organization.
type PackPoolStatus string

const (
	PackPoolBound        PackPoolStatus = "bound"
	PackPoolUnbound      PackPoolStatus = "unbound"
	PackPoolGroupMissing PackPoolStatus = "group_missing"
	// PackPoolUnknown: the binding could not be read. Fail closed.
	PackPoolUnknown PackPoolStatus = "unknown"
)

// PackPool is one pack's approver pool as an organization has bound it.
type PackPool struct {
	PackID string
	// Group is the pack's local pool name (pack.json approval_pool.group).
	// Empty with an empty Status when the pack declares no pool: it then
	// contributes no pool entry. Empty with Status Unknown when the pack is not
	// installed in this process: the row is refused, since its pool entries
	// cannot be told apart from directory ids.
	Group  string
	Status PackPoolStatus
	// DirectoryGroup is the bound group as a canonical principal
	// (Group::axonflow-minted:<scim_groups.id>); set only when Bound.
	DirectoryGroup string
	Detail         string
}

// PackPoolResolver resolves packID's approver pool for orgID.
type PackPoolResolver func(ctx context.Context, orgID, packID string) PackPool

var packPoolResolver atomic.Pointer[PackPoolResolver]

// SetPackPoolResolver installs the resolver; nil removes it. With none
// installed a row whose requirements name a pack resolves every pool as
// unknown, and the gate refuses its pool entries.
func SetPackPoolResolver(fn PackPoolResolver) {
	if fn == nil {
		packPoolResolver.Store(nil)
		return
	}
	packPoolResolver.Store(&fn)
}

// ResolvePackPool resolves one pack's pool through the installed resolver.
// The hold path calls it to report an unbound pool at hold time.
func ResolvePackPool(ctx context.Context, orgID, packID string) PackPool {
	fn := packPoolResolver.Load()
	if fn == nil {
		return PackPool{PackID: packID, Status: PackPoolUnknown, Detail: "no approver pool resolver is installed in this process"}
	}
	p := (*fn)(ctx, orgID, packID)
	p.PackID = packID
	if p.Group != "" && p.Status == "" {
		p.Status = PackPoolUnknown
	}
	return p
}

// packPolicyPrefix is policypack.PolicyIDPrefix, restated so this untagged
// package does not import the pack compiler; a pin test holds them equal.
const packPolicyPrefix = "pack:"

// PackIDsOfRequirements returns the distinct, sorted pack ids named by
// requirement policy ids of the form pack:<id>:<control>.
func PackIDsOfRequirements(requirements []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range requirements {
		if !strings.HasPrefix(r, packPolicyPrefix) {
			continue
		}
		rest := r[len(packPolicyPrefix):]
		i := strings.IndexByte(rest, ':')
		if i <= 0 {
			continue
		}
		if id := rest[:i]; !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// requirementsOf reads a row's `requirements` as strings; a value of any other
// shape names no pack.
//
// A row whose clause names a pack pool but whose requirements name no pack
// (an orchestrator step-gate row, which carries clauses and no requirements)
// is not resolved through a binding: its pool entries are read as any other
// entry, which fails closed for a pack pool's local name (no directory group
// has it as an id unless one squats it; the step-gate stamping is #4724). The
// `pack:` prefix is not reserved against authored policies (#4736).
func requirementsOf(requestContext map[string]interface{}) []string {
	switch v := requestContext["requirements"].(type) {
	case []string:
		return v
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// packPoolsOf resolves the pools of every pack the row's requirements name,
// keyed by the pool's local group name. resolvable is false when the row names
// a pack and this process has no resolver: the caller must then refuse rather
// than read a pool's local name as a directory id.
func packPoolsOf(ctx context.Context, orgID string, requestContext map[string]interface{}) (pools map[string]PackPool, resolvable bool) {
	ids := PackIDsOfRequirements(requirementsOf(requestContext))
	if len(ids) == 0 {
		return nil, true
	}
	if packPoolResolver.Load() == nil {
		return nil, false
	}
	out := map[string]PackPool{}
	for _, id := range ids {
		p := ResolvePackPool(ctx, orgID, id)
		if p.Group == "" {
			if p.Status == PackPoolUnknown {
				// The pack's pool name itself is unknown (the pack is not
				// installed in this process): its entries cannot be told
				// apart from directory ids, so nothing on the row is read.
				return nil, false
			}
			continue // the pack declares no pool
		}
		if _, dup := out[p.Group]; !dup {
			out[p.Group] = p
		}
	}
	return out, true
}
