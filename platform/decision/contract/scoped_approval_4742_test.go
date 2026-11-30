// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package contract

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// #4742: the source-scoped approval capability discharges approval_challenge@1
// from the named policies and nothing else, and no serialized profile can
// carry it.
func TestSourceScopedApprovalIsExactAndHasNoWireForm(t *testing.T) {
	base := &PEPProfile{ID: "legacy.plane:decide", Capabilities: []Capability{{Type: ObImmutableAudit, Version: 1}}}
	src := "pack:payment-exception:payment__exception__retry__stepup"
	scoped := base.WithSourceScopedApproval([]string{src, ""})

	ok := Obligation{Type: ObApprovalChallenge, SchemaVersion: 1, Mandatory: true, SourcePolicy: src}
	if !scoped.Supports(ok) {
		t.Fatal("POSITIVE CONTROL: approval_challenge@1 from the scoped source is not discharged")
	}
	if base.Supports(ok) || base.ScopedApprovalSources() != nil {
		t.Fatal("WithSourceScopedApproval modified the profile it was called on")
	}
	for name, o := range map[string]Obligation{
		"another source":            {Type: ObApprovalChallenge, SchemaVersion: 1, Mandatory: true, SourcePolicy: "pack:fincrime:x"},
		"the empty source":          {Type: ObApprovalChallenge, SchemaVersion: 1, Mandatory: true, SourcePolicy: ""},
		"a prefix of the source":    {Type: ObApprovalChallenge, SchemaVersion: 1, Mandatory: true, SourcePolicy: "pack:payment-exception:"},
		"version 2":                 {Type: ObApprovalChallenge, SchemaVersion: 2, Mandatory: true, SourcePolicy: src},
		"field_redact, same source": {Type: ObFieldRedact, SchemaVersion: 1, Mandatory: true, SourcePolicy: src},
		"field_mask, same source":   {Type: ObFieldMask, SchemaVersion: 1, Mandatory: true, SourcePolicy: src},
	} {
		if scoped.Supports(o) {
			t.Errorf("%s: discharged by the scope", name)
		}
	}
	if !slices.Equal(scoped.ScopedApprovalSources(), []string{src}) {
		t.Fatalf("sources %v", scoped.ScopedApprovalSources())
	}

	// No wire form: marshalled, the scope is gone; and a profile decoded from
	// a caller's JSON (a handshake's) carries none whatever it names.
	raw, err := json.Marshal(scoped)
	if err != nil {
		t.Fatal(err)
	}
	var back PEPProfile
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Supports(ok) || back.ScopedApprovalSources() != nil {
		t.Fatalf("the scope survived a JSON round trip: %s", raw)
	}
	var claimed PEPProfile
	crafted := `{"id":"x","capabilities":[],"approvalSources":{"` + src + `":true},"approval_sources":["` + src + `"]}`
	if err := json.Unmarshal([]byte(crafted), &claimed); err != nil {
		t.Fatal(err)
	}
	if claimed.Supports(ok) {
		t.Fatal("a crafted JSON profile claimed the scope")
	}
}

// #4742 R3 m2: two approval_challenge obligations with identical parameters
// compose into ONE whose source_policy is the merged "a,b". A scope that names
// only one of them must not discharge the merged obligation: a comma-split
// "any element is in scope" rule would let an out-of-scope policy ride an
// in-scope one by matching its parameters.
func TestAMergedApprovalSourceIsNotDischargedByOneScopedMember(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	approval := func(src string) Obligation {
		return Obligation{Type: ObApprovalChallenge, SchemaVersion: 1, Mandatory: true, SourcePolicy: src,
			Params: map[string]string{"quorum": "1", "eligible": "Group::axonflow-trusted-header:approvers"}}
	}
	base := &PEPProfile{ID: "legacy.plane:decide", Capabilities: []Capability{{Type: ObImmutableAudit, Version: 1}}}
	in := func(pep *PEPProfile, obs ...Obligation) ObligationOutcome {
		return ComposeObligations(ComposeInput{Obligations: obs, PEP: pep, ApprovalExpiry: now.Add(time.Hour), Now: now})
	}

	scopedA := base.WithSourceScopedApproval([]string{"pack:mod:a"})
	if out := in(scopedA, approval("pack:mod:a")); out.Denied {
		t.Fatalf("POSITIVE CONTROL: the in-scope approval alone is refused: %s %s", out.Reason, out.Detail)
	}
	out := in(scopedA, approval("pack:mod:a"), approval("pack:other:b"))
	if !out.Denied || out.Reason != ReasonUnsupportedObligation {
		t.Fatalf("an out-of-scope approval merged with an in-scope one was discharged: denied=%v reason=%s detail=%s", out.Denied, out.Reason, out.Detail)
	}
	if !strings.Contains(out.Detail, "pack:mod:a,pack:other:b") {
		t.Fatalf("PREMISE: the two did not merge into one source; detail %q", out.Detail)
	}
	// Both in scope: the merged source is still not an exact member, so it is
	// refused too. That is the fail-closed direction, and only one module pack
	// is ever resolved for a request.
	both := base.WithSourceScopedApproval([]string{"pack:mod:a", "pack:other:b"})
	if out := in(both, approval("pack:mod:a"), approval("pack:other:b")); !out.Denied {
		t.Fatal("a merged source was discharged by matching its members one by one")
	}
}
