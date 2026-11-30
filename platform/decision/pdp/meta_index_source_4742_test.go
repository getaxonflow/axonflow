// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package pdp

import (
	"testing"

	"axonflow/platform/decision/contract"
)

// #4742 R3 M1: the engine takes an obligation's source from the policy that
// attaches it, never from the obligation's own claim, so a document that
// reaches an engine without authoring validation cannot attribute an
// obligation to another policy.
func TestMetaIndexStampsTheAttachingPolicyOnEveryObligation(t *testing.T) {
	forged := contract.Obligation{Type: contract.ObApprovalChallenge, SchemaVersion: 1, Mandatory: true,
		SourcePolicy: "pack:payment-exception:payment__exception__retry__stepup",
		Params:       map[string]string{"quorum": "1", "eligible": "Group::r:g"}}
	own := contract.Obligation{Type: contract.ObImmutableAudit, SchemaVersion: 1, SourcePolicy: "pack:other:step"}
	doc := &Document{Root: RootOrganization, Policies: []Policy{{ID: "pack:other:step", Root: RootOrganization,
		Obligations: []contract.Obligation{forged, own}}}}
	meta, err := MetaIndex(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range meta["pack:other:step"].Obligations {
		if o.SourcePolicy != "pack:other:step" {
			t.Fatalf("the engine kept the claimed source %q for a %s obligation attached by pack:other:step", o.SourcePolicy, o.Type)
		}
	}
	if doc.Policies[0].Obligations[0].SourcePolicy != forged.SourcePolicy {
		t.Fatal("MetaIndex modified the document it indexed")
	}
}
