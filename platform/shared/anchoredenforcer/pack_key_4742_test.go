// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package anchoredenforcer

import (
	"testing"

	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/policypack"
)

// #4742: an activation built with the Hosted module approval scope and one
// built without it are two engines. The memo key compares installedPackKey,
// so the mark must move it; the pack's audit name (Ref) must not move.
func TestTheHostedModuleApprovalMarkIsPartOfTheActivationCacheKey(t *testing.T) {
	pack := activation.InstalledPack{Pack: &policypack.Pack{Source: policypack.Source{ID: "payment-exception", Version: 1}}, Digest: "sha256:abc"}
	marked := pack
	marked.HostedModuleApproval = true
	other := activation.InstalledPack{Pack: &policypack.Pack{Source: policypack.Source{ID: "fincrime", Version: 3}}, Digest: "sha256:def"}

	plainKey := installedPackKey([]activation.InstalledPack{other, pack})
	markedKey := installedPackKey([]activation.InstalledPack{other, marked})
	if plainKey == markedKey {
		t.Fatalf("the marked and unmarked pack sets share the cache key %q: a tenant without the grant could be served the marked engine", plainKey)
	}
	if marked.Ref() != pack.Ref() {
		t.Fatalf("the mark moved the pack's audit name: %s vs %s", marked.Ref(), pack.Ref())
	}
	if installedPackKey([]activation.InstalledPack{other, pack}) != plainKey {
		t.Fatal("POSITIVE CONTROL: the key is not deterministic")
	}
}
