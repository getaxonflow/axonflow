// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package activation_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/authoring"
	"axonflow/platform/decision/authoringcatalog"
	"axonflow/platform/decision/contract"
	"axonflow/platform/decision/legacycompile"
	"axonflow/platform/decision/pdp"
	"axonflow/platform/decision/policypack"
)

// THE HOSTED MODULE APPROVAL SCOPE (#4742), through the production activation
// path on a COMMUNITY plane edition (DEPLOYMENT_MODE=community-saas). newWorld's
// snapshot is the Community deployment vocabulary.

var (
	modStepID   = policypack.PolicyID("modpack", "mod_step")
	modBlockID  = policypack.PolicyID("modpack", "mod_block")
	otherStepID = policypack.PolicyID("otherpack", "oth_step")
)

// hostedPackSource is testPackSource with detector ids of the pack's own, so
// two packs can be installed side by side.
func hostedPackSource(id, prefix string) *policypack.Source {
	src := testPackSource(id)
	for i := range src.Detectors {
		src.Detectors[i].ID = prefix + src.Detectors[i].ID[len("tp"):]
	}
	return src
}

func hostedPacks(t *testing.T, w *world, flagMod, flagOther bool) []activation.InstalledPack {
	t.Helper()
	installed, err := activation.InstallPacks(w.snap, []*policypack.Pack{
		loadPack(t, hostedPackSource("modpack", "mod")), loadPack(t, hostedPackSource("otherpack", "oth")),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range installed {
		switch installed[i].Pack.Source.ID {
		case "modpack":
			installed[i].HostedModuleApproval = flagMod
		case "otherpack":
			installed[i].HostedModuleApproval = flagOther
		}
	}
	return installed
}

func decideSignals(t *testing.T, act *activation.Activation, fired map[string]bool) *contract.Decision {
	t.Helper()
	now := time.Date(2026, 9, 10, 12, 5, 0, 0, time.UTC)
	req := request(t, act, authoringcatalog.ActionLLMCompletion)
	for _, d := range []string{"mod_block", "mod_step", "oth_block", "oth_step"} {
		req.Attributes[legacycompile.DetectorSignalPath(d)] = contract.Known(fired[d], contract.ProvDetector, 1, now)
	}
	dec, err := act.Engine.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	return dec
}

// The module pack's step-up is a CHALLENGE on a Community plane when, and only
// when, the pack carries the grant's mark; unmarked it is today's
// unsupported_obligation.
func TestHostedModuleApprovalHoldsOnlyTheMarkedPacksStepUp(t *testing.T) {
	w := newWorld(t)

	t.Run("unmarked: refused unsupported_obligation, as on main", func(t *testing.T) {
		act := w.activateWith(t, hostedPacks(t, w, false, false))
		d := decideSignals(t, act, map[string]bool{"mod_step": true})
		if d.State != contract.StateDeny || d.Reason != contract.ReasonUnsupportedObligation {
			t.Fatalf("state %s reason %s; want DENY unsupported_obligation", d.State, d.Reason)
		}
		if got := act.PEP.ScopedApprovalSources(); got != nil {
			t.Fatalf("an unmarked activation carries a scoped approval set %v", got)
		}
	})

	act := w.activateWith(t, hostedPacks(t, w, true, false))
	t.Run("marked: the step-up is a challenge for approval", func(t *testing.T) {
		if d := decideSignals(t, act, map[string]bool{}); d.State != contract.StateAllow {
			t.Fatalf("POSITIVE CONTROL: nothing fired, state %s reason %s; want ALLOW", d.State, d.Reason)
		}
		d := decideSignals(t, act, map[string]bool{"mod_step": true})
		if d.State != contract.StateChallenge || d.Reason != contract.ReasonApprovalRequired ||
			!slices.Contains(d.Determining.MatchedRequirement, modStepID) {
			t.Fatalf("state %s reason %s requirements %v; want a CHALLENGE naming %s", d.State, d.Reason, d.Determining.MatchedRequirement, modStepID)
		}
		if b := decideSignals(t, act, map[string]bool{"mod_block": true}); b.State != contract.StateDeny ||
			!slices.Contains(b.Determining.MatchedConstraints, modBlockID) {
			t.Fatalf("the module pack's block: state %s; want DENY naming %s", b.State, modBlockID)
		}
	})
	t.Run("marked: ANOTHER pack's step-up beside it is still unsupported_obligation", func(t *testing.T) {
		d := decideSignals(t, act, map[string]bool{"oth_step": true})
		if d.State != contract.StateDeny || d.Reason != contract.ReasonUnsupportedObligation {
			t.Fatalf("state %s reason %s; want DENY unsupported_obligation (the scope is the marked pack's only)", d.State, d.Reason)
		}
		both := decideSignals(t, act, map[string]bool{"mod_step": true, "oth_step": true})
		if both.State != contract.StateDeny || both.Reason != contract.ReasonUnsupportedObligation {
			t.Fatalf("both step-ups: state %s reason %s; want DENY unsupported_obligation (one undischargeable approval refuses)", both.State, both.Reason)
		}
	})
	t.Run("the scope is exactly the marked pack's composed policies", func(t *testing.T) {
		got := act.PEP.ScopedApprovalSources()
		want := []string{modBlockID, modStepID}
		if !slices.Equal(got, want) {
			t.Fatalf("scoped sources %v, want %v (the marked pack's decide controls, nothing else)", got, want)
		}
		if slices.Contains(act.PEP.Capabilities, contract.ScopedApprovalCapability) {
			t.Fatal("the plane profile now advertises approval_challenge to everyone")
		}
	})
}

// Another pack's step-up beside a marked module pack is still refused: the
// scope names sources, not the plane.
func TestHostedModuleApprovalDoesNotCoverAnotherPack(t *testing.T) {
	w := newWorld(t)
	act := w.activateWith(t, hostedPacks(t, w, true, false))
	o := contract.Obligation{Type: contract.ObApprovalChallenge, SchemaVersion: 1, Mandatory: true, SourcePolicy: otherStepID}
	if act.PEP.Supports(o) {
		t.Fatalf("approval_challenge from %s is discharged by a scope granted to modpack", otherStepID)
	}
	o.SourcePolicy = modStepID
	if !act.PEP.Supports(o) {
		t.Fatalf("POSITIVE CONTROL: approval_challenge from %s is not discharged", modStepID)
	}
	// Condition 1: another obligation type from the SAME policy keeps the
	// plane's answer (decide discharges no field_redact).
	red := contract.Obligation{Type: contract.ObFieldRedact, SchemaVersion: 1, Mandatory: true, SourcePolicy: modStepID, Target: legacycompile.DefaultContentTarget}
	if act.PEP.Supports(red) {
		t.Fatal("field_redact from a scoped module policy is discharged: the scope widened past approval_challenge@1")
	}
	o.SchemaVersion = 2
	if act.PEP.Supports(o) {
		t.Fatal("approval_challenge@2 from a scoped module policy is discharged: the scope is version-exact")
	}
}

// Two activations, one marked and one not, must not be the same engine.
func TestHostedModuleApprovalMarkMovesNothingButTheProfile(t *testing.T) {
	w := newWorld(t)
	marked := w.activateWith(t, hostedPacks(t, w, true, false))
	plain := w.activateWith(t, hostedPacks(t, w, false, false))
	if marked.PolicyBundle != plain.PolicyBundle {
		t.Fatalf("the mark moved the policy bundle (%s vs %s): it must change only what the plane discharges", marked.PolicyBundle, plain.PolicyBundle)
	}
	if marked.PEP.ID != plain.PEP.ID || !slices.Equal(marked.PEP.Capabilities, plain.PEP.Capabilities) {
		t.Fatalf("the mark changed the advertised profile: %+v vs %+v", marked.PEP, plain.PEP)
	}
}

// A control the organization's own document carries under a pack id is the
// ORGANIZATION'S (notCarried), so it is not in the scope even though its id
// reads as the module pack's.
func TestHostedModuleApprovalExcludesAPolicyTheOrganizationCarriesUnderAPackID(t *testing.T) {
	w := newWorld(t)
	// The AUTHORING profile is Enterprise so the document may read the pack's
	// signal; the PLANE snapshot stays Community, which is what is under test:
	// activation's notCarried, whatever edition authored the copy.
	profile, err := authoring.ProfileFor(authoring.EditionEnterprise)
	if err != nil {
		t.Fatal(err)
	}
	api, err := authoring.NewAPI(w.snap.Catalog, authoring.StaticTrust(w.trust), profile)
	if err != nil {
		t.Fatal(err)
	}
	w.api = api.WithActivator(activation.Activator(func(context.Context) (activation.Inputs, error) { return w.inputs(), nil }))
	packs := hostedPacks(t, w, true, false)
	var mod activation.InstalledPack
	for _, p := range packs {
		if p.Pack.Source.ID == "modpack" {
			mod = p
		}
	}
	baseline, err := authoringcatalog.BaselinePermissionPack(w.snap)
	if err != nil {
		t.Fatal(err)
	}
	doc := *baseline
	doc.Policies = slices.Clone(baseline.Policies)
	doc.Attributes = append(slices.Clone(baseline.Attributes), mod.Document.Attributes...)
	found := false
	for _, p := range mod.Document.Policies {
		if p.ID == modBlockID {
			doc.Policies = append(doc.Policies, p)
			found = true
		}
	}
	if !found {
		t.Fatalf("PREMISE: the module pack ships no %s", modBlockID)
	}
	doc.Version = 1
	d, findings, err := authoring.NewDocument(authoring.Document{Metadata: authoring.Metadata{
		DocumentID: authoringcatalog.BaselinePermissionPackID, Title: "baseline permissions plus a pack control",
		Author: contract.MustParseID(contract.KindPrincipal, testAuthor),
	}, Policy: doc}, w.snap.Catalog)
	if err != nil {
		t.Fatalf("NewDocument: %v\n%v", err, findings)
	}
	art, findings, err := w.api.Publish(context.Background(), d, authoring.PublishOptions{
		Root: pdp.RootOrganization, KeyID: w.orgKeyID, PrivateKey: w.orgPriv,
		Approvers: []contract.ID{contract.MustParseID(contract.KindPrincipal, testApprover)},
		Fixtures:  fixturesFor(baseline), Now: time.Date(2026, 9, 10, 12, 1, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("publish: %v\n%v", err, findings)
	}
	w.promote(t, art)
	act := w.activateWith(t, packs)
	if got := act.PEP.ScopedApprovalSources(); !slices.Equal(got, []string{modStepID}) {
		t.Fatalf("scoped sources %v, want only %s: the organization's copy of %s is its own", got, modStepID, modBlockID)
	}
}

// #4742 R3 M1 (master's probe): an UNMARKED pack's step-up whose obligation
// claims the marked module policy as its source_policy. The composition's
// authoring validation refuses it (RuleObligationSourceNotItsPolicy), so no
// engine is built. pdp.MetaIndex also stamps the attaching policy on every
// obligation (TestMetaIndexStampsTheAttachingPolicyOnEveryObligation), for a
// document that reaches an engine without that validation.
func TestHostedModuleApprovalIgnoresAForgedSourcePolicy(t *testing.T) {
	w := newWorld(t)
	packs := hostedPacks(t, w, true, false)
	forged := false
	for i := range packs {
		if packs[i].Pack.Source.ID != "otherpack" {
			continue
		}
		doc := *packs[i].Document
		doc.Policies = append([]pdp.Policy(nil), doc.Policies...)
		for j := range doc.Policies {
			if doc.Policies[j].ID != otherStepID {
				continue
			}
			obs := append([]contract.Obligation(nil), doc.Policies[j].Obligations...)
			for k := range obs {
				if obs[k].Type == contract.ObApprovalChallenge {
					obs[k].SourcePolicy = modStepID
					forged = true
				}
			}
			doc.Policies[j].Obligations = obs
		}
		packs[i].Document = &doc
	}
	if !forged {
		t.Fatal("PREMISE: no approval_challenge was forged")
	}
	// The composition re-validates every composed policy, so the forged pack
	// document is refused and no engine is built: the request fails closed.
	in := w.inputs()
	in.Packs = packs
	_, err := activation.Activate(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), pdp.RuleObligationSourceNotItsPolicy) {
		t.Fatalf("a pack whose step-up claims %s as its source activated: %v", modStepID, err)
	}
	// POSITIVE CONTROL: the same packs unforged activate and hold the module step-up.
	act := w.activateWith(t, hostedPacks(t, w, true, false))
	if held := decideSignals(t, act, map[string]bool{"mod_step": true}); held.State != contract.StateChallenge {
		t.Fatalf("POSITIVE CONTROL: the genuine module step-up decided %s %s", held.State, held.Reason)
	}
}

// #4742 R3 M1 (master's probe): an organization document copies the module
// policy under a NEW id. Keeping the pack's source_policy is refused at publish;
// a copy under its own id publishes and stays outside the scope.
func TestAnOrganizationCopyOfAModulePolicyIsNotInTheHostedScope(t *testing.T) {
	publishCopy := func(t *testing.T, keepPackSource bool) (*world, []activation.InstalledPack, error) {
		t.Helper()
		w := newWorld(t)
		profile, err := authoring.ProfileFor(authoring.EditionEnterprise)
		if err != nil {
			t.Fatal(err)
		}
		api, err := authoring.NewAPI(w.snap.Catalog, authoring.StaticTrust(w.trust), profile)
		if err != nil {
			t.Fatal(err)
		}
		w.api = api.WithActivator(activation.Activator(func(context.Context) (activation.Inputs, error) { return w.inputs(), nil }))
		packs := hostedPacks(t, w, true, false)
		var mod activation.InstalledPack
		for _, p := range packs {
			if p.Pack.Source.ID == "modpack" {
				mod = p
			}
		}
		baseline, err := authoringcatalog.BaselinePermissionPack(w.snap)
		if err != nil {
			t.Fatal(err)
		}
		doc := *baseline
		doc.Policies = slices.Clone(baseline.Policies)
		doc.Attributes = append(slices.Clone(baseline.Attributes), mod.Document.Attributes...)
		for _, p := range mod.Document.Policies {
			if p.ID == modStepID {
				p.ID = "org_copy_of_mod_step"
				p.Obligations = slices.Clone(p.Obligations)
				if !keepPackSource {
					for i := range p.Obligations {
						p.Obligations[i].SourcePolicy = p.ID
					}
				}
				doc.Policies = append(doc.Policies, p)
			}
		}
		doc.Version = 1
		d, findings, err := authoring.NewDocument(authoring.Document{Metadata: authoring.Metadata{
			DocumentID: authoringcatalog.BaselinePermissionPackID, Title: "copy",
			Author: contract.MustParseID(contract.KindPrincipal, testAuthor),
		}, Policy: doc}, w.snap.Catalog)
		if err != nil {
			return w, packs, fmt.Errorf("%v %v", err, findings)
		}
		art, findings, err := w.api.Publish(context.Background(), d, authoring.PublishOptions{
			Root: pdp.RootOrganization, KeyID: w.orgKeyID, PrivateKey: w.orgPriv,
			Approvers: []contract.ID{contract.MustParseID(contract.KindPrincipal, testApprover)},
			Fixtures:  fixturesFor(baseline), Now: time.Date(2026, 9, 10, 12, 1, 0, 0, time.UTC),
		})
		if err != nil {
			return w, packs, fmt.Errorf("%v %v", err, findings)
		}
		w.promote(t, art)
		return w, packs, nil
	}

	t.Run("the copy keeps the pack's source_policy: refused at publish", func(t *testing.T) {
		_, _, err := publishCopy(t, true)
		if err == nil || !strings.Contains(err.Error(), pdp.RuleObligationSourceNotItsPolicy) {
			t.Fatalf("a copy naming the module policy as its source published: %v", err)
		}
	})
	t.Run("the copy under its own id: published, and outside the scope", func(t *testing.T) {
		w, packs, err := publishCopy(t, false)
		if err != nil {
			t.Fatalf("POSITIVE CONTROL: a well-formed copy was refused: %v", err)
		}
		act := w.activateWith(t, packs)
		if got := act.PEP.ScopedApprovalSources(); slices.Contains(got, "org_copy_of_mod_step") || !slices.Contains(got, modStepID) {
			t.Fatalf("scope %v; want the pack's %s and not the organization's copy", got, modStepID)
		}
		d := decideSignals(t, act, map[string]bool{"mod_step": true})
		if d.State != contract.StateDeny || d.Reason != contract.ReasonUnsupportedObligation {
			t.Fatalf("the module step-up plus the organization's copy decided %s %s; want DENY unsupported_obligation (the copy is not in scope)", d.State, d.Reason)
		}
	})
}
