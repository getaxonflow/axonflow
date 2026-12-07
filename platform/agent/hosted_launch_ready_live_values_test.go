// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import "testing"

// Hosted launch readiness: Hosted Starter is sold with the outcome workflow
// pair (payment_exception, support_refund). FinCrime is not sold on Hosted, so
// its acceptance (#4611) never gates the paid launch. Before this fix the gate
// required it, and the live Community SaaS configuration (agent task
// definition :104, which deliberately configures the pair and no FinCrime)
// answered every checkout and every gated governed call with 503
// hosted_paid_launch_not_accepted.

// setLiveHostedLaunchValues sets exactly the live :104 values the gate reads.
func setLiveHostedLaunchValues(t *testing.T) {
	t.Helper()
	t.Setenv(hostedSecurityAcceptanceEnv, "4488")
	t.Setenv(hostedOutcomeWorkflowAcceptanceEnv, "4486")
	t.Setenv(hostedFinCrimeAcceptanceEnv, "")
	t.Setenv(hostedModuleCapabilitiesEnv, "payment_exception,support_refund")
	t.Setenv("AXONFLOW_HOSTED_PAID_GATE", "enforce")
	t.Setenv(hostedPublicBaseURLEnv, "https://try.getaxonflow.com")
	t.Setenv(hostedPortalPublicBaseURLEnv, "https://portal.try.getaxonflow.com")
	t.Setenv("AXONFLOW_HOSTED_INCLUDED_EVENTS", "100000")
	t.Setenv("AXONFLOW_HOSTED_INCLUDED_CASES", "100")
	t.Setenv("AXONFLOW_HOSTED_INCLUDED_SEATS", "2")
	t.Setenv("AXONFLOW_HOSTED_INCLUDED_INTEGRATIONS", "1")
	t.Setenv("AXONFLOW_HOSTED_RETENTION_DAYS", "30")
	setHostedLaunchMeterKey(t)
}

func TestTheLiveHostedConfigurationIsLaunchReady(t *testing.T) {
	setLiveHostedLaunchValues(t)
	if !hostedPaidLaunchReady() {
		t.Fatal("the live Hosted configuration (the outcome workflow pair, no FinCrime) is not launch-ready: every checkout and gated governed call answers 503")
	}
}

// The security (#4488) and outcome workflow (#4486) acceptances still gate
// the launch, and so does a sellable module: FinCrime alone, or nothing, is
// not a Hosted Starter offer.
func TestHostedLaunchStillRequiresItsAcceptancesAndASellableModule(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T){
		"no security acceptance":         func(t *testing.T) { t.Setenv(hostedSecurityAcceptanceEnv, "") },
		"no outcome workflow acceptance": func(t *testing.T) { t.Setenv(hostedOutcomeWorkflowAcceptanceEnv, "") },
		"no module":                      func(t *testing.T) { t.Setenv(hostedModuleCapabilitiesEnv, "") },
		"an unknown module":              func(t *testing.T) { t.Setenv(hostedModuleCapabilitiesEnv, "payment_exception,support_refund,other") },
		"FinCrime alone, accepted": func(t *testing.T) {
			t.Setenv(hostedModuleCapabilitiesEnv, "fincrime")
			t.Setenv(hostedFinCrimeAcceptanceEnv, "4611")
		},
	} {
		t.Run(name, func(t *testing.T) {
			setLiveHostedLaunchValues(t)
			mutate(t)
			if hostedPaidLaunchReady() {
				t.Fatal("launch-ready; want not ready")
			}
		})
	}
}

// Each outcome workflow module is sold independently (the template contract,
// cfn_template_test.py test_hosted_paid_gate_accepts_any_reviewed_nonempty_module_set):
// either one alone is a launch-ready Hosted Starter offer.
func TestEitherOutcomeWorkflowModuleAloneIsLaunchReady(t *testing.T) {
	for _, modules := range []string{"payment_exception", "support_refund"} {
		t.Run(modules, func(t *testing.T) {
			setLiveHostedLaunchValues(t)
			t.Setenv(hostedModuleCapabilitiesEnv, modules)
			if !hostedPaidLaunchReady() {
				t.Fatalf("%s alone is not launch-ready", modules)
			}
		})
	}
}

// A deployment that also configures FinCrime advertises it in the plan, so it
// is launch-ready only when FinCrime's own acceptance holds; with it, the
// three-module configuration stays ready.
func TestAConfiguredFinCrimeNeedsItsOwnAcceptanceButIsNeverRequired(t *testing.T) {
	setLiveHostedLaunchValues(t)
	t.Setenv(hostedModuleCapabilitiesEnv, "fincrime,payment_exception,support_refund")
	if hostedPaidLaunchReady() {
		t.Fatal("FinCrime configured without #4611 acceptance was advertised as launch-ready")
	}
	t.Setenv(hostedFinCrimeAcceptanceEnv, "4611")
	if !hostedPaidLaunchReady() {
		t.Fatal("the accepted three-module configuration is not launch-ready")
	}
}

// setHostedLaunchMeterKey: main's gate also requires the meter key (#4766),
// which v11.5.1 does not read and the live :104 task does not carry yet.
func setHostedLaunchMeterKey(t *testing.T) { setHostedMeterKeyForTest(t) }
