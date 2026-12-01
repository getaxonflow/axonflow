// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// #4724: the orchestrator accepts X-Axonflow-Identity-Source = portal_session
// (or validated_token) as a verified step-gate reviewer identity. The customer
// portal stamps portal_session on its own hop; the agent must never let a
// client obtain either value through its reverse proxy. validated_token may
// reach the orchestrator only where the agent itself validated a user token,
// and portal_session never does.
//
// These cells drive the real router (NewReverseProxyHandler +
// RegisterProxyRoutes) to a recording upstream, so the assertion is on the
// request the orchestrator actually receives, Rewrite included.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/mux"

	sharedidentity "axonflow/platform/shared/identity"
)

// stepApprovePath is a step-gate approval on the MAP plan plane, the route the
// reviewer clause binds on.
const stepApprovePath = "/api/v1/plans/plan-4724/steps/step-1/approve"

// controlHeader4724 is an ordinary header the client sets on every cell. The
// upstream must see it: that is the positive control proving the recorder
// observes client headers, so an absent identity source is a strip and not a
// blind recorder.
const (
	controlHeader4724 = "X-Request-ID"
	controlValue4724  = "control-4724"
)

// portalSessionProxyUpstream builds the agent's reverse proxy in front of a
// recording orchestrator and returns the router plus a function yielding the
// headers of the last request the orchestrator received.
func portalSessionProxyUpstream(t *testing.T) (*mux.Router, func() http.Header) {
	t.Helper()
	var mu sync.Mutex
	var last http.Header
	orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(orch.Close)
	handler, err := NewReverseProxyHandler(ProxyConfig{OrchestratorInternalURL: orch.URL})
	if err != nil {
		t.Fatalf("NewReverseProxyHandler: %v", err)
	}
	r := mux.NewRouter()
	handler.RegisterProxyRoutes(r)
	return r, func() http.Header {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

// forgedIdentitySources are the client-sent values: the exact reviewer values,
// and spellings a lenient parser downstream might normalise to one of them.
var forgedIdentitySources = []string{
	sharedidentity.IdentitySourcePortalSession,
	"Portal_Session",
	"PORTAL_SESSION",
	" portal_session",
	"portal_session ",
	sharedidentity.IdentitySourceValidatedToken,
	"Validated_Token",
}

// forgedIdentitySourceProblems lists what is wrong with the identity-source
// header on a forwarded request: any value naming portal_session in any case or
// spacing, or validated_token when the agent did not validate a token itself.
func forgedIdentitySourceProblems(seen http.Header, agentValidated bool) []string {
	var problems []string
	values := seen.Values(sharedidentity.HeaderIdentitySource)
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), sharedidentity.IdentitySourcePortalSession) {
			problems = append(problems, fmt.Sprintf("forwarded %s = %q: a client obtained the portal's reviewer identity through the agent",
				sharedidentity.HeaderIdentitySource, v))
		}
	}
	if agentValidated {
		if len(values) != 1 || values[0] != sharedidentity.IdentitySourceValidatedToken {
			problems = append(problems, fmt.Sprintf("forwarded %s = %q, want exactly [%q]: the agent validated the user token",
				sharedidentity.HeaderIdentitySource, values, sharedidentity.IdentitySourceValidatedToken))
		}
	} else if len(values) != 0 {
		problems = append(problems, fmt.Sprintf("forwarded %s = %q with no token the agent validated: want none",
			sharedidentity.HeaderIdentitySource, values))
	}
	return problems
}

func assertNoForgedIdentitySource(t *testing.T, seen http.Header, agentValidated bool) {
	t.Helper()
	for _, p := range forgedIdentitySourceProblems(seen, agentValidated) {
		t.Error(p)
	}
}

// The census half: the header is in the one list both strip sites iterate.
func TestIdentitySourceHeaderIsNeverClientAssertable_4724(t *testing.T) {
	found := false
	for _, h := range sharedidentity.NeverClientAssertableHeaders {
		if http.CanonicalHeaderKey(h) == http.CanonicalHeaderKey(sharedidentity.HeaderIdentitySource) {
			found = true
		}
	}
	if !found {
		t.Fatalf("%s is not in NeverClientAssertableHeaders: a client could assert a reviewer identity",
			sharedidentity.HeaderIdentitySource)
	}
}

// The parse half: exact match on the two values, nothing normalised.
func TestReviewerIdentityIsVerifiedExactValuesOnly_4724(t *testing.T) {
	cases := map[string]bool{
		sharedidentity.IdentitySourceValidatedToken: true,
		sharedidentity.IdentitySourcePortalSession:  true,
		"":                               false,
		"header":                         false,
		"Portal_Session":                 false,
		"PORTAL_SESSION":                 false,
		" portal_session":                false,
		"portal_session ":                false,
		"Validated_Token":                false,
		" validated_token":               false,
		"portal_session,validated_token": false,
	}
	for v, want := range cases {
		if got := sharedidentity.ReviewerIdentityIsVerified(v); got != want {
			t.Errorf("ReviewerIdentityIsVerified(%q) = %v, want %v", v, got, want)
		}
	}
	// portal_session must stay out of segment membership.
	if sharedidentity.IdentityIsEstablished(sharedidentity.IdentitySourcePortalSession) {
		t.Error("IdentityIsEstablished(portal_session) = true: a portal session must establish no segment membership")
	}
}

// The no-token branch, in community mode, so it runs in BOTH builds. Includes a
// presented X-User-Token, which a non-enterprise auth kind never validates.
func TestProxyNeverForwardsAClientIdentitySource_NoValidatedToken_4724(t *testing.T) {
	for _, gateOn := range []bool{false, true} {
		for _, presentToken := range []bool{false, true} {
			for _, forged := range forgedIdentitySources {
				name := "gate off"
				if gateOn {
					name = "gate on"
				}
				if presentToken {
					name += "/unvalidated token"
				}
				name += "/" + forged
				t.Run(name, func(t *testing.T) {
					t.Setenv("DEPLOYMENT_MODE", "community")
					if gateOn {
						t.Setenv(sharedidentity.EnvVar, "true")
					} else {
						t.Setenv(sharedidentity.EnvVar, "false")
					}
					r, last := portalSessionProxyUpstream(t)
					req := httptest.NewRequest(http.MethodPost, stepApprovePath, strings.NewReader(`{}`))
					req.Header.Set(identityHeaderUserEmail, "reviewer@corp.example")
					req.Header.Set(sharedidentity.HeaderIdentitySource, forged)
					req.Header.Set(controlHeader4724, controlValue4724)
					if presentToken {
						req.Header.Set("X-User-Token", "tok")
					}
					rr := httptest.NewRecorder()
					r.ServeHTTP(rr, req)
					if rr.Code != http.StatusOK {
						t.Fatalf("proxy returned %d (%s), want 200", rr.Code, rr.Body.String())
					}
					seen := last()
					if seen == nil {
						t.Fatal("PREMISE: the orchestrator received no request")
					}
					// POSITIVE CONTROL: the upstream observes client headers.
					if got := seen.Get(controlHeader4724); got != controlValue4724 {
						t.Fatalf("PREMISE: control header %s = %q at the upstream, want %q",
							controlHeader4724, got, controlValue4724)
					}
					// PREMISE: the trust gate behaved as the cell says, so the
					// cell ran on the branch it names.
					wantEmail := ""
					if gateOn {
						wantEmail = "reviewer@corp.example"
					}
					if got := seen.Get(identityHeaderUserEmail); got != wantEmail {
						t.Fatalf("PREMISE: forwarded %s = %q, want %q", identityHeaderUserEmail, got, wantEmail)
					}
					assertNoForgedIdentitySource(t, seen, false)
				})
			}
		}
	}
}

// Both enterprise branches (a validated token, and none), through the
// enterprise whitelist. The whitelist keys validate only in the community
// build, so this skips under -tags enterprise, as its #4249 sibling does.
func TestProxyNeverForwardsAClientIdentitySource_EnterpriseBranches_4724(t *testing.T) {
	for _, gateOn := range []bool{false, true} {
		for _, withToken := range []bool{false, true} {
			for _, forged := range forgedIdentitySources {
				name := "gate off"
				if gateOn {
					name = "gate on"
				}
				if withToken {
					name += "/validated token"
				} else {
					name += "/no token"
				}
				name += "/" + forged
				t.Run(name, func(t *testing.T) {
					withEnterpriseWhitelist(t)
					withFleetValidator(t, stubFleetValidator{
						name: sharedidentity.ValidatorNameHS256,
						id: &sharedidentity.ValidatedIdentity{
							Email: "alice@corp.example", Role: "developer", Validated: true,
							Source: sharedidentity.ValidatorNameHS256,
						},
					})
					if gateOn {
						t.Setenv(sharedidentity.EnvVar, "true")
					} else {
						t.Setenv(sharedidentity.EnvVar, "false")
					}
					r, last := portalSessionProxyUpstream(t)
					req := httptest.NewRequest(http.MethodPost, stepApprovePath, strings.NewReader(`{}`))
					setBasicAuth(req, "healthcare-demo", knownClients["healthcare-demo"].LicenseKey)
					req.Header.Set(identityHeaderUserEmail, "self-asserted@corp.example")
					req.Header.Set(sharedidentity.HeaderIdentitySource, forged)
					req.Header.Set(controlHeader4724, controlValue4724)
					if withToken {
						req.Header.Set("X-User-Token", "tok")
					}
					rr := httptest.NewRecorder()
					r.ServeHTTP(rr, req)
					if rr.Code != http.StatusOK {
						t.Fatalf("proxy returned %d (%s), want 200", rr.Code, rr.Body.String())
					}
					seen := last()
					if seen == nil {
						t.Fatal("PREMISE: the orchestrator received no request")
					}
					if got := seen.Get(controlHeader4724); got != controlValue4724 {
						t.Fatalf("PREMISE: control header %s = %q at the upstream, want %q",
							controlHeader4724, got, controlValue4724)
					}
					wantEmail := ""
					switch {
					case withToken:
						wantEmail = "alice@corp.example"
					case gateOn:
						wantEmail = "self-asserted@corp.example"
					}
					if got := seen.Get(identityHeaderUserEmail); got != wantEmail {
						t.Fatalf("PREMISE: forwarded %s = %q, want %q", identityHeaderUserEmail, got, wantEmail)
					}
					assertNoForgedIdentitySource(t, seen, withToken)
				})
			}
		}
	}
}

// POSITIVE CONTROL for the checker itself: it must report a forwarded
// portal_session (any spelling) and a validated_token the agent did not mint,
// or every cell above could pass on a checker that never fires.
func TestForgedIdentitySourceCheckerFiresOnALeak_4724(t *testing.T) {
	leaks := []struct {
		value          string
		agentValidated bool
	}{
		{sharedidentity.IdentitySourcePortalSession, false},
		{"Portal_Session", false},
		{" portal_session", false},
		{sharedidentity.IdentitySourcePortalSession, true},
		{sharedidentity.IdentitySourceValidatedToken, false},
	}
	for _, l := range leaks {
		h := http.Header{}
		h.Set(sharedidentity.HeaderIdentitySource, l.value)
		if len(forgedIdentitySourceProblems(h, l.agentValidated)) == 0 {
			t.Errorf("checker passed a forwarded %q (agentValidated=%v): it cannot see a leak", l.value, l.agentValidated)
		}
	}
	if len(forgedIdentitySourceProblems(http.Header{}, true)) == 0 {
		t.Error("checker passed a validated-token cell that forwarded no marker")
	}
	ok := http.Header{}
	ok.Set(sharedidentity.HeaderIdentitySource, sharedidentity.IdentitySourceValidatedToken)
	if p := forgedIdentitySourceProblems(ok, true); len(p) != 0 {
		t.Errorf("checker failed the agent's own validated_token: %v", p)
	}
	if p := forgedIdentitySourceProblems(http.Header{}, false); len(p) != 0 {
		t.Errorf("checker failed an unmarked request: %v", p)
	}
}
