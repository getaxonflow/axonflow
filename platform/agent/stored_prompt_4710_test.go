// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/decision/contract"
	"axonflow/platform/decision/registry"
	sharedpolicy "axonflow/platform/shared/policy"
)

// WHAT EVERY MODEL REQUEST'S RECORD STORES AS ITS PROMPT (#4710), and the
// profile /api/request is decided against (#4718). The handler-level halves
// for /api/request are proxy_inline_redaction_4718_test.go.

// TestEveryInLineRedactingPassIsDecidedAsAbleToRedact holds the handler and the
// engine to one statement: a pass that discharges a redaction in line
// (requestPassRedactsInLine) is decided against a profile that supports
// field_redact@1, on both editions, and that profile is the plane's REGISTERED
// one plus that capability and nothing else.
//
// It also pins the choice not to register the capability on the plane: the
// registry row is what the shipped corpus is split against (#4131), and
// registering it would rebind shipped template controls from warn to redact on
// this route for every organization (proxy_request_enforcing_seam.go).
func TestEveryInLineRedactingPassIsDecidedAsAbleToRedact(t *testing.T) {
	if len(requestPassRedactsInLine) == 0 {
		t.Fatal("no pass redacts in line; this guard would judge nothing")
	}
	rows, err := registry.ParseLegacyPlanes(registry.LegacyPlaneFile)
	if err != nil {
		t.Fatal(err)
	}
	for scope := range requestPassRedactsInLine {
		if scope != proxyRequestSeamScope {
			t.Fatalf("%s redacts in line and this guard knows only how /api/request derives its profile; extend it", scope)
		}
		for _, mode := range []string{"community", "enterprise"} {
			t.Run(scope.String()+"/"+mode, func(t *testing.T) {
				t.Setenv("DEPLOYMENT_MODE", mode)
				profile := proxyRequestPEPProfile()
				if profile == nil {
					t.Fatalf("no profile on a %s deployment; the pass would be decided against the plane's and refuse every redaction", mode)
				}
				if !profile.Supports(contract.Obligation{Type: contract.ObFieldRedact, SchemaVersion: 1}) {
					t.Fatalf("the profile %+v does not support field_redact@1", profile)
				}
				edition := registry.EditionCommunity
				if mode == "enterprise" {
					edition = registry.EditionEnterprise
				}
				var registered *registry.LegacyPlaneRow
				for i := range rows {
					if rows[i].Plane == string(scope.Plane) && rows[i].Edition == edition {
						registered = &rows[i]
					}
				}
				if registered == nil {
					t.Fatalf("the registry has no %s row for %s", scope.Plane, edition)
				}
				if slices.Contains(registered.Capabilities, proxyInlineRedaction) {
					t.Fatalf("the registry now registers %v on %s. That rebinds shipped template redactions on this route for every organization "+
						"(#4131); if that is intended, it is a default change for existing organizations and needs its own ruling (#4720)",
						proxyInlineRedaction, scope.Plane)
				}
				want := append(append([]contract.Capability(nil), registered.Capabilities...), proxyInlineRedaction)
				if !slices.Equal(profile.Capabilities, want) || profile.ID != registered.PEPID() {
					t.Fatalf("the profile is %s %v; want the registered %s %v plus %v", profile.ID, profile.Capabilities, registered.PEPID(), registered.Capabilities, proxyInlineRedaction)
				}
			})
		}
	}

	t.Run("an unrecognised deployment mode gets no profile, so a redaction refuses", func(t *testing.T) {
		t.Setenv("DEPLOYMENT_MODE", "not-a-mode")
		if p := proxyRequestPEPProfile(); p != nil {
			t.Fatalf("got %+v; want nil", p)
		}
	})
}

// TestQueryForDecisionRecordMasksEveryRowButACleanAllow is the writer's rule,
// row by row: which rows of which planes are masked for the record.
func TestQueryForDecisionRecordMasksEveryRowButACleanAllow(t *testing.T) {
	probes := proxyPIIProbes(t, 1)
	patterns := map[string]string{}
	for row, probe := range probes {
		patterns[row] = regexp.QuoteMeta(probe)
	}
	enfInstallDetectors(t, patterns, nil)
	pii := probeValues(probes)[0]
	raw := "summarise the case for " + pii
	redact := []DecisionObligation{newRedactPIIObligation("field_redact")}
	cases := []struct {
		name    string
		verdict string
		audit   decisionAuditInput
		masked  bool
	}{
		{"decision plane, deny", VerdictDeny, decisionAuditInput{query: raw}, true},
		{"decision plane, blocked", AuditVerdictBlocked, decisionAuditInput{query: raw, plane: PlaneDecision}, true},
		{"decision plane, error", AuditVerdictError, decisionAuditInput{query: raw, plane: PlaneDecision}, true},
		{"decision plane, needs approval", VerdictNeedsApproval, decisionAuditInput{query: raw, plane: PlaneDecision}, true},
		{"decision plane, allow carrying a redaction", VerdictAllow, decisionAuditInput{query: raw, plane: PlaneDecision, obligations: redact}, true},
		{"decision plane, clean allow", VerdictAllow, decisionAuditInput{query: raw, plane: PlaneDecision}, false},
		{"gateway, redacted", AuditVerdictRedacted, decisionAuditInput{query: raw, plane: PlaneGateway}, true},
		{"gateway, allowed", AuditVerdictAllowed, decisionAuditInput{query: raw, plane: PlaneGateway}, false},
		{"agent, blocked", AuditVerdictBlocked, decisionAuditInput{query: raw, plane: PlaneAgent}, true},
		{"openai_compat, deny", VerdictDeny, decisionAuditInput{query: raw, plane: PlaneOpenAICompat}, true},
		{"access evaluation, deny", VerdictDeny, decisionAuditInput{query: raw, plane: PlaneAccessEvaluation}, true},
		{"a recorded prompt is kept as recorded", AuditVerdictBlocked, decisionAuditInput{query: raw, plane: PlaneAgent, promptRecorded: true}, false},
		{"an MCP row is the MCP seam's to mask", AuditVerdictBlocked, decisionAuditInput{query: raw, plane: PlaneMCP}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := queryForDecisionRecord(context.Background(), "test-tenant", "test-tenant", c.verdict, c.audit)
			switch {
			case c.masked && strings.Contains(got, pii):
				t.Fatalf("stored %q; the row must be masked", got)
			case c.masked && !strings.Contains(got, "summarise the case for"):
				t.Fatalf("stored %q; masking must keep what it did not match", got)
			case !c.masked && got != raw:
				t.Fatalf("stored %q; want the query as given, %q", got, raw)
			}
		})
	}

	t.Run("no policy engine: the prompt is WITHHELD, never stored raw", func(t *testing.T) {
		prev := sharedpolicy.GetGlobalEngine()
		sharedpolicy.SetGlobalEngine(nil)
		t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
		got := queryForDecisionRecord(context.Background(), "test-tenant", "test-tenant", VerdictDeny, decisionAuditInput{query: raw})
		if got != promptWithheldForRecord {
			t.Fatalf("stored %q; want the fixed withheld text", got)
		}
		if got := queryForDecisionRecord(context.Background(), "test-tenant", "test-tenant", VerdictAllow, decisionAuditInput{query: raw}); got != raw {
			t.Fatalf("a clean allow stored %q without an engine; it needs none", got)
		}
	})

	t.Run("policies that cannot be loaded: the prompt is WITHHELD", func(t *testing.T) {
		installLoadErroringEngine(t)
		if got := promptForRecord(context.Background(), raw, sharedpolicy.EvalOptions{TenantID: "test-tenant"}); got != promptWithheldForRecord {
			t.Fatalf("stored %q; want the fixed withheld text", got)
		}
	})

	t.Run("an empty prompt stays empty", func(t *testing.T) {
		if got := promptForRecord(context.Background(), "", sharedpolicy.EvalOptions{TenantID: "test-tenant"}); got != "" {
			t.Fatalf("stored %q for an empty prompt", got)
		}
	})
}

// TestADischargeThePassCannotAttemptFailsClosedAndOneThatMasksNothingRefuses
// drives dischargeProxyRequestRedaction's three outcomes directly (no handler
// can swap the engine between its detector pass and its discharge), the
// masking control first. These are FUNCTION-LEVEL fail-direction guards: with
// no engine for the whole request the route never reaches the discharge, and
// answers 403 unknown_constraint
// (TestWithNoPolicyEngineTheRouteRefusesUnknownAndForwardsNothing).
func TestADischargeThePassCannotAttemptFailsClosedAndOneThatMasksNothingRefuses(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	proxyRedactWorld(t, probes, nil, DetectionActionRedact)
	var row, probe string
	for row, probe = range probes {
	}
	prompt := mrsRedactContent(probe)

	decide := func(t *testing.T) (context.Context, requestPassEnforcement, sharedpolicy.EvalOptions, *sharedpolicy.Observation) {
		t.Helper()
		ctx := context.WithValue(context.Background(), ContextKeyOrgID, enfOrgPublished)
		user := &User{ID: 1, Email: enfUser, TenantID: enfOrgPublished, OrgID: enfOrgPublished, Role: "user"}
		opts, detects := proxyDetectorOptions(ctx, user)
		if !detects {
			t.Fatal("the detector pass does not run; the fixture cannot reach the redactor")
		}
		evaluation := sharedpolicy.GetGlobalEngine().EvaluateRequest(ctx, prompt, opts)
		observation := observationOf(evaluation)
		enforced := enforceRequestPass(ctx, proxyRequestSeamScope, requestPassInput{
			orgID: enfOrgPublished, decisionID: "i1-discharge", stage: DecisionStageLLM, query: prompt,
			subject: sessionSubject(mrqSession(t, enfOrgPublished, "")), observation: observation, pep: proxyRequestPEPProfile(),
		})
		if enforced.verdict != VerdictAllow {
			t.Fatalf("the engine did not permit the prompt (verdict %q, reasons %v); the fixture cannot reach the redactor", enforced.verdict, enforced.reasons)
		}
		if result, _ := enforced.staticPolicyResult(proxyRequestSeamScope); result.Blocked || !result.RequiresRedaction {
			t.Fatalf("the projection is blocked=%v requires_redaction=%v; want a redaction for the handler to discharge", result.Blocked, result.RequiresRedaction)
		}
		return ctx, enforced, opts, observation
	}

	t.Run("CONTROL: the installed engine masks the prompt", func(t *testing.T) {
		ctx, enforced, opts, observation := decide(t)
		got := dischargeProxyRequestRedaction(ctx, enfOrgPublished, enforced, prompt, "chat", nil, opts, observation)
		if got.masked == "" || strings.Contains(got.masked, probe) || got.refusal != "" || got.unavailable != "" {
			t.Fatalf("got %+v; want the prompt masked", got)
		}
	})

	for _, c := range []struct {
		name    string
		arrange func(t *testing.T)
		cause   string
	}{
		{"the engine cannot load the rows the decision names", installLoadErroringEngine, enforceCauseEvaluation},
		{"no policy engine is installed", func(t *testing.T) {
			prev := sharedpolicy.GetGlobalEngine()
			sharedpolicy.SetGlobalEngine(nil)
			t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
		}, enforceCauseNotWired},
		{"the redactor masks nothing the decision names", func(t *testing.T) {
			enfInstallDetectors(t, map[string]string{row: regexp.QuoteMeta("a marker the prompt does not contain")}, nil)
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, enforced, opts, observation := decide(t)
			c.arrange(t)
			got := dischargeProxyRequestRedaction(ctx, enfOrgPublished, enforced, prompt, "chat", nil, opts, observation)
			if got.masked != "" {
				t.Fatalf("got %+v; want nothing forwarded", got)
			}
			if c.cause != "" {
				if got.unavailable != c.cause || got.refusal != "" {
					t.Fatalf("got %+v; want an outage under %s, not a refusal", got, c.cause)
				}
				return
			}
			if got.unavailable != "" || !strings.HasPrefix(got.refusal, string(contract.ReasonUnsupportedObligation)+": ") {
				t.Fatalf("got %+v; want a refusal leading with %s", got, contract.ReasonUnsupportedObligation)
			}
			// The reason this route gives is chosen by what the masking pass
			// refused; this pins the pairing for the masks-nothing case.
			for _, words := range []string{"A redaction of sensitive data in the request was required", proxyRequestWire + " could not apply it",
				"the policy's detectors matched nothing in the prompt that could be masked",
				"POST " + requestRedactionEndpoint, "Required by "} {
				if !strings.Contains(got.refusal, words) {
					t.Fatalf("the refusal %q does not say %q", got.refusal, words)
				}
			}
			if strings.Contains(got.refusal, probe) {
				t.Fatalf("the refusal quotes the raw value: %q", got.refusal)
			}
		})
	}
}

// TestTheDecideAndPreCheckRecordsHoldNoRawValue: the two PDP routes hand the
// redaction to their caller, so their rows store the prompt as check-input
// would hand it back (masked) on a redaction, masked for the record on a
// refusal, and as sent on a clean allow.
func TestTheDecideAndPreCheckRecordsHoldNoRawValue(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	pii := probeValues(probes)[0]
	prompt := mrsRedactContent(pii)
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)

	for _, c := range []struct {
		posture DetectionAction
		masked  bool
	}{
		{DetectionActionRedact, true},
		{DetectionActionBlock, true},
		{DetectionActionWarn, false},
	} {
		t.Run("decide, pii "+string(c.posture), func(t *testing.T) {
			proxyRedactWorld(t, probes, nil, c.posture)
			rows := captureAuditRows(t)
			r := enfDecideWithToken(t, enfOrgPublished, alice, DecisionStageLLM, prompt)
			if r.code != 200 {
				t.Fatalf("HTTP %d. body=%s", r.code, r.raw)
			}
			assertRecordedPrompt(t, rows.all(), prompt, pii, c.masked)
		})
		t.Run("pre-check, pii "+string(c.posture), func(t *testing.T) {
			proxyRedactWorld(t, probes, nil, c.posture)
			rows := captureAuditRows(t)
			contexts := captureGatewayContexts(t)
			r := enfPreCheck(t, enfOrgPublished, alice, prompt)
			if r.code != 200 {
				t.Fatalf("HTTP %d. body=%s", r.code, r.raw)
			}
			got := rows.all()
			assertRecordedPrompt(t, got, prompt, pii, c.masked)
			// The satellite's query_hash is the hash of the recorded prompt,
			// never of the raw one.
			stored, _ := got[0][auditArgQuery].(string)
			sum := sha256.Sum256([]byte(stored))
			hashes := contexts.hashes()
			if len(hashes) != 1 || hashes[0] != hex.EncodeToString(sum[:]) {
				t.Fatalf("gateway_contexts query_hash %v; want the hash of the recorded prompt %q", hashes, stored)
			}
			if c.masked {
				raw := sha256.Sum256([]byte(prompt))
				if hashes[0] == hex.EncodeToString(raw[:]) {
					t.Fatal("gateway_contexts stores the hash of the raw prompt")
				}
			}
		})
	}
}

func assertRecordedPrompt(t *testing.T, rows [][]driver.Value, prompt, raw string, masked bool) {
	t.Helper()
	if len(rows) != 1 {
		t.Fatalf("captured %d audit rows; want 1", len(rows))
	}
	if masked {
		assertNoRowHolds(t, rows, raw)
		if q, _ := rows[0][auditArgQuery].(string); !strings.Contains(q, "order note:") {
			t.Fatalf("the row stores %q; masking must keep what it did not match", q)
		}
		return
	}
	if q, _ := rows[0][auditArgQuery].(string); q != prompt {
		t.Fatalf("the row stores %q; a clean allow stores the prompt as sent, %q", q, prompt)
	}
}

// gatewayContextCapture records the query_hash of every gateway_contexts
// INSERT the direct writer makes.
type gatewayContextCapture struct{ c *auditRowCapture }

func (g gatewayContextCapture) hashes() []string {
	var out []string
	for _, row := range g.c.all() {
		if h, ok := row[3].(string); ok {
			out = append(out, h)
		}
	}
	return out
}

func captureGatewayContexts(t *testing.T) gatewayContextCapture {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mock.MatchExpectationsInOrder(false)
	prev := authDB
	authDB = db
	t.Cleanup(func() { authDB = prev })
	c := &auditRowCapture{}
	args := make([]driver.Value, 9)
	for i := range args {
		args[i] = gatewayContextArg{c: c, i: i}
	}
	expectOrgScopedExec(mock, sqlmock.AnyArg(), "INSERT INTO gateway_contexts").WithArgs(args...).WillReturnResult(sqlmock.NewResult(0, 1))
	return gatewayContextCapture{c: c}
}

type gatewayContextArg struct {
	c *auditRowCapture
	i int
}

func (a gatewayContextArg) Match(v driver.Value) bool {
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	if a.i == 0 {
		a.c.cur = make([]driver.Value, 9)
	}
	a.c.cur[a.i] = v
	if a.i == 8 && (len(a.c.rows) == 0 || a.c.rows[len(a.c.rows)-1][0] != a.c.cur[0]) {
		a.c.rows = append(a.c.rows, a.c.cur)
	}
	return true
}
