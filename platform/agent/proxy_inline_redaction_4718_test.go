// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"crypto/sha256"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"axonflow/platform/decision/contract"
	sharedpolicy "axonflow/platform/shared/policy"
)

// THE GOVERNED MODEL ROUTE REDACTS IN LINE AND THE RECORD NEVER HOLDS THE RAW
// VALUE (#4718, #4710), through the real handler: Basic auth over a minted
// licence, the identity plane's admission of a verified user, the anchored
// engine activated over the proxy restriction under the organization's recorded
// posture, the shared engine's detector pass over the census's system rows,
// and a RECORDING orchestrator standing in for the model endpoint. What is
// asserted is what a caller, the model endpoint and an auditor read: the
// response, the body the orchestrator received, and every argument of the
// audit_logs INSERT.
//
// Every assertion about a raw value is an ABSENCE assertion on the raw value
// itself, never a presence check on a mask token: a test that greps for
// "[REDACTED]" passes against a row that holds both.

// recordingOrchestrator captures every body /api/request forwards.
type recordingOrchestrator struct {
	mu     sync.Mutex
	bodies []string
}

func (o *recordingOrchestrator) received() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.bodies...)
}

// installRecordingOrchestrator replaces enfProxySetup's orchestrator with one
// that records what it is sent.
func installRecordingOrchestrator(t *testing.T) *recordingOrchestrator {
	t.Helper()
	rec := &recordingOrchestrator{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.bodies = append(rec.bodies, string(b))
		rec.mu.Unlock()
		recordingForwards.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "result": "forwarded"})
	}))
	t.Cleanup(srv.Close)
	prev := orchestratorURL
	orchestratorURL = srv.URL
	t.Cleanup(func() { orchestratorURL = prev })
	return rec
}

// forwardedQuery is the query member of one forwarded body.
func forwardedQuery(t *testing.T, body string) string {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("the forwarded body is not JSON: %v\n%s", err, body)
	}
	q, _ := m["query"].(string)
	return q
}

// recordingForwards counts the requests every recording orchestrator answered.
var recordingForwards atomic.Int64

// auditRowCapture holds the arguments of every audit_logs INSERT.
type auditRowCapture struct {
	mu   sync.Mutex
	rows [][]driver.Value
	cur  []driver.Value
	// usage holds the usage_events expectations a usage write took.
	usage map[int]bool
}

// usageWriteSignal is a sqlmock argument that records which usage_events
// expectation a usage write took (sqlmock may offer one statement's
// arguments more than once; it is the same expectation each time).
type usageWriteSignal struct {
	c *auditRowCapture
	n int
}

func (u usageWriteSignal) Match(driver.Value) bool {
	u.c.mu.Lock()
	defer u.c.mu.Unlock()
	u.c.usage[u.n] = true
	return true
}

func (c *auditRowCapture) usageWrites() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.usage)
}

// auditArgRecorder is a sqlmock argument that records the value it is offered.
type auditArgRecorder struct {
	c *auditRowCapture
	i int
}

func (a auditArgRecorder) Match(v driver.Value) bool {
	a.c.mu.Lock()
	defer a.c.mu.Unlock()
	if a.i == 0 {
		a.c.cur = make([]driver.Value, auditInsertArgs)
	}
	a.c.cur[a.i] = v
	if a.i == auditInsertArgs-1 {
		// sqlmock offers one statement's arguments to the matcher more than
		// once; the same row offered again is the same row.
		if n := len(a.c.rows); n == 0 || !reflect.DeepEqual(a.c.rows[n-1], a.c.cur) {
			a.c.rows = append(a.c.rows, a.c.cur)
		}
	}
	return true
}

// auditInsertArgs is the audit_logs INSERT's argument count
// (writeDecisionAuditRow), and the indices below name the members read.
const (
	auditInsertArgs         = 21
	auditArgQuery           = 10
	auditArgQueryHash       = 11
	auditArgPolicyDecision  = 12
	auditArgPolicyDetails   = 13
	auditArgRedactedFields  = 18
	auditCaptureExpectCount = 8
)

// captureAuditRows makes the usage database accept up to
// auditCaptureExpectCount audit_logs INSERTs and record their arguments.
func captureAuditRows(t *testing.T) *auditRowCapture {
	t.Helper()
	mock := withMockUsageDB(t)
	mock.MatchExpectationsInOrder(false)
	c := &auditRowCapture{}
	args := make([]driver.Value, auditInsertArgs)
	for i := range args {
		args[i] = auditArgRecorder{c: c, i: i}
	}
	for n := 0; n < auditCaptureExpectCount; n++ {
		expectOrgScopedExec(mock, sqlmock.AnyArg(), "INSERT INTO audit_logs").WithArgs(args...).WillReturnResult(sqlmock.NewResult(0, 1))
	}
	// A forwarded request records its usage in a goroutine the handler starts
	// after it answers (clientRequestHandler), reading the package usageDB.
	// withMockUsageDB restores usageDB in a cleanup; this cleanup, which runs
	// before that one, waits for the usage write of every forward this
	// capture saw, so the restore never races the read (-race, #4753).
	c.usage = map[int]bool{}
	for n := 0; n < auditCaptureExpectCount; n++ {
		expectOrgScopedExec(mock, sqlmock.AnyArg(), "INSERT INTO usage_events").
			WithArgs(usageWriteSignal{c: c, n: n}, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))
	}
	baseline := recordingForwards.Load()
	t.Cleanup(func() {
		want := int(recordingForwards.Load() - baseline)
		for deadline := time.Now().Add(5 * time.Second); c.usageWrites() < want && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
	})
	return c
}

func (c *auditRowCapture) all() [][]driver.Value {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]driver.Value(nil), c.rows...)
}

// assertNoRowHolds fails when any captured row, in any argument, carries a raw
// value - the query, its hash's preimage, policy_details, redacted_fields.
func assertNoRowHolds(t *testing.T, rows [][]driver.Value, raws ...string) {
	t.Helper()
	for ri, row := range rows {
		for ai, v := range row {
			var text string
			switch x := v.(type) {
			case string:
				text = x
			case []byte:
				text = string(x)
			default:
				continue
			}
			for _, raw := range raws {
				if strings.Contains(text, raw) {
					t.Fatalf("audit row %d argument %d holds the raw value %q: %q", ri, ai, raw, text)
				}
			}
		}
		if q, ok := row[auditArgQuery].(string); ok {
			sum := sha256.Sum256([]byte(q))
			if h, _ := row[auditArgQueryHash].(string); h != hex.EncodeToString(sum[:]) {
				t.Fatalf("audit row %d query_hash %q is not the hash of the stored query %q", ri, h, q)
			}
		}
	}
}

// proxyPIIProbes derives up to n system PII REQUIREMENTS the proxy restriction
// keeps that a recorded pii override reaches, each with a distinct value its
// own validator accepts - not named here, so a renamed row cannot make the
// fixture test nothing.
func proxyPIIProbes(t *testing.T, n int) map[string]string {
	t.Helper()
	out := map[string]string{}
	used := map[string]bool{}
	for _, c := range enfScopeControls(t, proxyRequestSeamScope) {
		if len(out) == n {
			break
		}
		if c.row.Tier != "system" || !c.row.Enabled || c.policy.Authority != contract.AuthorityRequirement ||
			sharedpolicy.OrgOverrideCategoryFor(sharedpolicy.PolicyCategory(c.row.Category)) != DetectionCategoryPII {
			continue
		}
		if _, dup := out[c.row.PolicyID]; dup {
			continue
		}
		validator := sharedpolicy.ValidatorFor(c.row.PolicyID, sharedpolicy.PolicyCategory(c.row.Category))
		for _, candidate := range mrsRedactCandidates {
			if used[candidate] {
				continue
			}
			if validator == nil || func() bool { ok, _ := validator(candidate, mrsRedactContent(candidate)); return ok }() {
				out[c.row.PolicyID] = candidate
				used[candidate] = true
				break
			}
		}
	}
	if len(out) < n {
		t.Fatalf("the proxy restriction keeps %d enabled system PII requirement(s) with a firing probe; the fixture needs %d", len(out), n)
	}
	return out
}

// proxyRedactWorld installs the shared engine with the probes firing and
// records the organization's pii posture.
func proxyRedactWorld(t *testing.T, probes map[string]string, extra map[string]string, posture DetectionAction) {
	t.Helper()
	patterns := map[string]string{}
	for row, probe := range probes {
		patterns[row] = regexp.QuoteMeta(probe)
	}
	for row, p := range extra {
		patterns[row] = p
	}
	enfInstallDetectors(t, patterns, nil)
	reader := &fakeOverrideReader{data: map[string]map[string]DetectionAction{}}
	installTestOverrideCache(t, reader, time.Minute)
	if posture != "" {
		enfRecordOverride(reader, enfOrgPublished, DetectionCategoryPII, posture)
	}
}

func probeValues(probes map[string]string) []string {
	out := make([]string, 0, len(probes))
	for _, p := range probes {
		out = append(out, p)
	}
	return out
}

// TestTheGovernedModelRouteRedactsInLineAndRecordsOnlyTheMaskedPrompt is the
// behaviour #4718 rules and #4710 requires, end to end through the handler.
// It is RED on the base this PR is built on: there the same request is refused
// 403 unsupported_obligation and its audit row holds the raw prompt.
func TestTheGovernedModelRouteRedactsInLineAndRecordsOnlyTheMaskedPrompt(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 2)
	proxyRedactWorld(t, probes, nil, DetectionActionRedact)
	values := probeValues(probes)
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)

	cases := []struct {
		name   string
		prompt string
		raws   []string
	}{
		{"one identifier mid-prompt", mrsRedactContent(values[0]), values[:1]},
		{"the identifier at the very start", values[0] + " is the customer's identifier, summarise the case", values[:1]},
		{"the identifier at the very end", "summarise the case for the customer whose identifier is " + values[0], values[:1]},
		{"two different identifiers", "customer " + values[0] + " wrote from " + values[1] + " about the refund", values},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			orch := installRecordingOrchestrator(t)
			rows := captureAuditRows(t)
			r := enfProxy(t, enfOrgPublished, alice, c.prompt)
			if r.code != http.StatusOK || r.blocked(t) {
				t.Fatalf("got HTTP %d blocked=%v block_reason=%q; want the prompt redacted in line and forwarded (#4718). body=%s",
					r.code, r.blocked(t), r.str(t, "block_reason"), r.raw)
			}
			bodies := orch.received()
			if len(bodies) != 1 {
				t.Fatalf("the model endpoint received %d requests; want exactly 1", len(bodies))
			}
			forwarded := forwardedQuery(t, bodies[0])
			for _, raw := range c.raws {
				if strings.Contains(bodies[0], raw) {
					t.Fatalf("the model endpoint received the raw value %q: %s", raw, bodies[0])
				}
			}
			if forwarded == "" || forwarded == c.prompt {
				t.Fatalf("the forwarded query %q is empty or unmasked", forwarded)
			}
			got := rows.all()
			if len(got) != 1 {
				t.Fatalf("captured %d audit rows; want exactly the agent's redacted decision", len(got))
			}
			assertNoRowHolds(t, got, c.raws...)
			row := got[0]
			if row[auditArgPolicyDecision] != AuditVerdictRedacted {
				t.Fatalf("policy_decision %v; want %s", row[auditArgPolicyDecision], AuditVerdictRedacted)
			}
			if row[auditArgQuery] != forwarded {
				t.Fatalf("the row stores %q and the model received %q; the record must be what was forwarded", row[auditArgQuery], forwarded)
			}
			fields, _ := row[auditArgRedactedFields].([]byte)
			if string(fields) != `["query"]` {
				t.Fatalf("redacted_fields %s; want [\"query\"]", fields)
			}
		})
	}
}

// TestAPromptTheRouteMustNotForwardIsRecordedMasked: a refused request is never
// forwarded, and its row stores the prompt masked for the record, keeping what
// the refusal was about.
func TestAPromptTheRouteMustNotForwardIsRecordedMasked(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	constraintRow, _ := enfConstraintPolicy(t)
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)
	pii := probeValues(probes)[0]

	for _, posture := range []DetectionAction{DetectionActionRedact, DetectionActionWarn, ""} {
		name := string(posture)
		if name == "" {
			name = "unset"
		}
		t.Run("a shipped constraint refuses it, pii posture "+name, func(t *testing.T) {
			proxyRedactWorld(t, probes, map[string]string{constraintRow: enfConstraintProbe}, posture)
			orch := installRecordingOrchestrator(t)
			rows := captureAuditRows(t)
			prompt := "please run " + enfConstraintProbe + " for " + pii
			r := enfProxy(t, enfOrgPublished, alice, prompt)
			if r.code != http.StatusForbidden || !r.blocked(t) {
				t.Fatalf("got HTTP %d blocked=%v; want the constraint's 403. body=%s", r.code, r.blocked(t), r.raw)
			}
			if n := len(orch.received()); n != 0 {
				t.Fatalf("a refused request reached the model endpoint %d time(s)", n)
			}
			got := rows.all()
			if len(got) != 1 {
				t.Fatalf("captured %d audit rows; want the refusal's one", len(got))
			}
			assertNoRowHolds(t, got, pii)
			if q, _ := got[0][auditArgQuery].(string); !strings.Contains(q, enfConstraintProbe) {
				t.Fatalf("the refusal's row stores %q; it must keep what the refusal was about (%q)", q, enfConstraintProbe)
			}
		})
	}

	t.Run("pii posture block refuses it, and the row is masked", func(t *testing.T) {
		proxyRedactWorld(t, probes, nil, DetectionActionBlock)
		orch := installRecordingOrchestrator(t)
		rows := captureAuditRows(t)
		r := enfProxy(t, enfOrgPublished, alice, mrsRedactContent(pii))
		if r.code != http.StatusForbidden || !r.blocked(t) {
			t.Fatalf("got HTTP %d blocked=%v; want the pii=block refusal. body=%s", r.code, r.blocked(t), r.raw)
		}
		if n := len(orch.received()); n != 0 {
			t.Fatalf("a refused request reached the model endpoint %d time(s)", n)
		}
		got := rows.all()
		if len(got) != 1 {
			t.Fatalf("captured %d audit rows; want 1", len(got))
		}
		assertNoRowHolds(t, got, pii)
	})
}

// TestUnderWarnOrNoPostureTheModelGetsThePromptAsSent is the control for the
// two tests above: nothing redacts, the prompt is forwarded as sent, and the
// agent writes no row (the orchestrator audits a forwarded request).
func TestUnderWarnOrNoPostureTheModelGetsThePromptAsSent(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	pii := probeValues(probes)[0]
	alice := enfMintUserToken(t, enfOrgPublished, enfUser)
	for _, posture := range []DetectionAction{DetectionActionWarn, ""} {
		t.Run("posture "+string(posture), func(t *testing.T) {
			proxyRedactWorld(t, probes, nil, posture)
			orch := installRecordingOrchestrator(t)
			rows := captureAuditRows(t)
			prompt := mrsRedactContent(pii)
			r := enfProxy(t, enfOrgPublished, alice, prompt)
			if r.code != http.StatusOK || r.blocked(t) {
				t.Fatalf("got HTTP %d blocked=%v; want the forward. body=%s", r.code, r.blocked(t), r.raw)
			}
			bodies := orch.received()
			if len(bodies) != 1 || forwardedQuery(t, bodies[0]) != prompt {
				t.Fatalf("the model endpoint received %v; want the prompt as sent, %q", bodies, prompt)
			}
			if n := len(rows.all()); n != 0 {
				t.Fatalf("the agent wrote %d audit row(s) for a plain forward; the orchestrator audits it", n)
			}
		})
	}
}

// TestAnEmptyPromptUnderRedactIsForwardedUnchanged: nothing to mask is not a
// refusal.
func TestAnEmptyPromptUnderRedactIsForwardedUnchanged(t *testing.T) {
	enfProxySetup(t)
	probes := proxyPIIProbes(t, 1)
	proxyRedactWorld(t, probes, nil, DetectionActionRedact)
	orch := installRecordingOrchestrator(t)
	r := enfProxy(t, enfOrgPublished, enfMintUserToken(t, enfOrgPublished, enfUser), "")
	if r.code != http.StatusOK || r.blocked(t) {
		t.Fatalf("got HTTP %d blocked=%v for an empty prompt; want the forward. body=%s", r.code, r.blocked(t), r.raw)
	}
	if bodies := orch.received(); len(bodies) != 1 || forwardedQuery(t, bodies[0]) != "" {
		t.Fatalf("the model endpoint received %v; want one empty prompt", bodies)
	}
}
