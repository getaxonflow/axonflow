// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	sharedpolicy "axonflow/platform/shared/policy"
)

const rtRaw = "ID-123-45-6789"

// rtMask replaces the record mask with one that masks rtRaw, fails on
// "UNMASKABLE", and counts its calls.
func rtMask(t *testing.T) *int {
	t.Helper()
	calls := 0
	restore := SetRecordMaskForTest(func(_ context.Context, text string, opts sharedpolicy.EvalOptions) (string, error) {
		calls++
		if opts.OrgID != "org-rt" || opts.TenantID != "tenant-rt" || opts.OrgScope == nil || *opts.OrgScope != "org-rt" {
			t.Errorf("the mask ran under %+v; want the row's own organization and tenant", opts)
		}
		if strings.Contains(text, "UNMASKABLE") {
			return "", errors.New("its extent cannot be stated")
		}
		return strings.ReplaceAll(text, rtRaw, "[MASKED]"), nil
	})
	t.Cleanup(restore)
	return &calls
}

func rtParams() Params {
	return Params{
		OrgID: "org-rt", TenantID: "tenant-rt",
		OriginalQuery: "refund " + rtRaw, TriggerReason: "because " + rtRaw,
		RequestContext: map[string]interface{}{
			"note":               "see " + rtRaw,
			"list":               []interface{}{rtRaw, float64(7), true, nil},
			"nested":             map[string]interface{}{rtRaw: "key and " + rtRaw},
			"requester":          "User::realm:" + rtRaw,
			"approval_clauses":   []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"Group::g:" + rtRaw}}},
			"requirements":       []interface{}{"pack:fincrime:stepup"},
			ContextBindingDigest: "sha256:" + rtRaw,
		},
	}
}

func TestACallerAuthoredRowStoresItsTextAndItsContextMasked(t *testing.T) {
	rtMask(t)
	in := rtParams()
	got := RecordedParams(context.Background(), in, true)
	if got.OriginalQuery != "refund [MASKED]" || got.TriggerReason != "because [MASKED]" {
		t.Fatalf("stored %q / %q; want both masked", got.OriginalQuery, got.TriggerReason)
	}
	raw, _ := json.Marshal(got.RequestContext)
	for _, k := range []string{"note", "list", "nested"} {
		b, _ := json.Marshal(got.RequestContext[k])
		if strings.Contains(string(b), rtRaw) {
			t.Fatalf("context[%s] holds the raw value: %s", k, b)
		}
	}
	if _, kept := got.RequestContext["nested"].(map[string]interface{})[rtRaw]; kept {
		t.Fatalf("a key holding the raw value was stored: %s", raw)
	}
	// The gate's keys, as sent: a masked requester no longer matches the
	// reviewer it names, and the reviewer gate would admit a self-approval.
	for _, k := range []string{"requester", "approval_clauses", "requirements"} {
		if !reflect.DeepEqual(got.RequestContext[k], in.RequestContext[k]) {
			t.Fatalf("context[%s] = %v; want it as sent (%v): the reviewer gate reads it", k, got.RequestContext[k], in.RequestContext[k])
		}
	}
	if got.RequestContext["list"].([]interface{})[1] != float64(7) {
		t.Fatalf("an unmatched number was rewritten: %s", raw)
	}
	// The caller's map is not written.
	if in.RequestContext["note"] != "see "+rtRaw {
		t.Fatal("the caller's own map was rewritten")
	}
}

func TestAPlatformAuthoredRowKeepsItsContextAndItsBinding(t *testing.T) {
	rtMask(t)
	in := rtParams()
	got := RecordedParams(context.Background(), in, false)
	if got.OriginalQuery != "refund [MASKED]" || got.TriggerReason != "because [MASKED]" {
		t.Fatalf("stored %q / %q; want both masked on a platform-authored row too", got.OriginalQuery, got.TriggerReason)
	}
	if !reflect.DeepEqual(got.RequestContext, in.RequestContext) {
		t.Fatalf("the platform's context was rewritten: %v", got.RequestContext)
	}
	if got.RequestContext[ContextBindingDigest] != "sha256:"+rtRaw {
		t.Fatal("THE BINDING DIGEST WAS REWRITTEN: the spend would no longer match the held call")
	}
}

func TestATextThatCannotBeMaskedIsWithheldNeverStoredRaw(t *testing.T) {
	rtMask(t)
	p := rtParams()
	p.OriginalQuery = "UNMASKABLE " + rtRaw
	p.RequestContext = map[string]interface{}{"note": "UNMASKABLE " + rtRaw}
	got := RecordedParams(context.Background(), p, true)
	if got.OriginalQuery != TextWithheldForRecord || got.RequestContext["note"] != TextWithheldForRecord {
		t.Fatalf("stored %q / %v; want the withheld marker", got.OriginalQuery, got.RequestContext["note"])
	}
	if got.TriggerReason != "because [MASKED]" {
		t.Fatalf("a text that could be masked was withheld with the one that could not: %q", got.TriggerReason)
	}
}

func TestATextNothingMatchesIsStoredAsSent(t *testing.T) {
	rtMask(t)
	p := Params{OrgID: "org-rt", TenantID: "tenant-rt", OriginalQuery: "approve the vendor review", TriggerReason: "policy",
		RequestContext: map[string]interface{}{"amount": float64(12), "who": "ops"}}
	got := RecordedParams(context.Background(), p, true)
	if got.OriginalQuery != p.OriginalQuery || got.TriggerReason != p.TriggerReason || !reflect.DeepEqual(got.RequestContext, p.RequestContext) {
		t.Fatalf("stored %+v; want it as sent", got)
	}
}

func TestANumberThatIsAnIdentifierIsMasked(t *testing.T) {
	restore := SetRecordMaskForTest(func(_ context.Context, text string, _ sharedpolicy.EvalOptions) (string, error) {
		return strings.ReplaceAll(text, "234567890123", "[MASKED]"), nil
	})
	defer restore()
	got := RecordContext(context.Background(), "o", "t", map[string]interface{}{"a": float64(234567890123), "b": json.Number("234567890123"), "c": int64(5)})
	if got["a"] != "[MASKED]" || got["b"] != "[MASKED]" || got["c"] != int64(5) {
		t.Fatalf("stored %v; want the identifier masked whether it was sent as a number or not, and 5 kept", got)
	}
}

func TestTheStoredFormIsNotMaskedTwice(t *testing.T) {
	calls := rtMask(t)
	p := RecordedParams(context.Background(), Params{OrgID: "org-rt", TenantID: "tenant-rt", OriginalQuery: "a", TriggerReason: "b"}, true)
	first := *calls
	again := RecordedParams(context.Background(), p, true)
	if *calls != first || again.OriginalQuery != p.OriginalQuery {
		t.Fatalf("the stored form was masked again (%d calls after %d)", *calls, first)
	}
	// A caller cannot claim the stored form: the marker is unexported, so a
	// literal built outside this package is always masked.
	if (Params{}).recorded {
		t.Fatal("a zero Params claims to be recorded")
	}
}

func TestWithNoPolicyEngineTheTextIsWithheld(t *testing.T) {
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(nil)
	defer sharedpolicy.SetGlobalEngine(prev)
	if got := RecordText(context.Background(), "o", "t", "refund "+rtRaw); got != TextWithheldForRecord {
		t.Fatalf("stored %q with no engine to mask it; want the withheld marker", got)
	}
}

func TestOnlyTheReservedTypesArePlatformAuthored(t *testing.T) {
	for typ, want := range map[string]bool{RequestTypePolicyStepUp: false, RequestTypeWCPStepGate: false, "llm_chat": true, "": true} {
		if CallerAuthoredRequestType(typ) != want {
			t.Errorf("CallerAuthoredRequestType(%q) = %v", typ, !want)
		}
	}
}

func TestAStoredRowIsRewrittenAsTheLiveWriterWouldStoreIt(t *testing.T) {
	rtMask(t)
	holdCtx := []byte(`{"binding_digest":"sha256:` + rtRaw + `"}`)
	for _, c := range []struct {
		name        string
		row         StoredRecord
		textChanged bool
		changed     bool
		withheld    int
		check       func(t *testing.T, got StoredRecordChange)
	}{
		{"a caller row", StoredRecord{RequestType: "llm_chat", OriginalQuery: "q " + rtRaw, TriggerReason: "r", TriggeredPolicyName: "name " + rtRaw,
			ComplianceFramework: "fw " + rtRaw, RequestContext: []byte(`{"n":"` + rtRaw + `","big":12345678901234567890}`)}, true, true, 0,
			func(t *testing.T, got StoredRecordChange) {
				if got.OriginalQuery != "q [MASKED]" || string(got.RequestContext) != `{"big":12345678901234567890,"n":"[MASKED]"}` {
					t.Fatalf("got %q %s; want both masked and the large number exact", got.OriginalQuery, got.RequestContext)
				}
				if got.TriggeredPolicyName != "name [MASKED]" || got.ComplianceFramework != "fw [MASKED]" {
					t.Fatalf("labels %q %q; want both masked", got.TriggeredPolicyName, got.ComplianceFramework)
				}
			}},
		{"a hold row keeps its context", StoredRecord{RequestType: RequestTypePolicyStepUp, OriginalQuery: "q " + rtRaw, TriggerReason: "r", RequestContext: holdCtx}, true, true, 0,
			func(t *testing.T, got StoredRecordChange) {
				if got.RequestContext != nil || got.RequestType != RequestTypePolicyStepUp {
					t.Fatalf("the hold's context or type would be rewritten: %s %q", got.RequestContext, got.RequestType)
				}
			}},
		{"an unmaskable text is withheld", StoredRecord{RequestType: "llm_chat", OriginalQuery: "UNMASKABLE", TriggerReason: "r", RequestContext: []byte(`{}`)}, true, true, 1,
			func(t *testing.T, got StoredRecordChange) {
				if got.OriginalQuery != TextWithheldForRecord {
					t.Fatalf("got %q", got.OriginalQuery)
				}
			}},
		{"an unmaskable context value is withheld under its own key, and counted", StoredRecord{RequestType: "llm_chat", OriginalQuery: "q", TriggerReason: "r",
			RequestContext: []byte(`{"a":"UNMASKABLE 1","b":"UNMASKABLE 2","c":"fine"}`)}, true, true, 2,
			func(t *testing.T, got StoredRecordChange) {
				want := `{"a":"` + TextWithheldForRecord + `","b":"` + TextWithheldForRecord + `","c":"fine"}`
				if string(got.RequestContext) != want {
					t.Fatalf("context %s; want %s", got.RequestContext, want)
				}
			}},
		{"a masked row with no stamp is only stamped", StoredRecord{RequestType: "llm_chat", OriginalQuery: "q [MASKED]", TriggerReason: TextWithheldForRecord, RequestContext: []byte(`{"n": "x"}`)}, false, true, 0, nil},
		{"a masked, stamped row is unchanged", StoredRecord{RequestType: "llm_chat", OriginalQuery: "q [MASKED]", TriggerReason: "r", RequestContext: []byte(`{"n": "x", "` + ContextRecordForm + `": 1}`), Recorded: true}, false, false, 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.row.OrgID, c.row.TenantID = "org-rt", "tenant-rt"
			got, err := RecordStoredRow(context.Background(), c.row)
			if err != nil || got.TextChanged != c.textChanged || got.Changed != c.changed || got.Withheld != c.withheld {
				t.Fatalf("got %+v, %v; want textChanged=%v changed=%v withheld=%d", got, err, c.textChanged, c.changed, c.withheld)
			}
			if c.check != nil {
				c.check(t, got)
			}
		})
	}
}

// rtFailingMask is a record mask that cannot run at all (no engine, policies
// unreadable): every call errors.
func rtFailingMask(t *testing.T) {
	t.Helper()
	t.Cleanup(SetRecordMaskForTest(func(context.Context, string, sharedpolicy.EvalOptions) (string, error) {
		return "", errors.New("policy engine: loading the request-phase policies to redact: connection refused")
	}))
}

// A MASK ERROR NEVER DESTROYS A CONTEXT (#4761 R3 major 3). With the mask
// failing on every call, a context of four keys comes back as four keys, each
// value withheld under its OWN key; before, every key collapsed into one
// withheld marker and three values were lost.
func TestAMaskErrorWithholdsEachValueUnderItsOwnKey(t *testing.T) {
	rtFailingMask(t)
	in := map[string]interface{}{"amount": float64(1250), "note": "x", "customer": "acme", "nested": map[string]interface{}{"k": "v"}, "flag": true,
		"requester": "User::realm:alice"}
	m := &transform{ctx: context.Background(), orgID: "o", tenantID: "t"}
	got := m.object(in, true)
	if len(got) != len(in) {
		t.Fatalf("%d keys came back for %d: %v", len(got), len(in), got)
	}
	// #4761 R3 round 2: a key the mask cannot process is withheld too, never
	// kept raw. Each keeps its own slot (the withheld marker, suffixed apart)
	// and its own value; the gate's requester, a principal, is kept as sent.
	if got["requester"] != "User::realm:alice" {
		t.Fatalf("the gate's requester was rewritten: %v", got)
	}
	markers, bools, maps := 0, 0, 0
	for k, v := range got {
		if k == "requester" {
			continue
		}
		if !strings.HasPrefix(k, TextWithheldForRecord) {
			t.Fatalf("key %q was kept raw with the mask failing; want the withheld marker", k)
		}
		switch tv := v.(type) {
		case bool:
			bools++
		case map[string]interface{}:
			maps++
			for nk, nv := range tv {
				if nk != TextWithheldForRecord || nv != TextWithheldForRecord {
					t.Fatalf("nested %v; want its key and value withheld", tv)
				}
			}
		default:
			if v != TextWithheldForRecord {
				t.Fatalf("context[%s] = %v; want the withheld marker, never the raw value", k, v)
			}
			markers++
		}
	}
	if markers != 3 || bools != 1 || maps != 1 {
		t.Fatalf("got %d withheld values, %d booleans, %d objects: %v; want 3, 1, 1", markers, bools, maps, got)
	}
	// Five top-level keys, three values, the nested key and its value.
	if m.withheld != 10 {
		t.Fatalf("%d items counted withheld; want the 10 that were", m.withheld)
	}
	// The live write path: fail closed per value, nothing raw.
	p := RecordedParams(context.Background(), Params{OrgID: "o", TenantID: "t", OriginalQuery: "refund " + rtRaw, TriggerReason: "why",
		TriggeredPolicyName: "name", EUAIActArticle: "14", RequestType: "llm_chat", RequestContext: map[string]interface{}{"note": rtRaw}}, true)
	if p.OriginalQuery != TextWithheldForRecord || p.TriggerReason != TextWithheldForRecord || len(p.RequestContext) != 1 || p.RequestContext[TextWithheldForRecord] != TextWithheldForRecord {
		t.Fatalf("the write stored %+v; want every text withheld", p)
	}
	if p.EUAIActArticle != LabelWithheldForRecord || p.TriggeredPolicyName != LabelWithheldForRecord || p.RequestType != LabelWithheldForRecord {
		t.Fatalf("labels %q %q %q; want the short withheld marker (it fits a VARCHAR(10))", p.EUAIActArticle, p.TriggeredPolicyName, p.RequestType)
	}
	// The live read path: an older raw row's field is withheld, never raw.
	if got := ReadText(context.Background(), "o", "t", false, "refund "+rtRaw); got != TextWithheldForRecord {
		t.Fatalf("a read returned %q with the mask failing; want the withheld marker", got)
	}
	if MaskAvailable(context.Background(), "o", "t") == nil {
		t.Fatal("MaskAvailable reported a mask that fails on every call as available")
	}
}

func TestTheMaskIsAvailableWhenOnlyAParticularTextCannotBeMasked(t *testing.T) {
	rtMask(t) // fails only on a text holding UNMASKABLE
	if err := MaskAvailable(context.Background(), "org-rt", "tenant-rt"); err != nil {
		t.Fatalf("the mask runs for this organization, and was reported unavailable: %v", err)
	}
}

// GATE KEYS BYPASS THE MASK ONLY IN THE GATE'S SHAPE (#4761 R3 minor 5).
func TestAGateKeyIsStoredAsSentOnlyInTheShapeTheGateParses(t *testing.T) {
	rtMask(t)
	valid := map[string]interface{}{
		"requester":        "User::axonflow-minted:alice@corp.example",
		"requirements":     []interface{}{"pack:fincrime:stepup", "i5.approval.tool_call"},
		"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"Group::axonflow-minted:" + rtRaw}}},
	}
	before, _ := json.Marshal(valid)
	got := RecordContext(context.Background(), "org-rt", "tenant-rt", valid)
	after, _ := json.Marshal(got)
	if string(before) != string(after) {
		t.Fatalf("a valid gate context was rewritten:\n%s\n%s", before, after)
	}
	if clauses, present, err := ReviewerClausesOf(got); !present || err != nil || len(clauses) != 1 || clauses[0].Eligible[0] != "Group::axonflow-minted:"+rtRaw {
		t.Fatalf("the reviewer gate no longer reads the stored clauses: %v %v %v", clauses, present, err)
	}
	for name, v := range map[string]interface{}{
		"requirements a sentence":       map[string]interface{}{"requirements": "customer " + rtRaw},
		"requirements a list with text": map[string]interface{}{"requirements": []interface{}{"ok", "customer " + rtRaw}},
		"requester a sentence":          map[string]interface{}{"requester": "alice " + rtRaw},
		"requester not a string":        map[string]interface{}{"requester": map[string]interface{}{"x": rtRaw}},
		"clauses with a note":           map[string]interface{}{"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"note " + rtRaw}}}},
		"clauses with an extra key":     map[string]interface{}{"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"g"}, "note": rtRaw}}},
		"clauses a string":              map[string]interface{}{"approval_clauses": rtRaw + " please"},
	} {
		b, _ := json.Marshal(RecordContext(context.Background(), "org-rt", "tenant-rt", v.(map[string]interface{})))
		if strings.Contains(string(b), rtRaw) {
			t.Errorf("%s: stored %s; a gate key that is not in the gate's shape is caller text and must be masked", name, b)
		}
	}
}

// THE CALLER'S SHORT FREE-TEXT COLUMNS ARE MASKED (#4761 R3 minor 6), and the
// identity fields are not.
func TestTheCallersShortFreeTextColumnsAreMasked(t *testing.T) {
	rtMask(t)
	p := RecordedParams(context.Background(), Params{OrgID: "org-rt", TenantID: "tenant-rt", ClientID: "client " + rtRaw, UserID: "user " + rtRaw,
		OriginalQuery: "q", TriggerReason: "r", RequestType: "type " + rtRaw, TriggeredPolicyID: "id " + rtRaw, TriggeredPolicyName: "name " + rtRaw,
		ComplianceFramework: "fw " + rtRaw, RiskClassification: "rc " + rtRaw, EUAIActArticle: "14"}, true)
	for name, got := range map[string]string{"request_type": p.RequestType, "triggered_policy_name": p.TriggeredPolicyName,
		"compliance_framework": p.ComplianceFramework, "risk_classification": p.RiskClassification} {
		if strings.Contains(got, rtRaw) || !strings.Contains(got, "[MASKED]") {
			t.Errorf("%s stored %q; want it masked", name, got)
		}
	}
	if p.EUAIActArticle != "14" {
		t.Errorf("an article nothing matched was stored %q", p.EUAIActArticle)
	}
	// The caller's own identity fields: compared by the gate and the spend.
	if p.ClientID != "client "+rtRaw || p.UserID != "user "+rtRaw || p.TriggeredPolicyID != "id "+rtRaw {
		t.Errorf("an identity field was rewritten: %q %q %q", p.ClientID, p.UserID, p.TriggeredPolicyID)
	}
	// A platform-authored row's type is one of the reserved constants and is
	// never rewritten.
	if hold := RecordedParams(context.Background(), Params{OrgID: "org-rt", TenantID: "tenant-rt", OriginalQuery: "q", TriggerReason: "r", RequestType: RequestTypePolicyStepUp}, false); hold.RequestType != RequestTypePolicyStepUp {
		t.Errorf("a hold's request_type was rewritten to %q", hold.RequestType)
	}
	// A masked label that would not fit its column is withheld short.
	restore := SetRecordMaskForTest(func(_ context.Context, text string, _ sharedpolicy.EvalOptions) (string, error) {
		return strings.ReplaceAll(text, "9", "[REDACTED:a-long-category-name]"), nil
	})
	defer restore()
	if narrow := RecordedParams(context.Background(), Params{OrgID: "o", TenantID: "t", OriginalQuery: "q", TriggerReason: "r", EUAIActArticle: "art 9"}, true); narrow.EUAIActArticle != LabelWithheldForRecord || len(narrow.EUAIActArticle) > 10 {
		t.Errorf("a masked article too long for VARCHAR(10) was stored %q; want %q", narrow.EUAIActArticle, LabelWithheldForRecord)
	}
}

// A ROW IN STORED FORM IS STAMPED, AND ONLY THE SERVER STAMPS (#4761 R3 minor 7).
func TestAStoredRowIsStampedAndACallerCannotForgeTheStamp(t *testing.T) {
	calls := rtMask(t)
	forged := map[string]interface{}{ContextRecordForm: float64(1), "note": "see " + rtRaw}
	rid := uuid.New()
	p := RecordedParams(context.Background(), Params{RequestID: rid, OrgID: "org-rt", TenantID: "tenant-rt", OriginalQuery: "q " + rtRaw, TriggerReason: "r", RequestType: "llm_chat", RequestContext: forged}, true)
	if _, kept := p.RequestContext[ContextRecordForm]; kept {
		t.Fatal("a caller's own stamp survived the transform")
	}
	if p.RequestContext["note"] != "see [MASKED]" {
		t.Fatalf("a context carrying a forged stamp was not masked: %v", p.RequestContext)
	}
	args, err := Args(p)
	if err != nil {
		t.Fatal(err)
	}
	var bound map[string]interface{}
	if err := json.Unmarshal(args[7].([]byte), &bound); err != nil {
		t.Fatal(err)
	}
	if !IsRecordedForm(bound, rid.String()) || bound["note"] != "see [MASKED]" {
		t.Fatalf("the bound context %v does not carry the server's stamp over the masked values", bound)
	}
	// The stamp is the row's own request_id: any value a caller could have
	// planted on a row an earlier build stored verbatim is not the stamp.
	for _, planted := range []interface{}{float64(1), "1", true, uuid.New().String(), "", nil} {
		if IsRecordedForm(map[string]interface{}{ContextRecordForm: planted}, rid.String()) {
			t.Fatalf("a planted stamp %#v reads as stored form", planted)
		}
	}
	if IsRecordedForm(bound, "") || IsRecordedForm(bound, uuid.New().String()) {
		t.Fatal("the stamp reads as stored form for another row's request_id")
	}
	// A Params nobody passed through the transform is not stamped.
	raw, _ := Args(Params{OrgID: "o", RequestContext: map[string]interface{}{"note": "x"}})
	if strings.Contains(string(raw[7].([]byte)), ContextRecordForm) {
		t.Fatal("a row that did not go through the transform was stamped")
	}
	// A reader returns a stamped row as stored, with NO mask run.
	before := *calls
	if got := ReadText(context.Background(), "org-rt", "tenant-rt", true, "q [MASKED]"); got != "q [MASKED]" || *calls != before {
		t.Fatalf("a stamped row cost %d mask call(s) and returned %q", *calls-before, got)
	}
	if got := ReadText(context.Background(), "org-rt", "tenant-rt", false, "q "+rtRaw); got != "q [MASKED]" || *calls != before+1 {
		t.Fatalf("an older row returned %q after %d call(s); want it masked by one", got, *calls-before)
	}
	if out := WithoutRecordForm(bound); IsRecordedForm(out, rid.String()) {
		t.Fatal("the stamp was returned in an answer's context")
	}
}

// The record mask is replaced only by tests: a non-test file that called
// SetRecordMaskForTest could store an approval record raw.
func TestOnlyTestsReplaceTheRecordMask(t *testing.T) {
	root := "../../../.."
	dirs, mirror := censusDirs(t, root)
	var offenders []string
	for _, dir := range dirs {
		err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				if n := info.Name(); n == "node_modules" || n == ".git" || n == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, filepath.Join("hitl", "queue", "record_text.go")) {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(b), "SetRecordMaskForTest") {
				offenders = append(offenders, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("non-test files replace the approval record mask: %v", offenders)
	}
	// POSITIVE CONTROL: the walk reads this package (it finds the definition).
	if b, err := os.ReadFile("record_text.go"); err != nil || !strings.Contains(string(b), "func SetRecordMaskForTest") {
		t.Fatalf("PREMISE: the definition is not where the census excludes it: %v", err)
	}
	if mirror {
		return
	}
	if _, err := os.Stat(filepath.Join(root, "ee", "platform", "agent", "hitl", "repository.go")); err != nil {
		t.Fatalf("PREMISE: the census root does not reach the ee tree: %v", err)
	}
}

// EVERY READER OF AN APPROVAL RECORD'S CALLER TEXT IS KNOWN, AND EACH RETURNS IT
// THROUGH THE TRANSFORM (#4761 R3 major 1). The first version of #4730 masked
// the write, the queue API and the evidence export, and four compliance
// exporters still selected trigger_reason straight from the table. This census
// walks the tree: every non-test Go file that names hitl_approval_queue and one
// of its caller-text columns must be a row here. A `transforms` row must call
// the transform; a `no text read` row must hold no SELECT of a caller-text
// column from the table. A new reader fails the test until it is added.
func TestEveryReaderOfAnApprovalRecordsTextGoesThroughTheTransform(t *testing.T) {
	const transforms, noText = "transforms", "no text read"
	census := map[string]struct{ class, why string }{
		"platform/agent/hitl/repository.go":                {transforms, "the queue API's reads and the expiry's webhook rows (recordForRead, recordOlderRow)"},
		"ee/platform/agent/hitl/repository.go":             {transforms, "the copy the Enterprise image ships: the same reads"},
		"platform/agent/audit_prompt_masking_approvals.go": {transforms, "the stored-row command (queue.RecordStoredRow)"},
		"platform/orchestrator/evidence_export_handler.go": {transforms, "the evidence export's hitl_approvals"},
		"platform/orchestrator/hitl_wcp_community.go":      {transforms, "the expiry sweep's step name, for its log lines and the abort reason"},
		"platform/orchestrator/ussecurities/repository.go": {transforms, "the examination package's oversight and financial-crime reads"},
		"platform/orchestrator/usbanking/repository.go":    {transforms, "the oversight register"},
		"platform/orchestrator/usinsurance/queries.go":     {transforms, "the oversight exhibit"},
		"platform/orchestrator/ojk/export_queries.go":      {transforms, "the OJK oversight section"},
		"platform/agent/hitl/queue/writer.go":              {noText, "the table's one INSERT, bound through RecordedParams"},
		"platform/agent/hitl/queue/record_text.go":         {noText, "the transform itself and the stored-row command's statements"},
		"platform/agent/hitl/queue/enqueuer.go":            {noText, "writes through RecordedParams; reads ids and statuses"},
		"platform/agent/hitl/queue/binding_hold.go":        {noText, "reads request_context->>'binding_digest' and ->>'binding_hold' only"},
		"platform/agent/hitl/queue/step_hold_grant.go":     {noText, "reads request_context->>'binding_digest' and ->'requirements' only, to spend a plan step's hold (#4779)"},
		"platform/agent/step_gate_chain_enterprise.go":     {noText, "reads only the request_context keys a step-gate chain record signs (binding_digest, plane, requester, policy_bundle, policy_epoch, decision_id) (#4771)"},

		// #4859: its own alignment block, so the long path does not re-align the rows above.
		"platform/orchestrator/decision_chain_reconcile_enterprise.go": {noText, "the reconciler tests only that request_context has a plan_id key and returns ids, kinds and timestamps, never text (#4859)"},
		"platform/agent/hitl/queue/transitions.go":                     {noText, "status transitions; ExpireDueReturning hands original_query to hitl_wcp_community.go, a transforms row"},
		"platform/agent/hitl/service.go":                               {noText, "no SQL: validation messages and the caller-context key filter"},
		"ee/platform/agent/hitl/service.go":                            {noText, "no SQL: the same, in the shipped copy"},
		"platform/agent/mcp_v1_pro_tools.go":                           {noText, "a COUNT; the column names are its tool's argument names"},
		"platform/shared/audit/hitl_identity.go":                       {noText, "a comment; it writes audit_logs"},
		"platform/orchestrator/hitl_wcp_adapter.go":                    {noText, "a comment; it writes through the Enqueuer"},
		"platform/orchestrator/hitl_wcp_mirror.go":                     {noText, "reads only the reviewer terms of request_context (approval_clauses, requirements, requester, separation_of_duties) for the step gate's reviewer check (#4724)"},
		"platform/orchestrator/usinsurance/handlers.go":                {noText, "the wire struct usinsurance/queries.go fills"},
		"platform/orchestrator/usbanking/types.go":                     {noText, "the struct usbanking/repository.go fills"},
		"platform/orchestrator/ojk/types.go":                           {noText, "the struct ojk/export_queries.go fills"},
		"platform/orchestrator/sebi/sebi_audit_export_service.go":      {noText, "reads hitl_queue, a table no migration creates (#3459), and names this one in a comment"},
		"ee/platform/actiongateway/hosted_square_guard.go":             {noText, "reads request_context->>'binding_digest' and the review columns"},
	}
	columns := regexp.MustCompile(`original_query|trigger_reason|request_context|triggered_policy_name|compliance_framework|risk_classification|eu_ai_act_article`)
	// A SELECT of a caller-text column from the table, inside one statement.
	rawSelect := regexp.MustCompile("(?s)SELECT[^`;]*?\\b(original_query|trigger_reason|triggered_policy_name|compliance_framework|risk_classification|eu_ai_act_article)\\b[^`;]*?FROM\\s+hitl_approval_queue")
	transformCall := regexp.MustCompile(`queue\.(ReadText|ReadLabel|RecordText|RecordedParams|RecordStoredRow)\(|recordForRead\(|recordOlderRow\(`)

	root := "../../../.."
	dirs, mirror := censusDirs(t, root)
	found := map[string]bool{}
	for _, dir := range dirs {
		err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				if n := info.Name(); n == "node_modules" || n == ".git" || n == "vendor" || n == "examples" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			src := string(b)
			if !strings.Contains(src, "hitl_approval_queue") || !columns.MatchString(src) {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			found[rel] = true
			row, known := census[rel]
			switch {
			case !known:
				t.Errorf("%s names hitl_approval_queue and a caller-text column and is not in the census: say whether it returns the text through the transform", rel)
			case row.class == transforms && !transformCall.MatchString(src):
				t.Errorf("%s (%s) no longer calls the record transform", rel, row.why)
			case row.class == noText && rawSelect.MatchString(src):
				t.Errorf("%s is censused as %q (%s) and SELECTs a caller-text column from the table: %q", rel, noText, row.why, rawSelect.FindString(src))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range census {
		if mirror && removedFromTheMirror(root, rel) {
			continue
		}
		if !found[rel] {
			t.Errorf("the census names %s, which no longer names the table and a caller-text column: remove the row", rel)
		}
	}
	// POSITIVE CONTROL: the matcher finds the statement a reader used to run.
	if !rawSelect.MatchString("SELECT id, trigger_reason,\n status FROM hitl_approval_queue WHERE org_id = $1") {
		t.Fatal("PREMISE: the matcher does not find a plain SELECT of trigger_reason from the table")
	}
}

// A ROW OF A RESERVED TYPE IS THE PLATFORM'S, WHICHEVER FUNCTION WRITES IT. A
// workflow step-gate row written through Insert keeps its type and its context
// (the workflow and step ids the hold reads) even with the mask failing: only a
// caller's context and type are text. Before, Insert treated every row as a
// caller's, and a failing mask replaced the type and the ids with the withheld
// marker - a step's stray row then read as no row at all.
func TestAReservedTypeRowWrittenThroughInsertKeepsItsTypeAndContext_RealPostgres(t *testing.T) {
	db := setup(t)
	rtFailingMask(t)
	id := uuid.New()
	if _, _, _, err := Insert(context.Background(), db, Params{
		RequestID: id, OrgID: testOrg, TenantID: testTenant, ClientID: "c", OriginalQuery: "step-a", RequestType: RequestTypeWCPStepGate,
		RequestContext:    map[string]interface{}{"workflow_id": "wf-reserved", "step_id": "step-a"},
		TriggeredPolicyID: "pol", TriggeredPolicyName: "name", TriggerReason: "reason", Severity: "high",
		Status: "pending", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var requestType, workflowID, stepID string
	var stamped bool
	if err := scopedRead(context.Background(), db, testOrg, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT request_type, request_context->>'workflow_id', request_context->>'step_id', `+RecordedFormSQL+`
			FROM hitl_approval_queue WHERE request_id = $1`, id).Scan(&requestType, &workflowID, &stepID, &stamped)
	}); err != nil {
		t.Fatal(err)
	}
	if requestType != RequestTypeWCPStepGate || workflowID != "wf-reserved" || stepID != "step-a" || !stamped {
		t.Fatalf("stored type %q, workflow %q, step %q, stamped %v; want the platform's row as built, and stamped", requestType, workflowID, stepID, stamped)
	}
}

// #4761 R3 round 2, must 1: A CONTEXT KEY THE MASK CANNOT PROCESS IS WITHHELD,
// NEVER KEPT RAW. A caller chooses its keys, so a key can hold an identifier.
// Each such key is stored as the withheld marker, kept apart from the others by
// the same suffix a colliding masked key gets, with its own value, and counted.
func TestAContextKeyTheMaskCannotProcessIsWithheldAndCounted(t *testing.T) {
	rtMask(t)
	in := map[string]interface{}{"UNMASKABLE key " + rtRaw: "v " + rtRaw, "UNMASKABLE other": "w", "fine": "x"}
	out := RecordContext(context.Background(), "org-rt", "tenant-rt", in)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), rtRaw) || strings.Contains(string(b), "UNMASKABLE") {
		t.Fatalf("a key the mask could not process was stored raw: %s", b)
	}
	if len(out) != 3 || out["fine"] != "x" {
		t.Fatalf("stored %s; want three keys, the unmaskable two under the withheld marker", b)
	}
	if _, one := out[TextWithheldForRecord]; !one {
		t.Fatalf("stored %s; want a key named by the withheld marker", b)
	}
	if _, two := out[TextWithheldForRecord+" (2)"]; !two {
		t.Fatalf("stored %s; want the second withheld key kept apart by the suffix", b)
	}
	ctxJSON, _ := json.Marshal(in)
	ch, err := RecordStoredRow(context.Background(), StoredRecord{OrgID: "org-rt", TenantID: "tenant-rt", RequestType: "llm_chat", OriginalQuery: "q", TriggerReason: "r", RequestContext: ctxJSON})
	if err != nil || ch.Withheld < 2 || strings.Contains(string(ch.RequestContext), rtRaw) {
		t.Fatalf("the stored-row command counted %d withheld (%v) and stored %s; want both keys withheld and counted", ch.Withheld, err, ch.RequestContext)
	}
}

// The same with the engine down: every key and value is withheld, none raw.
func TestWithTheMaskDownNoContextKeyIsStoredRaw(t *testing.T) {
	t.Cleanup(SetRecordMaskForTest(func(context.Context, string, sharedpolicy.EvalOptions) (string, error) {
		return "", errors.New("no policy engine is installed")
	}))
	out := RecordContext(context.Background(), "org-rt", "tenant-rt", map[string]interface{}{"SSN 123-45-6789": "x", "card 4111111111111111": "y"})
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "123-45-6789") || strings.Contains(string(b), "4111111111111111") || len(out) != 2 {
		t.Fatalf("with the mask down the context was stored %s; want two withheld keys and no raw value", b)
	}
}

// #4761 R3 round 2, must 2: A GATE KEY IS KEPT ONLY IN THE GRAMMAR THE GATE
// PARSES. requester and every eligible entry must be a principal the gate's
// own parser reads; a requirements entry must be one the gate parses (a pack
// requirement). Everything else under those names is caller text and masked,
// entry by entry; a valid clause list is stored byte for byte and still read.
func TestAGateKeyIsKeptOnlyInTheGrammarTheGateParses(t *testing.T) {
	rtMask(t)
	for name, in := range map[string]map[string]interface{}{
		"requester a token that is not a principal":           {"requester": "SSN:" + rtRaw},
		"requirements a token that is not a pack requirement": {"requirements": []interface{}{"card=" + rtRaw}},
		"an eligible entry that is not a principal":           {"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{rtRaw}}}},
	} {
		b, _ := json.Marshal(RecordContext(context.Background(), "org-rt", "tenant-rt", in))
		if strings.Contains(string(b), rtRaw) {
			t.Errorf("%s: stored %s; want it masked", name, b)
		}
	}
	// Mixed lists: what the gate parses is kept, the rest is masked, the shape stays.
	mixed := RecordContext(context.Background(), "org-rt", "tenant-rt", map[string]interface{}{
		"requirements":     []interface{}{"pack:fincrime:stepup", "note=" + rtRaw},
		"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"Group::axonflow-minted:g1", "call " + rtRaw}}},
	})
	b, _ := json.Marshal(mixed)
	if strings.Contains(string(b), rtRaw) || !strings.Contains(string(b), `"pack:fincrime:stepup"`) || !strings.Contains(string(b), `"Group::axonflow-minted:g1"`) {
		t.Fatalf("stored %s; want the gate's entries kept and the caller text masked", b)
	}
	if clauses, present, err := ReviewerClausesOf(mixed); !present || err != nil || len(clauses) != 1 || clauses[0].Quorum != 1 || clauses[0].Eligible[0] != "Group::axonflow-minted:g1" {
		t.Fatalf("the gate no longer reads the masked clause list: %v %v %v", clauses, present, err)
	}
	// A valid gate context, byte for byte.
	valid := map[string]interface{}{
		"requester":        "User::axonflow-minted:alice@corp.example",
		"requirements":     []interface{}{"pack:fincrime:stepup"},
		"approval_clauses": []interface{}{map[string]interface{}{"quorum": float64(1), "eligible": []interface{}{"Group::axonflow-minted:g1", "User::axonflow-minted:bob@corp.example"}}},
	}
	before, _ := json.Marshal(valid)
	after, _ := json.Marshal(RecordContext(context.Background(), "org-rt", "tenant-rt", valid))
	if string(before) != string(after) {
		t.Fatalf("a valid gate context was rewritten:\n%s\n%s", before, after)
	}
}

// censusDirs is the set of top-level trees the two source censuses below
// walk. The Community mirror is the same package without ee/ and without any
// file whose build constraint is enterprise (sync-community-repo.yml strips
// both). So on that tree the censuses walk platform/ only, and a census row
// naming a file the sync removes is not a reader that disappeared. The
// mirror is recognised by BOTH absences together: ee/ gone, and the
// enterprise half of the edition package gone. ee/ missing while the
// enterprise edition file is present is a root that does not reach the tree,
// and fails.
func censusDirs(t *testing.T, root string) (dirs []string, mirror bool) {
	t.Helper()
	dirs, mirror, err := censusTreesAt(root)
	if err != nil {
		t.Fatalf("PREMISE: %v", err)
	}
	return dirs, mirror
}

func censusTreesAt(root string) (dirs []string, mirror bool, err error) {
	if _, err := os.Stat(filepath.Join(root, "platform", "agent", "hitl", "queue", "record_text.go")); err != nil {
		return nil, false, fmt.Errorf("the census root does not reach platform/: %w", err)
	}
	_, eeErr := os.Stat(filepath.Join(root, "ee"))
	_, entErr := os.Stat(filepath.Join(root, "platform", "shared", "edition", "edition_enterprise.go"))
	switch {
	case eeErr == nil:
		return []string{"platform", "ee"}, false, nil
	case os.IsNotExist(eeErr) && os.IsNotExist(entErr):
		return []string{"platform"}, true, nil
	default:
		return nil, false, fmt.Errorf("ee/ is absent (%v) but this is not the Community mirror (edition_enterprise.go: %v)", eeErr, entErr)
	}
}

// The censuses narrow to platform/ only on the Community mirror, never on a
// root that merely fails to reach ee/: that would let a reader in ee/ escape
// the census silently.
func TestCensusTreesNarrowOnlyOnTheCommunityMirror(t *testing.T) {
	mk := func(t *testing.T, files ...string) string {
		root := t.TempDir()
		for _, f := range files {
			p := filepath.Join(root, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	const queueFile = "platform/agent/hitl/queue/record_text.go"
	const entEdition = "platform/shared/edition/edition_enterprise.go"
	if dirs, mirror, err := censusTreesAt(mk(t, queueFile, entEdition, "ee/x")); err != nil || mirror || len(dirs) != 2 {
		t.Fatalf("enterprise tree: %v %v %v; want platform and ee", dirs, mirror, err)
	}
	if dirs, mirror, err := censusTreesAt(mk(t, queueFile)); err != nil || !mirror || len(dirs) != 1 || dirs[0] != "platform" {
		t.Fatalf("community mirror: %v %v %v; want platform only", dirs, mirror, err)
	}
	if _, _, err := censusTreesAt(mk(t, queueFile, entEdition)); err == nil {
		t.Fatal("ee/ absent beside the enterprise edition file was taken for the mirror")
	}
	if _, _, err := censusTreesAt(mk(t, "ee/x")); err == nil {
		t.Fatal("a root that does not reach platform/ was accepted")
	}
}

// removedFromTheMirror reports whether the Community sync left rel out of this
// tree. The sync removes more than ee/ and *_enterprise.go (its rsync chain
// excludes whole packages, such as the orchestrator's compliance exporters),
// and this test must not keep a second copy of that chain. So on the mirror a
// census row whose file is ABSENT is one the sync removed. A row whose file is
// present and no longer names the table still fails, on both trees.
func removedFromTheMirror(root, rel string) bool {
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return os.IsNotExist(err)
}
