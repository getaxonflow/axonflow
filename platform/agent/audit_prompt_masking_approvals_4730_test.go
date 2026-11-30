// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// `agent mask-audit-prompts` over the approval records (#4730), against a real
// migrated Postgres whose shipped detectors the masking reads. Rows written
// before #4730 are seeded raw by SQL, as the old writers left them.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"axonflow/platform/agent/hitl/queue"
	sharedpolicy "axonflow/platform/shared/policy"
)

const (
	apprOrgA    = "org-4730-a"
	apprOrgB    = "org-4730-b"
	apprAadhaar = "234567890123"
	apprSecret  = "sk-live-abcdef1234567890abcdef1234"
	// apprCase is a value only organization A's own policy detects.
	apprCase = "CASEFILE-QXZWKP"
)

// seedRawApproval writes an approval row as a pre-#4730 writer left it.
func seedRawApproval(t *testing.T, db *sql.DB, org, requestType, status, text, reason, contextJSON string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	var reviewer interface{}
	if status == "approved" || status == "rejected" {
		reviewer = "ops@corp.example"
	}
	if _, err := db.Exec(`INSERT INTO hitl_approval_queue (request_id, org_id, tenant_id, client_id, user_id, original_query, request_type,
		request_context, triggered_policy_id, triggered_policy_name, trigger_reason, severity, status, reviewer_id, reviewer_email, expires_at)
		VALUES ($1, $2, $2, 'c', 'u', $3, $4, $5::jsonb, 'pol', 'pol', $6, 'high', $7, $8, $8, now() + interval '1 hour')`,
		id, org, text, requestType, contextJSON, reason, status, reviewer); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	return id
}

type storedApproval struct {
	text, reason, status, reviewer string
	context                        map[string]interface{}
	contextRaw                     string
}

func readApproval(t *testing.T, db *sql.DB, id uuid.UUID) storedApproval {
	t.Helper()
	var a storedApproval
	var reviewer sql.NullString
	if err := db.QueryRow(`SELECT original_query, trigger_reason, status, reviewer_id, request_context::text FROM hitl_approval_queue WHERE request_id = $1`, id).
		Scan(&a.text, &a.reason, &a.status, &reviewer, &a.contextRaw); err != nil {
		t.Fatalf("read approval %s: %v", id, err)
	}
	a.reviewer = reviewer.String
	if err := json.Unmarshal([]byte(a.contextRaw), &a.context); err != nil {
		t.Fatal(err)
	}
	return a
}

func dumpApprovals(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT row_to_json(q)::text FROM hitl_approval_queue q ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		out.WriteString(line + "\n")
	}
	return out.String()
}

func TestMaskAuditPromptsMasksTheApprovalRecordsAndIsIdempotent_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	ctx := context.Background()
	// Organization A's own detector: the mask a row gets is its OWN
	// organization's, so the same text in organization B is not matched.
	if _, err := db.Exec(`INSERT INTO static_policies (policy_id, name, category, pattern, severity, description, action, enabled, tier, tenant_id, org_id, priority)
		VALUES ('org_a_casefile', 'Case file', 'tenant-confidential', 'CASEFILE-[A-Z]{6}', 'high', 'organization A case file', 'block', true, 'tenant', $1, $1, 50)`, apprOrgA); err != nil {
		t.Fatalf("seed organization A's policy: %v", err)
	}
	raw := "refund the customer whose SSN is " + maskSSN + ", Aadhaar " + apprAadhaar + " (" + apprCase + ")"
	digest := "sha256:" + strings.Repeat("ab12", 16)
	// The hold's context is the platform's own and is never rewritten. The
	// contact value is one the shipped detectors DO mask in a text, so a pass
	// that rewrote this context would change it and be seen.
	holdContext := `{"binding_digest":"` + digest + `","binding_hold":1,"requester":"User::axonflow-minted:alice@corp.example","step_name":"refund","contact":"` + maskEmail + `"}`

	pending := seedRawApproval(t, db, apprOrgA, "llm_chat", "pending", raw, "needs a person: SSN "+maskSSN,
		`{"note":"key api_key=`+apprSecret+`","aadhaar":234567890123,"requester":"User::axonflow-minted:bob@corp.example","amount":1250}`)
	decided := seedRawApproval(t, db, apprOrgA, "llm_chat", "approved", raw, "reason", `{}`)
	hold := seedRawApproval(t, db, apprOrgA, queue.RequestTypePolicyStepUp, "approved", "mcp execute: SSN "+maskSSN, "an approval is required", holdContext)
	other := seedRawApproval(t, db, apprOrgB, "llm_chat", "pending", raw, "reason", `{}`)
	clean := seedRawApproval(t, db, apprOrgB, "llm_chat", "pending", "approve the vendor review", "a person approves vendor reviews", `{"amount":7}`)
	withheld := seedRawApproval(t, db, apprOrgB, "llm_chat", "rejected", "summarise: api_key=\n  sk-live-abc123def456", "reason", `{}`)
	before := readApproval(t, db, hold)

	// A dry run counts and changes nothing.
	dry, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{}, &bytes.Buffer{})
	if err != nil || dry.Applied || dry.ApprovalRecordsScanned != 6 || dry.ApprovalRecordsMasked != 5 || dry.ApprovalRecordsStamped != 1 ||
		dry.ApprovalRecordsUnchanged != 0 || dry.ApprovalValuesWithheld != 1 || dry.ApprovalRecordsSkipped != 0 {
		t.Fatalf("dry run %+v, %v; want 6 scanned, 5 to mask, 1 to stamp only, 1 value withheld, nothing applied", dry, err)
	}
	if got := readApproval(t, db, pending); got.text != raw {
		t.Fatalf("A DRY RUN WROTE: %q", got.text)
	}

	res, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i5-test"}, &bytes.Buffer{})
	if err != nil || !res.Applied || !res.AdminAuditLogged || res.ApprovalRecordsMasked != 5 || res.ApprovalRecordsStamped != 1 || res.ApprovalValuesWithheld != 1 {
		t.Fatalf("apply %+v, %v; want 5 approval records masked, 1 stamped, 1 value withheld, applied and recorded", res, err)
	}

	dump := dumpApprovals(t, db)
	for _, rawValue := range []string{maskSSN, apprAadhaar, apprSecret, "sk-live-abc123def456"} {
		if strings.Contains(dump, rawValue) {
			t.Fatalf("the table still holds %q after --apply:\n%s", rawValue, dump)
		}
	}

	// The pending row: text, reason and the caller's context masked; the
	// gate's key and an unmatched number as they were.
	p := readApproval(t, db, pending)
	if !strings.Contains(p.text, "refund the customer") || strings.Contains(p.text, apprCase) {
		t.Fatalf("organization A's pending row stores %q; want it masked by A's own detector too, the rest kept", p.text)
	}
	if p.context["requester"] != "User::axonflow-minted:bob@corp.example" || p.context["amount"] != float64(1250) {
		t.Fatalf("context %v; want the reviewer gate's requester and the unmatched amount as stored", p.context)
	}
	// A decided row is masked too, and its decision is not touched.
	if d := readApproval(t, db, decided); strings.Contains(d.text, maskSSN) || d.status != "approved" || d.reviewer != "ops@corp.example" {
		t.Fatalf("the decided row: %+v; want it masked, still approved by its reviewer", d)
	}
	// A hold's text is masked; its context - the binding the spend matches -
	// is what it was, key for key, plus the stamp that says the row is in
	// stored form.
	h := readApproval(t, db, hold)
	if _, stamped := h.context[queue.ContextRecordForm]; !stamped || len(h.context) != len(before.context)+1 || h.status != "approved" || strings.Contains(h.text, maskSSN) {
		t.Fatalf("the hold row: %+v; want its text masked, its context stamped and otherwise as it was", h)
	}
	for k, v := range before.context {
		if !reflect.DeepEqual(h.context[k], v) {
			t.Fatalf("THE HOLD'S CONTEXT KEY %q WAS REWRITTEN: %v, was %v", k, h.context[k], v)
		}
	}
	// Every row the run left in stored form is stamped.
	var unstamped int
	if err := db.QueryRow(`SELECT count(*) FROM hitl_approval_queue WHERE NOT ` + queue.RecordedFormSQL).Scan(&unstamped); err != nil || unstamped != 0 {
		t.Fatalf("%d rows are not stamped after --apply (%v)", unstamped, err)
	}
	// ORGANIZATION-SCOPED: organization B has no case-file detector.
	if o := readApproval(t, db, other); !strings.Contains(o.text, apprCase) || strings.Contains(o.text, maskSSN) {
		t.Fatalf("organization B's row stores %q; want the shipped detectors' values masked and A's case file left (B does not detect it)", o.text)
	}
	if c := readApproval(t, db, clean); c.text != "approve the vendor review" || c.reason != "a person approves vendor reviews" || c.context["amount"] != float64(7) {
		t.Fatalf("a row nothing matches was rewritten: %+v", c)
	}
	// What the live writer would withhold is withheld, not left raw.
	if w := readApproval(t, db, withheld); w.text != queue.TextWithheldForRecord || w.status != "rejected" {
		t.Fatalf("the unmaskable row: %+v; want the withheld marker, still rejected", w)
	}

	// ONE admin_audit_log row, naming the pass.
	var n int
	var details string
	if err := db.QueryRow(`SELECT count(*), max(details::text) FROM admin_audit_log WHERE action = $1`, auditPromptMaskingAction).Scan(&n, &details); err != nil || n != 1 {
		t.Fatalf("%d admin_audit_log rows (%v); want exactly one", n, err)
	}
	if !strings.Contains(details, `"approval_records"`) || !strings.Contains(details, `"masked": 5`) && !strings.Contains(details, `"masked":5`) {
		t.Fatalf("the admin_audit_log row does not record the approval pass: %s", details)
	}

	// IDEMPOTENT.
	again, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i5-test"}, &bytes.Buffer{})
	if err != nil || again.ApprovalRecordsMasked != 0 || again.ApprovalRecordsStamped != 0 || again.ApprovalRecordsUnchanged != 6 || again.ApprovalValuesWithheld != 0 {
		t.Fatalf("second run %+v, %v; want nothing left to mask", again, err)
	}
	if after := dumpApprovals(t, db); after != dump {
		t.Fatalf("the second run changed the table:\n%s\n---\n%s", dump, after)
	}
}

// Under row-level security the application role reads only one organization's
// approvals, so a run as that role would count part of the deployment: refused.
func TestMaskAuditPromptsRefusesARoleThatCannotSeeEveryApproval_RealPostgres(t *testing.T) {
	_, env := maskWorldEnv(t, true)
	app, err := sql.Open("postgres", env.AppRoleDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()
	_, err = maskStoredPrompts(context.Background(), app, maskStoredPromptsOptions{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "hitl_approval_queue") {
		t.Fatalf("got %v; want the run refused, naming hitl_approval_queue among the tables RLS narrows", err)
	}
}

// AN OUTAGE OF THE MASK IS NEVER WRITTEN OVER AN ORGANIZATION'S ROWS (#4761 R3
// major 3). The mask cannot run for organization B (its policy load fails, as
// with no engine); it runs for A. --apply rewrites A, SKIPS B, names B with the
// reason, changes nothing of B's and reports failure. Before, B's four-key
// context came back as one withheld key and its texts as markers.
func TestMaskAuditPromptsSkipsAnOrganizationTheMaskCannotRunFor_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	ctx := context.Background()
	t.Cleanup(queue.SetRecordMaskForTest(func(ctx context.Context, text string, opts sharedpolicy.EvalOptions) (string, error) {
		if opts.OrgID == apprOrgB {
			return "", errors.New("policy engine: loading the request-phase policies to redact: connection refused")
		}
		return sharedpolicy.MaskForRecord(ctx, text, opts)
	}))
	raw := "refund the customer whose SSN is " + maskSSN
	a := seedRawApproval(t, db, apprOrgA, "llm_chat", "pending", raw, "reason", `{"note":"SSN `+maskSSN+`"}`)
	b := seedRawApproval(t, db, apprOrgB, "llm_chat", "pending", raw, "reason", `{"amount":1250,"note":"x","customer":"acme","requester":"User::r:bob"}`)
	bBefore := readApproval(t, db, b)

	for _, apply := range []bool{false, true} {
		res, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: apply, operator: "i5-test"}, &bytes.Buffer{})
		if err != nil {
			t.Fatalf("apply=%v: %v", apply, err)
		}
		if res.ApprovalRecordsSkipped != 1 || len(res.ApprovalOrganizationsSkipped) != 1 || res.ApprovalOrganizationsSkipped[0].OrgID != apprOrgB ||
			res.ApprovalOrganizationsSkipped[0].Rows != 1 || !strings.Contains(res.ApprovalOrganizationsSkipped[0].Reason, "connection refused") {
			t.Fatalf("apply=%v: %+v; want organization B reported skipped, one row, with the reason", apply, res)
		}
		if res.ApprovalRecordsScanned != 1 || res.ApprovalRecordsMasked != 1 || res.ApprovalValuesWithheld != 0 {
			t.Fatalf("apply=%v: %+v; want only A's row scanned and masked, nothing withheld", apply, res)
		}
		var errOut bytes.Buffer
		if code := approvalRecordsExitCode(res, &errOut); code == 0 || !strings.Contains(errOut.String(), apprOrgB) || !strings.Contains(errOut.String(), "SKIPPED") {
			t.Fatalf("apply=%v: exit %d, stderr %q; want non-zero, naming organization B as skipped", apply, code, errOut.String())
		}
	}
	if got := readApproval(t, db, a); strings.Contains(got.text, maskSSN) || !strings.Contains(got.contextRaw, queue.ContextRecordForm) {
		t.Fatalf("organization A's row was not masked and stamped: %+v", got)
	}
	if got := readApproval(t, db, b); got.text != bBefore.text || got.reason != bBefore.reason || got.contextRaw != bBefore.contextRaw {
		t.Fatalf("ORGANIZATION B'S ROW WAS CHANGED BY A RUN THAT COULD NOT MASK IT:\nbefore %+v\nafter  %+v", bBefore, got)
	}
}

// A context value the mask cannot be applied to is withheld under its own key,
// and counted - by the dry run too.
func TestMaskAuditPromptsWithholdsAContextValueUnderItsOwnKeyAndCountsIt_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	ctx := context.Background()
	const unmaskable = "summarise: api_key=\n  sk-live-abc123def456"
	id := seedRawApproval(t, db, apprOrgA, "llm_chat", "pending", "approve the review", "reason",
		`{"a":"`+strings.ReplaceAll(unmaskable, "\n", `\n`)+`","b":"`+strings.ReplaceAll(unmaskable, "\n", `\n`)+` again","c":"kept","amount":7}`)
	dry, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{}, &bytes.Buffer{})
	if err != nil || dry.ApprovalValuesWithheld != 2 || dry.ApprovalRecordsMasked != 1 {
		t.Fatalf("dry run %+v, %v; want the 2 context values counted withheld", dry, err)
	}
	res, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i5-test"}, &bytes.Buffer{})
	if err != nil || res.ApprovalValuesWithheld != 2 {
		t.Fatalf("apply %+v, %v; want 2 values withheld", res, err)
	}
	got := readApproval(t, db, id)
	if got.context["a"] != queue.TextWithheldForRecord || got.context["b"] != queue.TextWithheldForRecord || got.context["c"] != "kept" || got.context["amount"] != float64(7) {
		t.Fatalf("context %v; want a and b withheld under their own keys, c and amount as stored", got.context)
	}
	if strings.Contains(got.contextRaw, "sk-live-abc123def456") {
		t.Fatalf("the context still holds the key: %s", got.contextRaw)
	}
}

// A planted stamp does not exempt a row (the stamp is the row's own
// request_id): the command masks an older row whose caller put the stamp's key
// in the context, and stamps it for real.
func TestMaskAuditPromptsMasksARowWhoseCallerPlantedTheStamp_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	var ids []uuid.UUID
	for _, planted := range []string{`1`, `"1"`, `"` + uuid.New().String() + `"`} {
		ids = append(ids, seedRawApproval(t, db, apprOrgA, "llm_chat", "pending", "refund the customer whose SSN is "+maskSSN, "reason: SSN "+maskSSN,
			`{"`+queue.ContextRecordForm+`":`+planted+`,"note":"SSN `+maskSSN+`"}`))
	}
	res, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "i5-test"}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("got %+v, %v", res, err)
	}
	for _, id := range ids {
		a := readApproval(t, db, id)
		if strings.Contains(a.text, maskSSN) || strings.Contains(a.reason, maskSSN) || strings.Contains(a.contextRaw, maskSSN) {
			t.Fatalf("row %s still holds the raw value: %+v", id, a)
		}
		if a.context[queue.ContextRecordForm] != id.String() {
			t.Fatalf("row %s carries the stamp %v; want its own request_id", id, a.context[queue.ContextRecordForm])
		}
	}
}
