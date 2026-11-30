// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package queue

// WHAT AN APPROVAL RECORD STORES OF THE REQUEST IT IS ABOUT (#4730).
//
// hitl_approval_queue is read by reviewers (the portal's Approvals page, the
// agent's queue API), copied into the terminal webhook, and exported by the
// evidence export and the compliance exporters. Before #4730 its caller-text
// columns were written as the writer received them, so an identifier a policy
// redacts or refuses everywhere else left the deployment through the approval
// record.
//
// Every row is now written through ONE transform, at the two functions that
// run the table's single INSERT (Insert and insertIdempotent, writer.go), so
// no writer - the agent's create API and its MCP tool, the request planes'
// approval hold, the workflow step gate - can store a row another way:
//
//   - original_query and trigger_reason are masked for the record by the SAME
//     helper the audit rows use (sharedpolicy.MaskForRecord: every enabled
//     detector whose match is a value, and every registered checksum
//     validator). There is no second masker.
//   - The caller's short free-text columns (triggered_policy_name,
//     compliance_framework, risk_classification, eu_ai_act_article, and
//     request_type on a caller-authored row) go through the same mask; where
//     the masked text would not fit the column, LabelWithheldForRecord is
//     stored.
//   - A text whose values cannot be masked (no engine installed, policies
//     unreadable, an extent that cannot be stated) is stored as
//     TextWithheldForRecord, never raw.
//   - A text no detector matches is stored as it was sent.
//   - request_context is masked value by value ONLY on a caller-authored row
//     (Insert: the create API and the MCP tool, whose context is whatever the
//     caller sent). A value that cannot be masked is replaced by the withheld
//     marker UNDER ITS OWN KEY: a mask that fails never removes or merges a
//     key. The context of a platform-authored row (insertIdempotent: the
//     approval hold, the step gate) is written by the platform from digests,
//     clauses, principals, policy ids and labels; it holds no request text,
//     the reviewer gate and the spend read it, and it is stored as built.
//
// NOT MASKED, because they are the caller's own identity fields and the gate
// and the spend compare them: client_id, user_id, triggered_policy_id.
//
// THE BINDING IS NOT TOUCHED. A call-binding hold is matched and spent on
// request_context.binding_digest, a digest the agent computes from the real
// call (approval_hold_enterprise.go bindingFor) before anything reaches this
// file; the transform reads and writes neither that key nor any other key of a
// platform-authored context, and on a caller-authored one it leaves the keys
// the reviewer gate reads (the gate keys), while they have the shape the gate
// parses, byte for byte.
//
// A STORED ROW SAYS IT IS IN STORED FORM. Every row written through the
// transform carries the server-set key ContextRecordForm in its
// request_context, and its value is the row's own request_id. A caller cannot
// set it: it is dropped from a caller's context before the transform runs, and
// stamped after. A reader returns a row as stored only when the key holds the
// row's request_id, and runs the transform for every other row (one an earlier
// build wrote), so a poll of the queue does not run the detectors over rows
// that are already masked. The value is what makes the stamp unforgeable: an
// earlier build stored a caller's context verbatim, so a row it wrote can carry
// the key with any value a caller chose, but not the request_id the server
// assigned when it stored the row, which the caller could not know.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"unicode"

	sharedpolicy "axonflow/platform/shared/policy"
)

// TextWithheldForRecord is what a row stores for a text whose sensitive values
// could not be masked: the audit rows' own marker, so one search finds both.
const TextWithheldForRecord = sharedpolicy.PromptWithheldForRecord

// LabelWithheldForRecord is the withheld marker for a column too narrow to
// hold TextWithheldForRecord (eu_ai_act_article is VARCHAR(10)).
const LabelWithheldForRecord = "(withheld)"

// ContextRecordForm is the request_context key that says the row was written
// through the transform. Only this package writes it (Args, and the stored-row
// command's UPDATE); RecordContext drops it from a caller's context.
const ContextRecordForm = "axonflow_record_form"

// RecordedFormSQL is the SELECT expression a reader adds to learn whether a
// row is in stored form, for a reader that does not select request_context:
// the stamp holds the row's own request_id (IsRecordedForm).
const RecordedFormSQL = `COALESCE(request_context->>'` + ContextRecordForm + `' = request_id::text, false)`

// The widths of the short free-text columns (migration core/025).
const (
	maxEUAIActArticle      = 10
	maxComplianceFramework = 50
	maxRiskClassification  = 50
	maxRequestType         = 50
)

// The reviewer gate's keys of a caller-authored context. Each is stored as
// sent ONLY while it has the shape the gate parses (gateShaped): the gate reads
// them (ReviewerClausesOf, CheckReviewer's requester, PackPoolsOf's
// requirements), and a masked principal would no longer match the reviewer it
// names - which would turn a separation-of-duties refusal into an admission.
// In that shape they hold principals, quorums and policy ids, not request
// text. Any other shape under these names is caller text and is masked.
const (
	gateKeyClauses      = "approval_clauses"
	gateKeyRequester    = "requester"
	gateKeyRequirements = "requirements"
)

// transform is one row's pass: the row's own organization and tenant, and how
// many values it had to withhold.
type transform struct {
	ctx      context.Context
	orgID    string
	tenantID string
	withheld int
}

// text masks one free text, or withholds it.
func (m *transform) text(s string) string {
	if s == "" {
		return s
	}
	masked, err := maskForRecord(m.ctx, m.orgID, m.tenantID, s)
	if err != nil {
		log.Printf("[HITL] a text of an approval record is withheld from the row (org=%s): %v", m.orgID, err)
		m.withheld++
		return TextWithheldForRecord
	}
	return masked
}

// label masks one short free text for a column of width max (0 for no
// limit). A text that cannot be masked, or whose masked form would not fit, is
// stored as the short withheld marker.
func (m *transform) label(s string, max int) string {
	if s == "" {
		return s
	}
	masked, err := maskForRecord(m.ctx, m.orgID, m.tenantID, s)
	if err != nil {
		log.Printf("[HITL] a label of an approval record is withheld from the row (org=%s): %v", m.orgID, err)
		m.withheld++
		return LabelWithheldForRecord
	}
	if max > 0 && len(masked) > max && masked != s {
		m.withheld++
		return LabelWithheldForRecord
	}
	return masked
}

// key masks a context key. A key the mask cannot be applied to is WITHHELD
// and counted, never kept raw (#4761 R3 round 2): the caller chose it, so it
// can hold an identifier as easily as a value can. It is never removed or
// merged either: object stores it under the withheld marker, kept apart from
// any other withheld key by put's suffix, with its own value.
func (m *transform) key(k string) string {
	masked, err := maskForRecord(m.ctx, m.orgID, m.tenantID, k)
	if err != nil {
		log.Printf("[HITL] a context key of an approval record is withheld from the row (org=%s): %v", m.orgID, err)
		m.withheld++
		return TextWithheldForRecord
	}
	if masked == "" {
		return k
	}
	return masked
}

// object masks a caller-authored JSON object: every key and value, keeping one
// output key per input key (a masked key that would collide with another is
// kept apart by a suffix).
func (m *transform) object(in map[string]interface{}, top bool) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	put := func(k string, v interface{}) {
		name := k
		for n := 2; ; n++ {
			if _, taken := out[name]; !taken {
				break
			}
			name = fmt.Sprintf("%s (%d)", k, n)
		}
		out[name] = v
	}
	// Unmasked keys first, so a masked key never displaces a real one.
	masked := make(map[string]string, len(in))
	for k, v := range in {
		if top && k == ContextRecordForm {
			continue // server-set; never a caller's to send
		}
		if top {
			if kept, ok := m.gateValue(k, v); ok {
				out[k] = kept
				continue
			}
		}
		if mk := m.key(k); mk != k {
			masked[k] = mk
			continue
		}
		out[k] = m.value(v)
	}
	keys := make([]string, 0, len(masked))
	for k := range masked {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		put(masked[k], m.value(in[k]))
	}
	return out
}

// value masks one value of a caller-authored context. A number is masked
// through its text (an identifier sent as a JSON number is still the
// identifier) and stays a number when nothing matched it. A value of a type
// JSON does not produce is rendered through JSON first, so nothing reaches the
// row unread.
func (m *transform) value(v interface{}) interface{} {
	switch t := v.(type) {
	case nil, bool:
		return t
	case string:
		return m.text(t)
	case map[string]interface{}:
		return m.object(t, false)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, inner := range t {
			out[i] = m.value(inner)
		}
		return out
	case float64, float32, int, int32, int64, uint, uint32, uint64, json.Number:
		text := numberText(t)
		if masked := m.text(text); masked != text {
			return masked
		}
		return t
	default:
		b, err := json.Marshal(t)
		if err != nil {
			m.withheld++
			return TextWithheldForRecord
		}
		var generic interface{}
		if err := json.Unmarshal(b, &generic); err != nil {
			m.withheld++
			return TextWithheldForRecord
		}
		if _, same := generic.(float64); same {
			text := string(b)
			if masked := m.text(text); masked != text {
				return masked
			}
			return t
		}
		return m.value(generic)
	}
}

// gateValue is the stored form of a reviewer-gate key's value, entry by entry
// in the grammar the gate itself parses (#4761 R3 round 2), and ok false for a
// key the gate does not read:
//
//   - requester: kept as sent when it is a principal the gate's own parser
//     (wireFormPrincipal: <Type>::<realm>:<subject>) accepts; otherwise it is
//     caller text, masked.
//   - requirements: a list; an entry the gate parses as a pack requirement
//     (PackIDsOfRequirements: pack:<id>:...) is kept as sent, every other entry
//     is masked like any text (the gate reads no other entry).
//   - approval_clauses: a list of clause objects; each clause keeps its
//     quorum, and its eligible entries are kept where the gate's parser reads
//     them as principals and masked otherwise; any other key of a clause is
//     masked as caller context.
//
// A value of any other shape under these keys is masked whole. So a valid
// clause list, requester and pack requirement are stored byte for byte and
// the approval stays decidable, and nothing else under the gate's names is
// stored raw.
func (m *transform) gateValue(k string, v interface{}) (interface{}, bool) {
	switch k {
	case gateKeyRequester:
		s, ok := v.(string)
		if !ok || !gatePrincipal(s) {
			return nil, false
		}
		return s, true
	case gateKeyRequirements:
		list, ok := stringEntries(v)
		if !ok {
			return nil, false
		}
		out := make([]interface{}, len(list))
		for i, e := range list {
			if s, isString := e.(string); isString && gateRequirement(s) {
				out[i] = s
			} else {
				out[i] = m.value(e)
			}
		}
		return out, true
	case gateKeyClauses:
		var clauses []interface{}
		switch t := v.(type) {
		case []interface{}:
			clauses = t
		case []map[string]interface{}:
			for _, c := range t {
				clauses = append(clauses, c)
			}
		default:
			return nil, false
		}
		out := make([]interface{}, len(clauses))
		for i, c := range clauses {
			obj, isObject := c.(map[string]interface{})
			if !isObject {
				out[i] = m.value(c)
				continue
			}
			clause := make(map[string]interface{}, len(obj))
			rest := map[string]interface{}{}
			for ck, cv := range obj {
				switch ck {
				case "quorum":
					if _, isInt := numberAsInt(cv); isInt {
						clause[ck] = cv
						continue
					}
				case "eligible":
					if entries, isList := stringEntries(cv); isList {
						eligible := make([]interface{}, len(entries))
						for j, e := range entries {
							if s, isString := e.(string); isString && gatePrincipal(s) {
								eligible[j] = s
							} else {
								eligible[j] = m.value(e)
							}
						}
						clause[ck] = eligible
						continue
					}
				}
				rest[ck] = cv
			}
			for ck, cv := range m.object(rest, false) {
				clause[ck] = cv
			}
			out[i] = clause
		}
		return out, true
	}
	return nil, false
}

// gatePrincipal reports whether s is a principal the reviewer gate parses
// (wireFormPrincipal), in one token.
func gatePrincipal(s string) bool {
	if !singleToken(s) {
		return false
	}
	_, _, _, err := wireFormPrincipal(s)
	return err == nil
}

// gateRequirement reports whether s is a requirement entry the reviewer gate
// parses: a pack requirement (PackIDsOfRequirements), in one token.
func gateRequirement(s string) bool {
	return singleToken(s) && len(PackIDsOfRequirements([]string{s})) == 1
}

// stringEntries is v as a list, for a value the writer built ([]string) or
// JSONB returned ([]interface{}).
func stringEntries(v interface{}) ([]interface{}, bool) {
	switch t := v.(type) {
	case []interface{}:
		return t, true
	case []string:
		out := make([]interface{}, len(t))
		for i, s := range t {
			out[i] = s
		}
		return out, true
	}
	return nil, false
}

// singleToken reports whether s is one identifier: non-empty, at most 255
// bytes, with no whitespace or control character.
func singleToken(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// RecordText is one free text of an approval record as the row stores it:
// masked for the record, or TextWithheldForRecord when it cannot be masked.
func RecordText(ctx context.Context, orgID, tenantID, text string) string {
	return (&transform{ctx: ctx, orgID: orgID, tenantID: tenantID}).text(text)
}

// ReadText is a stored free text as a reader returns it: as stored when the
// row is in stored form (recorded), through RecordText when an earlier build
// wrote it. A mask that fails returns the withheld marker, never the raw text.
func ReadText(ctx context.Context, orgID, tenantID string, recorded bool, text string) string {
	if recorded {
		return text
	}
	return RecordText(ctx, orgID, tenantID, text)
}

// ReadLabel is ReadText for a short free-text column (a policy name, a
// request type, a framework).
func ReadLabel(ctx context.Context, orgID, tenantID string, recorded bool, text string) string {
	if recorded {
		return text
	}
	return (&transform{ctx: ctx, orgID: orgID, tenantID: tenantID}).label(text, 0)
}

// maskForRecord is the audit rows' record mask under the row's own tenant and
// organization.
func maskForRecord(ctx context.Context, orgID, tenantID, text string) (string, error) {
	return recordMask(ctx, text, sharedpolicy.EvalOptions{
		TenantID: tenantID,
		OrgID:    orgID,
		OrgScope: sharedpolicy.OrgScopePtr(orgID),
	})
}

// recordMask is sharedpolicy.MaskForRecord: the one record mask, and the only
// value production code ever gives it.
var recordMask = func(ctx context.Context, text string, opts sharedpolicy.EvalOptions) (string, error) {
	return sharedpolicy.MaskForRecord(ctx, text, opts)
}

// SetRecordMaskForTest replaces the record mask for a unit test that has no
// policy engine to mask with (a sqlmock test asserting the bound arguments),
// and returns the restore. Nothing outside a _test.go file may call it:
// TestOnlyTestsReplaceTheRecordMask holds the tree to that.
func SetRecordMaskForTest(mask func(ctx context.Context, text string, opts sharedpolicy.EvalOptions) (string, error)) (restore func()) {
	prev := recordMask
	recordMask = mask
	return func() { recordMask = prev }
}

// MaskAvailable reports whether the record mask can run for an organization at
// all: it masks a text no detector matches, which fails only when the engine
// is not installed or the organization's policies cannot be loaded - never
// because of what a particular text holds. The stored-row command asks before
// it rewrites an organization's rows, so an outage of the mask is never
// written over them as withheld markers.
func MaskAvailable(ctx context.Context, orgID, tenantID string) error {
	_, err := maskForRecord(ctx, orgID, tenantID, "record mask availability probe")
	return err
}

// RecordedParams is p as its row stores it. callerAuthored says the request
// context and the request type are whatever a caller sent (Insert), not built
// by the platform. It is idempotent on its own result, so a caller that needs
// the stored values back (hitl.Repository.Create, to answer and to notify with
// what was stored) calls it and hands the result to Insert, which does not mask
// a second time.
func RecordedParams(ctx context.Context, p Params, callerAuthored bool) Params {
	if p.recorded {
		return p
	}
	m := &transform{ctx: ctx, orgID: p.OrgID, tenantID: p.TenantID}
	p.OriginalQuery = m.text(p.OriginalQuery)
	p.TriggerReason = m.text(p.TriggerReason)
	p.TriggeredPolicyName = m.label(p.TriggeredPolicyName, 0)
	p.EUAIActArticle = m.label(p.EUAIActArticle, maxEUAIActArticle)
	p.ComplianceFramework = m.label(p.ComplianceFramework, maxComplianceFramework)
	p.RiskClassification = m.label(p.RiskClassification, maxRiskClassification)
	if callerAuthored {
		// A platform-authored row's type is one of the two reserved
		// constants the readers match on; only a caller's is text.
		p.RequestType = m.label(p.RequestType, maxRequestType)
		if p.RequestContext != nil {
			p.RequestContext = m.object(p.RequestContext, true)
		}
	}
	p.recorded = true
	return p
}

// RecordContext is a caller-authored request_context as the row stores it:
// every key and every string or number value masked for the record, one output
// key per input key, the gate's keys as sent while they have the gate's shape,
// and never the server's own ContextRecordForm. A copy; the caller's map is not
// written.
func RecordContext(ctx context.Context, orgID, tenantID string, in map[string]interface{}) map[string]interface{} {
	return (&transform{ctx: ctx, orgID: orgID, tenantID: tenantID}).object(in, true)
}

// IsRecordedForm reports whether a row's request_context carries the stamp of
// the transform: the key, holding the row's own request_id. Any other value
// (a caller's, on a row an earlier build wrote) is not the stamp.
func IsRecordedForm(requestContext map[string]interface{}, requestID string) bool {
	v, ok := requestContext[ContextRecordForm].(string)
	return ok && requestID != "" && v == requestID
}

// WithoutRecordForm is a row's request_context without the server's stamp, as
// an API answer carries it. The map is the caller's own (just decoded).
func WithoutRecordForm(requestContext map[string]interface{}) map[string]interface{} {
	delete(requestContext, ContextRecordForm)
	return requestContext
}

// stampedContext is the request_context a recorded row binds: a copy with the
// stamp, the row's request_id.
func stampedContext(in map[string]interface{}, requestID string) map[string]interface{} {
	out := make(map[string]interface{}, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	out[ContextRecordForm] = requestID
	return out
}

// numberText renders a number as JSON writes it, so the mask reads the digits
// the row would hold (a float64 of twelve digits is not written in exponent
// form by encoding/json below 1e21).
func numberText(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// CallerAuthoredRequestType reports whether a stored row of this request_type
// was written through Insert (the create API, the MCP tool), so its context is
// a caller's: every type but the two the platform reserves for its own rows
// (hitl.Service refuses both on the create path).
func CallerAuthoredRequestType(requestType string) bool {
	return requestType != RequestTypePolicyStepUp && requestType != RequestTypeWCPStepGate
}

// ROWS ALREADY WRITTEN (`agent mask-audit-prompts`, #4730).
//
// The statements below are the stored-row command's, kept in this package
// because every statement that writes hitl_approval_queue lives here
// (scripts/lint-hitl-queue-choke-point.sh). They change the record-text
// columns the transform above writes, stamp the row, and nothing else: not
// status, not the reviewer, not the binding.

// StoredRecord is one stored row's record text.
type StoredRecord struct {
	ID                  int64
	OrgID               string
	TenantID            string
	RequestType         string
	OriginalQuery       string
	TriggerReason       string
	TriggeredPolicyName string
	EUAIActArticle      string
	ComplianceFramework string
	RiskClassification  string
	RequestContext      []byte
	// Recorded says the row already carries the stamp.
	Recorded bool
}

// StoredRecordsSQL reads rows by keyset on id, pending and decided alike.
const StoredRecordsSQL = `
SELECT id, org_id, tenant_id, request_type, original_query, trigger_reason, triggered_policy_name,
       COALESCE(eu_ai_act_article, ''), COALESCE(compliance_framework, ''), COALESCE(risk_classification, ''),
       COALESCE(request_context::text, '{}'), ` + RecordedFormSQL + `
  FROM hitl_approval_queue
 WHERE id > $1
 ORDER BY id
 LIMIT $2`

// ScanStoredRecord scans one row of StoredRecordsSQL.
func ScanStoredRecord(rows *sql.Rows) (StoredRecord, error) {
	var r StoredRecord
	err := rows.Scan(&r.ID, &r.OrgID, &r.TenantID, &r.RequestType, &r.OriginalQuery, &r.TriggerReason, &r.TriggeredPolicyName,
		&r.EUAIActArticle, &r.ComplianceFramework, &r.RiskClassification, &r.RequestContext, &r.Recorded)
	return r, err
}

// rewriteStoredRecordSQL writes a row's record text and stamps it, and only
// where the row still holds what was read ($10, $11): a row another writer
// changed meanwhile is left for the next run. A caller-authored context is
// replaced ($9); a platform-authored one ($9 NULL) is kept and only stamped.
// The three nullable labels are written only where they held a value.
const rewriteStoredRecordSQL = `
UPDATE hitl_approval_queue
   SET original_query = $2, trigger_reason = $3, triggered_policy_name = $4, request_type = $5,
       eu_ai_act_article = CASE WHEN eu_ai_act_article IS NULL THEN NULL ELSE $6 END,
       compliance_framework = CASE WHEN compliance_framework IS NULL THEN NULL ELSE $7 END,
       risk_classification = CASE WHEN risk_classification IS NULL THEN NULL ELSE $8 END,
       request_context = COALESCE($9::jsonb, request_context, '{}'::jsonb) || jsonb_build_object('` + ContextRecordForm + `', request_id::text)
 WHERE id = $1 AND original_query = $10 AND trigger_reason = $11`

// StoredRecordChange is what the live writer would store for a stored row.
type StoredRecordChange struct {
	RequestType         string
	OriginalQuery       string
	TriggerReason       string
	TriggeredPolicyName string
	EUAIActArticle      string
	ComplianceFramework string
	RiskClassification  string
	// RequestContext is the replacement for a caller-authored context, or nil
	// when the context is kept as stored (and only stamped).
	RequestContext []byte
	// TextChanged is true when a record text differs from what the row holds.
	TextChanged bool
	// Changed is true when the row must be written: a text differs, or the
	// row does not carry the stamp yet.
	Changed bool
	// Withheld counts the values stored as a withheld marker because they
	// could not be masked (the live writer's rule; never left raw): texts,
	// labels and context values alike.
	Withheld int
}

// RecordStoredRow is the record text the live writer would store for r today.
// The context of a platform-authored row is kept as stored.
func RecordStoredRow(ctx context.Context, r StoredRecord) (StoredRecordChange, error) {
	m := &transform{ctx: ctx, orgID: r.OrgID, tenantID: r.TenantID}
	keep := func(s string, f func(string) string) string {
		if s == TextWithheldForRecord || s == LabelWithheldForRecord {
			return s
		}
		return f(s)
	}
	out := StoredRecordChange{RequestType: r.RequestType}
	out.OriginalQuery = keep(r.OriginalQuery, m.text)
	out.TriggerReason = keep(r.TriggerReason, m.text)
	out.TriggeredPolicyName = keep(r.TriggeredPolicyName, func(s string) string { return m.label(s, 0) })
	out.EUAIActArticle = keep(r.EUAIActArticle, func(s string) string { return m.label(s, maxEUAIActArticle) })
	out.ComplianceFramework = keep(r.ComplianceFramework, func(s string) string { return m.label(s, maxComplianceFramework) })
	out.RiskClassification = keep(r.RiskClassification, func(s string) string { return m.label(s, maxRiskClassification) })
	contextChanged := false
	if CallerAuthoredRequestType(r.RequestType) {
		out.RequestType = keep(r.RequestType, func(s string) string { return m.label(s, maxRequestType) })
		if len(r.RequestContext) > 0 {
			var stored map[string]interface{}
			dec := json.NewDecoder(bytes.NewReader(r.RequestContext))
			dec.UseNumber()
			if err := dec.Decode(&stored); err != nil {
				return out, fmt.Errorf("row %d: its request_context is not a JSON object: %w", r.ID, err)
			}
			delete(stored, ContextRecordForm)
			before, err := json.Marshal(stored)
			if err != nil {
				return out, err
			}
			after, err := json.Marshal(m.object(stored, true))
			if err != nil {
				return out, err
			}
			if string(before) != string(after) {
				contextChanged = true
				out.RequestContext = after
			}
		}
	}
	out.Withheld = m.withheld
	out.TextChanged = contextChanged || out.OriginalQuery != r.OriginalQuery || out.TriggerReason != r.TriggerReason ||
		out.TriggeredPolicyName != r.TriggeredPolicyName || out.RequestType != r.RequestType ||
		out.EUAIActArticle != r.EUAIActArticle || out.ComplianceFramework != r.ComplianceFramework || out.RiskClassification != r.RiskClassification
	out.Changed = out.TextChanged || !r.Recorded
	return out, nil
}

// RewriteStoredRecord writes c over row r inside tx and stamps the row, and
// reports whether the row was still what r read.
func RewriteStoredRecord(ctx context.Context, tx *sql.Tx, r StoredRecord, c StoredRecordChange) (bool, error) {
	var contextArg interface{}
	if c.RequestContext != nil {
		contextArg = string(c.RequestContext)
	}
	res, err := tx.ExecContext(ctx, rewriteStoredRecordSQL,
		r.ID, c.OriginalQuery, c.TriggerReason, c.TriggeredPolicyName, c.RequestType,
		c.EUAIActArticle, c.ComplianceFramework, c.RiskClassification, contextArg,
		r.OriginalQuery, r.TriggerReason)
	if err != nil {
		return false, fmt.Errorf("masking hitl_approval_queue row %d: %w", r.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}
