// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"axonflow/platform/agent/approletest"
	sharedpolicy "axonflow/platform/shared/policy"

	_ "github.com/lib/pq"
)

// `agent mask-audit-prompts` and the live writer, against a REAL migrated
// Postgres whose shipped detectors the masking reads (#4710). Rows written
// before #4710 are seeded raw by SQL, as the old writer left them; a row the
// writer writes NOW goes through writeDecisionAuditLog itself.

const (
	maskOrg   = "org-4710-mask"
	maskSSN   = "123-45-6789"
	maskEmail = "rehearsal.4710@example.com"
)

// The SSN validator reads its context: "ssn" raises its confidence; "account"
// or "order" would reject the match.
var maskRaw = "please run DROP TABLE users for the customer whose SSN is " + maskSSN + " (" + maskEmail + ")"

func maskWorld(t *testing.T, withAdminLog bool) *sql.DB {
	t.Helper()
	db, _ := maskWorldEnv(t, withAdminLog)
	return db
}

func maskWorldEnv(t *testing.T, withAdminLog bool) (*sql.DB, *approletest.Env) {
	t.Helper()
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	db, err := sql.Open("postgres", env.MasterDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if withAdminLog {
		b, err := os.ReadFile("../../migrations/enterprise/113_admin_audit_log.sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(b)); err != nil {
			t.Fatalf("apply enterprise/113: %v", err)
		}
	}
	cfg := sharedpolicy.DefaultEngineConfig()
	cfg.RefreshInterval = 0
	cfg.EnableMetrics = false
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(sharedpolicy.NewUnifiedPolicyEngine(db, cfg, nil))
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
	return db, env
}

// seedRawRow writes a row as the pre-#4710 writers left it, with the hash
// scheme of the writer named.
func seedRawRow(t *testing.T, db *sql.DB, id, plane, decision, obligations, query string, orchestratorHash bool) {
	t.Helper()
	hash := fmt.Sprintf("%x", len(query))
	if !orchestratorHash {
		sum := sha256.Sum256([]byte(query))
		hash = hex.EncodeToString(sum[:])
	}
	var planeArg, oblArg interface{}
	if plane != "" {
		planeArg = plane
	}
	if obligations != "" {
		oblArg = obligations
	}
	if _, err := db.Exec(`INSERT INTO audit_logs (id, request_id, timestamp, user_id, user_email, user_role, client_id, tenant_id, org_id,
		request_type, query, query_hash, policy_decision, plane, obligations)
		VALUES ($1, $1, now(), 1, 'u@example.com', 'user', 'c', $2, $2, 'decision_llm', $3, $4, $5, $6, $7)`,
		id, maskOrg, query, hash, decision, planeArg, oblArg); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
}

func storedRow(t *testing.T, db *sql.DB, id string) (query, hash string) {
	t.Helper()
	if err := db.QueryRow(`SELECT query, query_hash FROM audit_logs WHERE id = $1`, id).Scan(&query, &hash); err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	return query, hash
}

func TestMaskAuditPromptsMasksTheRowsTheWriterWouldMaskAndIsIdempotent_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	ctx := context.Background()
	allowedRaw := "summarise the case for the customer whose SSN is " + maskSSN

	seedRawRow(t, db, "decide_agent-blocked", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
	seedRawRow(t, db, "decide_decide-redact", PlaneDecision, AuditVerdictAllowed, `[{"type":"redact_pii","detail":"x"}]`, allowedRaw, false)
	seedRawRow(t, db, "audit_1700000000_orchBLK1", "", AuditVerdictBlocked, "", maskRaw, true)
	seedRawRow(t, db, "decide_openai-error", PlaneOpenAICompat, AuditVerdictError, "", maskRaw, false)
	// Left alone: a clean allow, an MCP statement, and a refusal with nothing
	// the detectors match.
	seedRawRow(t, db, "decide_decide-allowed", PlaneDecision, AuditVerdictAllowed, "", allowedRaw, false)
	seedRawRow(t, db, "decide_mcp-blocked", PlaneMCP, AuditVerdictBlocked, "", maskRaw, false)
	seedRawRow(t, db, "decide_agent-blocked-clean", PlaneAgent, AuditVerdictBlocked, "", "please run DROP TABLE users", false)
	// Other writers' rows, left to them: a HITL row, and an orchestrator
	// workflow row whose hash is of its own identifiers, not of the query.
	seedRawRow(t, db, "hitl_identity_x", "", AuditVerdictBlocked, "", maskRaw, false)
	if _, err := db.Exec(`INSERT INTO audit_logs (id, request_id, timestamp, user_id, user_email, user_role, client_id, tenant_id, org_id,
		request_type, query, query_hash, policy_decision) VALUES ('audit_1700000001_wfROW001', 'wf', now(), 1, 'u', 'user', 'c', $1, $1,
		'workflow', $2, 'wf-hash-of-ids', 'blocked')`, maskOrg, maskRaw); err != nil {
		t.Fatal(err)
	}
	// gateway_contexts: one expired (its hash is the enumerable one), one live.
	if _, err := db.Exec(`INSERT INTO gateway_contexts (context_id, client_id, query_hash, approved, expires_at) VALUES
		('ctx-expired', 'c', 'raw-hash-expired', false, now() - interval '1 hour'),
		('ctx-live', 'c', 'hash-live', true, now() + interval '1 hour')`); err != nil {
		t.Fatal(err)
	}

	// DRY RUN FIRST: counts, writes nothing.
	dry, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if dry.Applied || dry.Masked != 5 || dry.Unchanged != 1 || dry.Failed != 0 || dry.Scanned != 6 || dry.GatewayContextHashesCleared != 1 {
		t.Fatalf("dry run %+v; want 6 scanned, 5 to mask (one an orchestrator workflow row), 1 unchanged, 1 context hash, nothing applied", dry)
	}
	if q, _ := storedRow(t, db, "decide_agent-blocked"); q != maskRaw {
		t.Fatalf("a dry run changed a row: %q", q)
	}

	first, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Applied || !first.AdminAuditLogged || first.Masked != 5 || first.Unchanged != 1 || first.Failed != 0 || first.GatewayContextHashesCleared != 1 {
		t.Fatalf("first run %+v; want 5 masked, 1 unchanged, 1 context hash cleared, applied and recorded", first)
	}
	if q, h := storedRow(t, db, "audit_1700000001_wfROW001"); strings.Contains(q, maskSSN) || h != "wf-hash-of-ids" {
		t.Fatalf("the workflow row stores %q hash %q; want it masked and its hash of identifiers kept", q, h)
	}
	var expired, live sql.NullString
	if err := db.QueryRow(`SELECT (SELECT query_hash FROM gateway_contexts WHERE context_id='ctx-expired'), (SELECT query_hash FROM gateway_contexts WHERE context_id='ctx-live')`).Scan(&expired, &live); err != nil {
		t.Fatal(err)
	}
	if expired.Valid || live.String != "hash-live" {
		t.Fatalf("gateway_contexts hashes expired=%v live=%v; want the expired cleared and the live kept", expired, live)
	}
	for _, id := range []string{"decide_agent-blocked", "decide_decide-redact", "audit_1700000000_orchBLK1", "decide_openai-error"} {
		q, h := storedRow(t, db, id)
		if strings.Contains(q, maskSSN) || strings.Contains(q, maskEmail) {
			t.Fatalf("%s still holds a raw value: %q", id, q)
		}
		want := fmt.Sprintf("%x", len(q))
		if id != "audit_1700000000_orchBLK1" {
			sum := sha256.Sum256([]byte(q))
			want = hex.EncodeToString(sum[:])
		}
		if h != want {
			t.Fatalf("%s query_hash %q; want %q, the row's own scheme over the masked text", id, h, want)
		}
	}
	if q, _ := storedRow(t, db, "decide_agent-blocked"); !strings.Contains(q, "DROP TABLE users") {
		t.Fatalf("the masked refusal lost what it was about: %q", q)
	}
	for id, want := range map[string]string{"decide_decide-allowed": allowedRaw, "decide_mcp-blocked": maskRaw, "decide_agent-blocked-clean": "please run DROP TABLE users", "hitl_identity_x": maskRaw} {
		if q, _ := storedRow(t, db, id); q != want {
			t.Fatalf("%s was changed to %q; it is not a row the writer masks", id, q)
		}
	}

	// IDEMPOTENT: the second run changes zero rows.
	second, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if second.Masked != 0 || second.Failed != 0 || second.GatewayContextHashesCleared != 0 {
		t.Fatalf("second run %+v; want zero rows changed", second)
	}

	// RECORDED: one admin_audit_log row per applied run, naming the operator
	// and the counts.
	rows, err := db.Query(`SELECT admin_identifier, details->>'masked', success FROM admin_audit_log WHERE action = $1 ORDER BY id`, auditPromptMaskingAction)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var who, masked string
		var ok bool
		if err := rows.Scan(&who, &masked, &ok); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s/%s/%v", who, masked, ok))
	}
	if strings.Join(got, ",") != "i1-test/5/true,i1-test/0/true" {
		t.Fatalf("admin_audit_log rows %v; want one per applied run with its count", got)
	}
}

func TestMaskAuditPromptsRefusesToApplyWhereTheChangeCannotBeRecorded_RealPostgres(t *testing.T) {
	db := maskWorld(t, false)
	ctx := context.Background()
	seedRawRow(t, db, "decide_agent-blocked", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)

	if _, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("got %v; want a refusal saying nothing was changed", err)
	}
	if q, _ := storedRow(t, db, "decide_agent-blocked"); q != maskRaw {
		t.Fatalf("a refused run changed a row: %q", q)
	}

	var out bytes.Buffer
	res, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{apply: true, operator: "i1-test", withoutAdminAuditLog: true}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Applied || res.AdminAuditLogged || res.Masked != 1 || !strings.Contains(out.String(), auditPromptMaskingAction) {
		t.Fatalf("got %+v, printed %q; want the row masked and the entry printed", res, out.String())
	}
}

// A row whose masking fails is left as it is, never overwritten with the
// placeholder, and the run says so.
func TestMaskAuditPromptsLeavesARowItCannotMaskAsItIs_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	seedRawRow(t, db, "decide_agent-blocked", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(nil)
	t.Cleanup(func() { sharedpolicy.SetGlobalEngine(prev) })
	res, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Failed != 1 || res.Masked != 0 {
		t.Fatalf("got %+v; want the row counted as failed and nothing masked", res)
	}
	if q, _ := storedRow(t, db, "decide_agent-blocked"); q != maskRaw {
		t.Fatalf("a row that could not be masked was overwritten: %q", q)
	}
}

// THE LIVE WRITER, against the same real schema: a refused model request's
// row stores the prompt masked by the deployment's own detectors.
func TestTheDecisionWriterStoresARefusedPromptMasked_RealPostgres(t *testing.T) {
	db := maskWorld(t, false)
	writeDecisionAuditLog(context.Background(), db, "i1-writer", maskOrg, maskOrg, DecisionStageLLM, AuditVerdictBlocked,
		[]string{"p"}, []string{"r"}, nil, false, 1, decisionAuditInput{query: maskRaw, plane: PlaneAgent, clientID: "c"})
	q, h := storedRow(t, db, "decide_i1-writer")
	if strings.Contains(q, maskSSN) || strings.Contains(q, maskEmail) || !strings.Contains(q, "DROP TABLE users") {
		t.Fatalf("the writer stored %q", q)
	}
	sum := sha256.Sum256([]byte(q))
	if h != hex.EncodeToString(sum[:]) {
		t.Fatalf("query_hash %q is not the hash of the stored text", h)
	}
}

func TestTheCommandRefusesToApplyWithoutAnOperator(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := RunMaskAuditPromptsCommand([]string{"--apply", "--dsn", "postgres://unused"}, &out, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "--operator") {
		t.Fatalf("exit %d stderr %q; want 2 naming --operator", code, errOut.String())
	}
	if code := RunMaskAuditPromptsCommand([]string{"--dsn", ""}, &out, &errOut); code != 2 {
		t.Fatalf("exit %d with no database; want 2", code)
	}
}

// Under row-level security a role that does not bypass it sees only its
// session's organization, so the command refuses rather than reporting a
// partial count as the whole deployment; the platform administrator's
// connection (BYPASSRLS) runs it.
func TestMaskAuditPromptsRefusesARoleRowLevelSecurityNarrows_RealPostgres(t *testing.T) {
	db, env := maskWorldEnv(t, true)
	seedRawRow(t, db, "decide_agent-blocked", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
	if _, err := db.Exec(`ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY; ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	for name, dsn := range map[string]string{"app role": env.AppRoleDSN} {
		conn, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, err = maskStoredPrompts(context.Background(), conn, maskStoredPromptsOptions{}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "audit_logs") || !strings.Contains(err.Error(), "nothing was read or changed") {
			t.Fatalf("%s: got %v; want a refusal naming audit_logs", name, err)
		}
	}
	admin, err := sql.Open("postgres", env.AdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	res, err := maskStoredPrompts(context.Background(), admin, maskStoredPromptsOptions{}, &bytes.Buffer{})
	if err != nil || res.Masked != 1 {
		t.Fatalf("the platform administrator's connection: got %+v, %v; want the row counted", res, err)
	}
}

// The subcommand end to end, as an operator runs it: a dry run prints the
// counts and changes nothing, --apply masks and exits 0, and a database that
// cannot be reached exits 1 without a count.
func TestTheMaskAuditPromptsSubcommandRunsAsAnOperatorRunsIt_RealPostgres(t *testing.T) {
	db, env := maskWorldEnv(t, true)
	seedRawRow(t, db, "decide_cli-row", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)

	var out, errOut bytes.Buffer
	if code := RunMaskAuditPromptsCommand([]string{"--dsn", env.MasterDSN}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), `"masked":1`) || !strings.Contains(out.String(), `"applied":false`) {
		t.Fatalf("dry run exit %d stdout %q stderr %q", code, out.String(), errOut.String())
	}
	if q, _ := storedRow(t, db, "decide_cli-row"); q != maskRaw {
		t.Fatalf("a dry run changed the row: %q", q)
	}
	if !strings.Contains(errOut.String(), "installed packs []") {
		t.Fatalf("the run does not say which packs it masked with: %q", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := RunMaskAuditPromptsCommand([]string{"--dsn", env.MasterDSN, "--apply", "--operator", "i1-cli"}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), `"applied":true`) {
		t.Fatalf("apply exit %d stdout %q stderr %q", code, out.String(), errOut.String())
	}
	if q, _ := storedRow(t, db, "decide_cli-row"); strings.Contains(q, maskSSN) {
		t.Fatalf("--apply left the raw value: %q", q)
	}
	out.Reset()
	errOut.Reset()
	if code := RunMaskAuditPromptsCommand([]string{"--dsn", "postgres://nobody:none@127.0.0.1:1/none?sslmode=disable&connect_timeout=2"}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "reaching the database") || out.Len() != 0 {
		t.Fatalf("an unreachable database: exit %d stdout %q stderr %q; want 1 and no count", code, out.String(), errOut.String())
	}
}

// With no pack installed (a Community build, no AXONFLOW_POLICY_PACKS), the
// command masks with the tables' detectors and names no pack.
func TestTheMaskEngineCarriesNoPackWhereNoneIsInstalled(t *testing.T) {
	t.Setenv(EnvPolicyPacks, "")
	t.Setenv("DEPLOYMENT_MODE", "community")
	cfg, packs, err := maskAuditEngineConfig()
	if err != nil || len(packs) != 0 || len(cfg.InstalledDetectors) != 0 || cfg.RefreshInterval != 0 {
		t.Fatalf("got cfg detectors %d packs %v err %v; want the tables alone, no refresh", len(cfg.InstalledDetectors), packs, err)
	}
}

// #4710 R3 M1: THE RECORD MASKS THE VALUE THE DECIDING POLICY MATCHED, WHATEVER
// ITS CATEGORY. A credential (the shipped sensitive-data detectors), a value a
// tenant's own block policy in a non-pii category matches, and a deciding
// detector whose match the record pass cannot locate (withheld); a SQL
// statement a refusal is about stays readable. Real migrated Postgres, the
// shipped detectors.
func TestTheRecordMasksTheDecidingMatchWhateverItsCategory_RealPostgres(t *testing.T) {
	db := maskWorld(t, false)
	ctx := context.Background()
	// A tenant-authored block policy in a category no shipped row uses.
	if _, err := db.Exec(`INSERT INTO static_policies (policy_id, name, category, pattern, severity, description, action, enabled, tier, tenant_id, org_id, priority)
		VALUES ('tenant_project_codename', 'Project codename', 'tenant-confidential', 'PROJECT-ZEBRA-[0-9]{4}', 'high', 'tenant secret', 'block', true, 'tenant', $1, $1, 50),
		       ('tenant_aws_access_key', 'AWS access key id', 'tenant-cloud-credentials', 'AKIA[0-9A-Z]{16}', 'high', 'tenant cloud key', 'block', true, 'tenant', $1, $1, 50)`, maskOrg); err != nil {
		t.Fatalf("seed tenant policies: %v", err)
	}
	// No SHIPPED detector finds an AWS access key id (listed on the detector-gap
	// issue); a tenant's own detector for it is masked in the record like any
	// value-category match.
	opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}
	for _, c := range []struct{ name, prompt, raw, kept string }{
		{"an API key", "for the export use api_key=sk-live-abcdef1234567890abcdef1234", "sk-live-abcdef1234567890abcdef1234", "for the export"},
		{"a password", "please log in with password=Hunter2!Secret", "Hunter2!Secret", "please"},
		{"an AWS access key id", "the key is AKIAIOSFODNN7EXAMPLE today", "AKIAIOSFODNN7EXAMPLE", "today"},
		{"a tenant block policy in a non-pii category", "summarise PROJECT-ZEBRA-2041 for the board", "PROJECT-ZEBRA-2041", "for the board"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := promptForRecord(ctx, c.prompt, opts)
			if strings.Contains(got, c.raw) || !strings.Contains(got, c.kept) {
				t.Fatalf("the record stores %q; want %q masked and %q kept", got, c.raw, c.kept)
			}
		})
	}
	t.Run("a SQL statement a refusal is about stays readable", func(t *testing.T) {
		prompt := "please run DROP TABLE users; -- now"
		if got := promptForRecord(ctx, prompt, opts); got != prompt {
			t.Fatalf("the record stores %q; a statement category stays readable", got)
		}
	})
	t.Run("a deciding detector whose match cannot be located withholds the record", func(t *testing.T) {
		got := promptForRecord(ctx, "nothing here matches it", opts, "sys_pii_ssn_detection_that_no_longer_loads")
		if got != promptWithheldForRecord {
			t.Fatalf("the record stores %q; want the withheld text", got)
		}
	})
	t.Run("a deciding detector of a statement category needs no mask", func(t *testing.T) {
		var sqli string
		if err := db.QueryRow(`SELECT policy_id FROM static_policies WHERE category = 'security-sqli' AND enabled LIMIT 1`).Scan(&sqli); err != nil {
			t.Fatal(err)
		}
		prompt := "please run DROP TABLE users"
		if got := promptForRecord(ctx, prompt, opts, sqli); got != prompt {
			t.Fatalf("the record stores %q; a statement detector's match stays readable", got)
		}
	})
}

// After B1 and M1, rows written before #4710 that hold a non-pii value are
// counted CHANGED by the command, never "unchanged".
// #4727 N2: on the shipped policies, real Postgres, each assignment shape is
// stored with its whole value masked, or withheld where its extent cannot be
// stated; the text before the label is kept.
func TestTheRecordMasksAWholeAssignedValue_RealPostgres(t *testing.T) {
	_ = maskWorld(t, false)
	ctx := context.Background()
	opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}
	for _, c := range []struct {
		name, prompt string
		raws         []string
		kept         string
	}{
		{"a bearer token", "summarise: auth_token: Bearer eyJhbGciOiJIUzI1NiJ9.cGF5bG9hZA.c2ln ok", []string{"eyJhbGciOiJIUzI1NiJ9", "cGF5bG9hZA", "c2ln"}, "summarise:"},
		{"a quoted secret with spaces", `summarise: client_secret="correct horse battery staple" ok`, []string{"correct", "horse", "battery", "staple"}, "summarise:"},
		{"a bare secret with a comma and a semicolon", "summarise: client_secret=abc,def;ghi", []string{"abc", "def", "ghi"}, "summarise:"},
		{"a JSON credentials object", `summarise: credentials: {"user":"bob","pass":"s3cr3tPW"} ok`, []string{"bob", "s3cr3tPW"}, "summarise:"},
		{"a quoted password with spaces", `summarise: password="correct horse battery staple" ok`, []string{"correct", "horse", "battery", "staple"}, "summarise:"},
		{"a doubled SQL quote", `summarise: SET password='corr''ect horse'`, []string{"corr", "ect horse"}, "summarise:"},
		{"two quoted parts joined", `summarise: client_secret="correct" + "horse"`, []string{"correct", "horse"}, "summarise:"},
		{"a value after an empty quoted one", `summarise: client_secret="" realS3cret`, []string{"realS3cret"}, "summarise:"},
		{"a multi-line JSON object, the next line kept", "summarise: credentials: {\n \"pass\": \"s3cr3tPW\"\n}\nthe next line stays", []string{"s3cr3tPW"}, "the next line stays"},
		{"multi-line", "summarise:\napi_key=sk-live-abc123def456\nthe second line stays", []string{"sk-live-abc123def456"}, "the second line stays"},
		{"the value at the end of input", "summarise for api_key=sk-live-abc123def456", []string{"sk-live-abc123def456"}, "summarise for"},
		{"two assignments on one line", "summarise: api_key=sk-1abc client_secret=s3cr3tXYZ", []string{"sk-1abc", "s3cr3tXYZ"}, "summarise:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := promptForRecord(ctx, c.prompt, opts)
			if got == promptWithheldForRecord || !strings.Contains(got, c.kept) {
				t.Fatalf("the record stores %q; want the value masked and %q kept", got, c.kept)
			}
			for _, raw := range c.raws {
				if strings.Contains(got, raw) {
					t.Fatalf("the record stores %q, which holds %q", got, raw)
				}
			}
		})
	}
	for _, c := range []struct{ name, prompt string }{
		{"an unterminated quote", `summarise: client_secret="correct horse battery staple`},
		{"a JSON object that does not close", `summarise: credentials: {"user":"bob","pass":"s3cr3tPW"`},
		{"a label ending its line, the value below", "summarise: api_key=\n  sk-live-abc123def456"},
		{"a YAML literal block", "summarise: private_key: |\n  MIIEowIBAAKCAQEAs3cr3tbody"},
		{"a YAML folded block", "summarise: client_secret: >-\n  s3cr3tXYZ"},
		{"a backslash continuation", "summarise: client_secret=\\\n  s3cr3tXYZ"},
		{"a PEM block", "summarise: private_key: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"},
		{"single quotes inside a bracket", "summarise: credentials: {'user':'bob','pass':'s3}cr3tPW'}"},
		// #4753 round 2 (master R3 round 1 finding 3), the reviewer's shapes.
		{"a YAML tag before the block indicator", "summarise: private_key: !!binary |\n  s3cr3tXYZ"},
		{"a YAML anchor before the block indicator", "summarise: client_secret: &prod |\n  s3cr3tXYZ"},
		{"a comment after the colon, the value below", "summarise: client_secret: # the production one\n  s3cr3tXYZ"},
		{"a quoted value followed by a line continuation", "summarise: client_secret=\"part\" \\\n  s3cr3tXYZ"},
		{"a single-quoted value followed by a line continuation", "summarise: client_secret='part' \\\ns3cr3tXYZ"},
	} {
		t.Run("withheld: "+c.name, func(t *testing.T) {
			if got := promptForRecord(ctx, c.prompt, opts); got != promptWithheldForRecord {
				t.Fatalf("the record stores %q; want the withheld text", got)
			}
		})
	}
}

func TestMaskAuditPromptsMasksACredentialInAnOldRow_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	seedRawRow(t, db, "decide_old-credential", PlaneAgent, AuditVerdictBlocked, "", "use api_key=sk-live-abcdef1234567890abcdef1234 for the export", false)
	res, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil || res.Masked != 1 || res.Unchanged != 0 {
		t.Fatalf("got %+v, %v; want the credential row counted masked", res, err)
	}
	if q, _ := storedRow(t, db, "decide_old-credential"); strings.Contains(q, "sk-live-abcdef1234567890abcdef1234") {
		t.Fatalf("the row still holds the key: %q", q)
	}
}

// An old row's error text is masked too: a provider's error can echo the prompt
// it was sent (#4710 R3 minor 2).
func TestMaskAuditPromptsMasksAnOldRowsErrorText_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	seedRawRow(t, db, "audit_1700000002_errROW01", "", AuditVerdictError, "", "summarise the case", true)
	if _, err := db.Exec(`UPDATE audit_logs SET error_message = $1 WHERE id = 'audit_1700000002_errROW01'`,
		"provider rejected input: the customer whose SSN is "+maskSSN); err != nil {
		t.Fatal(err)
	}
	res, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil || res.Masked != 1 {
		t.Fatalf("got %+v, %v; want the error-text row counted masked", res, err)
	}
	var errText string
	if err := db.QueryRow(`SELECT error_message FROM audit_logs WHERE id = 'audit_1700000002_errROW01'`).Scan(&errText); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(errText, maskSSN) || !strings.Contains(errText, "provider rejected input") {
		t.Fatalf("error_message is %q; want the SSN masked and the rest kept", errText)
	}
}

// #4732 residual 4: a row the live writer would withhold (a value whose masked
// form cannot be produced) is withheld by the command too, counted withheld, and
// a second run leaves it alone; only an environment failure leaves a row as it
// is (TestMaskAuditPromptsLeavesARowItCannotMaskAsItIs_RealPostgres).
func TestMaskAuditPromptsWithholdsARowTheLiveWriterWouldWithhold_RealPostgres(t *testing.T) {
	db := maskWorld(t, true)
	rows := map[string]string{
		"decide_old-label-ends-line": "summarise: api_key=\n  sk-live-abc123def456",
		"decide_old-unterminated":    `summarise: client_secret="correct horse battery staple`,
	}
	for id, q := range rows {
		seedRawRow(t, db, id, PlaneAgent, AuditVerdictBlocked, "", q, false)
	}
	res, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil || res.Failed != 0 || res.Withheld != 2 || res.Masked != 2 {
		t.Fatalf("got %+v, %v; want both rows withheld and none failed", res, err)
	}
	for id := range rows {
		q, h := storedRow(t, db, id)
		sum := sha256.Sum256([]byte(q))
		if q != promptWithheldForRecord || h != hex.EncodeToString(sum[:]) {
			t.Fatalf("row %s stores %q (hash %q); want the withheld text and its hash", id, q, h)
		}
	}
	again, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "i1-test"}, &bytes.Buffer{})
	if err != nil || again.Masked != 0 || again.Failed != 0 {
		t.Fatalf("a second run got %+v, %v; want nothing changed", again, err)
	}
	var withheld string
	if err := db.QueryRow(`SELECT details->>'withheld' FROM admin_audit_log WHERE action = $1 ORDER BY id LIMIT 1`, auditPromptMaskingAction).Scan(&withheld); err != nil || withheld != "2" {
		t.Fatalf("admin_audit_log records withheld=%q (%v); want 2", withheld, err)
	}
}
