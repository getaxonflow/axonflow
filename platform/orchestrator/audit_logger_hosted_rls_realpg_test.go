// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"axonflow/platform/agent"
	"axonflow/platform/agent/approletest"
)

func setupHostedAuditWriterRealPG(t *testing.T) (master, app *sql.DB) {
	t.Helper()
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	master, app = open(env.MasterDSN), open(env.AppRoleDSN)
	admin := open(env.AdminDSN)
	approletest.ApplyHostedAuditLogsPosture(t, master, "../../migrations")
	approletest.AssertBypassRLS(t, app, false, "application")
	approletest.AssertBypassRLS(t, admin, true, "platform-admin")
	return master, app
}

// setupAuditWriterRealPGNoRowSecurity is the same database and application
// role WITHOUT Hosted's posture: audit_logs as every other deployment has it.
func setupAuditWriterRealPGNoRowSecurity(t *testing.T) (master, app *sql.DB) {
	t.Helper()
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	master, app = open(env.MasterDSN), open(env.AppRoleDSN)
	approletest.AssertBypassRLS(t, app, false, "application")
	var active bool
	if err := app.QueryRow(auditRowSecurityActiveSQL).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active {
		t.Fatal("PREMISE: row security is active on audit_logs with the core migrations alone; this test needs it off")
	}
	return master, app
}

func writerEntry(id, org, requestType string) *AuditEntry {
	return &AuditEntry{
		ID: id, RequestID: "req-" + id, Timestamp: time.Now().UTC(), UserID: 1,
		UserEmail: "u@example.com", UserRole: "user", ClientID: "client", TenantID: org, OrgID: org,
		RequestType: requestType, Query: "q", QueryHash: "h", PolicyDecision: "allowed",
	}
}

func storedAuditOrgs(t *testing.T, master *sql.DB, ids ...string) map[string]string {
	t.Helper()
	rows, err := master.Query(`SELECT id, org_id FROM audit_logs WHERE id = ANY($1)`, pq.Array(ids))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id string
		var org sql.NullString
		if err := rows.Scan(&id, &org); err != nil {
			t.Fatal(err)
		}
		out[id] = org.String
	}
	return out
}

// #4932, real Postgres with Hosted's exact audit_logs posture and the
// application role the orchestrator's audit pool uses: rows for several
// organizations, and one with none, are all stored, each under its own
// organization (the unattributed one under the agent's internal partition).
func TestOrchestratorAuditWriterStoresRowsUnderHostedRLS_RealPostgres(t *testing.T) {
	master, app := setupHostedAuditWriterRealPG(t)
	// PREMISE: an unscoped insert is refused, which is what lost the rows.
	if _, err := app.Exec(auditInsertSQL, "premise", "r", time.Now(), 1, "u@example.com", "user", "c", "cs_a", "cs_a",
		"tool_call_audit", "q", "h", "allowed", "{}", "", "", nil, nil, nil, "[]", "", "", "[]", "{}", nil, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("PREMISE: an unscoped app-role insert was accepted; the posture is not in place")
	}
	before := promtestutil.ToFloat64(auditRowsWritten)
	w := &BatchWriter{db: app}
	entries := []*AuditEntry{
		writerEntry("w-a1", "cs_a", "tool_call_audit"),
		writerEntry("w-b1", "cs_b", "workflow_create"),
		writerEntry("w-a2", "cs_a", "plan_create"),
		writerEntry("w-none", "", "tool_call_audit"),
	}
	if err := w.Write(entries); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := storedAuditOrgs(t, master, "w-a1", "w-b1", "w-a2", "w-none")
	want := map[string]string{"w-a1": "cs_a", "w-b1": "cs_b", "w-a2": "cs_a", "w-none": agent.UnattributedAuditOrg}
	for id, org := range want {
		if got[id] != org {
			t.Errorf("row %s stored under %q; want %q (all stored: %v)", id, got[id], org, got)
		}
	}
	if d := promtestutil.ToFloat64(auditRowsWritten) - before; d != 4 {
		t.Errorf("rows-written counter grew by %v; want 4", d)
	}
	// The tenant reads its own rows through the app role in its scope.
	var n int
	tx, _ := app.Begin()
	_, _ = tx.Exec(`SELECT set_config('app.current_org_id', 'cs_a', true)`)
	_ = tx.QueryRow(`SELECT count(*) FROM audit_logs WHERE id LIKE 'w-%'`).Scan(&n)
	_ = tx.Rollback()
	if n != 2 {
		t.Errorf("cs_a reads %d of its rows; want 2", n)
	}
}

// One row that cannot be stored (here a duplicate id) is lost alone: the
// rest of its organization's batch and every other organization's rows are
// stored, and the failure is counted and logged with the stable marker.
func TestOrchestratorAuditWriterOneBadRowAbortsNothingElseAndIsLoud_RealPostgres(t *testing.T) {
	master, app := setupHostedAuditWriterRealPG(t)
	w := &BatchWriter{db: app}
	if err := w.Write([]*AuditEntry{writerEntry("dup", "cs_a", "tool_call_audit")}); err != nil {
		t.Fatal(err)
	}
	before := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues("error"))
	var buf bytes.Buffer
	log.SetOutput(&buf)
	err := w.Write([]*AuditEntry{
		writerEntry("ok-a1", "cs_a", "tool_call_audit"),
		writerEntry("dup", "cs_a", "tool_call_audit"),
		writerEntry("ok-a2", "cs_a", "tool_call_audit"),
		writerEntry("ok-b1", "cs_b", "tool_call_audit"),
	})
	log.SetOutput(os.Stderr)
	if err == nil || !strings.Contains(err.Error(), "1 of 4") {
		t.Fatalf("Write must report the one row it did not store: %v", err)
	}
	got := storedAuditOrgs(t, master, "ok-a1", "ok-a2", "ok-b1")
	if len(got) != 3 {
		t.Fatalf("one bad row took others with it; stored %v", got)
	}
	if d := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues("error")) - before; d != 1 {
		t.Errorf("failure counter grew by %v; want 1", d)
	}
	line := buf.String()
	if !strings.Contains(line, auditWriteFailedMarker) || !strings.Contains(line, "sqlstate=23505") ||
		!strings.Contains(line, "audit_id=dup") || strings.Contains(line, "req-dup") {
		t.Errorf("the failure line must carry the marker, the SQLSTATE and the id, and no content: %s", line)
	}
}

// An RLS refusal is classified as rls_refused, so an alarm can tell it apart.
func TestAuditWriteFailureClassifiesRLSRefusals(t *testing.T) {
	before := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues("rls_refused"))
	var buf bytes.Buffer
	log.SetOutput(&buf)
	reportAuditWriteFailure(writerEntry("x", "cs_a", "tool_call_audit"), "cs_a",
		&pq.Error{Code: "42501", Message: `new row violates row-level security policy for table "audit_logs"`})
	reportAuditWriteFailure(writerEntry("y", "cs_a", "tool_call_audit"), "cs_a", errors.New("connection reset"))
	// An organization is a caller's header value: a line break in it must not
	// start a second line that reads as another failure.
	reportAuditWriteFailure(writerEntry("z", "cs_a", "tool_call_audit"), "cs_x\n"+auditWriteFailedMarker+" reason=forged", errors.New("connection reset"))
	reportAuditWriteFailure(writerEntry("p", "cs_a", "tool_call_audit"), "cs_a",
		&pq.Error{Code: "42501", Message: `permission denied for table audit_logs`})
	log.SetOutput(os.Stderr)
	if n := strings.Count(buf.String(), "\n"); n != 4 {
		t.Fatalf("four failures must be four lines, got %d: %q", n, buf.String())
	}
	if d := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues("rls_refused")) - before; d != 1 {
		t.Fatalf("rls_refused grew by %v; want 1", d)
	}
	if !strings.Contains(buf.String(), auditWriteFailedMarker+" reason=permission_denied sqlstate=42501") {
		t.Fatalf("a missing privilege must not be reported as an RLS refusal: %s", buf.String())
	}
	if !strings.Contains(buf.String(), auditWriteFailedMarker+" reason=rls_refused sqlstate=42501") ||
		!strings.Contains(buf.String(), auditWriteFailedMarker+" reason=error") {
		t.Fatalf("failure lines: %s", buf.String())
	}
}

// #4932 must not change what a deployment WITHOUT row security stores. There,
// a row with no organization (an SDK caller that sends no X-Org-ID) was stored
// with an empty org_id, and the compliance exports match exactly that: by
// tenant, on an empty org_id. Storing the unattributed partition's name there
// would drop those rows from every such export.
func TestOrchestratorAuditWriterKeepsEmptyOrgWithoutRowSecurity_RealPostgres(t *testing.T) {
	master, app := setupAuditWriterRealPGNoRowSecurity(t)
	w := &BatchWriter{db: app}
	none := writerEntry("nors-none", "", "tool_call_audit")
	none.TenantID = "tenant-1"
	if err := w.Write([]*AuditEntry{none, writerEntry("nors-a", "org-a", "tool_call_audit")}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := storedAuditOrgs(t, master, "nors-none", "nors-a")
	if org, ok := got["nors-none"]; !ok || org != "" {
		t.Errorf("the row with no organization is stored under %q (stored=%v); want an empty org_id, as before #4932", org, ok)
	}
	if got["nors-a"] != "org-a" {
		t.Errorf("the organization's row is stored under %q; want org-a", got["nors-a"])
	}
	// The predicate the OJK, US insurance and SEBI exports share for such rows.
	var n int
	if err := master.QueryRow(`SELECT count(*) FROM audit_logs
		WHERE id = 'nors-none' AND (org_id = $1 OR (btrim(COALESCE(org_id, '')) = '' AND tenant_id = $1))`, "tenant-1").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("the by-tenant export predicate matches %d rows; want 1", n)
	}
}

// An answer of "not stored" must be true. The synchronous tool-call record is
// bounded by a deadline that can pass at any point of the write, including
// during COMMIT; whenever WriteContext reports an error the row must be
// absent, and whenever it reports success the row must be present. Deadlines
// are spread from zero to one and a half times what one write takes, so they
// land throughout it.
func TestOrchestratorAuditWriterDeadlineNeverMisreportsARow_RealPostgres(t *testing.T) {
	master, app := setupHostedAuditWriterRealPG(t)
	w := &BatchWriter{db: app}
	start := time.Now()
	const warm = 20
	for i := 0; i < warm; i++ {
		if err := w.Write([]*AuditEntry{writerEntry(fmt.Sprintf("dl-warm-%d", i), "cs_a", "tool_call_audit")}); err != nil {
			t.Fatal(err)
		}
	}
	typical := time.Since(start) / warm
	const n = 600
	stored, refused := 0, 0
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("dl-%d", i)
		// A deadline that passes costs the pool its connection. Open one
		// again first, so the deadline is spent inside the write (begin,
		// scope, savepoint, insert, release, commit) and not on connecting.
		if _, err := app.Exec(`SELECT 1`); err != nil {
			t.Fatal(err)
		}
		deadline := typical * time.Duration(i%30) / 20
		ctx, cancel := context.WithTimeout(context.Background(), deadline)
		err := w.WriteContext(ctx, []*AuditEntry{writerEntry(id, "cs_a", "tool_call_audit")})
		cancel()
		_, present := storedAuditOrgs(t, master, id)[id]
		switch {
		case err == nil && present:
			stored++
		case err != nil && !present:
			refused++
		case err != nil && present:
			t.Fatalf("write %d (deadline %v) reported an error for a row that IS stored: %v", i, deadline, err)
		default:
			t.Fatalf("write %d reported success for a row that is NOT stored", i)
		}
	}
	if stored == 0 || refused == 0 {
		t.Fatalf("the deadlines did not land inside the write (stored=%d not-stored=%d, one write takes %v); the probe proved nothing", stored, refused, typical)
	}
	t.Logf("one write takes %v; %d stored, %d not stored, none misreported", typical, stored, refused)
}

// Master R3 F1: the tool-call record is written on the request path, so the
// audit pool is capped. A burst far above the cap is all stored, inside the
// record's own bound, and the role never holds more connections than the cap.
func TestAuditPoolCapHoldsUnderABurstOfRecords_RealPostgres(t *testing.T) {
	approletest.SkipUnlessEnabled(t)
	env := approletest.Setup(t, "../../migrations/core")
	master, err := sql.Open("postgres", env.MasterDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	approletest.ApplyHostedAuditLogsPosture(t, master, "../../migrations")
	// The logger as the orchestrator builds it, so the cap asserted here is
	// the one NewAuditLogger applies and not one this test set.
	l := NewAuditLogger(env.AppRoleDSN)
	if l.batchWriter == nil {
		t.Fatal("NewAuditLogger could not open the audit pool")
	}
	defer func() {
		close(l.shutdownChan)
		l.wg.Wait()
		_ = l.db.Close()
	}()
	if got := l.db.Stats().MaxOpenConnections; got != auditPoolMaxOpen {
		t.Fatalf("the audit pool allows %d open connections; want the cap %d", got, auditPoolMaxOpen)
	}
	// The peak number of server connections held by the application role.
	stop, peakCh := make(chan struct{}), make(chan int, 1)
	go func() {
		peak := 0
		for {
			select {
			case <-stop:
				peakCh <- peak
				return
			default:
			}
			var n int
			if err := master.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE usename = 'axonflow_app_role'`).Scan(&n); err == nil && n > peak {
				peak = n
			}
		}
	}()
	const burst = 300
	errs := make(chan error, burst)
	start := time.Now()
	for i := 0; i < burst; i++ {
		go func(i int) {
			_, err := l.RecordToolCallAudit(context.Background(), &ToolCallAuditEntry{
				ToolName: fmt.Sprintf("burst-%d", i), ClientID: "client", TenantID: "cs_burst", OrgID: "cs_burst", UserEmail: "u@example.com"})
			errs <- err
		}(i)
	}
	notStored := 0
	for i := 0; i < burst; i++ {
		if err := <-errs; err != nil {
			notStored++
		}
	}
	took := time.Since(start)
	close(stop)
	peak := <-peakCh
	if notStored != 0 {
		t.Errorf("%d of %d records in the burst were not stored", notStored, burst)
	}
	if took >= toolCallRecordTimeout {
		t.Errorf("the burst took %v; every record must be answered inside the %v bound", took, toolCallRecordTimeout)
	}
	if peak == 0 || peak > auditPoolMaxOpen {
		t.Errorf("the application role held up to %d server connections; want between 1 and the cap %d", peak, auditPoolMaxOpen)
	}
	var stored int
	if err := master.QueryRow(`SELECT count(*) FROM audit_logs WHERE org_id = 'cs_burst'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != burst {
		t.Errorf("%d of %d burst rows are stored", stored, burst)
	}
	t.Logf("%d records in %v, peak %d server connections (cap %d)", burst, took, peak, auditPoolMaxOpen)
}

// Master R3 F2: a NUL in a caller's content (binary tool output, for example)
// made Postgres refuse the row every time (22021 in text, 22P05 in jsonb). The
// row is now stored with the NUL removed, on the synchronous record and on the
// queued path.
func TestAuditRowWithNULInCallerContentIsStored_RealPostgres(t *testing.T) {
	master, app := setupHostedAuditWriterRealPG(t)
	l := &AuditLogger{batchWriter: &BatchWriter{db: app}}
	before := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues("error")) +
		promtestutil.ToFloat64(auditWriteFailures.WithLabelValues(auditReasonDataRejected))
	got, err := l.RecordToolCallAudit(context.Background(), &ToolCallAuditEntry{
		ToolName: "Ba\x00sh", ClientID: "client", TenantID: "cs_nul", OrgID: "cs_nul", UserEmail: "u@example.com",
		Input:        map[string]interface{}{"cmd": "a\x00b", "nested": []interface{}{"x\x00y", map[string]interface{}{"k\x00": "v\x00"}}},
		Output:       map[string]interface{}{"stdout": "bin\x00ary"},
		ErrorMessage: "failed\x00 here",
	})
	if err != nil {
		t.Fatalf("a tool-call record with NUL in its content was not stored: %v", err)
	}
	var query, details, errText string
	if err := master.QueryRow(`SELECT query, policy_details::text, COALESCE(error_message, '') FROM audit_logs WHERE id = $1`, got.ID).
		Scan(&query, &details, &errText); err != nil {
		t.Fatalf("the acknowledged row is not in audit_logs: %v", err)
	}
	if query != "Tool: Bash" {
		t.Errorf("stored query %q; want the tool name with the NUL removed", query)
	}
	for _, want := range []string{`"ab"`, `"xy"`, `"binary"`} {
		if !strings.Contains(details, want) {
			t.Errorf("stored policy_details lack %s (the value with its NUL removed): %s", want, details)
		}
	}
	if strings.Contains(details, `\u0000`) || strings.ContainsRune(errText, 0) {
		t.Errorf("a NUL survived into the stored row: %s / %q", details, errText)
	}
	// The queued path: a governed request whose prompt and response hold a NUL.
	queued := writerEntry("nul-queued", "cs_nul", "llm_call")
	queued.Query, queued.ResponseSample = "pro\x00mpt", "ans\x00wer"
	queued.PolicyDetails = map[string]interface{}{"note": "n\x00ote"}
	queued.RedactedFields = []string{"fie\x00ld"}
	if err := (&BatchWriter{db: app}).Write([]*AuditEntry{queued}); err != nil {
		t.Fatalf("a queued row with NUL in its content was not stored: %v", err)
	}
	var q, rs string
	if err := master.QueryRow(`SELECT query, response_sample FROM audit_logs WHERE id = 'nul-queued'`).Scan(&q, &rs); err != nil {
		t.Fatal(err)
	}
	if q != "prompt" || rs != "answer" {
		t.Errorf("queued row stored query %q, response_sample %q; want prompt / answer", q, rs)
	}
	after := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues("error")) +
		promtestutil.ToFloat64(auditWriteFailures.WithLabelValues(auditReasonDataRejected))
	if after != before {
		t.Errorf("a failure was counted for rows that were stored (%v -> %v)", before, after)
	}
}

// Master R3 F2: a row Postgres still refuses for its own content (SQLSTATE
// class 22; here a value longer than its column) is not a writer failure. It is
// reported as rejected, never with the paging marker, and the caller is told
// not to retry.
func TestAuditRowRejectedForItsContentDoesNotPage_RealPostgres(t *testing.T) {
	_, app := setupHostedAuditWriterRealPG(t)
	l := &AuditLogger{batchWriter: &BatchWriter{db: app}}
	before := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues(auditReasonDataRejected))
	var buf bytes.Buffer
	log.SetOutput(&buf)
	_, err := l.RecordToolCallAudit(context.Background(), &ToolCallAuditEntry{
		ToolName: "t", ClientID: "client", TenantID: "cs_long", OrgID: "cs_long",
		UserEmail: strings.Repeat("a", 300) + "@example.com", // user_email is VARCHAR(255)
	})
	log.SetOutput(os.Stderr)
	if !errors.Is(err, errAuditRowRejected) {
		t.Fatalf("a row with a value too long for its column returned %v; want errAuditRowRejected", err)
	}
	line := buf.String()
	if !strings.Contains(line, auditRowRejectedMarker+" reason="+auditReasonDataRejected+" sqlstate=22001") {
		t.Errorf("the rejection line must carry its own marker, reason and SQLSTATE: %s", line)
	}
	if strings.Contains(line, auditWriteFailedMarker) {
		t.Errorf("a row rejected for its own content must not carry the paging marker: %s", line)
	}
	if d := promtestutil.ToFloat64(auditWriteFailures.WithLabelValues(auditReasonDataRejected)) - before; d != 1 {
		t.Errorf("data_rejected grew by %v; want 1", d)
	}
}
