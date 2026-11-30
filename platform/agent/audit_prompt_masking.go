// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// `agent mask-audit-prompts`: MASK THE PROMPTS ROWS ALREADY WRITTEN HOLD (#4710).
//
// Rows written before #4710 store a refused model request's prompt raw. They
// are NOT rewritten by a migration: a migration runs on every deployment
// unattended, on every boot, and rewriting a compliance record is a decision
// an operator takes, sees the size of, and is recorded as having taken. So this
// is an explicit command, run once per deployment by an operator:
//
//	agent mask-audit-prompts            # dry run: counts what it would change
//	agent mask-audit-prompts --apply --operator <name>
//
// WHAT IT CHANGES, by the SAME rules the live writers apply to a new row:
//
//   - audit_logs rows the agent's decision writer wrote (id decide_*) on the
//     model-request planes (modelRequestRecordPlanes) that are not a clean
//     allow - policy_decision other than allowed, or an allow carrying a
//     redact_pii obligation (queryForDecisionRecord);
//   - audit_logs rows the orchestrator's audit logger wrote (id audit_<unix>_<8>)
//     that are not allowed (maskRefusedQueryForRecord).
//
// HITL, licence-admission, Cowork and MCP rows are other writers' and are not
// touched. Each query, and its error text (a provider's error can echo the
// prompt), is masked by the transform a new row's is
// (sharedpolicy.MaskForRecord: every enabled detector of the categories the pii
// posture governs, read from THIS deployment's own policy tables). Its
// query_hash is recomputed over the masked text only where it was a hash OF the
// query (the agent's SHA-256, the orchestrator's length hex); a hash of
// something else is left as it is. A row the transform leaves unchanged is not
// written.
//
// And gateway_contexts: before #4710 the pre-check satellite stored the SHA-256
// of the RAW prompt, which is reversible by enumerating a low-entropy
// identifier, and the prompt itself is not stored to recompute it from. A
// context past its expires_at is never read again (validateGatewayContext reads
// client_id and expiry only), so the command clears query_hash on every expired
// context. A live context keeps its hash; one an earlier binary wrote just
// before the upgrade expires within defaultContextExpiry, so run the command
// again once that window has passed and it clears that one too.
//
// IT REFUSES TO COUNT WHAT IT CANNOT SEE. Under row-level security a role
// without BYPASSRLS reads only the rows of the organization its session names,
// so a dry run would print zero and look like a clean deployment (Hosted forces
// RLS on audit_logs, community-saas/192). The command refuses to run unless the
// connected role bypasses RLS on the tables it reads: run it with the platform
// administrator's connection.
//
// IT IS IDEMPOTENT: a masked prompt has nothing left for the detectors to
// match, so a second run changes zero rows; the test runs it twice.
//
// IT WITHHOLDS WHAT THE LIVE WRITER WITHHOLDS, AND NEVER DESTROYS A RECORD
// OVER AN OUTAGE. A row whose text holds a value that cannot be masked (an
// assigned secret whose extent cannot be stated, a validator finding with no
// masked form: sharedpolicy.ErrValueCannotBeMasked) is stored as the withheld
// text, exactly as a live writer stores it today, and counted withheld (#4732
// residual 4). A row whose masking fails for any other reason (no engine,
// policies unreadable) is left as it is and counted, and the command exits
// non-zero, rather than writing the withheld placeholder over a record it
// could not read.
//
// IT IS RECORDED. With --apply, every update and one admin_audit_log row
// (action audit_prompt_masking, the counts, the operator) commit in ONE
// transaction: the rows do not change without the record that they did. A
// schema with no admin_audit_log table (a Community deployment applies the core
// chain only) refuses --apply unless --without-admin-audit-log is passed, in
// which case the entry that would have been written is printed instead.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/lib/pq"

	"axonflow/platform/shared/adminaudit"
	sharedpolicy "axonflow/platform/shared/policy"
)

// MaskAuditPromptsCommand is the subcommand's name on the agent binary.
const MaskAuditPromptsCommand = "mask-audit-prompts"

// auditPromptMaskingAction is the admin_audit_log action the command records.
const auditPromptMaskingAction = "audit_prompt_masking"

// maskStoredPromptsOptions configures one run.
type maskStoredPromptsOptions struct {
	apply                bool
	operator             string
	batchSize            int
	withoutAdminAuditLog bool
	// packs names the installed policy packs whose detectors the engine
	// carries, as "<id>@v<version>", for the admin_audit_log record.
	packs []string
}

// maskStoredPromptsResult is what one run found and did.
type maskStoredPromptsResult struct {
	Scanned   int `json:"scanned"`
	Masked    int `json:"masked"`
	Unchanged int `json:"unchanged"`
	Failed    int `json:"failed"`
	// Withheld counts the masked rows stored as the withheld text, because a
	// value in them cannot be masked (included in Masked).
	Withheld int `json:"withheld"`
	// GatewayContextHashesCleared counts expired gateway_contexts rows whose
	// query_hash was (or, on a dry run, would be) cleared.
	GatewayContextHashesCleared int  `json:"gateway_context_hashes_cleared"`
	Applied                     bool `json:"applied"`
	// Approval records (#4730, audit_prompt_masking_approvals.go):
	// hitl_approval_queue rows read; rows whose record text is (or, on a dry
	// run, would be) rewritten; rows already masked that are only stamped as
	// being in stored form; rows left exactly as they are; the values - texts,
	// labels and context values - stored as a withheld marker because they
	// could not be masked; and the rows of organizations the record mask could
	// not run for, which are NOT read into the counts above and NOT changed.
	ApprovalRecordsScanned       int                   `json:"approval_records_scanned"`
	ApprovalRecordsMasked        int                   `json:"approval_records_masked"`
	ApprovalRecordsStamped       int                   `json:"approval_records_stamped"`
	ApprovalRecordsUnchanged     int                   `json:"approval_records_unchanged"`
	ApprovalValuesWithheld       int                   `json:"approval_values_withheld"`
	ApprovalRecordsSkipped       int                   `json:"approval_records_skipped"`
	ApprovalOrganizationsSkipped []skippedOrganization `json:"approval_organizations_skipped,omitempty"`
	// AdminAuditLogged is false only where the schema has no admin_audit_log and
	// --without-admin-audit-log was passed.
	AdminAuditLogged bool `json:"admin_audit_logged"`
}

// candidateRowsSQL selects, by keyset on id, the rows the live writers would
// mask today ($4 is the agent writer's model-request planes).
const candidateRowsSQL = `
SELECT id, COALESCE(tenant_id, ''), COALESCE(org_id, ''), query, COALESCE(query_hash, ''), COALESCE(error_message, '')
  FROM audit_logs
 WHERE id > $1
   AND query IS NOT NULL AND query <> '' AND query <> $2
   AND (
        (id LIKE 'decide\_%' AND COALESCE(plane, 'decision') = ANY($4)
         AND (policy_decision <> 'allowed' OR COALESCE(obligations::text, '') LIKE '%"redact_pii"%'))
     OR (id ~ '^audit_[0-9]+_[A-Za-z0-9]{8}$' AND policy_decision <> 'allowed')
   )
 ORDER BY id
 LIMIT $3`

// rlsBlindTablesSQL names each table the command reads that row-level security
// would narrow for the connected role: RLS enabled, and the role neither a
// superuser nor BYPASSRLS, and either RLS forced or the role not the owner.
const rlsBlindTablesSQL = `
SELECT c.relname
  FROM pg_class c, pg_roles r
 WHERE c.oid IN (to_regclass('audit_logs'), to_regclass('gateway_contexts'), to_regclass('admin_audit_log'), to_regclass('hitl_approval_queue'))
   AND c.relkind = 'r' AND c.relrowsecurity
   AND r.rolname = current_user AND NOT r.rolsuper AND NOT r.rolbypassrls
   AND (c.relforcerowsecurity OR NOT pg_has_role(current_user, c.relowner, 'USAGE'))
 ORDER BY c.relname`

// commandOutput writes the command's operator-facing lines and keeps the first
// write error. A line the operator never saw (the pack set this run masked
// with, a refusal's reason) must not leave a run reporting success, so the
// command exits non-zero when any of them was lost.
type commandOutput struct {
	w   io.Writer
	err error
}

func (o *commandOutput) printf(format string, a ...any) {
	if o.err != nil {
		return
	}
	_, o.err = fmt.Fprintf(o.w, format, a...)
}

// RunMaskAuditPromptsCommand runs `agent mask-audit-prompts args...` and returns
// the process exit code.
func RunMaskAuditPromptsCommand(args []string, stdout, stderr io.Writer) int {
	diag := &commandOutput{w: stderr}
	fs := flag.NewFlagSet(MaskAuditPromptsCommand, flag.ContinueOnError)
	fs.SetOutput(stderr)
	apply := fs.Bool("apply", false, "write the masked prompts (default: a dry run that only counts)")
	operator := fs.String("operator", "", "who is running this, recorded on the admin_audit_log row (required with --apply)")
	dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "PostgreSQL connection string (default: $DATABASE_URL)")
	batch := fs.Int("batch-size", 500, "rows read per query")
	without := fs.Bool("without-admin-audit-log", false, "apply on a schema with no admin_audit_log table, printing the entry instead")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dsn == "" {
		diag.printf("mask-audit-prompts: no database: set DATABASE_URL or pass --dsn\n")
		return 2
	}
	if *apply && *operator == "" {
		diag.printf("mask-audit-prompts: --apply needs --operator, the name recorded on the admin_audit_log row\n")
		return 2
	}
	db, err := sql.Open("postgres", *dsn)
	if err != nil {
		diag.printf("mask-audit-prompts: opening the database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		diag.printf("mask-audit-prompts: reaching the database: %v\n", err)
		return 1
	}
	cfg, packs, err := maskAuditEngineConfig()
	if err != nil {
		diag.printf("mask-audit-prompts: %v; nothing was read or changed\n", err)
		return 1
	}
	prev := sharedpolicy.GetGlobalEngine()
	sharedpolicy.SetGlobalEngine(sharedpolicy.NewUnifiedPolicyEngine(db, cfg, nil))
	defer sharedpolicy.SetGlobalEngine(prev)

	// The pack set is printed and recorded: a run from a shell that lacks the
	// agent's AXONFLOW_POLICY_PACKS / DEPLOYMENT_MODE masks without the packs'
	// detectors, and the record must show it.
	diag.printf("mask-audit-prompts: masking with the policy tables' detectors and the installed packs %v\n", packs)
	if diag.err != nil {
		// The pack set is part of the run's record. If the operator cannot
		// see it, stop before anything is read or changed.
		return 1
	}
	result, err := maskStoredPrompts(ctx, db, maskStoredPromptsOptions{
		apply: *apply, operator: *operator, batchSize: *batch, withoutAdminAuditLog: *without, packs: packs,
	}, stdout)
	// The outcome goes to stderr first: if the result line below cannot be
	// written, the operator still learns why the run failed and whether it
	// changed anything.
	if err != nil {
		diag.printf("mask-audit-prompts: %v\n", err)
	}
	if result.Failed > 0 {
		diag.printf("mask-audit-prompts: %d row(s) could not be masked and were left as they are\n", result.Failed)
	}
	out, _ := json.Marshal(result)
	if _, werr := fmt.Fprintln(stdout, string(out)); werr != nil {
		// The result line is what a script reads; without it the run did
		// not report, whatever it did.
		if result.Applied {
			diag.printf("mask-audit-prompts: the run APPLIED and committed its changes, but writing the result failed: %v\n", werr)
		} else {
			diag.printf("mask-audit-prompts: nothing was changed; writing the result failed: %v\n", werr)
		}
		return 1
	}
	if err != nil || result.Failed > 0 {
		return 1
	}
	if code := approvalRecordsExitCode(result, stderr); code != 0 {
		return code
	}
	if diag.err != nil {
		return 1
	}
	return 0
}

// maskStoredPrompts is one run over db: it counts, and with apply writes, in one
// transaction with its admin_audit_log row.
func maskStoredPrompts(ctx context.Context, db *sql.DB, opts maskStoredPromptsOptions, stdout io.Writer) (maskStoredPromptsResult, error) {
	var res maskStoredPromptsResult
	if opts.batchSize <= 0 {
		opts.batchSize = 500
	}
	blind, err := rlsBlindTables(ctx, db)
	if err != nil {
		return res, err
	}
	if len(blind) > 0 {
		return res, fmt.Errorf("row-level security narrows what this role can read on %v, so the command would count and mask only part of "+
			"the deployment; nothing was read or changed. Run it with a role that bypasses RLS (the platform administrator's connection)", blind)
	}
	hasAdminLog := false
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('admin_audit_log') IS NOT NULL`).Scan(&hasAdminLog); err != nil {
		return res, fmt.Errorf("reading whether admin_audit_log exists: %w", err)
	}
	if opts.apply && !hasAdminLog && !opts.withoutAdminAuditLog {
		return res, errors.New("this schema has no admin_audit_log table, so the change could not be recorded; " +
			"nothing was changed (pass --without-admin-audit-log to apply and print the entry instead)")
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	lastID := ""
	for {
		rows, err := tx.QueryContext(ctx, candidateRowsSQL, lastID, promptWithheldForRecord, opts.batchSize, pq.Array(modelRequestPlaneList()))
		if err != nil {
			return res, fmt.Errorf("reading audit_logs: %w", err)
		}
		type row struct{ id, tenant, org, query, hash, errText string }
		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.tenant, &r.org, &r.query, &r.hash, &r.errText); err != nil {
				_ = rows.Close()
				return res, err
			}
			batch = append(batch, r)
		}
		if err := rows.Close(); err != nil {
			return res, err
		}
		if len(batch) == 0 {
			break
		}
		for _, r := range batch {
			lastID = r.id
			res.Scanned++
			rowOpts := sharedpolicy.EvalOptions{TenantID: r.tenant, OrgID: r.org, OrgScope: sharedpolicy.OrgScopePtr(r.org)}
			withheld := false
			masked, err := sharedpolicy.MaskForRecord(ctx, r.query, rowOpts)
			if errors.Is(err, sharedpolicy.ErrValueCannotBeMasked) {
				masked, err, withheld = promptWithheldForRecord, nil, true
			}
			// A provider's error can echo the prompt it was sent, so the row's
			// error text is masked by the same transform (#4710 R3 minor 2).
			maskedErr := r.errText
			if err == nil && r.errText != "" {
				maskedErr, err = sharedpolicy.MaskForRecord(ctx, r.errText, rowOpts)
				if errors.Is(err, sharedpolicy.ErrValueCannotBeMasked) {
					maskedErr, err, withheld = promptWithheldForRecord, nil, true
				}
			}
			switch {
			case err != nil:
				res.Failed++
				continue
			case masked == r.query && maskedErr == r.errText:
				res.Unchanged++
				continue
			}
			res.Masked++
			if withheld {
				res.Withheld++
			}
			if !opts.apply {
				continue
			}
			result, err := tx.ExecContext(ctx, `UPDATE audit_logs SET query = $2, query_hash = $3, error_message = NULLIF($5, '') WHERE id = $1 AND query = $4`,
				r.id, masked, rehashStoredQuery(r.hash, r.query, masked), r.query, maskedErr)
			if err != nil {
				return res, fmt.Errorf("masking audit_logs row %s: %w", r.id, err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				return res, fmt.Errorf("masking audit_logs row %s changed %d rows (%v); nothing was changed", r.id, n, err)
			}
		}
	}
	hasContexts := false
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('gateway_contexts') IS NOT NULL`).Scan(&hasContexts); err != nil {
		return res, err
	}
	if hasContexts {
		if opts.apply {
			result, err := tx.ExecContext(ctx, `UPDATE gateway_contexts SET query_hash = NULL WHERE query_hash IS NOT NULL AND expires_at < now()`)
			if err != nil {
				return res, fmt.Errorf("clearing expired gateway_contexts hashes: %w", err)
			}
			n, _ := result.RowsAffected()
			res.GatewayContextHashesCleared = int(n)
		} else if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM gateway_contexts WHERE query_hash IS NOT NULL AND expires_at < now()`).
			Scan(&res.GatewayContextHashesCleared); err != nil {
			return res, err
		}
	}
	// #4730: the approval records, by the live writer's own transform.
	if err := maskStoredApprovalRecords(ctx, tx, opts, &res); err != nil {
		return res, err
	}
	if !opts.apply {
		return res, nil
	}
	entry := adminaudit.Entry{
		Action:     auditPromptMaskingAction,
		Identifier: opts.operator,
		Details: map[string]any{
			"issue": "#4710", "scanned": res.Scanned, "masked": res.Masked,
			"unchanged": res.Unchanged, "failed": res.Failed, "withheld": res.Withheld,
			"gateway_context_hashes_cleared": res.GatewayContextHashesCleared,
			"approval_records":               approvalRecordCounts(res),
			"readable_categories":            "statement categories only (sharedpolicy.RecordMasksCategory)",
			"policy_packs":                   opts.packs,
			"at":                             time.Now().UTC().Format(time.RFC3339),
		},
		Success: res.Failed == 0,
	}
	if res.Failed > 0 {
		entry.ErrorMessage = "rows_left_unmasked"
	}
	if hasAdminLog {
		if err := adminaudit.Insert(ctx, tx, entry); err != nil {
			return res, fmt.Errorf("recording the change in admin_audit_log, so nothing was changed: %w", err)
		}
		res.AdminAuditLogged = true
	} else {
		b, _ := json.Marshal(entry)
		// Without admin_audit_log this line IS the run's record, so a write
		// that fails ends the run before the commit.
		if _, err := fmt.Fprintf(stdout, "admin_audit_log is absent on this schema; the entry that would have been written: %s\n", b); err != nil {
			return res, fmt.Errorf("printing the admin_audit_log entry, so nothing was changed: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	res.Applied = true
	return res, nil
}

// maskAuditEngineConfig is the engine the command masks with: THIS deployment's
// detectors, read from its own policy tables AND the installed policy packs'
// detectors, which live only in the agent's memory (an RBI pack's voter ID,
// a SEBI pack's demat account), loaded as the agent loads them at boot
// (loadInstalledPolicyPacks, CompileInstalledDetectors). Without the packs the
// command would count a row holding a pack-only identifier as unchanged and
// record a success; so a pack set that cannot be loaded refuses the run.
func maskAuditEngineConfig() (sharedpolicy.EngineConfig, []string, error) {
	cfg := sharedpolicy.DefaultEngineConfig()
	cfg.RefreshInterval = 0
	cfg.EnableMetrics = false
	packs, err := loadInstalledPolicyPacks()
	if err != nil {
		return cfg, nil, fmt.Errorf("loading the installed policy packs, whose detectors the masking must include: %w", err)
	}
	detectors, err := sharedpolicy.CompileInstalledDetectors(packs)
	if err != nil {
		return cfg, nil, fmt.Errorf("compiling the installed policy packs' detectors: %w", err)
	}
	cfg.InstalledDetectors = detectors
	names := make([]string, 0, len(packs))
	for _, p := range packs {
		names = append(names, fmt.Sprintf("%s@v%d", p.Source.ID, p.Source.Version))
	}
	return cfg, names, nil
}

// rehashStoredQuery is the query_hash for a masked query in the row's own
// scheme: the agent's writers store the SHA-256 of the query
// (writeDecisionAuditRow), the orchestrator's the hex of its length
// (hashQuery). A hash that is neither of the old query hashes something else
// (a workflow or plan id) and is kept as it is.
func rehashStoredQuery(stored, oldQuery, newQuery string) string {
	sha := func(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }
	switch stored {
	case sha(oldQuery):
		return sha(newQuery)
	case fmt.Sprintf("%x", len(oldQuery)):
		return fmt.Sprintf("%x", len(newQuery))
	default:
		return stored
	}
}

// rlsBlindTables lists the tables row-level security narrows for the role.
func rlsBlindTables(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, rlsBlindTablesSQL)
	if err != nil {
		return nil, fmt.Errorf("reading the role's row-level security: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// modelRequestPlaneList is modelRequestRecordPlanes as a sorted list, for SQL.
func modelRequestPlaneList() []string {
	out := make([]string, 0, len(modelRequestRecordPlanes))
	for p := range modelRequestRecordPlanes {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
