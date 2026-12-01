// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// `agent mask-audit-prompts`, THE APPROVAL RECORDS (#4730).
//
// hitl_approval_queue rows written before #4730 hold the request's text as the
// writer received it. The command rewrites them in the same run, the same
// transaction and under the same admin_audit_log row as the audit rows, by the
// transform a new row is written through (queue.RecordStoredRow: the audit
// rows' record mask, under each row's OWN organization and tenant):
//
//   - original_query, trigger_reason and the caller's short free-text columns
//     of EVERY row, pending or decided;
//   - request_context of a caller-authored row (the create API, the MCP
//     tool), value by value. The context of a platform-authored row (a
//     call-binding hold, a workflow step gate) is not rewritten: it holds the
//     binding digest and the reviewer terms, and no request text.
//
// Every row it leaves in stored form is STAMPED (queue.ContextRecordForm), so
// the queue's readers stop running the detectors over it.
//
// A VALUE THAT CANNOT BE MASKED IS WITHHELD, as the live writer withholds it,
// and is not left raw: a text is replaced by the withheld marker, a context
// value by the marker under its own key (a key is never removed or merged).
// The run counts and prints them, on a dry run too. This is the rule master
// ruled for the whole command; the audit-row pass in audit_prompt_masking.go
// is brought to it by PR #4753, not here.
//
// AN OUTAGE OF THE MASK IS NEVER WRITTEN OVER THE ROWS. Withholding is for a
// value whose extent cannot be stated. Where the mask cannot run for an
// organization at all - its policies cannot be loaded - every value of every
// row would be "unmaskable", and --apply would replace an organization's
// approval texts with markers because of an outage. So the command asks first
// (queue.MaskAvailable, a text no detector matches): an organization the mask
// cannot run for is SKIPPED, named with the reason, its rows are neither
// counted as masked nor changed, and the command exits non-zero. There is no
// flag to override it.
//
// Nothing an approval is decided or spent by is written: not status, not the
// reviewer, not request_context.binding_digest. The row's updated_at moves
// (the table's own trigger stamps every update), and the rows it rewrites stay
// locked until the run commits.

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"sort"

	"axonflow/platform/agent/hitl/queue"
)

// skippedOrganization is an organization whose approval rows a run left alone
// because the record mask could not run for it.
type skippedOrganization struct {
	OrgID    string `json:"org_id"`
	TenantID string `json:"tenant_id"`
	Rows     int    `json:"rows"`
	Reason   string `json:"reason"`
}

// maskStoredApprovalRecords is the approval-record pass of one run, inside the
// run's transaction. A schema with no hitl_approval_queue has nothing to do.
func maskStoredApprovalRecords(ctx context.Context, tx *sql.Tx, opts maskStoredPromptsOptions, res *maskStoredPromptsResult) error {
	present := false
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('hitl_approval_queue') IS NOT NULL`).Scan(&present); err != nil {
		return fmt.Errorf("reading whether hitl_approval_queue exists: %w", err)
	}
	if !present {
		return nil
	}
	// One availability answer per organization and tenant of the run.
	type scope struct{ org, tenant string }
	unavailable := map[scope]*skippedOrganization{}
	checked := map[scope]bool{}
	var lastID int64
	for {
		rows, err := tx.QueryContext(ctx, queue.StoredRecordsSQL, lastID, opts.batchSize)
		if err != nil {
			return fmt.Errorf("reading hitl_approval_queue: %w", err)
		}
		var batch []queue.StoredRecord
		for rows.Next() {
			r, err := queue.ScanStoredRecord(rows)
			if err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, r)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		for _, r := range batch {
			lastID = r.ID
			sc := scope{r.OrgID, r.TenantID}
			if !checked[sc] {
				checked[sc] = true
				if err := queue.MaskAvailable(ctx, r.OrgID, r.TenantID); err != nil {
					unavailable[sc] = &skippedOrganization{OrgID: r.OrgID, TenantID: r.TenantID, Reason: err.Error()}
				}
			}
			if skipped := unavailable[sc]; skipped != nil {
				skipped.Rows++
				res.ApprovalRecordsSkipped++
				continue
			}
			res.ApprovalRecordsScanned++
			change, err := queue.RecordStoredRow(ctx, r)
			if err != nil {
				return fmt.Errorf("hitl_approval_queue: %w; nothing was changed", err)
			}
			switch {
			case !change.Changed:
				res.ApprovalRecordsUnchanged++
				continue
			case change.TextChanged:
				res.ApprovalRecordsMasked++
				res.ApprovalValuesWithheld += change.Withheld
			default:
				res.ApprovalRecordsStamped++
			}
			if !opts.apply {
				continue
			}
			written, err := queue.RewriteStoredRecord(ctx, tx, r, change)
			if err != nil {
				return err
			}
			if !written {
				return fmt.Errorf("hitl_approval_queue row %d changed while it was being masked; nothing was changed, run the command again", r.ID)
			}
		}
	}
	for _, s := range unavailable {
		res.ApprovalOrganizationsSkipped = append(res.ApprovalOrganizationsSkipped, *s)
	}
	sort.Slice(res.ApprovalOrganizationsSkipped, func(i, j int) bool {
		a, b := res.ApprovalOrganizationsSkipped[i], res.ApprovalOrganizationsSkipped[j]
		return a.OrgID+"\x00"+a.TenantID < b.OrgID+"\x00"+b.TenantID
	})
	return nil
}

// approvalRecordCounts is the pass's counts as the admin_audit_log row records
// them.
func approvalRecordCounts(res maskStoredPromptsResult) map[string]any {
	return map[string]any{
		"issue":                 "#4730",
		"scanned":               res.ApprovalRecordsScanned,
		"masked":                res.ApprovalRecordsMasked,
		"stamped":               res.ApprovalRecordsStamped,
		"unchanged":             res.ApprovalRecordsUnchanged,
		"values_withheld":       res.ApprovalValuesWithheld,
		"records_skipped":       res.ApprovalRecordsSkipped,
		"organizations_skipped": res.ApprovalOrganizationsSkipped,
	}
}

// approvalRecordsExitCode is the command's exit code for the approval pass:
// non-zero when an organization's rows were skipped, each named with why.
func approvalRecordsExitCode(res maskStoredPromptsResult, stderr io.Writer) int {
	if res.ApprovalRecordsSkipped == 0 {
		return 0
	}
	// The exit code is 1 whatever is written; a failed write only stops the
	// lines after it, which would go to the same broken stream.
	for _, s := range res.ApprovalOrganizationsSkipped {
		if _, err := fmt.Fprintf(stderr, "mask-audit-prompts: %d approval record(s) of organization %q (tenant %q) were SKIPPED and not changed: the record mask could not run for it: %s\n",
			s.Rows, s.OrgID, s.TenantID, s.Reason); err != nil {
			return 1
		}
	}
	if _, err := fmt.Fprintf(stderr, "mask-audit-prompts: %d approval record(s) were left as they are; fix the cause and run the command again\n", res.ApprovalRecordsSkipped); err != nil {
		return 1
	}
	return 1
}
