// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// failingWriter refuses every write, as a closed pipe or a full disk does.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write refused") }

// A line the operator never received does not leave a run reporting success
// (#4887), and a lost result line never hides what the run did: the outcome
// (the error, the failed rows, whether anything was committed) is on stderr
// before the result line is attempted.
func TestMaskAuditPromptsSaysWhatItDidWhenTheResultCannotBeWritten_RealPostgres(t *testing.T) {
	t.Run("apply with admin_audit_log: committed, and stderr says so", func(t *testing.T) {
		db, env := maskWorldEnv(t, true)
		seedRawRow(t, db, "decide_we-applied", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
		var errOut bytes.Buffer
		code := RunMaskAuditPromptsCommand([]string{"--dsn", env.MasterDSN, "--apply", "--operator", "n2c"}, failingWriter{}, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "APPLIED and committed") {
			t.Fatalf("exit %d stderr %q; want 1 saying the run applied", code, errOut.String())
		}
		if q, _ := storedRow(t, db, "decide_we-applied"); q == maskRaw {
			t.Fatal("PREMISE: the run did not apply")
		}
	})
	t.Run("apply without admin_audit_log: rolled back, and stderr says nothing was changed", func(t *testing.T) {
		db, env := maskWorldEnv(t, false)
		seedRawRow(t, db, "decide_we-rolledback", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
		var errOut bytes.Buffer
		code := RunMaskAuditPromptsCommand([]string{"--dsn", env.MasterDSN, "--apply", "--operator", "n2c", "--without-admin-audit-log"}, failingWriter{}, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "printing the admin_audit_log entry, so nothing was changed") ||
			!strings.Contains(errOut.String(), "nothing was changed; writing the result failed") {
			t.Fatalf("exit %d stderr %q; want 1, the rollback's reason and that nothing changed", code, errOut.String())
		}
		if q, _ := storedRow(t, db, "decide_we-rolledback"); q != maskRaw {
			t.Fatalf("the row was masked although the run's record was never printed: %q", q)
		}
	})
	t.Run("no admin_audit_log and no opt-out: the refusal's reason is shown", func(t *testing.T) {
		db, env := maskWorldEnv(t, false)
		seedRawRow(t, db, "decide_we-refused", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
		var errOut bytes.Buffer
		code := RunMaskAuditPromptsCommand([]string{"--dsn", env.MasterDSN, "--apply", "--operator", "n2c"}, failingWriter{}, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "admin_audit_log") || !strings.Contains(errOut.String(), "nothing was changed; writing the result failed") {
			t.Fatalf("exit %d stderr %q; want 1 with the refusal's reason", code, errOut.String())
		}
		if q, _ := storedRow(t, db, "decide_we-refused"); q != maskRaw {
			t.Fatalf("a refused run changed a row: %q", q)
		}
	})
}

// The pack set this run masks with is part of its record: when the operator
// cannot see that line, the run stops before anything is read or changed.
func TestMaskAuditPromptsStopsBeforeAnyChangeWhenThePackLineIsLost_RealPostgres(t *testing.T) {
	db, env := maskWorldEnv(t, true)
	seedRawRow(t, db, "decide_we-packline", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)
	var out bytes.Buffer
	if code := RunMaskAuditPromptsCommand([]string{"--dsn", env.MasterDSN, "--apply", "--operator", "n2c"}, &out, failingWriter{}); code != 1 {
		t.Fatalf("exit %d; want 1", code)
	}
	if out.Len() != 0 {
		t.Fatalf("a result was reported for a run that should not have started: %q", out.String())
	}
	if q, _ := storedRow(t, db, "decide_we-packline"); q != maskRaw {
		t.Fatalf("the run applied although its pack line was lost: %q", q)
	}
	var rows int
	if err := db.QueryRow(`SELECT count(*) FROM admin_audit_log WHERE action = $1`, auditPromptMaskingAction).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d admin_audit_log row(s) for a run that should not have started", rows)
	}
}

// Without admin_audit_log the printed entry IS the run's record: a write that
// fails ends the run before its commit, so nothing is masked unrecorded.
func TestMaskAuditPromptsDoesNotCommitAnUnprintedRecord_RealPostgres(t *testing.T) {
	db := maskWorld(t, false)
	seedRawRow(t, db, "decide_unprinted", PlaneAgent, AuditVerdictBlocked, "", maskRaw, false)

	_, err := maskStoredPrompts(context.Background(), db, maskStoredPromptsOptions{apply: true, operator: "n2c-test", withoutAdminAuditLog: true}, failingWriter{})
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("got %v; want a refusal saying nothing was changed", err)
	}
	if q, _ := storedRow(t, db, "decide_unprinted"); q != maskRaw {
		t.Fatalf("the row was masked although its record was never printed: %q", q)
	}
}
