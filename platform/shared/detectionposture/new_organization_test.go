// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package detectionposture

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

var onboarding = Actor{Identifier: "system:organization-onboarding", IPAddress: "203.0.113.7", UserAgent: "portal-admin/1"}

// expectSet queues the two statements one Set issues for (org-new, category,
// action): the override, then its DETECTION_POSTURE_SET row.
func expectSet(mock sqlmock.Sqlmock, category, action string) {
	mock.ExpectExec(`INSERT INTO detection_action_overrides`).
		WithArgs("org-new", category, action, onboarding.Identifier).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(`INSERT INTO admin_audit_log`).
		WithArgs(
			AuditActionSet,
			sql.NullString{String: "org-new", Valid: true},
			onboarding.Identifier,
			jsonHas{`"category":"` + category + `"`, `"action":"` + action + `"`},
			sql.NullString{String: "203.0.113.7", Valid: true},
			sql.NullString{String: "portal-admin/1", Valid: true},
			true,
			sql.NullString{},
		).
		WillReturnResult(sqlmock.NewResult(1, 1))
}

// TestNewOrganizationDefaultsAreSQLIBlockAndPIIRedact pins the VALUES (#4716).
// Each is asserted on its own: a default that drifts to a weaker action, or a
// category that drops out of the list, is a red line here rather than a
// permissive new organization.
func TestNewOrganizationDefaultsAreSQLIBlockAndPIIRedact(t *testing.T) {
	got := NewOrganizationDefaults()
	if len(got) != 2 {
		t.Fatalf("NewOrganizationDefaults() = %v, want exactly sqli and pii", got)
	}
	byCategory := map[string]string{}
	for _, d := range got {
		if !ValidActionForCategory(d.Category, d.Action) {
			t.Errorf("default %s=%s is not a legal posture", d.Category, d.Action)
		}
		byCategory[d.Category] = d.Action
	}
	if byCategory[CategorySQLI] != ActionBlock {
		t.Errorf("new-organization sqli = %q, want %q", byCategory[CategorySQLI], ActionBlock)
	}
	if byCategory[CategoryPII] != ActionRedact {
		t.Errorf("new-organization pii = %q, want %q", byCategory[CategoryPII], ActionRedact)
	}

	// The returned slice is a copy: a caller cannot weaken the defaults for
	// the next organization by editing what it was handed.
	got[0].Action = ActionLog
	if again := NewOrganizationDefaults(); again[0].Action == ActionLog {
		t.Fatal("NewOrganizationDefaults() handed out its backing array; a caller edited the shipped default")
	}
}

// TestSetNewOrganizationDefaultsWritesBothOverridesAndBothAuditRows: four
// statements on the caller's transaction, in order, each naming the
// organization and the system actor.
func TestSetNewOrganizationDefaultsWritesBothOverridesAndBothAuditRows(t *testing.T) {
	tx, mock := begin(t)
	expectSet(mock, CategorySQLI, ActionBlock)
	expectSet(mock, CategoryPII, ActionRedact)

	if err := SetNewOrganizationDefaults(context.Background(), tx, "org-new", onboarding); err != nil {
		t.Fatalf("SetNewOrganizationDefaults: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("a new organization did not get both overrides and both audit rows: %v", err)
	}
}

// TestSetNewOrganizationDefaultsStopsAtTheFirstFailure: the error is returned
// so the caller's transaction (which also holds the organization) rolls back,
// and nothing further is attempted on a transaction that is already lost.
func TestSetNewOrganizationDefaultsStopsAtTheFirstFailure(t *testing.T) {
	t.Run("the first override cannot be written", func(t *testing.T) {
		tx, mock := begin(t)
		mock.ExpectExec(`INSERT INTO detection_action_overrides`).
			WillReturnError(errors.New(`relation "detection_action_overrides" does not exist`))

		err := SetNewOrganizationDefaults(context.Background(), tx, "org-new", onboarding)
		if err == nil || !strings.Contains(err.Error(), "record sqli=block") {
			t.Fatalf("SetNewOrganizationDefaults = %v, want the sqli write failure", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("statements ran after the failure: %v", err)
		}
	})
	t.Run("the second default's audit row cannot be written", func(t *testing.T) {
		tx, mock := begin(t)
		expectSet(mock, CategorySQLI, ActionBlock)
		mock.ExpectExec(`INSERT INTO detection_action_overrides`).
			WithArgs("org-new", CategoryPII, ActionRedact, onboarding.Identifier).
			WillReturnResult(sqlmock.NewResult(1, 1))
		mock.ExpectExec(`INSERT INTO admin_audit_log`).WillReturnError(errors.New("audit insert refused"))

		err := SetNewOrganizationDefaults(context.Background(), tx, "org-new", onboarding)
		if err == nil || !strings.Contains(err.Error(), "audit DETECTION_POSTURE_SET") {
			t.Fatalf("SetNewOrganizationDefaults = %v, want the pii audit failure", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestSetNewOrganizationDefaultsRefusesAnUnattributedOrUnscopedWrite: the
// presence states of the inputs, each refused before any statement.
func TestSetNewOrganizationDefaultsRefusesAnUnattributedOrUnscopedWrite(t *testing.T) {
	for _, tc := range []struct {
		name, org string
		actor     Actor
		reason    string
	}{
		{"no organization", "", onboarding, "organization must be non-empty"},
		{"no actor", "org-new", Actor{}, "actor must be named"},
		{"actor with only an address", "org-new", Actor{IPAddress: "203.0.113.7"}, "actor must be named"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, mock := begin(t)
			err := SetNewOrganizationDefaults(context.Background(), tx, tc.org, tc.actor)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("SetNewOrganizationDefaults = %v, want a refusal naming %q", err, tc.reason)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("a refused write reached the database: %v", err)
			}
		})
	}
	if err := SetNewOrganizationDefaults(context.Background(), nil, "org-new", onboarding); err == nil || !strings.Contains(err.Error(), "no transaction") {
		t.Fatalf("SetNewOrganizationDefaults with no transaction = %v, want a refusal", err)
	}
}
