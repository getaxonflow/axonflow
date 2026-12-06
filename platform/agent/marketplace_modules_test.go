// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/lib/pq"

	"axonflow/platform/shared/licence/awsmp"
)

const (
	mmRef       = "arn:aws:secretsmanager:us-east-1:111122223333:secret:axonflow/mp/eligibility-AbCdEf"
	mmArn       = "arn:aws:license-manager::294406891311:license:l-modules"
)

type mmSource struct {
	ents   *awsmp.ModuleEntitlements
	err    error
	lapsed bool
	reads  int
}

func (s *mmSource) ReadModules(context.Context) (*awsmp.ModuleEntitlements, error) {
	s.reads++
	return s.ents, s.err
}
func (s *mmSource) Lapsed() bool { return s.lapsed }

func mmEnts(named ...string) *awsmp.ModuleEntitlements {
	m := &awsmp.ModuleEntitlements{LicenseArn: mmArn, Tier: awsmp.EntitlementProfessional,
		Named: map[string]bool{}, CaseCeiling: 3_000_000}
	for _, n := range named {
		m.Named[n] = true
	}
	return m
}

type mmClock struct{ t time.Time }

func (c *mmClock) now() time.Time { return c.t }

func newMMRenewer(t *testing.T, src *mmSource) (*marketplaceModuleRenewer, sqlmock.Sqlmock, *mmClock, *[]string) {
	t.Helper()
	db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherEqual))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clock := &mmClock{t: time.Date(2026, 12, 5, 9, 0, 0, 123456789, time.UTC)}
	var logs []string
	r := &marketplaceModuleRenewer{
		cfg:    marketplaceModuleConfig{OrgID: "org-mp", TenantID: "tenant-a", ModuleID: "support_refund", SecretRef: mmRef},
		source: src, db: db, now: clock.now,
		logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
	}
	return r, mock, clock, &logs
}

func TestMarketplaceModuleConfigFromEnv(t *testing.T) {
	src := &mmSource{}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	full := map[string]string{envMarketplaceOutcomeModule: "support_refund",
		envMarketplaceOutcomeTenant: "tenant-a", envMarketplaceEligibilityRef: mmRef}

	if cfg, err := marketplaceModuleConfigFromEnv(env(nil), nil, ""); cfg != nil || err != nil {
		t.Fatalf("no module configured must be a no-op even without the Marketplace source: %+v %v", cfg, err)
	}
	cfg, err := marketplaceModuleConfigFromEnv(env(full), src, "org-mp")
	if err != nil || cfg == nil || cfg.ModuleID != "support_refund" || cfg.TenantID != "tenant-a" || cfg.OrgID != "org-mp" || cfg.SecretRef != mmRef {
		t.Fatalf("full config: %+v %v", cfg, err)
	}
	refuse := map[string]struct {
		vars map[string]string
		src  marketplaceModuleSource
		org  string
		want string
	}{
		"no marketplace source": {full, nil, "org-mp", "not active"},
		"fincrime is phase 2":   {map[string]string{envMarketplaceOutcomeModule: "fincrime", envMarketplaceOutcomeTenant: "t", envMarketplaceEligibilityRef: mmRef}, src, "org-mp", "not a module"},
		"unknown module":        {map[string]string{envMarketplaceOutcomeModule: "nope", envMarketplaceOutcomeTenant: "t", envMarketplaceEligibilityRef: mmRef}, src, "org-mp", "not a module"},
		"tenant missing":        {map[string]string{envMarketplaceOutcomeModule: "support_refund", envMarketplaceEligibilityRef: mmRef}, src, "org-mp", "needs"},
		"ref missing":           {map[string]string{envMarketplaceOutcomeModule: "support_refund", envMarketplaceOutcomeTenant: "t"}, src, "org-mp", "needs"},
		"ref only, no module":   {map[string]string{envMarketplaceEligibilityRef: mmRef}, src, "org-mp", "not a module"},
		"org missing":           {full, src, "", "needs"},
		"ref not an ARN":        {map[string]string{envMarketplaceOutcomeModule: "support_refund", envMarketplaceOutcomeTenant: "t", envMarketplaceEligibilityRef: "file:///etc/x"}, src, "org-mp", "Secrets Manager ARN"},
	}
	for name, tc := range refuse {
		if cfg, err := marketplaceModuleConfigFromEnv(env(tc.vars), tc.src, tc.org); err == nil || cfg != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %+v, %v; want an error containing %q", name, cfg, err, tc.want)
		}
	}
}

const mmLockKey = "axonflow:awsmp-module-renewal:org-mp:support_refund"

// expectTickStart: the lock is taken and the persisted union read (seeded
// with the given module -> time pairs).
func expectTickStart(mock sqlmock.Sqlmock, seeded map[string]time.Time) {
	mock.ExpectQuery(mmLockSQL).WithArgs(mmLockKey).WillReturnRows(sqlmock.NewRows([]string{"l"}).AddRow(true))
	rows := sqlmock.NewRows([]string{"module_id", "created_at"})
	for module, at := range seeded {
		rows.AddRow(module, at)
	}
	mock.ExpectQuery(mmSeedSQL).WithArgs("org-mp").WillReturnRows(rows)
}

func expectUnlock(mock sqlmock.Sqlmock) {
	mock.ExpectQuery(mmUnlockSQL).WithArgs(mmLockKey).WillReturnRows(sqlmock.NewRows([]string{"u"}).AddRow(true))
}

func expectGrant(mock sqlmock.Sqlmock, allowance int64, expires time.Time) {
	mock.ExpectQuery(mmGrantSQL).WithArgs("org-mp", "tenant-a", "support_refund").
		WillReturnRows(sqlmock.NewRows([]string{"a", "e"}).AddRow(allowance, expires))
}

func expectRenew(mock sqlmock.Sqlmock, at time.Time, named []string, union string) {
	expires := at.Add(72 * time.Hour).Truncate(time.Microsecond)
	proof := awsmp.ModuleProofDigest(mmArn, named, "support_refund", expires)
	mock.ExpectQuery(mmRenewSQL).WithArgs("org-mp", "tenant-a", "support_refund", "org-mp", proof, mmRef,
		int64(3_000_000), expires, marketplaceModuleRenewalActor, "awsmp-renew:"+proof, union).
		WillReturnRows(sqlmock.NewRows([]string{"r"}).AddRow("renewed"))
}

func met(t *testing.T, mock sqlmock.Sqlmock) {
	t.Helper()
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// An eligible contract renews with the shared proof digest, the tier's
// ceiling, a 72-hour expiry and the named union, under the lock, then waits a
// day. A grant far from expiry is not replaced.
func TestMarketplaceModuleRenewsAnEligibleContract(t *testing.T) {
	r, mock, clock, _ := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund")})
	renewals := 0
	r.renewGrant = func(context.Context) (string, error) { renewals++; return "", nil }
	expectTickStart(mock, nil)
	expectGrant(mock, 3_000_000, clock.t.Add(300*24*time.Hour))
	expectRenew(mock, clock.t, []string{"support_refund"}, `{"support_refund"}`)
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != 24*time.Hour {
		t.Fatalf("wait %s; want 24h", wait)
	}
	met(t, mock)
	if renewals != 0 {
		t.Fatal("a grant 300 days from expiry was replaced")
	}
}

// R3 #5128-3: another replica holds the lock, so this one neither reads the
// contract (its read would contend for the dimensions) nor writes.
func TestMarketplaceModuleOneReplicaPerTick(t *testing.T) {
	src := &mmSource{ents: mmEnts("support_refund")}
	r, mock, _, logs := newMMRenewer(t, src)
	mock.ExpectQuery(mmLockSQL).WithArgs(mmLockKey).WillReturnRows(sqlmock.NewRows([]string{"l"}).AddRow(false))
	if wait := r.tick(context.Background()); wait != time.Hour {
		t.Fatalf("wait %s; want 1h", wait)
	}
	met(t, mock)
	if src.reads != 0 || !strings.Contains(strings.Join(*logs, "\n"), "another agent replica") {
		t.Fatalf("a replica without the lock read the contract (%d reads): %v", src.reads, *logs)
	}
}

// R3 #5126-1 at the agent: the union persisted by an earlier renewal (another
// replica, or before a restart) names payment_exception; this read sees only
// support_refund because a peer holds the other dimension. On a one-module
// contract nothing is renewed.
func TestMarketplaceModulePersistedUnionCountsAfterRestart(t *testing.T) {
	r, mock, clock, _ := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund")})
	expectTickStart(mock, map[string]time.Time{"payment_exception": clock.t.Add(-time.Hour)})
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != awsmp.ContentionTolerance {
		t.Fatalf("wait %s; want a held over-selection (%s)", wait, awsmp.ContentionTolerance)
	}
	met(t, mock)

	// With an extra-module unit the same union renews. What is persisted is
	// THIS read's names only, dated by this renewal: re-persisting the union
	// would re-date payment_exception and keep it counting forever.
	r2, mock2, clock2, _ := newMMRenewer(t, &mmSource{ents: func() *awsmp.ModuleEntitlements {
		m := mmEnts("support_refund")
		m.Extras = 1
		return m
	}()})
	expectTickStart(mock2, map[string]time.Time{"payment_exception": clock2.t.Add(-time.Hour)})
	expectGrant(mock2, 3_000_000, clock2.t.Add(300*24*time.Hour))
	expectRenew(mock2, clock2.t, []string{"support_refund"}, `{"support_refund"}`)
	expectUnlock(mock2)
	if wait := r2.tick(context.Background()); wait != 24*time.Hour {
		t.Fatalf("wait %s; want 24h", wait)
	}
	met(t, mock2)
}

// R3 round 2: a failed or refused unlock discards the pinned connection, so
// the pool never hands out a connection still holding the session lock.
func TestMarketplaceModuleUnlockFailureDiscardsTheConnection(t *testing.T) {
	for name, unlock := range map[string]func(sqlmock.Sqlmock){
		"error": func(m sqlmock.Sqlmock) {
			m.ExpectQuery(mmUnlockSQL).WithArgs(mmLockKey).WillReturnError(errors.New("connection reset"))
		},
		"not held": func(m sqlmock.Sqlmock) {
			m.ExpectQuery(mmUnlockSQL).WithArgs(mmLockKey).WillReturnRows(sqlmock.NewRows([]string{"u"}).AddRow(false))
		},
		"released": expectUnlock,
	} {
		t.Run(name, func(t *testing.T) {
			r, mock, _, _ := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund"), err: errors.New("unreachable")})
			discarded := 0
			r.discardConn = func(*sql.Conn) { discarded++ }
			expectTickStart(mock, nil)
			unlock(mock)
			r.tick(context.Background())
			met(t, mock)
			if want := map[bool]int{true: 0, false: 1}[name == "released"]; discarded != want {
				t.Fatalf("discarded %d; want %d", discarded, want)
			}
		})
	}
}

// R3 #5128-4: a tier downgrade below the grant's allowance is not renewed
// (fails closed) and the log names the downgrade.
func TestMarketplaceModuleTierDowngradeIsNamed(t *testing.T) {
	r, mock, clock, logs := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund")})
	expectTickStart(mock, nil)
	expectGrant(mock, 15_000_000, clock.t.Add(300*24*time.Hour))
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != time.Hour {
		t.Fatalf("wait %s; want 1h", wait)
	}
	met(t, mock)
	if joined := strings.Join(*logs, "\n"); !strings.Contains(joined, "downgraded") || !strings.Contains(joined, "15000000") {
		t.Fatalf("the downgrade is not named: %s", joined)
	}
}

// Ruling 4 (#130): in a grant's last 60 days the agent replaces it (the
// yearly renewal); a failure is logged and the receipt is still renewed.
func TestMarketplaceModuleRenewsTheGrantInItsLast60Days(t *testing.T) {
	for name, out := range map[string]string{"replaced": `{"outcome":"replaced"}`, "fails": "",
		"unchanged": `{"outcome":"unchanged"}`, "not json": "panic: x"} {
		fail := name != "replaced"
		t.Run(name, func(t *testing.T) {
			r, mock, clock, logs := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund")})
			renewals := 0
			r.renewGrant = func(context.Context) (string, error) {
				renewals++
				// The bootstrap takes the renewal lock itself, so the agent
				// must have released it (every expectation, the unlock
				// included, is already met).
				if err := mock.ExpectationsWereMet(); err != nil {
					t.Errorf("the yearly renewal ran while the agent held the lock: %v", err)
				}
				if name == "fails" {
					return `{"outcome":"refused"}`, errors.New("exit status 1")
				}
				return out, nil
			}
			expectTickStart(mock, nil)
			expectGrant(mock, 3_000_000, clock.t.Add(30*24*time.Hour))
			expectRenew(mock, clock.t, []string{"support_refund"}, `{"support_refund"}`)
			expectUnlock(mock)
			if wait := r.tick(context.Background()); wait != 24*time.Hour {
				t.Fatalf("wait %s; want 24h", wait)
			}
			met(t, mock)
			joined := strings.Join(*logs, "\n")
			if renewals != 1 || (fail && strings.Contains(joined, "grant renewed")) ||
				(name == "fails" && !strings.Contains(joined, "yearly renewal failed")) ||
				(fail && name != "fails" && !strings.Contains(joined, "did not replace it")) ||
				(!fail && !strings.Contains(joined, "grant renewed")) {
				t.Fatalf("renewals %d, logs %s", renewals, joined)
			}
		})
	}
}

// No answer is no knowledge: nothing is written, and the read is retried in an
// hour; the current receipt runs out on its own.
func TestMarketplaceModuleNoAnswerWritesNothing(t *testing.T) {
	// An error wins over any partial answer the read also returned.
	r, mock, _, logs := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund"), err: errors.New("unreachable")})
	expectTickStart(mock, nil)
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != time.Hour {
		t.Fatalf("wait %s; want 1h", wait)
	}
	if joined := strings.Join(*logs, "\n"); strings.Contains(joined, "renewal failed") || strings.Contains(joined, "eligibility renewed") {
		t.Fatalf("a read with no answer must not attempt a write: %s", joined)
	}
	met(t, mock)
}

// A first refusal holds for ContentionTolerance; a second one at least that
// later revokes. Positive control: the second read is what revokes.
func TestMarketplaceModuleRevokesOnlyAConfirmedRefusal(t *testing.T) {
	src := &mmSource{ents: mmEnts("payment_exception")}
	r, mock, clock, _ := newMMRenewer(t, src)
	expectTickStart(mock, nil)
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != awsmp.ContentionTolerance {
		t.Fatalf("first refusal wait %s; want %s", wait, awsmp.ContentionTolerance)
	}
	met(t, mock)
	clock.t = clock.t.Add(awsmp.ContentionTolerance)
	expectTickStart(mock, nil)
	mock.ExpectQuery(mmRevokeSQL).WithArgs("org-mp", "tenant-a", "support_refund", "module_not_on_contract",
		marketplaceModuleRenewalActor, fmt.Sprintf("awsmp-revoke:support_refund:%d", clock.t.UnixNano())).
		WillReturnRows(sqlmock.NewRows([]string{"r"}).AddRow("revoked"))
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != 24*time.Hour {
		t.Fatalf("after revoke wait %s; want 24h", wait)
	}
	met(t, mock)
}

// A lapsed core licence revokes at once, whatever the contract read says, and
// (R3 #5128-5) re-reads hourly so a renewed contract restores it promptly.
func TestMarketplaceModuleLapsedCoreRevokesAtOnce(t *testing.T) {
	r, mock, _, _ := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund"), lapsed: true})
	expectTickStart(mock, nil)
	mock.ExpectQuery(mmRevokeSQL).WithArgs("org-mp", "tenant-a", "support_refund", "core_lapsed",
		marketplaceModuleRenewalActor, sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"r"}).AddRow("revoked"))
	expectUnlock(mock)
	if wait := r.tick(context.Background()); wait != time.Hour {
		t.Fatalf("lapsed core wait %s; want 1h", wait)
	}
	met(t, mock)
}

// No grant yet and any other failure both retry in an hour, and say so.
func TestMarketplaceModuleRenewalFailuresRetryHourly(t *testing.T) {
	for _, name := range []string{"no grant yet", "renew P0002", "other"} {
		t.Run(name, func(t *testing.T) {
			r, mock, clock, logs := newMMRenewer(t, &mmSource{ents: mmEnts("support_refund")})
			expectTickStart(mock, nil)
			switch name {
			case "no grant yet":
				mock.ExpectQuery(mmGrantSQL).WithArgs("org-mp", "tenant-a", "support_refund").
					WillReturnRows(sqlmock.NewRows([]string{"a", "e"}))
			case "renew P0002":
				expectGrant(mock, 3_000_000, clock.t.Add(300*24*time.Hour))
				mock.ExpectQuery(mmRenewSQL).WillReturnError(&pq.Error{Code: "P0002", Message: "no active grant"})
			default:
				expectGrant(mock, 3_000_000, clock.t.Add(300*24*time.Hour))
				mock.ExpectQuery(mmRenewSQL).WillReturnError(errors.New("connection reset"))
			}
			expectUnlock(mock)
			if wait := r.tick(context.Background()); wait != time.Hour {
				t.Fatalf("wait %s; want 1h", wait)
			}
			met(t, mock)
			joined := strings.Join(*logs, "\n")
			if name != "other" && !strings.Contains(joined, "bootstrap task") {
				t.Fatalf("no grant must point at the bootstrap task: %s", joined)
			}
			if name == "other" && !strings.Contains(joined, "renewal failed") {
				t.Fatalf("a failure must be logged: %s", joined)
			}
		})
	}
}
