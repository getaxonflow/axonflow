// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

// Hosted (Community SaaS) audit retention, #4922 and #4870.
//
// #4922: on Hosted, audit_logs is FORCE RLS (community-saas/192: the permissive
// audit_logs_hosted_org and the RESTRICTIVE audit_logs_hosted_guard, both on
// org_id = app.current_org_id). The cleanup used to DELETE through the
// application pool, which sets no organization, so every DELETE matched zero
// rows and nothing was ever deleted, for paid and unpaid tenants alike. Every
// Hosted DELETE and COUNT here runs on the platform-admin (BYPASSRLS) pool; with
// no such pool nothing is deleted, and that is counted and logged.
//
// #4870: a tenant with a Community SaaS registration and no paid Hosted plan
// (subscription or plan grant; paid, or within the 30-day grace) keeps its
// audit rows for the Free tier's retention, AXONFLOW_HOSTED_FREE_RETENTION_DAYS
// (3), not the deployment licence's. The bucket is POSITIVE: system rows
// (NULL tenant), the deployment's own tenant and any tenant id without a
// registration keep the deployment retention.
//
// AXONFLOW_HOSTED_AUDIT_RETENTION_MODE is report (the default) or enforce, and
// governs every Hosted bucket. In report mode each run counts what it would
// delete, per bucket, and deletes nothing; reads keep the cutoff they had
// before #4870. The flip to enforce is a separate, parameter-only change made
// after the report numbers have been compared with the pre-deploy count.
//
// In enforce mode deletes run in batches of hostedAuditDeleteBatch rows, each
// its own short statement, up to hostedAuditDeleteRunCap rows per hourly run;
// what is left is counted and logged, and the next run continues. The first
// enforce run meets the whole backlog at once, and the Hosted database is a
// single-AZ db.t3.medium: one unbounded DELETE would hold its locks and write
// its WAL in one transaction. 5,000 rows is a few MB of WAL and well under a
// second per statement on that class; 100,000 rows an hour drains 2.4 million
// rows a day.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	hostedFreeRetentionDaysEnv  = "AXONFLOW_HOSTED_FREE_RETENTION_DAYS"
	hostedAuditRetentionModeEnv = "AXONFLOW_HOSTED_AUDIT_RETENTION_MODE"
	hostedAuditRetentionReport  = "report"
	hostedAuditRetentionEnforce = "enforce"

	hostedAuditBucketPaid      = "paid"
	hostedAuditBucketFree      = "free"
	hostedAuditBucketDefault   = "default"
	registeredHostedTenantsSQL = `SELECT tenant_id FROM community_saas_registrations`
	registeredHostedTenantSQL  = `SELECT EXISTS (SELECT 1 FROM community_saas_registrations WHERE tenant_id = $1)`
	// The bucket's predicate is repeated on the outer DELETE (#4931 R3):
	// whatever the subquery returns, no row outside the bucket is deleted.
	hostedAuditBatchDeleteFormat = `DELETE FROM audit_logs WHERE id IN (SELECT id FROM audit_logs WHERE %s LIMIT %d) AND %s`

	// Every Hosted count and delete runs in its own short transaction on the
	// platform-admin pool with these limits (#4931 R3), so a run never queues
	// behind a lock for long, never holds a statement open for long, and holds
	// one admin connection at a time: RetentionCutoffFor and the paid-set
	// reads share that pool.
	hostedAuditDeleteLimits = `SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '60s'`
	// A COUNT takes no row lock but reads every matching row: on the first
	// report run the default and free buckets can be most of a large table,
	// and a count cut off at 60s would drop that bucket from the report line
	// the operator compares with the pre-deploy count. Counts get 240s, so the
	// three buckets fit inside hostedAuditRunDeadline.
	hostedAuditCountLimits = `SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '240s'`
)

// The batch size and the per-run cap are variables only so a test can shrink
// them; nothing else assigns them.
var (
	hostedAuditDeleteBatch  = 5000
	hostedAuditDeleteRunCap = 100000
	// hostedAuditRunDeadline bounds one hourly run (#4931 R3). A run cut
	// short by it stops between statements; the next run continues.
	hostedAuditRunDeadline = 15 * time.Minute
)

// hostedDefaultRetentionDays is the default bucket's retention on Community
// SaaS: the deployment licence's, but never below the published Hosted
// Starter retention (#4931 R3). An invalid or expired licence reads back as
// the Community tier's 3 days, and the default bucket holds system rows, the
// deployment's own tenant and unregistered tenant ids, which must not go at 3.
// 0 (unlimited) stays 0.
func hostedDefaultRetentionDays(deployment int) int {
	if deployment > 0 && deployment < hostedRetentionCeilingDays {
		return hostedRetentionCeilingDays
	}
	return deployment
}

var hostedAuditRetentionRows = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "axonflow_audit_cleanup_hosted_rows_total",
	Help: "Hosted audit rows past their retention, by bucket (paid|free|default) and mode: deleted in enforce mode, would-be-deleted in report mode",
}, []string{"bucket", "mode"})

func init() { _ = prometheus.Register(hostedAuditRetentionRows) }

// hostedFreeRetentionDays is the Free tier's audit retention applied to
// registered Hosted tenants without a paid subscription, or ok false when it
// is missing or not 1..hostedRetentionCeilingDays.
func hostedFreeRetentionDays() (int, bool) {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(hostedFreeRetentionDaysEnv)))
	if err != nil || v <= 0 || v > hostedRetentionCeilingDays {
		return 0, false
	}
	return v, true
}

// hostedAuditRetentionMode is enforce only when set to exactly that; anything
// else, unset included, is report.
func hostedAuditRetentionMode() string {
	if strings.TrimSpace(os.Getenv(hostedAuditRetentionModeEnv)) == hostedAuditRetentionEnforce {
		return hostedAuditRetentionEnforce
	}
	return hostedAuditRetentionReport
}

type hostedAuditBucket struct {
	name    string
	days    int
	tenants []string // the bucket's tenants; nil for the default bucket
	exclude []string // the default bucket's exclusions
}

func (b hostedAuditBucket) predicate(cutoff time.Time) (string, []interface{}) {
	switch {
	case b.name != hostedAuditBucketDefault:
		return `tenant_id = ANY($1) AND timestamp < $2`, []interface{}{pq.Array(b.tenants), cutoff}
	case len(b.exclude) == 0:
		return `timestamp < $1`, []interface{}{cutoff}
	default:
		return `timestamp < $1 AND (tenant_id IS NULL OR NOT tenant_id = ANY($2))`, []interface{}{cutoff, pq.Array(b.exclude)}
	}
}

// cleanupHostedAuditLogs is CleanupExpiredAuditLogs on a Community SaaS
// deployment. It returns the rows deleted (0 in report mode).
func (s *AuditCleanupService) cleanupHostedAuditLogs(ctx context.Context) (int64, error) {
	db := s.retentionAdminDB
	if db == nil {
		hostedRetentionUnapplied.WithLabelValues("admin_pool_missing").Inc()
		log.Printf("[AuditCleanup] WARNING: no platform-admin pool on this Community SaaS orchestrator; audit_logs is FORCE RLS, so no Hosted audit row is deleted (#4922)")
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, hostedAuditRunDeadline)
	defer cancel()
	buckets, ok := s.hostedAuditBuckets(ctx)
	if !ok {
		return 0, nil
	}
	mode := hostedAuditRetentionMode()
	now := time.Now().UTC()
	budget := int64(hostedAuditDeleteRunCap)
	var deleted int64
	parts := make([]string, 0, len(buckets))
	for _, b := range buckets {
		cutoff := now.AddDate(0, 0, -b.days)
		where, args := b.predicate(cutoff)
		tenants := "-"
		if b.name != hostedAuditBucketDefault {
			tenants = strconv.Itoa(len(b.tenants))
		}
		if mode == hostedAuditRetentionReport {
			n, err := countAuditRows(ctx, db, where, args)
			if err != nil {
				return deleted, fmt.Errorf("hosted audit retention report (%s bucket): %w", b.name, err)
			}
			hostedAuditRetentionRows.WithLabelValues(b.name, mode).Add(float64(n))
			parts = append(parts, fmt.Sprintf("%s tenants=%s days=%d would_delete=%d", b.name, tenants, b.days, n))
			continue
		}
		n, remaining, err := deleteAuditRowsInBatches(ctx, db, where, args, budget)
		deleted += n
		budget -= n
		hostedAuditRetentionRows.WithLabelValues(b.name, mode).Add(float64(n))
		if err != nil {
			return deleted, fmt.Errorf("hosted audit retention (%s bucket): %w", b.name, err)
		}
		parts = append(parts, fmt.Sprintf("%s tenants=%s days=%d deleted=%d remaining=%d", b.name, tenants, b.days, n, remaining))
	}
	log.Printf("[AuditCleanup] hosted audit retention mode=%s: %s", mode, strings.Join(parts, " | "))
	return deleted, nil
}

// hostedAuditBuckets builds the Hosted buckets. Whenever a set cannot be
// read, its tenants fall back to a retention at least as long as before, so a
// failure never deletes a row early. ok is false when nothing may be deleted
// or counted at all: hosted_subscriptions does not exist, so no tenant can be
// told paid from free.
func (s *AuditCleanupService) hostedAuditBuckets(ctx context.Context) ([]hostedAuditBucket, bool) {
	deployment := hostedDefaultRetentionDays(s.licenseChecker.AuditRetentionDays())
	paid, err := s.paidHostedTenants(ctx)
	if errors.Is(err, errHostedSubscriptionsMissing) {
		hostedRetentionUnapplied.WithLabelValues("subscriptions_table_missing").Inc()
		log.Printf("[AuditCleanup] WARNING: hosted_subscriptions does not exist on this Community SaaS database; no Hosted audit row is deleted (#4931)")
		return nil, false
	}
	if err != nil {
		hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable").Inc()
		// #5214: no tenant can be excluded and any of them may be on Hosted
		// Scale, so nothing is deleted before the LONGEST published plan
		// ceiling (365 days; it was Starter's 30 while Starter was the only
		// paid plan).
		log.Printf("[AuditCleanup] WARNING: the paid Hosted tenants could not be read (%v); no tenant's rows are deleted before the longest published %d-day plan ceiling", err, hostedLongestRetentionCeilingDays)
		days := deployment
		if days <= 0 {
			// An unlimited deployment retention deletes nothing.
			return nil, true
		}
		if days < hostedLongestRetentionCeilingDays {
			days = hostedLongestRetentionCeilingDays
		}
		return []hostedAuditBucket{{name: hostedAuditBucketDefault, days: days}}, true
	}
	var buckets []hostedAuditBucket
	isPaid := map[string]bool{}
	explicit := make([]string, 0, len(paid))
	for _, p := range paid {
		isPaid[p.tenantID] = true
		explicit = append(explicit, p.tenantID)
	}
	if len(paid) > 0 {
		// #5214: one paid bucket per retention, shortest first; each tenant
		// keeps its plan's days (the longest of its plans).
		order, byDays := hostedPaidRetentionBuckets(paid)
		for _, days := range order {
			buckets = append(buckets, hostedAuditBucket{name: hostedAuditBucketPaid, days: days, tenants: byDays[days]})
		}
	}
	if freeDays, ok := hostedFreeRetentionDays(); !ok {
		hostedRetentionUnapplied.WithLabelValues("free_retention_unset").Inc()
		log.Printf("[AuditCleanup] WARNING: %s is missing or not 1-%d; tenants without a subscription keep the deployment retention", hostedFreeRetentionDaysEnv, hostedRetentionCeilingDays)
	} else if registered, rErr := s.registeredHostedTenants(ctx); rErr != nil {
		hostedRetentionUnapplied.WithLabelValues("free_tenants_unreadable").Inc()
		log.Printf("[AuditCleanup] WARNING: the registered Hosted tenants could not be read (%v); tenants without a subscription keep the deployment retention", rErr)
	} else {
		var free []string
		for _, t := range registered {
			if !isPaid[t] {
				free = append(free, t)
			}
		}
		if len(free) > 0 {
			buckets = append(buckets, hostedAuditBucket{name: hostedAuditBucketFree, days: freeDays, tenants: free})
			explicit = append(explicit, free...)
		}
	}
	if deployment > 0 {
		sort.Strings(explicit)
		buckets = append(buckets, hostedAuditBucket{name: hostedAuditBucketDefault, days: deployment, exclude: explicit})
	}
	return buckets, true
}

// registeredHostedTenants lists every Community SaaS registration's tenant
// through the platform-admin pool.
func (s *AuditCleanupService) registeredHostedTenants(ctx context.Context) ([]string, error) {
	if s.retentionAdminDB == nil {
		return nil, fmt.Errorf("no platform-admin pool is wired to read community_saas_registrations")
	}
	rows, err := s.retentionAdminDB.QueryContext(ctx, registeredHostedTenantsSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, fmt.Errorf("scan a registered tenant: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// freeHostedRetentionFor is the free retention a read applies to tenantID, or
// ok false when the tenant is not a registered Hosted tenant, the mode is
// report, or anything needed cannot be read (the caller then keeps its
// previous answer). The caller has already ruled the tenant out of the paid set.
func (s *AuditCleanupService) freeHostedRetentionFor(ctx context.Context, tenantID string) (int, bool) {
	if hostedAuditRetentionMode() != hostedAuditRetentionEnforce || s.retentionAdminDB == nil {
		return 0, false
	}
	days, ok := hostedFreeRetentionDays()
	if !ok {
		return 0, false
	}
	var registered bool
	if err := s.retentionAdminDB.QueryRowContext(ctx, registeredHostedTenantSQL, tenantID).Scan(&registered); err != nil || !registered {
		return 0, false
	}
	return days, true
}

// inHostedAuditStatement runs fn in a short transaction on db with limits
// (hostedAuditDeleteLimits or hostedAuditCountLimits) applied.
func inHostedAuditStatement(ctx context.Context, db *sql.DB, limits string, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, limits); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func countAuditRows(ctx context.Context, db *sql.DB, where string, args []interface{}) (int64, error) {
	var n int64
	err := inHostedAuditStatement(ctx, db, hostedAuditCountLimits, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs WHERE "+where, args...).Scan(&n) //nolint:gosec // where is an in-code constant
	})
	return n, err
}

// deleteAuditRowsInBatches deletes the rows matching where in statements of at
// most hostedAuditDeleteBatch rows until none is left or budget is spent, and
// returns what it deleted and, when the budget ran out, how many rows remain.
func deleteAuditRowsInBatches(ctx context.Context, db *sql.DB, where string, args []interface{}, budget int64) (int64, int64, error) {
	var deleted int64
	for budget > 0 {
		batch := int64(hostedAuditDeleteBatch)
		if batch > budget {
			batch = budget
		}
		var n int64
		err := inHostedAuditStatement(ctx, db, hostedAuditDeleteLimits, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, fmt.Sprintf(hostedAuditBatchDeleteFormat, where, batch, where), args...) //nolint:gosec // in-code constants
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return deleted, 0, err
		}
		deleted += n
		budget -= n
		if n < batch {
			return deleted, 0, nil
		}
	}
	remaining, err := countAuditRows(ctx, db, where, args)
	return deleted, remaining, err
}

// WarnIfHostedFreeRetentionUnset is the boot warning for #4870's settings on a
// Community SaaS orchestrator.
func WarnIfHostedFreeRetentionUnset() {
	if !isCommunitySaasMode() {
		return
	}
	if _, ok := hostedFreeRetentionDays(); !ok {
		log.Printf("⚠️  [AuditCleanup] %s is missing or not 1-%d on this Community SaaS orchestrator: tenants without a subscription keep the deployment retention (#4870)", hostedFreeRetentionDaysEnv, hostedRetentionCeilingDays)
	}
	log.Printf("[AuditCleanup] Hosted audit retention mode: %s (%s)", hostedAuditRetentionMode(), hostedAuditRetentionModeEnv)
}
