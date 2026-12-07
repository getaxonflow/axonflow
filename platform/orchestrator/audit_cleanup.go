// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"

	"axonflow/platform/shared/execution"
)

// AuditCleanupService handles periodic cleanup of expired audit log entries
// and execution history purging based on tier-aware limits from LicenseChecker.
type AuditCleanupService struct {
	db             *sql.DB
	licenseChecker LicenseChecker
	executionRepo  execution.ExecutionRepository

	// #2590 retention executor — see CleanupRetentionGovernedAudits.
	//
	// retentionEnforce gates the irreversible DELETEs for the six
	// config-governed audit tables. When false (the DEFAULT), the executor
	// runs in dry-run mode: it COUNTs the rows it WOULD delete and logs them,
	// but mutates nothing. An operator opts into destructive deletes by
	// setting AXONFLOW_AUDIT_RETENTION_ENFORCE=true.
	retentionEnforce bool

	// retentionAdminDB, when set, is the axonflow_platform_admin (BYPASSRLS)
	// pool used for retention reads/deletes. The retention executor crosses
	// orgs and touches FORCE-RLS surfaces (audit_retention_config mig 101,
	// decision_chain mig 101) that the non-BYPASSRLS axonflow_app_role pool
	// cannot see without per-org SET LOCAL. When nil, the executor falls back
	// to s.db (correct under the legacy master-role posture where RLS is
	// dormant; under app_role it silently misses cross-org/forced rows — the
	// run.go wiring logs a WARNING in that case, mirroring NodeMonitor).
	retentionAdminDB *sql.DB
}

// NewAuditCleanupService creates a new audit cleanup service.
func NewAuditCleanupService(db *sql.DB, licenseChecker LicenseChecker) *AuditCleanupService {
	return &AuditCleanupService{
		db:             db,
		licenseChecker: licenseChecker,
	}
}

// SetExecutionRepo sets the execution repository for execution history purging.
func (s *AuditCleanupService) SetExecutionRepo(repo execution.ExecutionRepository) {
	s.executionRepo = repo
}

// SetRetentionEnforce toggles the #2590 retention executor between dry-run
// (false, default — count-and-log only) and destructive (true — real DELETEs).
func (s *AuditCleanupService) SetRetentionEnforce(enforce bool) {
	s.retentionEnforce = enforce
}

// SetRetentionAdminDB injects the axonflow_platform_admin (BYPASSRLS) pool the
// retention executor uses for cross-org + FORCE-RLS surfaces. Pass nil to fall
// back to the service's primary pool.
func (s *AuditCleanupService) SetRetentionAdminDB(adminDB *sql.DB) {
	s.retentionAdminDB = adminDB
}

// StartCleanupWorker starts a background goroutine that periodically removes
// audit log entries older than the tier-configured retention period.
func (s *AuditCleanupService) StartCleanupWorker(ctx context.Context, interval time.Duration) {
	if interval == 0 {
		interval = 1 * time.Hour
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				log.Println("[AuditCleanup] Cleanup worker stopped")
				return
			case <-ticker.C:
				count, err := s.CleanupExpiredAuditLogs(ctx)
				if err != nil {
					log.Printf("[AuditCleanup] Audit log cleanup error: %v", err)
				} else if count > 0 {
					log.Printf("[AuditCleanup] Cleaned up %d expired audit log entries", count)
				}

				purged, err := s.PurgeExcessExecutionHistory(ctx)
				if err != nil {
					log.Printf("[AuditCleanup] Execution history purge error: %v", err)
				} else if purged > 0 {
					log.Printf("[AuditCleanup] Purged %d excess execution history records", purged)
				}

				// #2590: prune the six config-governed audit tables per
				// audit_retention_config / audit_retention_defaults. Dry-run
				// unless AXONFLOW_AUDIT_RETENTION_ENFORCE=true.
				if results, rErr := s.CleanupRetentionGovernedAudits(ctx); rErr != nil {
					log.Printf("[AuditRetention] retention executor error: %v", rErr)
				} else {
					s.logRetentionResults(results)
				}
			}
		}
	}()

	log.Printf("[AuditCleanup] Started cleanup worker (interval: %v, retention: %d days)",
		interval, s.licenseChecker.AuditRetentionDays())
}

// CleanupExpiredAuditLogs removes audit log entries older than the
// applicable retention period. Returns the total number of deleted rows
// across all tenant buckets.
//
// HOSTED STARTER RETENTION (#4832). A tenant with a PAID Hosted Starter
// subscription (hosted_subscriptions: status active, paid_until in the
// future, the agent's hasHostedPaidEntitlement rule) keeps its audit rows for
// the plan's retention, AXONFLOW_HOSTED_RETENTION_DAYS: the number the agent
// advertises as retention_days in GET /api/v1/billing/status, which the
// Hosted terms name the source of truth for the account's limits. Every other
// tenant (and every row of a deployment with no hosted subscriptions) uses
// the deployment-wide retention from licenseChecker.AuditRetentionDays(). The
// retired Plugin Pro licence rows are never read (#4821).
//
// WHEN THE PLAN'S DAYS CANNOT BE APPLIED on a Community SaaS deployment, a
// paid tenant's rows are never deleted earlier than the plan promises, and
// never kept beyond the published ceiling (hostedRetentionCeilingDays):
//   - AXONFLOW_HOSTED_RETENTION_DAYS missing or invalid: paid tenants are kept
//     for the ceiling;
//   - the paid tenants cannot be read (no platform-admin pool, or the read
//     failed): the default delete removes only rows older than the longer of
//     the deployment retention and the ceiling.
//
// Each is logged and counted on axonflow_audit_cleanup_hosted_retention_unapplied_total.
//
// Implementation: bucket tenants by retention value, run one DELETE per
// bucket. The fallback bucket uses `NOT (tenant_id = ANY(...))` so it cleans
// every audit row that doesn't have an explicit per-tenant policy.
func (s *AuditCleanupService) CleanupExpiredAuditLogs(ctx context.Context) (int64, error) {
	if s.db == nil {
		return 0, nil
	}
	// #4922 / #4870: Community SaaS deletes through the platform-admin pool,
	// by bucket, in report or enforce mode (audit_cleanup_hosted.go).
	if isCommunitySaasMode() {
		return s.cleanupHostedAuditLogs(ctx)
	}

	perTenantBuckets, paidKnown := s.hostedRetentionBuckets(ctx)

	now := time.Now().UTC()
	var totalDeleted int64
	tenantsWithExplicitRetention := make([]string, 0)

	for retentionDays, tenantIDs := range perTenantBuckets {
		if len(tenantIDs) == 0 || retentionDays <= 0 {
			continue
		}
		cutoff := now.AddDate(0, 0, -retentionDays)
		result, dErr := s.db.ExecContext(ctx,
			`DELETE FROM audit_logs WHERE tenant_id = ANY($1) AND timestamp < $2`,
			pq.Array(tenantIDs), cutoff)
		if dErr != nil {
			return totalDeleted, fmt.Errorf("per-tenant audit cleanup (retention=%dd): %w", retentionDays, dErr)
		}
		if n, raErr := result.RowsAffected(); raErr == nil && n > 0 {
			totalDeleted += n
		}
		tenantsWithExplicitRetention = append(tenantsWithExplicitRetention, tenantIDs...)
	}

	// Default bucket — every tenant without an explicit per-tenant policy
	// uses the deployment-wide retention.
	retentionDays := s.licenseChecker.AuditRetentionDays()
	if retentionDays <= 0 {
		return totalDeleted, nil
	}
	if !paidKnown && retentionDays < hostedRetentionCeilingDays {
		// The paid tenants are not known, so none is excluded: the default
		// delete waits for the ceiling, never deleting a paid tenant's row
		// earlier than the plan promises.
		retentionDays = hostedRetentionCeilingDays
	}
	cutoff := now.AddDate(0, 0, -retentionDays)

	if len(tenantsWithExplicitRetention) == 0 {
		result, dErr := s.db.ExecContext(ctx,
			`DELETE FROM audit_logs WHERE timestamp < $1`, cutoff)
		if dErr != nil {
			return totalDeleted, fmt.Errorf("default audit cleanup: %w", dErr)
		}
		if n, raErr := result.RowsAffected(); raErr == nil && n > 0 {
			totalDeleted += n
		}
		return totalDeleted, nil
	}

	result, dErr := s.db.ExecContext(ctx,
		`DELETE FROM audit_logs
		  WHERE timestamp < $1
		    AND (tenant_id IS NULL OR NOT tenant_id = ANY($2))`,
		cutoff, pq.Array(tenantsWithExplicitRetention))
	if dErr != nil {
		return totalDeleted, fmt.Errorf("default audit cleanup (excluding explicit tenants): %w", dErr)
	}
	if n, raErr := result.RowsAffected(); raErr == nil && n > 0 {
		totalDeleted += n
	}
	return totalDeleted, nil
}

// hostedRetentionCeilingDays is the published Hosted Starter audit retention:
// "30-day primary case and audit retention" (getaxonflow.com terms of service
// and privacy policy, Hosted Starter; the community-saas template pins
// HostedRetentionDays to it). A paid tenant's rows are kept for it when the
// configured plan retention cannot be applied, and never longer.
const hostedRetentionCeilingDays = 30

// hostedRetentionDaysEnv is the plan retention the agent advertises as
// retention_days (hostedStarterPlanLimits).
const hostedRetentionDaysEnv = "AXONFLOW_HOSTED_RETENTION_DAYS"

var hostedRetentionUnapplied = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "axonflow_audit_cleanup_hosted_retention_unapplied_total",
	Help: "Audit cleanup runs that could not apply the Hosted Starter plan retention as configured, by reason (retention_days_unset|paid_tenants_unreadable); paid tenants were kept for the published ceiling instead",
}, []string{"reason"})

func init() { _ = prometheus.Register(hostedRetentionUnapplied) }

// hostedRetentionDays is the configured plan retention, or ok false when it is
// missing or not a positive integer. It is CLAMPED to the published ceiling:
// whatever the deployment sets, a paid tenant's rows are never kept longer
// than the published Hosted Starter retention.
func hostedRetentionDays() (int, bool) {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(hostedRetentionDaysEnv)))
	if err != nil || v <= 0 {
		return 0, false
	}
	if v > hostedRetentionCeilingDays {
		v = hostedRetentionCeilingDays
	}
	return v, true
}

// hostedRetentionGraceDays is how long after its paid period ends a tenant
// keeps the plan retention (#4840 R3 ruling): a lapse, or a payment Stripe is
// still retrying, never deletes a paying customer's records at once.
const hostedRetentionGraceDays = 30

// The paid set is the agent's paid rule (hasHostedPaidEntitlement: an
// active Hosted Starter subscription, paid up), widened by the grace window:
// a subscription whose paid period ended less than hostedRetentionGraceDays
// ago keeps the plan retention whatever its status, so a payment Stripe is
// still retrying (past_due), a cancellation or a lapse deletes nothing at
// once. The retired Plugin Pro licence (plugin_user_licenses) earns nothing
// here or in the agent (#4821).
//
// A row with NO paid_until counts as paid while it was updated within the
// grace window (#4931 R3). checkout.session.completed writes a new
// subscription as pending with paid_until NULL, and that upsert REPLACES a
// canceled, past_due, disputed or lapsed row of the same tenant
// (billing/webhook.go applyHostedSubscription). Without this, a customer in
// their grace who starts a new checkout would fall to the Free retention
// until invoice.paid arrives. The rule errs toward keeping: an abandoned
// pending checkout also keeps the plan retention for the grace window.
const paidHostedSubscriptionsSQL = `
		SELECT tenant_id FROM hosted_subscriptions
		 WHERE paid_until > NOW() - make_interval(days => $1)
		    OR (paid_until IS NULL AND updated_at > NOW() - make_interval(days => $1))`

// hostedRetentionBuckets is the per-tenant retention of paid Hosted Starter
// tenants, and whether the paid tenants are known. A deployment that is not
// Community SaaS has no hosted subscriptions: no buckets, known.
func (s *AuditCleanupService) hostedRetentionBuckets(ctx context.Context) (map[int][]string, bool) {
	buckets := map[int][]string{}
	if !isCommunitySaasMode() {
		return buckets, true
	}
	paid, err := s.paidHostedTenants(ctx)
	if err != nil {
		hostedRetentionUnapplied.WithLabelValues("paid_tenants_unreadable").Inc()
		log.Printf("[AuditCleanup] WARNING: the paid Hosted Starter tenants could not be read (%v); no paid tenant's rows are deleted before the published %d-day ceiling", err, hostedRetentionCeilingDays)
		return buckets, false
	}
	if len(paid) == 0 {
		return buckets, true
	}
	days, ok := hostedRetentionDays()
	if !ok {
		hostedRetentionUnapplied.WithLabelValues("retention_days_unset").Inc()
		log.Printf("[AuditCleanup] WARNING: %s is missing or invalid; %d paid Hosted Starter tenant(s) are kept for the published %d-day ceiling", hostedRetentionDaysEnv, len(paid), hostedRetentionCeilingDays)
		days = hostedRetentionCeilingDays
	}
	buckets[days] = paid
	return buckets, true
}

// errHostedSubscriptionsMissing is paidHostedTenants' answer when
// hosted_subscriptions does not exist. The Hosted cleanup deletes nothing on it.
var errHostedSubscriptionsMissing = errors.New("hosted_subscriptions does not exist")

// paidHostedTenants lists the tenants with a paid Hosted Starter subscription,
// through the platform-admin pool: hosted_subscriptions is FORCE RLS per
// tenant, so the app-role pool reads none of another tenant's rows. A
// database without the table (no Community SaaS schema) has none.
func (s *AuditCleanupService) paidHostedTenants(ctx context.Context) ([]string, error) {
	if s.retentionAdminDB == nil {
		return nil, fmt.Errorf("no platform-admin pool is wired to read hosted_subscriptions across tenants")
	}
	seen := map[string]bool{}
	var out []string
	for _, q := range []string{paidHostedSubscriptionsSQL} {
		rows, err := s.retentionAdminDB.QueryContext(ctx, q, hostedRetentionGraceDays)
		if err != nil {
			if isRelationDoesNotExist(err) {
				// #4931 R3: on Community SaaS the table is part of the schema;
				// without it no tenant can be told paid from free, so callers
				// fail closed (errHostedSubscriptionsMissing).
				return nil, fmt.Errorf("%w: %v", errHostedSubscriptionsMissing, err)
			}
			return nil, err
		}
		for rows.Next() {
			var tenantID string
			if err := rows.Scan(&tenantID); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan a paid tenant: %w", err)
			}
			if !seen[tenantID] {
				seen[tenantID] = true
				out = append(out, tenantID)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// retentionDaysFor is the retention a tenant's audit rows are kept for, by the
// rule CleanupExpiredAuditLogs deletes them by: a paid Hosted Starter tenant's
// plan retention (or the ceiling when it is unset), every other tenant's the
// deployment retention, and the longer of the deployment's and the ceiling
// when whether the tenant is paid cannot be read. A tenant reads what it keeps
// (#4840 R3).
func (s *AuditCleanupService) retentionDaysFor(ctx context.Context, tenantID string) int {
	deployment := s.licenseChecker.AuditRetentionDays()
	if !isCommunitySaasMode() || deployment <= 0 {
		return deployment
	}
	paid, err := s.paidHostedTenants(ctx)
	if err != nil {
		if deployment < hostedRetentionCeilingDays {
			return hostedRetentionCeilingDays
		}
		return deployment
	}
	for _, p := range paid {
		if p == tenantID {
			if days, ok := hostedRetentionDays(); ok {
				return days
			}
			return hostedRetentionCeilingDays
		}
	}
	// #4870: a registered tenant without a paid subscription reads back as far
	// as the Free retention keeps its rows, once that retention is enforced.
	if days, ok := s.freeHostedRetentionFor(ctx, tenantID); ok {
		return days
	}
	return hostedDefaultRetentionDays(deployment)
}

// RetentionCutoffFor is the earliest timestamp tenantID's audit reads reach:
// the same per-tenant retention the cleanup applies (retentionDaysFor).
func (s *AuditCleanupService) RetentionCutoffFor(ctx context.Context, tenantID string) time.Time {
	days := s.retentionDaysFor(ctx, tenantID)
	if days <= 0 {
		return time.Time{}
	}
	return time.Now().UTC().AddDate(0, 0, -days)
}

// WarnIfHostedRetentionUnset is the boot warning: a Community SaaS
// orchestrator without the plan retention keeps paid tenants' audit rows for
// the published ceiling rather than the configured plan.
func WarnIfHostedRetentionUnset() {
	if !isCommunitySaasMode() {
		return
	}
	if _, ok := hostedRetentionDays(); !ok {
		log.Printf("⚠️  [AuditCleanup] %s is missing or invalid on this Community SaaS orchestrator: paid Hosted Starter tenants' audit rows are kept for the published %d-day ceiling, not the configured plan (#4832)", hostedRetentionDaysEnv, hostedRetentionCeilingDays)
	}
}

// PurgeExcessExecutionHistory removes execution history records that exceed
// the tier-based MaxExecutionHistory limit per tenant.
func (s *AuditCleanupService) PurgeExcessExecutionHistory(ctx context.Context) (int64, error) {
	if s.executionRepo == nil || s.db == nil {
		return 0, nil
	}

	maxHistory := s.licenseChecker.MaxExecutionHistory()
	if maxHistory <= 0 {
		return 0, nil // unlimited
	}

	// v9 Phase 8 #2384 PR-C1 DoD-closure D-4: PurgeOldest now requires both
	// orgID + tenantID for the WithOrgAndTenantScope wrap (mig 042 RLS).
	// Fetch (org_id, tenant_id) pairs so each PurgeOldest call can pin the
	// right scope. #3039: this outer SELECT is a deliberate cross-tenant
	// enumeration — under axonflow_app_role it read 0 rows through mig 042's
	// USING and the purge silently never fired (unbounded execution-history
	// growth, tier limit unenforced). Route it on the BYPASSRLS retention
	// pool the service already holds; retentionDB() falls back to s.db on
	// deployments without the admin role, where s.db sees everything.
	rows, err := s.retentionDB().QueryContext(ctx, `SELECT DISTINCT org_id, tenant_id FROM execution_history WHERE tenant_id != '' AND org_id != ''`)
	if err != nil {
		return 0, fmt.Errorf("failed to query tenant IDs: %w", err)
	}
	defer rows.Close()

	var totalPurged int64
	for rows.Next() {
		var orgID, tenantID string
		if err := rows.Scan(&orgID, &tenantID); err != nil {
			continue
		}
		purged, err := s.executionRepo.PurgeOldest(ctx, orgID, tenantID, maxHistory)
		if err != nil {
			log.Printf("[AuditCleanup] Failed to purge execution history for tenant %s (org %s): %v", tenantID, orgID, err)
			continue
		}
		totalPurged += purged
	}

	return totalPurged, nil
}

// =============================================================================
// #2590 — config-governed audit retention executor
// =============================================================================
//
// Background. Migration 026 created `audit_retention_config` /
// `audit_retention_defaults` and a PL/pgSQL `cleanup_expired_audit_records()`,
// but (a) that function only ever archived/deleted `policy_violations`, and
// (b) nothing in the codebase ever invokes it. The audit/decision-log northstar
// design (axonflow-internal-docs AUDIT_LOG_NORTHSTAR.md; epic #2585) inventoried
// the gap: SIX tables carry a retention config row but have NO executing
// archive/delete branch — so their data is retained indefinitely past the
// configured window. That is a live compliance exposure (UU PDP / DPA deletion
// obligations, GDPR-style erasure): any "we delete after N days" commitment is
// unenforced. See #2590.
//
// `audit_logs` (the canonical decision surface) already has the tier-based Go
// worker above; `policy_violations` has the (uncalled) SQL-function branch and
// is tracked separately under the northstar Phase-3 convergence. This executor
// closes the gap for exactly the six tables named in the design doc.
//
// Design choices, deliberately conservative because deletion is irreversible:
//   - Dry-run by DEFAULT. Real DELETEs require an explicit operator opt-in
//     (AXONFLOW_AUDIT_RETENTION_ENFORCE=true). Dry-run COUNTs the exact same
//     predicate it would DELETE, so the logged "would delete" count equals the
//     eventual delete count.
//   - Effective retention per (org, table) follows get_effective_retention_days()
//     — an ACTIVE per-org override in audit_retention_config wins; otherwise the
//     system default in audit_retention_defaults; otherwise the 1825-day (5y
//     SEBI) floor; inactive override rows are ignored (org uses the default),
//     never treated as "keep forever" — BUT WITH a regulatory floor clamp the
//     SQL function lacks: the effective window is max(override, floor) where the
//     floor is the data_type's mandated default (1825d SEBI / 2555d EU AI Act).
//     An override may only EXTEND retention beyond the floor, never shorten it,
//     so the executor can NEVER delete a row still inside its mandated retention
//     window. (The SQL source has the same unclamped gap — follow-up.)
//   - Per-table column metadata is explicit (see retentionGovernedTables) because
//     the tables disagree on their age column: agent/orchestrator audit logs key
//     on `timestamp`, the rest on `created_at`. Using the wrong column would
//     delete by the wrong clock.
//   - RLS-safe: reads/deletes route through the BYPASSRLS admin pool when wired
//     (retentionAdminDB); explicit `org_id = ...` / `org_id <> ANY(...)` scoping
//     provides the isolation. Without the admin pool the executor still prunes
//     the org-unscoped tables; FORCE-RLS surfaces (audit_retention_config reads,
//     decision_chain) just go unseen under app_role — run.go logs that.
//
// NOTE: this executor performs hard DELETEs (no archive-to-cold-storage). For
// the deletion/erasure obligations that motivate #2590 that is the correct
// posture — archiving would *preserve* the data and defeat the obligation.
// Archive-before-delete for SEBI-style preservation remains a northstar Phase-3
// concern, decoupled from the deletion bug fixed here.

// EnvAuditRetentionEnforce gates the destructive path of the retention executor.
// Unset / falsy ⇒ dry-run (count + log only). Truthy ⇒ real DELETEs.
const EnvAuditRetentionEnforce = "AXONFLOW_AUDIT_RETENTION_ENFORCE"

// defaultRetentionDaysFallback is the ultimate fallback when neither an org
// override nor a system default exists for a data_type. Matches the 1825-day
// (5-year SEBI) floor in get_effective_retention_days() (migration 026).
const defaultRetentionDaysFallback = 1825

// retentionGovernedTable describes one of the six config-governed audit tables:
// its physical name, the column used as the age cutoff, and the org-scoping
// column (empty when the table has none, e.g. gateway_contexts, which is
// client_id-keyed). `dataType` is the audit_retention_config / _defaults key.
type retentionGovernedTable struct {
	dataType  string
	table     string
	tsColumn  string
	orgColumn string // "" when the table has no org/tenant column
	// optional: the table exists only in some migration sets (an Enterprise
	// migration); where it is absent the pass skips it rather than failing
	// every table after it.
	optional bool
}

// retentionGovernedTables is the SIX tables that #2585 / #2590 found configured
// but not executing. Column names verified against migrations/core:
//
//	agent_audit_logs        011 — ts `timestamp`,  org_id nullable
//	orchestrator_audit_logs 011 — ts `timestamp`,  org_id nullable
//	llm_call_audits         020 — ts `created_at`, org_id nullable (added mig 089)
//	gateway_contexts        020 — ts `created_at`, NO org column (client_id-keyed)
//	decision_chain          025 — ts `created_at`, org_id NOT NULL (FORCE RLS mig 101)
//	hitl_approval_history    025 — ts `created_at`, org_id NOT NULL (data_type "hitl_oversight")
//
// policy_violations and audit_logs are intentionally absent (handled elsewhere).
var retentionGovernedTables = []retentionGovernedTable{
	{dataType: "agent_audit_logs", table: "agent_audit_logs", tsColumn: "timestamp", orgColumn: "org_id"},
	{dataType: "orchestrator_audit_logs", table: "orchestrator_audit_logs", tsColumn: "timestamp", orgColumn: "org_id"},
	{dataType: "llm_call_audits", table: "llm_call_audits", tsColumn: "created_at", orgColumn: "org_id"},
	{dataType: "gateway_contexts", table: "gateway_contexts", tsColumn: "created_at", orgColumn: ""},
	{dataType: "decision_chain", table: "decision_chain", tsColumn: "created_at", orgColumn: "org_id"},
	{dataType: "hitl_oversight", table: "hitl_approval_history", tsColumn: "created_at", orgColumn: "org_id"},
	// ADR-077 section 8: a transcript record follows the organization's
	// audit retention (the orchestrator audit data type, its default and its
	// per-org overrides). enterprise/181 only, hence optional.
	{dataType: "orchestrator_audit_logs", table: "media_transcripts", tsColumn: "created_at", orgColumn: "org_id", optional: true},
}

// RetentionPruneResult reports the outcome for one governed table.
type RetentionPruneResult struct {
	DataType string
	Table    string
	Enforced bool  // false ⇒ dry-run (Rows is "would delete"); true ⇒ Rows actually deleted
	Rows     int64 // rows deleted (enforce) or that would be deleted (dry-run)
}

// auditRetentionEnforceEnabled reports whether destructive retention deletes are
// enabled via AXONFLOW_AUDIT_RETENTION_ENFORCE. Default (unset/falsy) is dry-run.
func auditRetentionEnforceEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvAuditRetentionEnforce))) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// retentionDB returns the pool the executor should use: the BYPASSRLS admin pool
// when wired, otherwise the service's primary pool.
func (s *AuditCleanupService) retentionDB() *sql.DB {
	if s.retentionAdminDB != nil {
		return s.retentionAdminDB
	}
	return s.db
}

// CleanupRetentionGovernedAudits prunes the six config-governed audit tables per
// their effective retention. In dry-run mode (the default) it COUNTs and returns
// the rows it WOULD delete without mutating anything; in enforce mode it DELETEs
// them. Returns one RetentionPruneResult per governed table (the slice is in the
// canonical order even when a table contributes zero rows).
func (s *AuditCleanupService) CleanupRetentionGovernedAudits(ctx context.Context) ([]RetentionPruneResult, error) {
	if s.db == nil {
		return nil, nil
	}

	db := s.retentionDB()
	enforce := s.retentionEnforce
	now := time.Now().UTC()

	results := make([]RetentionPruneResult, 0, len(retentionGovernedTables))
	for _, rt := range retentionGovernedTables {
		defaultDays, err := s.effectiveRetentionDefault(ctx, db, rt.dataType)
		if err != nil {
			return results, fmt.Errorf("retention default for %s: %w", rt.dataType, err)
		}

		overrides, err := s.loadActiveRetentionOverrides(ctx, db, rt.dataType)
		if err != nil {
			return results, fmt.Errorf("retention overrides for %s: %w", rt.dataType, err)
		}

		var tableRows int64
		tableAbsent := false

		// Per-org overrides — only meaningful for org-scoped tables.
		// overrideOrgs is every override org (used to EXCLUDE them from the
		// default bucket, even when skipped, so their data is never
		// over-deleted). prunedOverrideOrgs is the subset this pass actually
		// pruned — used to advance last_cleanup_at at the right (org, data_type)
		// grain in the pathological no-default case (see advanceLastCleanup).
		overrideOrgs := make([]string, 0, len(overrides))
		prunedOverrideOrgs := make([]string, 0, len(overrides))
		if rt.orgColumn != "" {
			for orgID, days := range overrides {
				overrideOrgs = append(overrideOrgs, orgID)

				// Regulatory floor clamp. All six governed tables are
				// SEBI / EU-AI-Act audit surfaces; their audit_retention_defaults
				// value IS the mandated minimum (1825d SEBI / 2555d EU AI Act).
				// A per-org override may only EXTEND retention beyond that floor,
				// never shorten below it — so an aggressive override can NEVER
				// erase records still inside a mandated retention window. UU PDP
				// erasure resumes the instant the floor passes. (Without this,
				// a 30-day override would delete 5-year-mandated rows. The SQL
				// source get_effective_retention_days() in migration 026 has the
				// identical unclamped gap — tracked as a follow-up.)
				effDays := max(days, defaultDays)
				if effDays != days {
					log.Printf("[AuditRetention] %s: org %q override %dd is below the %dd regulatory floor — clamping to floor", rt.dataType, orgID, days, defaultDays)
				}
				if effDays <= 0 {
					// Both override and floor non-positive (no default seeded and a
					// non-positive override). Nothing to prune; keep the org
					// excluded from the default bucket so its data is preserved,
					// never over-deleted.
					log.Printf("[AuditRetention] %s: org %q has non-positive effective retention — skipping prune", rt.dataType, orgID)
					continue
				}
				cutoff := now.AddDate(0, 0, -effDays)
				whereSQL := fmt.Sprintf("%s = $1 AND %s < $2", rt.orgColumn, rt.tsColumn)
				n, err := s.execRetention(ctx, db, rt.table, whereSQL, []interface{}{orgID, cutoff}, enforce)
				if err != nil && rt.optional && isRelationDoesNotExist(err) {
					tableAbsent = true
					break
				}
				if err != nil {
					return results, fmt.Errorf("%s prune (org=%s): %w", rt.table, orgID, err)
				}
				tableRows += n
				prunedOverrideOrgs = append(prunedOverrideOrgs, orgID)
			}
		} else if len(overrides) > 0 {
			// gateway_contexts has no org column, so per-org overrides cannot be
			// scoped. Apply the default window globally and say so loudly.
			log.Printf("[AuditRetention] %s: %d per-org override(s) configured but %s has no org column — overrides cannot be honored; applying default %dd globally",
				rt.dataType, len(overrides), rt.table, defaultDays)
		}

		// Default bucket — every org without an active override.
		if defaultDays > 0 {
			cutoff := now.AddDate(0, 0, -defaultDays)
			var whereSQL string
			var args []interface{}
			if rt.orgColumn != "" && len(overrideOrgs) > 0 {
				// NULL-safe exclusion: rows with NULL org_id have no override, so
				// they belong to the default bucket and ARE pruned.
				whereSQL = fmt.Sprintf("%s < $1 AND (%s IS NULL OR NOT %s = ANY($2))", rt.tsColumn, rt.orgColumn, rt.orgColumn)
				args = []interface{}{cutoff, pq.Array(overrideOrgs)}
			} else {
				whereSQL = fmt.Sprintf("%s < $1", rt.tsColumn)
				args = []interface{}{cutoff}
			}
			if !tableAbsent {
				n, err := s.execRetention(ctx, db, rt.table, whereSQL, args, enforce)
				if err != nil && rt.optional && isRelationDoesNotExist(err) {
					tableAbsent = true
				} else if err != nil {
					return results, fmt.Errorf("%s prune (default): %w", rt.table, err)
				} else {
					tableRows += n
				}
			}
		}
		if tableAbsent {
			// An optional table this deployment's migrations do not create:
			// nothing to prune, and no claim that cleanup ran.
			continue
		}

		// #2661: advance audit_retention_config.last_cleanup_at for the config
		// row(s) whose data this pass just pruned, replicating the dead PL/pgSQL
		// (migration 026 line 254) so SEBI's retention-posture export
		// (sebi_audit_export_service.go: COALESCE(last_cleanup_at, '1970-01-01'))
		// reads a fresh timestamp instead of a perpetually-stale 1970 sentinel.
		// Only in enforce mode: a dry-run mutates nothing, so claiming "cleanup
		// ran" would itself misrepresent posture. Runs after a successful prune
		// of this data_type (any earlier error already returned).
		if enforce {
			if err := s.advanceLastCleanup(ctx, db, rt.dataType, defaultDays, prunedOverrideOrgs); err != nil {
				return results, fmt.Errorf("%s advance last_cleanup_at: %w", rt.table, err)
			}
		}

		results = append(results, RetentionPruneResult{
			DataType: rt.dataType,
			Table:    rt.table,
			Enforced: enforce,
			Rows:     tableRows,
		})
	}

	return results, nil
}

// execRetention runs the retention predicate against `table`: a DELETE in
// enforce mode, a COUNT in dry-run mode. Both use the identical WHERE so the
// dry-run count equals the eventual delete count. `table` and `whereSQL` are
// built only from in-code constants (table/column names from
// retentionGovernedTables), never caller input — safe from injection; `args`
// carry the values.
func (s *AuditCleanupService) execRetention(ctx context.Context, db *sql.DB, table, whereSQL string, args []interface{}, enforce bool) (int64, error) {
	if enforce {
		result, err := db.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+whereSQL, args...) //nolint:gosec // table/where are in-code constants
		if err != nil {
			return 0, err
		}
		n, raErr := result.RowsAffected()
		if raErr != nil {
			return 0, nil
		}
		return n, nil
	}

	var n int64
	err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE "+whereSQL, args...).Scan(&n) //nolint:gosec // table/where are in-code constants
	if err != nil {
		return 0, err
	}
	return n, nil
}

// advanceLastCleanup writes CURRENT_TIMESTAMP into
// audit_retention_config.last_cleanup_at for the config rows of dataType whose
// underlying data this pass actually pruned, mirroring the dead PL/pgSQL
// cleanup_expired_audit_records() (migration 026 line 254). Caller invokes it
// only in enforce mode — a dry-run never advances the timestamp.
//
// Grain is per (org, data_type), the schema's UNIQUE key:
//   - When the default bucket ran (defaultDays > 0) the two prune buckets
//     together cover EVERY org's data for this data_type — active-override orgs
//     in the scoped step, all others (including inactive-override and
//     no-config orgs) in the default bucket. So every config row for the
//     data_type legitimately had cleanup run and is advanced with one
//     data_type-scoped UPDATE — closely matching the legacy function, which
//     iterated organizations and advanced each existing config row. (The
//     blanket form also touches config rows for orgs no longer in
//     organizations — orphaned config — which the legacy organizations-join
//     skipped; harmless, since no live org reads an orphan row.)
//   - In the pathological no-default case (defaultDays <= 0, e.g. a 0/negative
//     row seeded in audit_retention_defaults) the default bucket was skipped,
//     so ONLY the orgs with a positive active override were pruned — advance
//     just those rows, never a blanket update.
//
// Touches only last_cleanup_at (not updated_at), matching the legacy semantics.
// Tolerant of a missing audit_retention_config table (self-hosted without
// migration 026): a relation-does-not-exist error is swallowed, mirroring the
// read-side degradation in loadActiveRetentionOverrides.
func (s *AuditCleanupService) advanceLastCleanup(ctx context.Context, db *sql.DB, dataType string, defaultDays int, prunedOverrideOrgs []string) error {
	var err error
	switch {
	case defaultDays > 0:
		_, err = db.ExecContext(ctx,
			`UPDATE audit_retention_config SET last_cleanup_at = CURRENT_TIMESTAMP WHERE data_type = $1`,
			dataType)
	case len(prunedOverrideOrgs) > 0:
		_, err = db.ExecContext(ctx,
			`UPDATE audit_retention_config SET last_cleanup_at = CURRENT_TIMESTAMP WHERE data_type = $1 AND org_id = ANY($2)`,
			dataType, pq.Array(prunedOverrideOrgs))
	default:
		// Nothing was pruned for this data_type (no default window AND no
		// positive override) — leave last_cleanup_at untouched so the export
		// truthfully shows no cleanup occurred.
		return nil
	}
	if err != nil && !isRelationDoesNotExist(err) {
		return err
	}
	return nil
}

// effectiveRetentionDefault returns the system-default retention (days) for a
// data_type from audit_retention_defaults, falling back to the 1825-day floor
// when there is no row or the table is absent (self-hosted without mig 026).
func (s *AuditCleanupService) effectiveRetentionDefault(ctx context.Context, db *sql.DB, dataType string) (int, error) {
	var days int
	err := db.QueryRowContext(ctx,
		`SELECT retention_days FROM audit_retention_defaults WHERE data_type = $1`, dataType).Scan(&days)
	switch {
	case err == sql.ErrNoRows:
		return defaultRetentionDaysFallback, nil
	case err != nil && isRelationDoesNotExist(err):
		return defaultRetentionDaysFallback, nil
	case err != nil:
		return 0, err
	}
	return days, nil
}

// loadActiveRetentionOverrides returns org_id → retention_days for the ACTIVE
// audit_retention_config rows of a data_type (matching the is_active=true gate
// of get_effective_retention_days). Returns an empty map when the table is
// absent. Under app_role without the admin pool this FORCE-RLS table yields no
// rows (no org context) — a safe degradation: every org uses the default.
func (s *AuditCleanupService) loadActiveRetentionOverrides(ctx context.Context, db *sql.DB, dataType string) (map[string]int, error) {
	overrides := map[string]int{}
	rows, err := db.QueryContext(ctx,
		`SELECT org_id, retention_days FROM audit_retention_config WHERE data_type = $1 AND is_active = true`, dataType)
	if err != nil {
		if isRelationDoesNotExist(err) {
			return overrides, nil
		}
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var orgID string
		var days int
		if scanErr := rows.Scan(&orgID, &days); scanErr != nil {
			return nil, fmt.Errorf("scan audit_retention_config row: %w", scanErr)
		}
		overrides[orgID] = days
	}
	return overrides, rows.Err()
}

// logRetentionResults emits a concise summary of a retention pass.
func (s *AuditCleanupService) logRetentionResults(results []RetentionPruneResult) {
	var total int64
	for _, r := range results {
		total += r.Rows
	}
	if total == 0 {
		return
	}
	verb := "would delete (dry-run)"
	if s.retentionEnforce {
		verb = "deleted"
	}
	log.Printf("[AuditRetention] %s %d expired audit row(s) across %d governed table(s)", verb, total, len(results))
	for _, r := range results {
		if r.Rows > 0 {
			log.Printf("[AuditRetention]   %s: %d", r.Table, r.Rows)
		}
	}
}

// isRelationDoesNotExist reports whether err is the postgres "relation does not
// exist" error (SQLSTATE 42P01) for ANY table — used by the retention executor so
// a self-hosted build missing migration 026 degrades to defaults instead of
// erroring.
func isRelationDoesNotExist(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "does not exist") &&
		(strings.Contains(msg, "42P01") || strings.Contains(msg, "relation"))
}
