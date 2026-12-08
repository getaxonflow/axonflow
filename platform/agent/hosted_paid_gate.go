// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lib/pq"

	"axonflow/platform/agent/rls"
	"axonflow/platform/shared/capabilityresolution"
	logutil "axonflow/platform/shared/logger"
)

const hostedCheckoutPath = "/api/v1/billing/checkout"
const hostedBillingStatusPath = "/api/v1/billing/status"
const hostedBillingPortalPath = "/api/v1/billing/portal"

const hostedMeteringBodyLimit = 16 << 20
const hostedPublicBaseURLEnv = "AXONFLOW_HOSTED_PUBLIC_BASE_URL"
const hostedPortalPublicBaseURLEnv = "AXONFLOW_HOSTED_PORTAL_PUBLIC_BASE_URL"

var errHostedEventIDConflict = errors.New("hosted event ID was already used for a different request")
var errHostedMinuteLimitReached = errors.New("hosted per-minute governance limit reached")

const (
	hostedSecurityAcceptanceEnv        = "AXONFLOW_HOSTED_SECURITY_ACCEPTANCE"
	hostedOutcomeWorkflowAcceptanceEnv = "AXONFLOW_HOSTED_WORKFLOW_ACCEPTANCE"
	hostedFinCrimeAcceptanceEnv        = "AXONFLOW_HOSTED_FINCRIME_ACCEPTANCE"
	hostedModuleCapabilitiesEnv        = "AXONFLOW_HOSTED_MODULE_CAPABILITIES"
)

// hostedKnownModules are the module capabilities a Hosted deployment may
// configure, in the canonical order the plan lists them.
var hostedKnownModules = []string{
	capabilityresolution.FinCrimeModuleID,
	capabilityresolution.PaymentExceptionModuleID,
	capabilityresolution.SupportRefundModuleID,
}

// hostedStarterSellableModules are the modules Hosted Starter can be sold
// with: the outcome workflow modules (#4486), each independently. A deployment
// is launch-ready with any nonempty set of them (the template's contract:
// paid enforcement never forces independently sold modules into a pair).
// FinCrime is NOT part of the Hosted Starter offer (it is not sold on Hosted;
// #4611 gates its own rollout), so it never makes a deployment launch-ready
// and its acceptance never gates the launch. A deployment that also configures
// FinCrime is launch-ready only when FinCrime's own acceptance holds, so the
// plan never advertises a module that cannot run.
var hostedStarterSellableModules = []string{
	capabilityresolution.PaymentExceptionModuleID,
	capabilityresolution.SupportRefundModuleID,
}

// hostedStarterLimits is a plan's configured price and limits; the name is
// kept from when Hosted Starter was the only plan (#5214: every plan has them,
// hostedPlanLimitsFor).
type hostedStarterLimits = hostedPlanLimits

func hostedPaidLaunchReady() bool {
	if os.Getenv(hostedSecurityAcceptanceEnv) != "4488" ||
		os.Getenv(hostedOutcomeWorkflowAcceptanceEnv) != "4486" {
		return false
	}
	if _, err := hostedPublicBaseURL(); err != nil {
		return false
	}
	if _, err := hostedPortalPublicBaseURL(); err != nil {
		return false
	}
	// #4766: the meter fingerprints with a key or not at all.
	if !hostedMeterKeyConfigured() {
		return false
	}
	modules, err := hostedConfiguredModules()
	if err != nil {
		return false
	}
	sellable := false
	for _, module := range modules {
		// Every advertised module must be one that can run.
		if !hostedModuleConfiguredIntent(module) {
			return false
		}
		for _, candidate := range hostedStarterSellableModules {
			if module == candidate {
				sellable = true
			}
		}
	}
	return sellable
}

// hostedModuleConfiguredIntent reports only that an operator has declared an
// issue-scoped intent to configure a module. It is not deployment readiness:
// the signed manifest, immutable artifact, health and readiness procedure have
// not been verified here. It never grants a tenant the module.
func hostedModuleConfiguredIntent(module string) bool {
	if os.Getenv(hostedSecurityAcceptanceEnv) != "4488" {
		return false
	}
	switch module {
	case capabilityresolution.FinCrimeModuleID:
		if os.Getenv(hostedFinCrimeAcceptanceEnv) != "4611" {
			return false
		}
	case capabilityresolution.PaymentExceptionModuleID, capabilityresolution.SupportRefundModuleID:
		if os.Getenv(hostedOutcomeWorkflowAcceptanceEnv) != "4486" {
			return false
		}
	default:
		return false
	}
	modules, err := hostedConfiguredModules()
	if err != nil {
		return false
	}
	for _, configured := range modules {
		if configured == module {
			return true
		}
	}
	return false
}

// hostedPublicBaseURL is the single public origin for paid-action links,
// Checkout redirects, recovery links, and billing Portal returns. Requiring an
// HTTPS origin prevents staging from silently sending a tenant to production.
func hostedPublicBaseURL() (string, error) {
	return hostedHTTPSOrigin(hostedPublicBaseURLEnv)
}

func hostedPortalPublicBaseURL() (string, error) {
	return hostedHTTPSOrigin(hostedPortalPublicBaseURLEnv)
}

func hostedHTTPSOrigin(envName string) (string, error) {
	raw := strings.TrimRight(strings.TrimSpace(os.Getenv(envName)), "/")
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New(envName + " must be an HTTPS origin")
	}
	return raw, nil
}

func communitySaasPublicEndpoint() string {
	if endpoint, err := hostedPublicBaseURL(); err == nil {
		return endpoint
	}
	return communitySaasTryEndpoint
}

// hostedConfiguredModules parses the server-side capability set advertised by
// Hosted Starter. Keeping this distinct from the paid subscription prevents a
// payment row from silently authorizing a module whose routes or isolation
// proof have not shipped. The canonical order also makes the public plan stable.
func hostedConfiguredModules() ([]string, error) {
	known := make(map[string]struct{}, len(hostedKnownModules))
	for _, module := range hostedKnownModules {
		known[module] = struct{}{}
	}
	configured := map[string]struct{}{}
	for _, raw := range strings.Split(os.Getenv(hostedModuleCapabilitiesEnv), ",") {
		module := strings.TrimSpace(raw)
		if module == "" {
			continue
		}
		if _, ok := known[module]; !ok {
			return nil, errors.New("unknown hosted module capability: " + module)
		}
		configured[module] = struct{}{}
	}
	modules := make([]string, 0, len(configured))
	for _, module := range hostedKnownModules {
		if _, ok := configured[module]; ok {
			modules = append(modules, module)
		}
	}
	return modules, nil
}

// hostedStarterPlanLimits is Hosted Starter's configured price and limits
// (hostedPlanLimitsFor). Hosted Starter must be configured for the paid
// launch; Team and Scale are offered when theirs are.
func hostedStarterPlanLimits() (hostedStarterLimits, error) {
	return hostedPlanLimitsFor(hostedPlanStarter)
}

// hostedPaidGateApplies gives operators a stable tenant cohort and an
// immediate rollback switch. The default is off until the migration starts.
func hostedPaidGateApplies(tenantID string) bool {
	if os.Getenv("AXONFLOW_HOSTED_PAID_GATE") != "enforce" {
		return false
	}
	percent, err := strconv.Atoi(os.Getenv("AXONFLOW_HOSTED_PAID_GATE_PERCENT"))
	if err != nil || percent <= 0 {
		return false
	}
	if percent >= 100 {
		return true
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(tenantID))
	return int(h.Sum32()%100) < percent
}

// hostedPaidGateAppliesToTenant makes paid-first mandatory for registrations
// created after the operator's migration cutoff. The percentage cohort then
// applies only to older tenants, so registering a new tenant cannot evade a
// partial migration rollout.
func hostedPaidGateAppliesToTenant(ctx context.Context, db *sql.DB, tenantID string) (bool, error) {
	if os.Getenv("AXONFLOW_HOSTED_PAID_GATE") != "enforce" {
		return false, nil
	}
	if hostedPaidGateApplies(tenantID) {
		return true, nil
	}
	cutoffRaw := strings.TrimSpace(os.Getenv("AXONFLOW_HOSTED_PAID_REQUIRED_AFTER"))
	if cutoffRaw != "" {
		cutoff, err := time.Parse(time.RFC3339, cutoffRaw)
		if err != nil {
			return false, errors.New("AXONFLOW_HOSTED_PAID_REQUIRED_AFTER must be RFC3339")
		}
		if db == nil {
			return false, errors.New("hosted paid rollout database unavailable")
		}
		var createdAt time.Time
		if err := rls.WithOrgScope(ctx, db, tenantID, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT created_at FROM community_saas_registrations WHERE tenant_id = $1`, tenantID).Scan(&createdAt)
		}); err != nil {
			return false, err
		}
		if !createdAt.Before(cutoff) {
			return true, nil
		}
	}
	// #5177: an operator-issued plan grant in force brings its tenant inside
	// the gate whatever its cohort, so it is metered against the grant rather
	// than as Free. An active paid subscription does the same: a tenant that
	// registered before the cutoff and then bought Starter, Team or Scale is
	// metered against the plan it pays for, not as Free or legacy. With no
	// database there is nothing to read; a plan only ever adds access, so its
	// absence here is the conservative answer.
	if db == nil {
		return false, nil
	}
	return hostedTenantHasPaidPlan(ctx, db, tenantID)
}

// Checkout and account status stay available after a tenant's paid term ends.
// These paths do not execute governance and authenticate the Basic credential
// in their own handlers.
func isHostedBillingManagementPath(r *http.Request) bool {
	return r.URL.Path == hostedCheckoutPath || r.URL.Path == hostedBillingStatusPath || r.URL.Path == hostedBillingPortalPath
}

func hostedPaymentRequiredError(tenantID string) *CommunitySaasAuthError {
	baseURL, _ := hostedPublicBaseURL()
	return &CommunitySaasAuthError{
		StatusCode:  http.StatusPaymentRequired,
		Code:        "hosted_payment_required",
		Message:     "Hosted governance requires an active paid plan. Create checkout with POST " + hostedCheckoutPath + ". Self-hosted Community remains free.",
		CheckoutURL: baseURL + hostedCheckoutPath,
		TenantID:    tenantID,
	}
}

func hostedLaunchUnavailableError() *CommunitySaasAuthError {
	return &CommunitySaasAuthError{
		StatusCode: http.StatusServiceUnavailable,
		Code:       "hosted_paid_launch_not_accepted",
		Message:    "Hosted paid workflows are not available until the #4488 security and #4486 workflow acceptance gates pass.",
	}
}

func writeHostedPaymentRequired(w http.ResponseWriter, checkoutURL, tenantID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Axonflow-Checkout-URL", checkoutURL)
	w.WriteHeader(http.StatusPaymentRequired)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":           "hosted_payment_required",
		"message":         "Hosted governance requires an active paid plan.",
		"checkout_url":    checkoutURL,
		"checkout_method": http.MethodPost,
		"tenant_id":       tenantID,
	})
}

// writeHostedMonthlyLimitReached answers a paid tenant at its monthly limit
// with the at-limit envelope (hosted_limit_envelope.go). The fields the
// shipped plugins key on are unchanged: 429, X-Axonflow-Tier-Limit, error and
// limit_type monthly_governed_events.
func writeHostedMonthlyLimitReached(w http.ResponseWriter, envelope *hostedLimitEnvelope) {
	w.Header().Set("Content-Type", "application/json")
	limitType := "monthly_governed_events"
	body := map[string]any{
		"error":      "hosted_monthly_limit_reached",
		"message":    "Monthly hosted governance allowance reached.",
		"limit_type": limitType,
	}
	if envelope != nil {
		limitType = envelope.LimitType
		body = hostedLimitBody(*envelope)
		// #5215: the Free daily limit re-probes within minutes, so an
		// upgrade is seen promptly.
		if envelope.isFreeDaily() {
			w.Header().Set("Retry-After", "300")
		}
	}
	w.Header().Set("X-Axonflow-Tier-Limit", limitType)
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(body)
}

// writeHostedLimitReachedWorkWaits is writeHostedMonthlyLimitReached on a
// route where AxonFlow runs the work itself: the same wire fields, with the
// message saying the request was not run (hostedLimitEnvelope.WorkWaits).
func writeHostedLimitReachedWorkWaits(w http.ResponseWriter, envelope *hostedLimitEnvelope) {
	if envelope != nil {
		waits := *envelope
		waits.WorkWaits = true
		envelope = &waits
	}
	writeHostedMonthlyLimitReached(w, envelope)
}

// writeHostedEventRefusal answers the three event-ID refusals (#4809) with a
// stable machine-readable code beside the message, so a client can tell "send
// a new event ID" from "you reused an ID for another request" without
// matching prose. It writes nothing and returns false for any other code.
func writeHostedEventRefusal(w http.ResponseWriter, code, message string) bool {
	switch code {
	case "hosted_event_already_processed", "hosted_event_id_conflict", "hosted_event_id_unverifiable":
	default:
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   code,
		"message": message,
	})
	return true
}

// Keep the management bypass exact. A prefix match would let an attacker
// append arbitrary path segments to turn a governed route into a free route.
func isHostedGovernanceRequest(r *http.Request) bool {
	return !isHostedBillingManagementPath(r) && !strings.HasPrefix(r.URL.Path, "/health")
}

// isMeteredHostedGovernanceRequest reports whether the Hosted paid gate
// reserves a governed event for this request: the route census
// (hosted_route_census.go) classes it execution or evaluation. A request no
// census entry matches is not metered; TestHostedRouteCensusCoversEveryRoute
// is what keeps every reachable route classified (#4835).
func isMeteredHostedGovernanceRequest(r *http.Request) bool {
	return hostedMeterClassFor(r.Method, r.URL.Path).metered()
}

// hostedReplayPolicyForRequest is the replay policy of a metered request
// (#4809, #4835): an execution route runs work (a model, a connector, a tool,
// or the next plan step), so its exact replay is refused; an evaluation route
// evaluates policy only, so its replay is answered again.
func hostedReplayPolicyForRequest(r *http.Request) hostedReplayPolicy {
	if hostedMeterClassFor(r.Method, r.URL.Path) == hostedClassExecution {
		return hostedReplayRefused
	}
	return hostedReplayIdempotent
}

func hostedMonthlyAllowance() int64 {
	value, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("AXONFLOW_HOSTED_INCLUDED_EVENTS")), 10, 64)
	return value
}

// hostedEventIDMaxBytes is the width of hosted_governance_events.event_id.
const hostedEventIDMaxBytes = 255

// hostedEventKey is the stored identity of a caller's event ID. An ID of at
// most 255 bytes is stored byte for byte, so rows written before #4809 still
// match. A longer ID is stored as a keyed hash of the WHOLE ID (#4809): the
// old truncation made two distinct long IDs that share a 255-byte prefix the
// same event. During a meter-key rotation the previous key's derivation is an
// alternate, so a long ID first seen before the rotation still finds its row.
type hostedEventKey struct {
	current    string
	alternates []string
}

func (k hostedEventKey) candidates() []string {
	return append([]string{k.current}, k.alternates...)
}

const hostedEventIDDerivedTag = "hk"

func hostedEventKeyOf(raw string) (hostedEventKey, error) {
	if len(raw) <= hostedEventIDMaxBytes {
		return hostedEventKey{current: raw}, nil
	}
	current, previous, err := hostedMeterKeys()
	if err != nil {
		return hostedEventKey{}, err
	}
	// Not keyedref.Key.Ref: this stored form has no zero byte after the raw
	// id, so it is built from the unframed Sum (pinned by the golden test).
	derive := func(k hostedMeterKey) string {
		return hostedEventIDDerivedTag + ":" + k.ID() + ":" + hex.EncodeToString(k.Sum([]byte("hosted-event-id"), []byte{0}, []byte(raw))[:24])
	}
	key := hostedEventKey{current: derive(current)}
	if previous != nil {
		key.alternates = []string{derive(*previous)}
	}
	return key, nil
}

// hostedEventID resolves the caller's event ID (X-Axonflow-Event-ID, then
// X-Request-ID) or mints a random one, then derives its stored identity.
func hostedEventID(r *http.Request) (hostedEventKey, error) {
	for _, header := range []string{"X-Axonflow-Event-ID", "X-Request-ID"} {
		if value := strings.TrimSpace(r.Header.Get(header)); value != "" {
			return hostedEventKeyOf(value)
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return hostedEventKey{current: strconv.FormatInt(time.Now().UnixNano(), 10)}, nil
	}
	return hostedEventKey{current: hex.EncodeToString(raw)}, nil
}

// hostedRequestFingerprint fingerprints a metered request under the Hosted
// meter key (hosted_meter_key.go): an HMAC, never a plain hash of the body.
func hostedRequestFingerprint(r *http.Request, parsedPayload []byte) (hostedMeterFingerprint, error) {
	if decoded, ok := r.Body.(*decodedRequestBody); ok && decoded.captureExceeded {
		return hostedMeterFingerprint{}, errors.New("hosted governance request body is too large to meter")
	}
	body := parsedPayload
	if body == nil && r.Body != nil {
		limited := io.LimitReader(r.Body, hostedMeteringBodyLimit+1)
		var err error
		body, err = io.ReadAll(limited)
		if err != nil {
			return hostedMeterFingerprint{}, err
		}
		if len(body) > hostedMeteringBodyLimit {
			return hostedMeterFingerprint{}, errors.New("hosted governance request body is too large to meter")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return hostedMeterFingerprintOf([]byte(r.Method), []byte(r.URL.EscapedPath()), []byte(r.URL.RawQuery),
		[]byte(r.Header.Get("Content-Type")), body)
}

// hostedReplayPolicy says what an exact replay of an admitted event ID (same
// request fingerprint) may do. The caller chooses, because only the caller
// knows whether running the request again is free of cost and side effects
// (#4809).
type hostedReplayPolicy int

const (
	// hostedReplayRefused is for routes that execute work the gate cannot
	// repeat for free: /api/request calls a model, the legacy MCP routes call
	// a connector. A replay is refused with errHostedEventAlreadyProcessed
	// and never runs again. AxonFlow stores no responses (no raw model output
	// in any record, and a streamed answer cannot be replayed), so there is no
	// stored outcome to return instead.
	hostedReplayRefused hostedReplayPolicy = iota + 1
	// hostedReplayIdempotent is for deterministic policy evaluation (pre-check,
	// decide, check-input/output, the MCP check tools, connector checks). A
	// replay re-evaluates the same request, which is what a retry expects, so
	// it is admitted without a second row - refused while the minute's window
	// of NEW events is already full, refused once the month's allowance is
	// used up, and a replay of an event from an earlier month is a new event
	// of this month. A replay is not itself counted in the Hosted per-minute
	// window (it holds no row); replays are bounded by the per-credential
	// limit every request passes first (COMMUNITY_SAAS_MINUTE_LIMIT, Redis).
	hostedReplayIdempotent
)

const hostedEventAlreadyProcessedMessage = "This event ID was already processed; send a new event ID to make a new request. AxonFlow does not store responses, so a processed event is not run or answered again."
const hostedEventIDUnverifiableMessage = "This event ID was recorded under an earlier meter key and cannot be checked as a retry; send a new event ID."

var errHostedEventAlreadyProcessed = errors.New("hosted event ID was already processed")
var errHostedEventIDUnverifiable = errors.New("hosted event ID was recorded under a meter key that is no longer configured")

func reserveHostedGovernanceEvent(ctx context.Context, db *sql.DB, tenantID string, eventID hostedEventKey, fingerprint hostedMeterFingerprint, limit int64, replay hostedReplayPolicy) (bool, error) {
	return reserveHostedGovernanceEventWithBurst(ctx, db, tenantID, eventID, fingerprint, limit, 0, replay)
}

// reserveHostedGovernanceEventWithBurst reserves one governed event under the
// tenant lock that serialises monthly metering. A refused new event rolls back
// its row, so a retry of it is a new reservation. An exact replay of an
// admitted event follows the caller's replay policy; before #4809 it returned
// admitted ahead of both limits, so one event ID ran /api/request without
// limit, past the per-minute limit, and in every later month.
func reserveHostedGovernanceEventWithBurst(ctx context.Context, db *sql.DB, tenantID string, eventID hostedEventKey, fingerprint hostedMeterFingerprint, limit, minuteLimit int64, replay hostedReplayPolicy) (bool, error) {
	if limit <= 0 {
		return false, errors.New("hosted monthly allowance is not configured")
	}
	if fingerprint.current == "" {
		return false, errors.New("hosted request fingerprint is required")
	}
	if eventID.current == "" {
		return false, errors.New("hosted event ID is required")
	}
	if replay != hostedReplayRefused && replay != hostedReplayIdempotent {
		return false, errors.New("hosted replay policy is required")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", tenantID); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, tenantID); err != nil {
		return false, err
	}
	var storedID, storedFingerprint string
	var storedThisMonth bool
	err = tx.QueryRowContext(ctx, `SELECT event_id, request_fingerprint, occurred_at >= date_trunc('month', NOW())
		FROM hosted_governance_events WHERE tenant_id = $1 AND event_id = ANY($2)
		ORDER BY array_position($2, event_id) LIMIT 1`,
		tenantID, pq.Array(eventID.candidates())).Scan(&storedID, &storedFingerprint, &storedThisMonth)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A new event.
	case err != nil:
		return false, err
	default:
		// A replay matches under the current key or, during a rotation, the
		// previous one. A mismatch under a configured key is another request
		// reusing the ID; a value no configured key can have written cannot be
		// checked at all, and saying "a different request" would be a guess.
		if !fingerprint.matches(storedFingerprint) {
			if !fingerprint.verifiable(storedFingerprint) {
				return false, errHostedEventIDUnverifiable
			}
			return false, errHostedEventIDConflict
		}
		if replay == hostedReplayRefused {
			return false, errHostedEventAlreadyProcessed
		}
		if err = hostedMinuteLimitCheck(ctx, tx, tenantID, minuteLimit, 1); err != nil {
			return false, err
		}
		if storedThisMonth {
			var count int64
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_governance_events WHERE tenant_id = $1 AND occurred_at >= date_trunc('month', NOW())`, tenantID).Scan(&count); err != nil {
				return false, err
			}
			// The replayed event is one of the counted rows. Once the month's
			// allowance is used up nothing runs, a replay included.
			if count >= limit {
				return false, nil
			}
			return true, tx.Commit()
		}
		// An event from an earlier month is a new event of this one: re-date
		// it (the app role holds DELETE and INSERT, not UPDATE) and count it.
		if _, err = tx.ExecContext(ctx, `DELETE FROM hosted_governance_events WHERE tenant_id = $1 AND event_id = $2`, tenantID, storedID); err != nil {
			return false, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO hosted_governance_events (tenant_id, event_id, request_fingerprint, occurred_at)
		VALUES ($1, $2, $3, statement_timestamp())`, tenantID, eventID.current, fingerprint.current); err != nil {
		return false, err
	}
	if err = hostedMinuteLimitCheck(ctx, tx, tenantID, minuteLimit, 0); err != nil {
		return false, err
	}
	var count int64
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_governance_events WHERE tenant_id = $1 AND occurred_at >= date_trunc('month', NOW())`, tenantID).Scan(&count)
	if err != nil {
		return false, err
	}
	if count > limit {
		// Roll back: a refused new event leaves no row, and a refused re-dated
		// replay keeps its earlier-month row as it was.
		return false, nil
	}
	return true, tx.Commit()
}

// hostedEntryEventIDSuffix is the per-entry suffix of a request that carries
// several evaluations (AuthZEN's plural envelope): "#<i>", i 0-based.
const hostedEntryEventIDSuffix = "#"

// entry derives the stored identity of evaluation i of a multi-evaluation
// request (#4835 PR-B). THE SUFFIX IS APPENDED AFTER the request's own key is
// derived, to each stored candidate: an id of at most 255 bytes becomes
// "<id>#<i>", and a long id, already stored as "hk:<key id>:<48 hex>" (54
// bytes), becomes "hk:<key id>:<48 hex>#<i>". Where the suffixed string would
// pass the 255-byte column (an id of 252 to 255 bytes), the suffixed string is
// itself keyed by hostedEventKeyOf, so it stays within the column and stays
// distinct per entry. A rotation's previous-key candidate is suffixed the same
// way, so a batch first seen before the rotation finds its rows.
func (k hostedEventKey) entry(i int) (hostedEventKey, error) {
	if k.current == "" {
		return hostedEventKey{}, errors.New("hosted event ID is required")
	}
	if i < 0 {
		return hostedEventKey{}, errors.New("hosted event entry index must not be negative")
	}
	suffix := hostedEntryEventIDSuffix + strconv.Itoa(i)
	var out hostedEventKey
	seen := map[string]bool{}
	for n, candidate := range k.candidates() {
		derived, err := hostedEventKeyOf(candidate + suffix)
		if err != nil {
			return hostedEventKey{}, err
		}
		for _, id := range derived.candidates() {
			if seen[id] {
				continue
			}
			seen[id] = true
			if n == 0 && out.current == "" {
				out.current = id
				continue
			}
			out.alternates = append(out.alternates, id)
		}
	}
	return out, nil
}

// hostedBatchEvent is one event of a multi-evaluation request: its stored
// identity and the fingerprint of the evaluation it stands for.
type hostedBatchEvent struct {
	id          hostedEventKey
	fingerprint hostedMeterFingerprint
}

// reserveHostedGovernanceEventBatch reserves N governed events for the N
// evaluations of one request (#4835 PR-B: AuthZEN's plural envelope), in ONE
// transaction under the tenant lock, ALL OR NONE. Every event follows the
// idempotent replay rule of reserveHostedGovernanceEventWithBurst:
//
//   - an event whose id is stored with a matching fingerprint is a replay and
//     adds no row; a replay of an earlier month's row is re-dated, a new event
//     of this month;
//   - an id stored with another fingerprint refuses the WHOLE batch with
//     errHostedEventIDConflict, or errHostedEventIDUnverifiable where no
//     configured key wrote the stored value;
//   - the new rows are inserted, then the minute window (the new rows
//     counted) must not pass minuteLimit and this month's rows must not pass
//     limit. Either refusal rolls everything back: no row of the batch is
//     kept, and an earlier month's row that was to be re-dated stays as it
//     was.
//
// A batch made only of this month's replays holds no new row, so it is
// refused like a single replay: while the minute window is full
// (errHostedMinuteLimitReached) and once the month's allowance is used up
// (false, nil).
func reserveHostedGovernanceEventBatch(ctx context.Context, db *sql.DB, tenantID string, events []hostedBatchEvent, limit, minuteLimit int64) (bool, error) {
	if limit <= 0 {
		return false, errors.New("hosted monthly allowance is not configured")
	}
	if len(events) == 0 {
		return false, errors.New("hosted event batch is empty")
	}
	if db == nil {
		return false, errors.New("hosted meter database unavailable")
	}
	var candidates []string
	owner := map[string]int{}
	for i, ev := range events {
		if ev.fingerprint.current == "" {
			return false, errors.New("hosted request fingerprint is required")
		}
		if ev.id.current == "" {
			return false, errors.New("hosted event ID is required")
		}
		for _, id := range ev.id.candidates() {
			if prev, dup := owner[id]; dup && prev != i {
				return false, fmt.Errorf("hosted event batch carries the event ID of entry %d twice", prev)
			}
			owner[id] = i
			candidates = append(candidates, id)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", tenantID); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, tenantID); err != nil {
		return false, err
	}
	type storedEvent struct {
		fingerprint string
		thisMonth   bool
	}
	stored := map[string]storedEvent{}
	rows, err := tx.QueryContext(ctx, `SELECT event_id, request_fingerprint, occurred_at >= date_trunc('month', NOW())
		FROM hosted_governance_events WHERE tenant_id = $1 AND event_id = ANY($2)`,
		tenantID, pq.Array(candidates))
	if err != nil {
		return false, err
	}
	for rows.Next() {
		var id string
		var row storedEvent
		if err = rows.Scan(&id, &row.fingerprint, &row.thisMonth); err != nil {
			_ = rows.Close()
			return false, err
		}
		stored[id] = row
	}
	if err = rows.Close(); err != nil {
		return false, err
	}
	if err = rows.Err(); err != nil {
		return false, err
	}
	var insertIDs, insertFingerprints, redated []string
	replays := 0
	for _, ev := range events {
		var storedID string
		var row storedEvent
		found := false
		for _, id := range ev.id.candidates() {
			if r, ok := stored[id]; ok {
				storedID, row, found = id, r, true
				break
			}
		}
		if !found {
			insertIDs = append(insertIDs, ev.id.current)
			insertFingerprints = append(insertFingerprints, ev.fingerprint.current)
			continue
		}
		if !ev.fingerprint.matches(row.fingerprint) {
			if !ev.fingerprint.verifiable(row.fingerprint) {
				return false, errHostedEventIDUnverifiable
			}
			return false, errHostedEventIDConflict
		}
		if row.thisMonth {
			replays++
			continue
		}
		// An earlier month's event is a new event of this one: re-dated (the
		// app role holds DELETE and INSERT, not UPDATE) and counted.
		redated = append(redated, storedID)
		insertIDs = append(insertIDs, ev.id.current)
		insertFingerprints = append(insertFingerprints, ev.fingerprint.current)
	}
	if len(redated) > 0 {
		if _, err = tx.ExecContext(ctx, `DELETE FROM hosted_governance_events WHERE tenant_id = $1 AND event_id = ANY($2)`, tenantID, pq.Array(redated)); err != nil {
			return false, err
		}
	}
	if len(insertIDs) > 0 {
		if _, err = tx.ExecContext(ctx, `INSERT INTO hosted_governance_events (tenant_id, event_id, request_fingerprint, occurred_at)
			SELECT $1, ids.event_id, ids.request_fingerprint, statement_timestamp()
			  FROM unnest($2::text[], $3::text[]) AS ids(event_id, request_fingerprint)`,
			tenantID, pq.Array(insertIDs), pq.Array(insertFingerprints)); err != nil {
			return false, err
		}
	}
	// The new rows are in the window. A batch of replays alone holds no row,
	// so, like a single replay, it is refused while the window is full.
	extra := int64(0)
	if len(insertIDs) == 0 && replays > 0 {
		extra = 1
	}
	if err = hostedMinuteLimitCheck(ctx, tx, tenantID, minuteLimit, extra); err != nil {
		return false, err
	}
	var count int64
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_governance_events WHERE tenant_id = $1 AND occurred_at >= date_trunc('month', NOW())`, tenantID).Scan(&count); err != nil {
		return false, err
	}
	if len(insertIDs) == 0 {
		// Only this month's replays: once the allowance is used up nothing
		// runs, a replay included.
		if count >= limit {
			return false, nil
		}
		return true, tx.Commit()
	}
	if count > limit {
		// Roll back: no row of the batch is kept, and a re-dated replay keeps
		// its earlier-month row as it was.
		return false, nil
	}
	return true, tx.Commit()
}

// hostedMinuteLimitCheck refuses when the rows of the last minute, plus extra
// requests that hold no row of their own (an admitted replay), exceed the
// per-minute limit. A limit of zero means the route has no burst limit.
func hostedMinuteLimitCheck(ctx context.Context, tx *sql.Tx, tenantID string, minuteLimit, extra int64) error {
	if minuteLimit <= 0 {
		return nil
	}
	var minuteCount int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_governance_events
		WHERE tenant_id = $1 AND occurred_at >= statement_timestamp() - INTERVAL '1 minute'`, tenantID).Scan(&minuteCount); err != nil {
		return err
	}
	if minuteCount+extra > minuteLimit {
		return errHostedMinuteLimitReached
	}
	return nil
}

// hostedReservationRefusal maps a reservation error to the refusal
// authentication answers with; the handler-metered routes answer the same.
func hostedReservationRefusal(err error, tenantID string, burstLimit int) *CommunitySaasAuthError {
	switch {
	case errors.Is(err, errHostedEventIDConflict):
		return &CommunitySaasAuthError{StatusCode: http.StatusConflict, Code: "hosted_event_id_conflict", Message: "This hosted event ID was already used for a different governance request."}
	case errors.Is(err, errHostedEventAlreadyProcessed):
		return &CommunitySaasAuthError{StatusCode: http.StatusConflict, Code: "hosted_event_already_processed", Message: hostedEventAlreadyProcessedMessage}
	case errors.Is(err, errHostedEventIDUnverifiable):
		return &CommunitySaasAuthError{StatusCode: http.StatusConflict, Code: "hosted_event_id_unverifiable", Message: hostedEventIDUnverifiableMessage}
	case errors.Is(err, errHostedMinuteLimitReached):
		log.Printf("[CSAAS-RL] hosted_per_minute tenant=%s limit=%d/min", logutil.Sanitize(tenantID), burstLimit)
		return &CommunitySaasAuthError{StatusCode: http.StatusTooManyRequests, Code: "hosted_per_minute_limit_reached", Message: "Hosted per-minute governance limit reached. Try again shortly.", RetryAfter: "60", Limit: burstLimit}
	}
	log.Printf("[CSAAS-BILLING] hosted reservation failed for tenant %s: %v", logutil.Sanitize(tenantID), err)
	return &CommunitySaasAuthError{StatusCode: http.StatusServiceUnavailable, Code: "hosted_meter_unavailable", Message: "Hosted usage metering is temporarily unavailable."}
}

// hostedMonthlyLimitRefusal is a paid tenant's answer at its plan's monthly
// limit: AxonFlow stops governing it until the month resets or it upgrades
// (#5214); the envelope says so.
func hostedMonthlyLimitRefusal(ctx context.Context, tenantID string, plan *hostedPlan) *CommunitySaasAuthError {
	name := hostedPlanStarter
	if plan != nil && plan.Name != "" {
		name = plan.Name
	}
	envelope := newHostedLimitEnvelope(ctx, tenantID, name, hostedPlanDisplayName(name),
		"monthly_governed_events", hostedLimitPeriodMonth, monthlyAllowanceForPlan(plan))
	return &CommunitySaasAuthError{StatusCode: http.StatusTooManyRequests, Code: "hosted_monthly_limit_reached",
		Message: envelope.Message(), TenantID: tenantID, LimitEnvelope: &envelope}
}

// writeHostedMeterRefusal renders a refusal the way apiAuthMiddleware renders
// the same refusal from authentication, so a handler-metered route answers
// with the shapes every metered route answers with.
func writeHostedMeterRefusal(w http.ResponseWriter, refusal *CommunitySaasAuthError) {
	if refusal.Code == "hosted_monthly_limit_reached" {
		writeHostedMonthlyLimitReached(w, refusal.LimitEnvelope)
		return
	}
	if writeHostedEventRefusal(w, refusal.Code, refusal.Message) {
		return
	}
	if refusal.RetryAfter != "" {
		w.Header().Set("Retry-After", refusal.RetryAfter)
	}
	writeJSONError(w, refusal.Message, refusal.StatusCode)
}

// hostedHandlerMeter is the paid-gate decision authentication hands a
// handler_metered route (#4835 PR-B): the tenant, its monthly allowance and
// its per-minute burst, exactly as authentication would have reserved with.
type hostedHandlerMeter struct {
	db          *sql.DB
	tenantID    string
	limit       int64
	minuteLimit int64
	plan        *hostedPlan
	// free: a Hosted Free tenant (#5215): the batch is admitted against the
	// Free per-minute limit and daily allowance, one event per entry.
	free bool
}

// hostedHandlerMeterFrom returns the handler meter of an authenticated
// request, or nil when the Hosted paid gate does not meter it (not Hosted,
// gate off, or not a paid tenant).
func hostedHandlerMeterFrom(ctx context.Context) *hostedHandlerMeter {
	auth, ok := authResultFromContext(ctx)
	if !ok || auth.Client == nil {
		return nil
	}
	return auth.Client.hostedHandlerMeter
}

// reserve reserves the events, all or none, and returns the refusal to
// write, or nil when the request is admitted.
func (m *hostedHandlerMeter) reserve(ctx context.Context, events []hostedBatchEvent) *CommunitySaasAuthError {
	if m.free {
		return hostedFreeAdmit(ctx, m.tenantID, len(events))
	}
	allowed, err := reserveHostedGovernanceEventBatch(ctx, m.db, m.tenantID, events, m.limit, m.minuteLimit)
	if err != nil {
		return hostedReservationRefusal(err, m.tenantID, int(m.minuteLimit))
	}
	if !allowed {
		return hostedMonthlyLimitRefusal(ctx, m.tenantID, m.plan)
	}
	return nil
}

// hostedEventReservation is one reserved hosted_governance_events row on a
// route that runs work. guard wraps the response so a 5xx written before any
// byte of the request was sent (markForwarded is called for every forward
// attempt except a dial failure) releases the row.
type hostedEventReservation struct {
	db        *sql.DB
	tenantID  string
	eventID   string
	forwarded atomic.Bool
}

func (h *hostedEventReservation) markForwarded() { h.forwarded.Store(true) }

// guard returns the writer the handler must use and the release to defer.
func (h *hostedEventReservation) guard(ctx context.Context, w http.ResponseWriter) (http.ResponseWriter, func()) {
	sw := &hostedStatusWriter{ResponseWriter: w}
	return sw, func() {
		if h.forwarded.Load() || sw.status < http.StatusInternalServerError {
			return
		}
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if err := releaseHostedGovernanceEvent(releaseCtx, h.db, h.tenantID, h.eventID); err != nil {
			log.Printf("[CSAAS-BILLING] could not release unrun hosted event for tenant %s: %v", logutil.Sanitize(h.tenantID), err)
		}
	}
}

// releaseHostedGovernanceEvent deletes one reserved event row, under the
// same tenant lock and scope as the reservation.
func releaseHostedGovernanceEvent(ctx context.Context, db *sql.DB, tenantID, eventID string) error {
	if db == nil {
		return errors.New("hosted meter database unavailable")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", tenantID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, tenantID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM hosted_governance_events WHERE tenant_id = $1 AND event_id = $2`, tenantID, eventID); err != nil {
		return err
	}
	return tx.Commit()
}

// hostedStatusWriter records the status the handler wrote.
type hostedStatusWriter struct {
	http.ResponseWriter
	status int
}

func (s *hostedStatusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *hostedStatusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *hostedStatusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *hostedStatusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// hostedReservationContextKey carries an execution route's reservation from
// the authentication middleware to the transport that sends the request
// upstream (#4835).
type hostedReservationContextKey struct{}

func withHostedReservation(ctx context.Context, res *hostedEventReservation) context.Context {
	if res == nil {
		return ctx
	}
	return context.WithValue(ctx, hostedReservationContextKey{}, res)
}

func hostedReservationFrom(ctx context.Context) *hostedEventReservation {
	res, _ := ctx.Value(hostedReservationContextKey{}).(*hostedEventReservation)
	return res
}

// guardHostedReservation is the middleware half of #4835: when authentication
// reserved an execution route's event, it wraps the writer so a 5xx written
// before any byte left releases the row, and puts the reservation in the
// request context, where hostedForwardMarkingTransport marks it forwarded.
// The returned release must be deferred. A request with no reservation is
// returned unchanged with a no-op release.
func guardHostedReservation(w http.ResponseWriter, r *http.Request, client *Client) (http.ResponseWriter, *http.Request, func()) {
	if client == nil || client.hostedReservation == nil {
		return w, r, func() {}
	}
	res := client.hostedReservation
	guarded, release := res.guard(r.Context(), w)
	return guarded, r.WithContext(withHostedReservation(r.Context(), res)), release
}

// hostedOutboundCallsAreMarked reports whether every outbound call the
// handler of an apiAuthMiddleware route makes goes through
// hostedForwardMarkingTransport, so its reservation may be released on a 5xx
// before the forward (#4835). The reverse proxy (proxyAuthMiddleware) always
// marks; on the agent's own routes only the OpenAI-compatible gateway does.
func hostedOutboundCallsAreMarked(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == openaiCompatPath
}

// hostedForwardMarkingTransport sends a request through base and then marks
// the request's Hosted reservation forwarded unless the connection was never
// established (#4835). The rule is #4831's for /api/request: once bytes may
// have left, the upstream may have run the work, so a reset, a timeout, a
// non-JSON answer or any upstream status keeps the reservation; only a dial
// failure, where nothing was sent, leaves it releasable. A nil base is
// http.DefaultTransport, which is what httputil.ReverseProxy and http.Client
// use when their Transport is nil.
type hostedForwardMarkingTransport struct {
	base http.RoundTripper
}

func (t hostedForwardMarkingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if res := hostedReservationFrom(req.Context()); res != nil && (err == nil || !isDialFailure(err)) {
		res.markForwarded()
	}
	return resp, err
}

// markHostedConnectorAttempt marks a legacy MCP route's reservation forwarded
// BEFORE its connector call is invoked (#4835 R3), so from then on the row is
// kept whatever the call returns. It is called before the call, not with its
// error, because connectors retry inside the call (the HTTP connector up to
// max_retries; sdk.RetryWithBackoff): the error returned describes only the
// LAST attempt, so a first attempt that reached upstream followed by a retry
// that failed at the dial would return the dial error and read as "never
// sent". No per-attempt outcome is visible here. The release that remains is
// the guard's: a 5xx written before this mark, when the connector was never
// called.
func markHostedConnectorAttempt(client *Client) {
	if client == nil || client.hostedReservation == nil {
		return
	}
	client.hostedReservation.markForwarded()
}
