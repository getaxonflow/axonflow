// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// V1 Plugin Pro structured upgrade-prompt envelope.
//
// Every customer-facing limit hit (429 daily-quota, 403 graduated/Pro-only)
// emits the same envelope shape so plugins can parse one response shape
// across all rejection paths and surface a consistent upgrade UX.
//
// Locked per umbrella getaxonflow/axonflow-enterprise#1958 + PRD_TENANT_DURABILITY_AND_CLAIM
// §"Customer-facing copy — locked wording (V1)". Tone: Hosted Starter removes the caps
// when AxonFlow becomes part of the user's real workflow. Never coercive,
// never "denied" / "forbidden" / "unauthorized".

package agent

import (
	"axonflow/platform/agent/license"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

// Upgrade-prompt URLs (named for Plugin Pro, retired in #4821). Direct payment links are retired;
// both fields route to pricing while gated hosted tenants receive the
// authenticated POST checkout action in the 402 response.
// verbatim in:
//   - 429 / 403 response body upgrade.compare_url + upgrade.buy_url
//   - X-Axonflow-Upgrade-URL response header
const (
	v1ProUpgradeCompareURL = "https://getaxonflow.com/saas-pricing/"
	v1ProUpgradeBuyURL     = v1ProUpgradeCompareURL
)

// Locked V1 limit-type identifiers per umbrella #1958. Used as both the
// envelope `limit_type` field and the X-Axonflow-Tier-Limit response header.
const (
	LimitTypeDailyQuota          = "daily_quota"
	LimitTypeActivePolicies      = "active_policies"
	LimitTypeHITLApprovalsWindow = "hitl_approvals_window"
	// LimitTypeFeatureHostedStarterOnly is the binary feature gate. Its WIRE
	// value keeps the retired tier's name, feature_pro_only, because the
	// OpenClaw plugin's upgrade prompt allow-lists it (master's ruling B on
	// #4821): the value changes a minor after an OpenClaw release accepts
	// both. TestFeatureGateLimitTypeWireValueIsUnchanged pins it.
	LimitTypeFeatureHostedStarterOnly = "feature_pro_only"

	// LimitTypePerMinute is the per-minute burst limit on the MCP server path
	// (#4261). The REST per-minute 429 keeps its plain {"error": ...} body.
	LimitTypePerMinute = "per_minute"
)

// Locked V1 wordings per umbrella #1958 + PRD §"Customer-facing copy —
// locked wording (V1)". Each wording fits under 200 chars so it works as
// both an inline plugin toast/CLI string AND the structured `error` field.
//
// hitl_approvals_window has a single %s placeholder filled at render time
// with a humanized "in X days" relative-time string derived from resets_at.
const (
	wordingDailyQuota               = "Daily limit reached on Free tier (200 events). Hosted Starter replaces the daily limit with a monthly allowance. Resets at midnight UTC."
	wordingActivePolicies           = "Free tier supports 4 active custom policies. Delete one to make room, or upgrade to Hosted Starter for up to 50."
	wordingHITLApprovalsWindow      = "HITL approval limit reached for the last 7 days. Next available %s. Hosted Starter raises this to 20/week."
	wordingFeatureHostedStarterOnly = "LLM cost pre-flight is a Hosted Starter feature — see what a multi-step plan will cost before it runs."

	// The per-minute wordings are new copy (#4261), not part of the V1 set
	// locked by #1958. The Free one fills in the Free and Hosted Starter limits; the
	// other one fills in the limit that was reached, and serves every tier
	// that has no higher tier to offer, and the pre-credential limiter, which
	// runs before the tier is known.
	wordingPerMinuteFree = "Per-minute limit reached on Free tier (%d requests). Hosted Starter raises this to %d/min. Try again in a minute."
	wordingPerMinute     = "Per-minute limit reached (%d requests). Try again in a minute."
)

// rateLimitEnvelope is the structured response body emitted on every
// V1 Plugin Pro Free-tier limit hit (429 daily-quota, 403 graduated /
// Pro-only). Locked shape per umbrella #1958 — DO NOT reshape without
// updating PRD_TENANT_DURABILITY_AND_CLAIM §"Customer-facing copy" and
// the four plugin-side parsers (S3 lane).
//
// Field semantics:
//   - error: short human-readable message (matches `upgrade.wording` for
//     graduated/Pro-only paths so simple parsers reading either field
//     get the same string)
//   - limit_type: one of LimitType* constants
//   - tier: caller's effective tier ("Free" expected; carried so future
//     metrics / analytics can join on tier without a separate lookup)
//   - limit: the cap value (200 for daily_quota Free, 4 for active_policies,
//     2 for hitl_approvals_window on Free / 20 on Hosted Starter, rolling 7 days)
//   - remaining: typically 0 at the wall; surfaced so plugins can render
//     "X of Y used" indicators continuously, not just on the wall
//   - window: "daily_utc" for daily_quota, "rolling_7d" for hitl_approvals_window,
//     omitted for active_policies + feature_pro_only (object-count limits +
//     binary feature gates have no time window)
//   - resets_at: RFC3339 timestamp when the limit clears; nil/omitted for
//     object-count limits + feature_pro_only
//   - upgrade: the upgrade prompt block (see upgradeBlock)
type rateLimitEnvelope struct {
	Error     string       `json:"error"`
	LimitType string       `json:"limit_type"`
	Tier      string       `json:"tier"`
	Limit     int          `json:"limit"`
	Remaining int          `json:"remaining"`
	Window    string       `json:"window,omitempty"`
	ResetsAt  *time.Time   `json:"resets_at,omitempty"`
	Upgrade   upgradeBlock `json:"upgrade"`
	// Code is the refusal's machine-readable code where it has one: a tier
	// admission refusal's ERR_TIER_LIMIT_<DIMENSION> on the MCP server
	// (writeMCPAdmissionRefused). Omitted on every V1 Plugin Pro limit, whose
	// envelope is unchanged.
	Code string `json:"code,omitempty"`
}

// upgradeBlock carries the upgrade-prompt content. Same shape across every
// V1 envelope path so plugins implement one parser.
type upgradeBlock struct {
	Tier       string `json:"tier"`
	Wording    string `json:"wording"`
	CompareURL string `json:"compare_url"`
	BuyURL     string `json:"buy_url"`
}

// writeRateLimitError emits the V1 Plugin Pro 429 daily-quota envelope and
// sets the locked headers (X-Axonflow-Tier-Limit, X-Axonflow-Upgrade-URL,
// Retry-After).
//
// tier — caller's effective tier label ("Free" / "HostedStarter" /
// "Enterprise"). For over-quota cases this is "Free": a Hosted Starter tenant
// skips the daily quota and is metered against its monthly allowance.
//
// limit — the daily quota that was breached (200 for Free per the locked
// tier table).
//
// tenantID is logged but not surfaced to the client.
func writeRateLimitError(w http.ResponseWriter, tenantID, tier string, limit int) {
	resetsAt := nextUTCMidnightForRateLimit()
	retrySecs := retryAfterSeconds(resetsAt)

	envelope := rateLimitEnvelope{
		Error:     "Daily request limit reached. Resets at midnight UTC.",
		LimitType: LimitTypeDailyQuota,
		Tier:      tier,
		Limit:     limit,
		Remaining: 0,
		Window:    "daily_utc",
		ResetsAt:  &resetsAt,
		Upgrade: upgradeBlock{
			Tier:       string(license.TierHostedStarter),
			Wording:    wordingDailyQuota,
			CompareURL: v1ProUpgradeCompareURL,
			BuyURL:     v1ProUpgradeBuyURL,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Axonflow-Tier-Limit", LimitTypeDailyQuota)
	w.Header().Set("X-Axonflow-Upgrade-URL", v1ProUpgradeCompareURL)
	w.Header().Set("Retry-After", fmt.Sprintf("%d", retrySecs))
	// Audit log for the daily-quota 429. Pre-fix this site emitted the
	// 429 silently (only logged on encode failure), which made the
	// daily-report's agent-log grep blind to the dominant 429 source.
	// `[CSAAS-RL]` prefix is the single string daily-report tooling +
	// CW alarms grep for to discriminate rate-limit decisions across
	// limiter classes (per_minute / hitl_pending_limit / daily_quota).
	log.Printf("[CSAAS-RL] daily_quota tenant=%s tier=%s limit=%d retry_after=%ds",
		tenantID, tier, limit, retrySecs)
	w.WriteHeader(http.StatusTooManyRequests)
	if err := json.NewEncoder(w).Encode(envelope); err != nil {
		log.Printf("[V1 Pro envelope] tenant=%s daily_quota encode failed: %v", tenantID, err)
	}
}

// writeFreeLimitError emits the V1 Plugin Pro 403 graduated-limit /
// Pro-only envelope. Used by MCP tool dispatch (PR2 of umbrella #1958)
// when (a) a tool's RequiredTier blocks the caller, or (b) a tool's
// FreeUsageLimit is exhausted.
//
// limitType — one of the LimitType* constants (active_policies /
// hitl_approvals_window / feature_pro_only). daily_quota uses the 429
// helper above instead.
//
// tier — caller's effective tier label.
//
// limit - the cap value the caller tripped (e.g. 4 for active_policies,
// 2 for hitl_approvals_window on Free, 20 on Hosted Starter). 0 for feature_pro_only since there is
// no quantitative cap, just a binary gate.
//
// remaining — typically 0 at the wall.
//
// window — "rolling_7d" for hitl_approvals_window, empty (omitted) for
// active_policies + feature_pro_only.
//
// resetsAt — non-nil when there's a clock (hitl_approvals_window),
// nil for object-count limits + feature_pro_only. When non-nil the
// Retry-After header is set to seconds-until-reset.
func writeFreeLimitError(w http.ResponseWriter, limitType, tier string, limit, remaining int, window string, resetsAt *time.Time) {
	wording := renderWording(limitType, resetsAt)

	envelope := rateLimitEnvelope{
		Error:     wording,
		LimitType: limitType,
		Tier:      tier,
		Limit:     limit,
		Remaining: remaining,
		Window:    window,
		ResetsAt:  resetsAt,
		Upgrade: upgradeBlock{
			Tier:       string(license.TierHostedStarter),
			Wording:    wording,
			CompareURL: v1ProUpgradeCompareURL,
			BuyURL:     v1ProUpgradeBuyURL,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Axonflow-Tier-Limit", limitType)
	w.Header().Set("X-Axonflow-Upgrade-URL", v1ProUpgradeCompareURL)
	if resetsAt != nil {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfterSeconds(*resetsAt)))
	}
	w.WriteHeader(http.StatusForbidden)
	if err := json.NewEncoder(w).Encode(envelope); err != nil {
		log.Printf("[V1 Pro envelope] limit_type=%s encode failed: %v", limitType, err)
	}
}

// renderWording fills in the relative-time placeholder for hitl_approvals_window;
// other limit_types use the wording as-is.
func renderWording(limitType string, resetsAt *time.Time) string {
	switch limitType {
	case LimitTypeDailyQuota:
		return wordingDailyQuota
	case LimitTypeActivePolicies:
		return wordingActivePolicies
	case LimitTypeHITLApprovalsWindow:
		return fmt.Sprintf(wordingHITLApprovalsWindow, humanizeRelativeTime(resetsAt))
	case LimitTypeFeatureHostedStarterOnly:
		return wordingFeatureHostedStarterOnly
	default:
		return "Free tier limit reached. Hosted Starter removes this cap."
	}
}

// humanizeRelativeTime renders a "in X days" / "in X hours" string for
// the user-facing wording. Returns "soon" when the input is nil or
// already in the past (defensive — the caller shouldn't pass a past
// resets_at, but the wording should never be wrong if they do).
func humanizeRelativeTime(t *time.Time) string {
	if t == nil {
		return "soon"
	}
	d := time.Until(*t)
	if d <= 0 {
		return "soon"
	}
	hours := int(d.Hours())
	days := hours / 24
	remHours := hours - days*24
	switch {
	case days == 0 && remHours == 0:
		return "in less than 1 hour"
	case days == 0 && remHours == 1:
		return "in 1 hour"
	case days == 0:
		return fmt.Sprintf("in %d hours", remHours)
	case days == 1 && remHours == 0:
		return "in 1 day"
	case days == 1:
		return fmt.Sprintf("in 1 day %d hours", remHours)
	case remHours == 0:
		return fmt.Sprintf("in %d days", days)
	default:
		return fmt.Sprintf("in %d days %d hours", days, remHours)
	}
}

// nextUTCMidnightForRateLimit returns the next UTC midnight after time.Now().
// Used by the daily_quota envelope's resets_at field. Named with the
// _ForRateLimit suffix to avoid collision with similar helpers in other
// packages (orchestrator/cost_estimation_handler.go has its own).
func nextUTCMidnightForRateLimit() time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
}

// retryAfterSeconds computes the Retry-After header value as integer
// seconds until t. Floors at 1 to guarantee the header is always a
// positive integer; HTTP clients treat 0 as immediate retry which would
// hammer the agent on the boundary moment.
func retryAfterSeconds(t time.Time) int {
	d := time.Until(t)
	if d < time.Second {
		return 1
	}
	return int(d.Seconds())
}

// writeRateLimitErrorJSONRPC emits the V1 daily-quota envelope wrapped
// in a JSON-RPC result with isError=true. Used by the MCP server path
// (#1976 fix) — `/api/v1/mcp-server` is JSON-RPC, not bare HTTP, so the
// envelope rides inside `result.content[0].text` as JSON-encoded text.
//
// Plugins parse `content[0].text` as JSON to extract the envelope —
// same shape as the 429 HTTP path's body. Cross-surface drift is
// avoided by reusing rateLimitEnvelope + the same locked URLs/wording.
//
// reqID carries the JSON-RPC ID so the response correlates with the
// caller's request. tenantID is logged but not surfaced to the client.
func writeRateLimitErrorJSONRPC(w http.ResponseWriter, reqID interface{}, tenantID, tier string, limit int) {
	resetsAt := nextUTCMidnightForRateLimit()
	envelope := rateLimitEnvelope{
		Error:     "Daily request limit reached. Resets at midnight UTC.",
		LimitType: LimitTypeDailyQuota,
		Tier:      tier,
		Limit:     limit,
		Remaining: 0,
		Window:    "daily_utc",
		ResetsAt:  &resetsAt,
		Upgrade: upgradeBlock{
			Tier:       string(license.TierHostedStarter),
			Wording:    wordingDailyQuota,
			CompareURL: v1ProUpgradeCompareURL,
			BuyURL:     v1ProUpgradeBuyURL,
		},
	}
	writeEnvelopeJSONRPC(w, reqID, tenantID, envelope, http.StatusTooManyRequests, retryAfterSeconds(resetsAt))
}

// writeMinuteRateLimitErrorJSONRPC emits the per-minute envelope (#4261)
// wrapped the same way as the daily one. retrySecs is the Retry-After the
// limiter asked for (60, as on the REST per-minute 429), and resets_at is
// that far from now, so a hook's throttle and the header agree.
//
// tier is "" when the pre-credential limiter fired: it runs before the
// credential, and so the tier, is resolved.
func writeMinuteRateLimitErrorJSONRPC(w http.ResponseWriter, reqID interface{}, tenantID, tier string, limit, retrySecs int) {
	resetsAt := time.Now().UTC().Add(time.Duration(retrySecs) * time.Second).Truncate(time.Second)
	wording := renderPerMinuteWording(tier, limit)
	envelope := rateLimitEnvelope{
		Error:     wording,
		LimitType: LimitTypePerMinute,
		Tier:      tier,
		Limit:     limit,
		Remaining: 0,
		Window:    "minute",
		ResetsAt:  &resetsAt,
		Upgrade: upgradeBlock{
			Tier:       string(license.TierHostedStarter),
			Wording:    wording,
			CompareURL: v1ProUpgradeCompareURL,
			BuyURL:     v1ProUpgradeBuyURL,
		},
	}
	writeEnvelopeJSONRPC(w, reqID, tenantID, envelope, http.StatusTooManyRequests, retrySecs)
}

// renderPerMinuteWording names Hosted Starter's higher limit only to a Free caller;
// every other caller is told the limit it reached.
func renderPerMinuteWording(tier string, limit int) string {
	if tier == "Free" {
		return fmt.Sprintf(wordingPerMinuteFree, limit, minuteLimitForTier(string(license.TierHostedStarter)))
	}
	return fmt.Sprintf(wordingPerMinute, limit)
}

// writeEnvelopeJSONRPC answers status with the envelope inside a JSON-RPC
// result: `result.content[0].text`, isError true. The rate limits answer 429
// and the tier gates 403 (#4274), the statuses the REST paths answer. The
// installed plugin hooks read an envelope only from a 429 or a 403 and look
// for it at the body root or in `result.content[0].text`; before #4261 the
// rate limits, and before #4274 the tier gates, answered a 200 here.
//
// Retry-After is set only when retrySecs is positive: a limit with a reset
// time has one, an object-count limit or a feature gate does not, as on the
// REST twin writeFreeLimitError.
func writeEnvelopeJSONRPC(w http.ResponseWriter, reqID interface{}, tenantID string, envelope rateLimitEnvelope, status, retrySecs int) {
	envelopeJSON, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		log.Printf("[V1 Pro envelope JSON-RPC] tenant=%s marshal failed: %v", tenantID, err)
		envelopeJSON = []byte(`{"error":"rate limit exceeded"}`)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Axonflow-Tier-Limit", envelope.LimitType)
	w.Header().Set("X-Axonflow-Upgrade-URL", v1ProUpgradeCompareURL)
	if retrySecs > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retrySecs))
	}
	w.WriteHeader(status)

	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      reqID,
		"result": map[string]interface{}{
			"content": []map[string]interface{}{
				{"type": "text", "text": string(envelopeJSON)},
			},
			"isError": true,
		},
	}
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("[V1 Pro envelope JSON-RPC] tenant=%s limit_type=%s encode failed: %v", tenantID, envelope.LimitType, err)
	}
}
