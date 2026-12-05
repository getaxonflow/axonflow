// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"errors"
	"fmt"
)

// TEXT PII SCAN FOR A SIGNAL, NOT A VERDICT (#4300, ADR-077 section 4).
//
// ScanTextPII scans text that is not the request's own (OCR text, a
// transcript) with the platform's text PII detectors: the shared engine's
// request-phase evaluation restricted to the text PII categories
// (AllTextPIICategories), so the detector SET is the policy rows' (the
// sys_pii_* rows and any organization row in those categories) and no
// pattern or validator is copied anywhere.
//
// It produces a signal; it is not a decision call site. The engine's own
// verdict (Blocked, BlockedBy) is ignored: what a finding decides belongs to
// the caller's plane (the orchestrator's anchored decision over
// signal.media.has_pii; the voice route's mode A result). Both planes call
// this one function, so they scan with the same detectors.
//
// The scan does not run (ErrTextPIIScanNotRun) when the scope names no
// organization, when no engine is installed, when the organization has no
// enabled text PII category, when the engine could not load the policies, or
// when no detector reports that it ran. None of those may read as "scanned,
// found nothing": a scan with an empty detector set would state no PII that
// no detector measured.

// TextPIIEngine is the part of the shared engine a text PII scan uses.
type TextPIIEngine interface {
	EvaluateRequest(ctx context.Context, input string, opts EvalOptions) *RequestResult
	EnabledPIICategories(ctx context.Context, tenantID string, orgID *string, phase Phase) []PolicyCategory
}

// TextPIIScope is the organization a scan runs under: the engine loads the
// organization's policy rows by it.
type TextPIIScope struct {
	OrgID, TenantID, UserID string
	// Source marks the evaluation's ConnectorName (for example
	// "media:transcription" or "voice:transcript"), the field a recorded
	// violation carries, so a violation names where the text came from.
	Source string
	// NoRecord scans without recording (EvalOptions.NoRecord): the voice
	// route sets it, since it scans several forms of one transcript and its
	// decision row is the record. The image path records as it always has.
	NoRecord bool
}

// TextPIIMatch is one finding: the policy id that matched, its confidence and
// where. MatchText is the matched text, which the image path reports as it
// always has; the transcript paths drop it (ADR-077 section 8).
type TextPIIMatch struct {
	PolicyID   string
	MatchText  string
	Confidence float64
	StartIndex int
	EndIndex   int
}

// ErrTextPIIScanNotRun reports that the text was NOT scanned. A caller must
// read it as "unknown", never as "no PII".
var ErrTextPIIScanNotRun = errors.New("the text was not scanned for PII")

// ScanTextPII scans text under scope with e. See the comment above.
func ScanTextPII(ctx context.Context, e TextPIIEngine, scope TextPIIScope, text string) ([]TextPIIMatch, error) {
	if scope.OrgID == "" {
		return nil, fmt.Errorf("%w: no organization scope", ErrTextPIIScanNotRun)
	}
	if e == nil {
		return nil, fmt.Errorf("%w: no policy engine is installed", ErrTextPIIScanNotRun)
	}
	orgScope := scope.OrgID
	if len(e.EnabledPIICategories(ctx, scope.TenantID, &orgScope, PhaseRequest)) == 0 {
		return nil, fmt.Errorf("%w: the organization has no enabled text PII detector", ErrTextPIIScanNotRun)
	}
	res := e.EvaluateRequest(ctx, text, EvalOptions{
		TenantID:      scope.TenantID,
		OrgID:         scope.OrgID,
		OrgScope:      &orgScope,
		UserID:        scope.UserID,
		ConnectorName: scope.Source,
		Categories:    AllTextPIICategories(),
		NoRecord:      scope.NoRecord,
	})
	if res == nil {
		return nil, fmt.Errorf("%w: the policy engine returned no result", ErrTextPIIScanNotRun)
	}
	if res.EvaluationError {
		return nil, fmt.Errorf("%w: the policy engine could not load the PII policies", ErrTextPIIScanNotRun)
	}
	// Only the text PII categories pass the engine's filter and no tool
	// identity is given, so any detector reported as run is a PII detector.
	ran := false
	if res.Observation != nil {
		for _, row := range res.Observation.Rows {
			if row.Ran {
				ran = true
				break
			}
		}
	}
	if !ran {
		return nil, fmt.Errorf("%w: no PII detector ran on the text", ErrTextPIIScanNotRun)
	}
	out := make([]TextPIIMatch, 0, len(res.MatchedPolicies))
	for _, m := range res.MatchedPolicies {
		if !IsPIIPolicyCategory(m.Category) {
			continue
		}
		out = append(out, TextPIIMatch{PolicyID: m.PolicyID, MatchText: m.MatchText, Confidence: m.Confidence, StartIndex: m.StartIndex, EndIndex: m.EndIndex})
	}
	return out, nil
}
