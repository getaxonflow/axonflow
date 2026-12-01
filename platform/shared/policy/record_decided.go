// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"regexp"
	"sync"
)

// WHAT A RECORD MASK COSTS BESIDE THE DECISION IT FOLLOWS (#4726, master R3
// round 1 finding 1).
//
// A route that forwards a model request computes the request's record text on
// the forward (the Agent's /api/request, for the Orchestrator to store if it
// refuses or fails the request). Run as a second full detector pass, that
// roughly doubled the route's policy time. Three things here remove the
// duplicate work, and none of them changes what a record stores:
//
//  1. NO EXPRESSION IS COMPILED PER CALL. An assignment detector's record
//     expressions (recordExpressions) are compiled when the loader compiles the
//     policy, and the redactor masks with the policy's compiled pattern
//     (planPattern).
//
//  2. A DETECTOR THE DECISION ALREADY RAN OVER THE SAME TEXT IS NOT RUN AGAIN.
//     An evaluation keeps, for the exact text it read, the compiled detectors
//     that ran over it and accepted no occurrence (detectorScan). A record mask
//     of that same text skips each of them. That is exact, not a heuristic:
//     the decision's scan and the record's are one function (ScanAccepted)
//     over the same compiled pattern, the same validator and the same text, so
//     "accepted nothing" is the record pass's own answer. It is keyed on the
//     compiled pattern's identity, not on the policy id, so a policy the
//     loader rebuilt between the two (a reload) is run again. An assignment
//     detector is never skipped this way, because a record masks it with a
//     longer expression than the decision matched with (its label, then the
//     whole value); its label is tried first instead, and the long expression
//     runs only where the label is present.
//
//  3. A PROMPT THE DECISION'S DETECTORS FOUND NOTHING IN NEEDS NO RECORD TEXT
//     FROM THIS PROCESS (DetectorPassFoundNothing): the Orchestrator's own mask
//     then applies, as it did before #4726.

// recordExpressions are what the record pass masks an assignment detector
// with: span, its label followed by the whole value assigned
// (recordAssignmentValue), and label alone, for the extent check
// (recordAssignmentExtentsKnown). Both nil for a detector that is not an
// assignment detector (recordLabelSource).
type recordExpressions struct {
	span, label *regexp.Regexp
}

// notAnAssignmentDetector is the answer for every pattern with no label.
var notAnAssignmentDetector = &recordExpressions{}

// recordExpressionCache holds the compiled record expressions by the source of
// the pattern they were derived from, so a reload (every cache TTL, for every
// tenant) compiles nothing for a pattern this process has already seen: the
// shipped rows are the same text on every load. It is bounded, because a
// tenant can keep changing its own patterns; past the bound an expression is
// compiled for its policy and not kept here.
var (
	recordExpressionCache sync.Map // pattern source -> *recordExpressions
	recordExpressionCount int
	recordExpressionMu    sync.Mutex
)

const recordExpressionCacheMax = 4096

// recordExpressionsFor is the record expressions of a compiled pattern; never
// nil. The loader calls it once per policy it compiles.
func recordExpressionsFor(pattern *regexp.Regexp) *recordExpressions {
	if pattern == nil {
		return notAnAssignmentDetector
	}
	src := pattern.String()
	if cached, ok := recordExpressionCache.Load(src); ok {
		return cached.(*recordExpressions)
	}
	exprs := compileRecordExpressions(src)
	recordExpressionMu.Lock()
	defer recordExpressionMu.Unlock()
	if recordExpressionCount < recordExpressionCacheMax {
		if actual, loaded := recordExpressionCache.LoadOrStore(src, exprs); loaded {
			return actual.(*recordExpressions)
		}
		recordExpressionCount++
	}
	return exprs
}

// compileRecordExpressions compiles the record expressions of the pattern
// source src. It starts from the COMPILED pattern's source, so the flags the
// loader applied (case folding) are kept.
func compileRecordExpressions(src string) *recordExpressions {
	label, ok := recordLabelSource(src)
	if !ok {
		return notAnAssignmentDetector
	}
	labelRe, err := regexp.Compile(label)
	if err != nil {
		return notAnAssignmentDetector
	}
	span, err := regexp.Compile("(?:" + label + ")" + recordAssignmentValue)
	if err != nil {
		return notAnAssignmentDetector
	}
	return &recordExpressions{span: span, label: labelRe}
}

// detectorScan is what one request evaluation established about the exact
// text it read: the compiled detectors that ran over it and accepted no
// occurrence. It carries the text the caller passed in (so a record mask can
// tell it is masking that same text) and pointers to compiled patterns.
type detectorScan struct {
	text      string
	unmatched []scannedDetector
}

// scannedDetector is one detector that ran and accepted nothing: the policy it
// belongs to and the compiled pattern that ran, by identity.
type scannedDetector struct {
	policyID string
	pattern  *regexp.Regexp
}

// foundNothingIn is, for a scan of exactly text, the compiled pattern each
// policy ran with and accepted nothing by; nil for a scan of another text.
func (s *detectorScan) foundNothingIn(text string) map[string]*regexp.Regexp {
	if s == nil || s.text != text {
		return nil
	}
	cleared := make(map[string]*regexp.Regexp, len(s.unmatched))
	for _, d := range s.unmatched {
		cleared[d.policyID] = d.pattern
	}
	return cleared
}

// PromptForRecordDecided is PromptForRecord for a prompt whose detector pass
// already ran: evaluation is the request evaluation of EXACTLY this prompt
// (EvaluateRequest's result), and a detector it ran over the prompt without a
// match is not run again. The record it returns is PromptForRecord's, byte for
// byte: an evaluation of another text, or nil, changes nothing but the time
// taken.
func PromptForRecordDecided(ctx context.Context, prompt string, opts EvalOptions, evaluation *RequestResult, mustMask ...string) string {
	masked, err := maskForRecord(ctx, prompt, opts, evaluation, mustMask)
	if err != nil {
		logWithheldRecord(err)
		return PromptWithheldForRecord
	}
	return masked
}

// DetectorPassFoundNothing reports whether evaluation, the request evaluation
// of EXACTLY text, proves that this process's record mask has nothing to add
// to the one a process WITHOUT the installed policy packs would compute:
//
//   - the evaluation ran and matched nothing at all, in the text or in a
//     scanned parameter;
//   - EVERY installed pack detector a record masks with (enabled, request
//     phase, a value category) ran over this text, as the pattern the record
//     pass would mask with, and accepted no occurrence. A pack detector the
//     evaluation's category, capability or segment filter left out did not run,
//     and so does not satisfy this; neither does one the loader has rebuilt
//     since, nor an assignment detector whose label is present in the text
//     (its record expression reaches further than the pattern the decision
//     matched with).
//
// When it holds, no detector that only this process carries finds a value in
// text, so the record another process computes with the shared tables and the
// registered validators (the Orchestrator's own mask of a refused or failed
// forward) is the record this process would send it. A caller then sends none.
// When it cannot be shown - no evaluation, another text, a load error, any
// match, any pack detector not proven - it is false, and the caller computes
// the record text.
func DetectorPassFoundNothing(ctx context.Context, text string, opts EvalOptions, evaluation *RequestResult) bool {
	if evaluation == nil || evaluation.EvaluationError || evaluation.Blocked || len(evaluation.MatchedPolicies) != 0 {
		return false
	}
	engine := GetGlobalEngine()
	if engine == nil {
		return false
	}
	cleared := evaluation.scan.foundNothingIn(text)
	if cleared == nil {
		return false
	}
	recordOpts := EvalOptions{TenantID: opts.TenantID, OrgID: opts.OrgID, OrgScope: opts.OrgScope}
	policies, _, _, err := engine.redactablePolicies(ctx, PhaseRequest, recordOpts)
	if err != nil {
		return false
	}
	for i := range policies {
		p := &policies[i]
		if p.Tier != InstalledPackTier || !p.Enabled || !RecordMasksCategory(p.Category) {
			continue
		}
		if p.Pattern == nil || cleared[p.PolicyID] != p.Pattern {
			return false
		}
		if exprs := recordExpressionsOf(p); exprs.label != nil && exprs.label.MatchString(text) {
			return false
		}
	}
	return true
}

// InstalledDetectorMayMatch reports whether a detector that ONLY this process
// carries - an installed policy pack's, which a process without the packs
// cannot run - may find a value in text. It is false only when that is shown:
// every installed pack detector a record masks with (enabled, request phase, a
// value category) either ran over exactly this text in evaluation and accepted
// nothing, or is run here and accepts nothing; an assignment detector is asked
// by its label, which is where its record expression starts. Anything that
// cannot be shown (no engine, policies unreadable) is true.
//
// A caller that cannot hand its own record text to such a process (it is too
// long for the hop) uses it to choose what that process stores: when it is
// false, that process's own mask of the text is the record this process would
// have computed, less nothing a pack finds; when it is true, that mask would
// leave a pack's value readable, and the record must be withheld instead
// (#4753 round 3). evaluation may be nil, or of another text; it only saves
// running the detectors again.
func InstalledDetectorMayMatch(ctx context.Context, text string, opts EvalOptions, evaluation *RequestResult) bool {
	engine := GetGlobalEngine()
	if engine == nil {
		return true
	}
	recordOpts := EvalOptions{TenantID: opts.TenantID, OrgID: opts.OrgID, OrgScope: opts.OrgScope}
	policies, _, _, err := engine.redactablePolicies(ctx, PhaseRequest, recordOpts)
	if err != nil {
		return true
	}
	var cleared map[string]*regexp.Regexp
	if evaluation != nil {
		cleared = evaluation.scan.foundNothingIn(text)
	}
	for i := range policies {
		p := &policies[i]
		if p.Tier != InstalledPackTier || !p.Enabled || !RecordMasksCategory(p.Category) {
			continue
		}
		if exprs := recordExpressionsOf(p); exprs.label != nil {
			if exprs.label.MatchString(text) {
				return true
			}
			continue
		}
		if p.Pattern != nil && cleared[p.PolicyID] == p.Pattern {
			continue
		}
		if engine.evaluator.Evaluate(text, p) != nil {
			return true
		}
	}
	return false
}

// recordExpressionsOf is p's record expressions: the ones the loader compiled
// with it, or, for a policy the loader did not build, the process-wide table's.
func recordExpressionsOf(p *CompiledPolicy) *recordExpressions {
	if p.record != nil {
		return p.record
	}
	return recordExpressionsFor(p.Pattern)
}
