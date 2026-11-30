// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
)

// A REFUSED MODEL REQUEST'S RECORD NEVER HOLDS THE RAW VALUE (#4710).
//
// The audit trail must not become a second copy of the value a policy exists
// to keep away from a model. Every process that records a refused (or
// redacted) model request - the agent's decision writer, the orchestrator's
// audit logger - stores the prompt through PromptForRecord: masked by every
// enabled detector whose match is a VALUE, in whatever category (an identifier,
// a credential, a tenant's own policy), whatever action it stores, and by every
// registered validator (RegisterRecordMasker). Only the statement categories
// stay readable (RecordMasksCategory): a refusal keeps what it was about - a SQL
// statement, a dangerous command - without the values riding in it. ONE
// implementation, so the two processes cannot store the same refused prompt
// differently.
//
// IT FAILS TOWARDS THE RECORD HOLDING LESS: a prompt that cannot be masked (no
// engine installed, policies unreadable, a redaction cap that would leave a span
// unmasked, a deciding detector whose match cannot be located, a validator
// finding it cannot mask) is stored as PromptWithheldForRecord, never as the raw
// text.

// PromptWithheldForRecord is what a record stores for a prompt whose sensitive
// values could not be masked. It is fixed text, so a reader can find every such
// row, and it carries nothing from the prompt.
const PromptWithheldForRecord = "(prompt withheld from the record: its sensitive values could not be masked)"

// ErrorWithheldForRecord is what a record stores for a failed request's error
// text that may quote a value the record's prompt masked and from which that
// value could not be removed with certainty (#4726). Fixed text, like
// PromptWithheldForRecord, and it carries nothing from the error.
const ErrorWithheldForRecord = "(error text withheld from the record: it may quote a value the record masks)"

// OrgOverrideCategoryPII is the recorded posture category PII policy
// categories answer to (OrgOverrideCategoryFor).
const OrgOverrideCategoryPII = "pii"

// recordReadableCategories are the categories a record keeps readable (#4710,
// master's ruling on #4727): what a refusal in them is ABOUT is a statement -
// a SQL injection, a dangerous command, an administrative read, a prompt
// injection - and an auditor needs to read it. Every other category's match is
// a VALUE (an identifier, a credential, a financial or health datum, whatever
// a tenant's own policy names) and is masked. Both spellings of the legacy
// categories are listed, because the migrated tables carry both.
var recordReadableCategories = map[PolicyCategory]bool{
	CategorySecuritySQLi:           true,
	CategoryLegacySQLInjection:     true,
	CategorySecurityDangerous:      true,
	CategoryLegacyDangerousQueries: true,
	CategoryAdminAccess:            true,
	"security-admin":               true,
	"prompt-injection":             true,
}

// RecordMasksCategory reports whether a record masks what a policy of category
// c matched: every category but the statement categories above.
func RecordMasksCategory(c PolicyCategory) bool { return !recordReadableCategories[c] }

// RecordMasker is a masker a process registers beside the policy engine's for
// identifiers the engine's table detectors cannot find - the checksum
// validators (Aadhaar, UPI, IFSC with an account, NIK, NPWP), which live in
// the agent and decide on their own (#4710 B1). It returns the text with every
// finding masked, and complete=false when it found a value it cannot mask.
type RecordMasker func(text string) (masked string, complete bool)

// recordMaskRuns counts the record masks this process has run over a
// non-empty text (RecordMaskRuns).
var recordMaskRuns atomic.Int64

// RecordMaskRuns is how many record masks this process has run over a
// non-empty text since it started: a test of a route that must NOT compute a
// record text (a forward of a prompt no detector matched, #4726) reads it
// before and after.
func RecordMaskRuns() int64 { return recordMaskRuns.Load() }

var (
	recordMaskersMu sync.RWMutex
	recordMaskers   []RecordMasker
)

// RegisterRecordMasker adds a masker every record of this process is masked
// with, after the engine's pass. Registered at init by the package that owns
// the detector, so the agent and the orchestrator (which imports it) mask
// records with the same set.
func RegisterRecordMasker(m RecordMasker) {
	recordMaskersMu.Lock()
	defer recordMaskersMu.Unlock()
	recordMaskers = append(recordMaskers, m)
}

// PromptForRecord is a refused model request's prompt as its record stores it:
// MaskForRecord, with every failure stored as PromptWithheldForRecord.
func PromptForRecord(ctx context.Context, prompt string, opts EvalOptions, mustMask ...string) string {
	masked, err := MaskForRecord(ctx, prompt, opts, mustMask...)
	if err != nil {
		logWithheldRecord(err)
		return PromptWithheldForRecord
	}
	return masked
}

// logWithheldRecord logs that a record text is the withheld text, and why. The
// transform runs for a request that was refused, failed or redacted AND for an
// allowed forward whose record text is computed ahead of the Orchestrator's
// own decision (#4726), so the line says nothing about the request's outcome.
// err names policy ids and the failure; no error this transform returns
// carries prompt text.
func logWithheldRecord(err error) {
	log.Printf("[audit] a model request's prompt cannot be masked for its record, so the record text is the withheld text: %v", err)
}

// ErrValueCannotBeMasked marks a record mask that failed because of the TEXT:
// a value in it whose masked form cannot be produced (an assigned secret whose
// extent cannot be stated, a validator finding with no masked form). The live
// writers store the withheld text for any failure; a caller that must tell the
// text's failure from the environment's (no engine, policies unreadable),
// such as the stored-row command, tests for it with errors.Is.
var ErrValueCannotBeMasked = errors.New("a value in it cannot be masked")

// MaskForRecord masks prompt for a record: the installed global engine masks
// every value-category match (RedactForRecord, RecordMasksCategory), then each
// registered RecordMasker runs. mustMask names the detectors that matched when
// the request was decided; one the pass cannot locate fails the call.
//
// Only the caller's tenant, organization and load scope are kept from opts:
// nothing the route chose - its category filter and skips, its action
// overrides, its tool or segment scoping, its redaction cap - narrows what the
// record masks.
//
// It returns the error a mask that could not be applied produced, for a caller
// that must not overwrite what it cannot mask (the stored-row command).
func MaskForRecord(ctx context.Context, prompt string, opts EvalOptions, mustMask ...string) (string, error) {
	return maskForRecord(ctx, prompt, opts, nil, mustMask)
}

// maskForRecord is MaskForRecord, given the request evaluation that already
// read EXACTLY this prompt (PromptForRecordDecided), or nil.
func maskForRecord(ctx context.Context, prompt string, opts EvalOptions, evaluation *RequestResult, mustMask []string) (string, error) {
	if prompt == "" {
		return prompt, nil
	}
	recordMaskRuns.Add(1)
	engine := GetGlobalEngine()
	if engine == nil {
		return "", errors.New("no policy engine is installed to mask it")
	}
	recordOpts := EvalOptions{TenantID: opts.TenantID, OrgID: opts.OrgID, OrgScope: opts.OrgScope}
	var decided *detectorScan
	if evaluation != nil {
		decided = evaluation.scan
	}
	result, err := engine.redactForRecord(ctx, prompt, PhaseRequest, recordOpts, RecordMasksCategory, mustMask, decided)
	if err != nil {
		return "", fmt.Errorf("masking it failed: %w", err)
	}
	masked, ok := result.Content.(string)
	if !ok {
		return "", fmt.Errorf("the redactor returned %T, not text", result.Content)
	}
	recordMaskersMu.RLock()
	maskers := append([]RecordMasker(nil), recordMaskers...)
	recordMaskersMu.RUnlock()
	for _, m := range maskers {
		var complete bool
		if masked, complete = m(masked); !complete {
			return "", fmt.Errorf("a validator found a value in it that it cannot mask: %w", ErrValueCannotBeMasked)
		}
	}
	return masked, nil
}
