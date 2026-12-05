// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/lib/pq"

	"axonflow/platform/agent/rls"
	"axonflow/platform/orchestrator/media"
)

// THE TRANSCRIPT RECORD (ADR-077 section 8, phase T3a). Every governed audio
// item on /api/v1/process leaves one row in media_transcripts (enterprise/181):
// the decision it belongs to, its keyed audio_ref, what transcribed it, the
// PII types found and, unless the deployment keeps none, the REDACTED
// transcript. The raw transcript never reaches this file: the media result
// carries only the redacted form.
//
// The record is written after the anchored decision and before the request is
// answered or proceeds. A record that cannot be written refuses the request:
// audio is fail-closed (ADR-077 section 6), and a governed item with no record
// is a decision nobody can audit.

// maxRecordedTranscriptBytes is the most of the redacted transcript stored; a
// longer one is cut at a character boundary and flagged truncated.
const maxRecordedTranscriptBytes = 16 << 10

// mediaTranscriptRecordFailed is the refusal code when the record cannot be
// written.
const mediaTranscriptRecordFailed = "transcript_record_failed"

// mediaTranscriptRecord is one media_transcripts row.
type mediaTranscriptRecord struct {
	OrgID, TenantID, RequestID string
	Plane                      string
	DecisionID                 string // "" is stored as NULL: the engine reached no decision
	AudioRef                   string
	TranscriberID              string
	ModelID, ModelVersion      string
	Language                   string
	DurationMs                 int64
	PIITypes                   []string
	RedactedTranscript         *string // nil under transcript_record: none
	Truncated                  bool
}

// mediaTranscriptRecorder writes the records of one request, all in one
// organization, atomically.
type mediaTranscriptRecorder interface {
	Record(ctx context.Context, orgID string, recs []mediaTranscriptRecord) error
}

// mediaTranscripts is the recorder; set at boot when audio governance is on,
// nil otherwise (audio is then refused before the pipeline).
var mediaTranscripts mediaTranscriptRecorder

// errNoTranscriptRecorder: audio was governed but no recorder is installed.
// The boot wiring makes this unreachable; the route still refuses on it.
var errNoTranscriptRecorder = errors.New("no transcript recorder is installed")

// truncateTranscript cuts s to at most max bytes at a character boundary.
func truncateTranscript(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// audioResults keeps the governed audio items of a pipeline result.
func audioResults(results []*media.AggregatedMediaResult) []*media.AggregatedMediaResult {
	var out []*media.AggregatedMediaResult
	for _, r := range results {
		if r != nil && r.Modality == media.ModalityAudio {
			out = append(out, r)
		}
	}
	return out
}

// mediaTranscriptRecords builds the rows for a request's governed audio items.
func mediaTranscriptRecords(orgID, tenantID, requestID, decisionID string, audio []*media.AggregatedMediaResult, outputs media.TranscriptOutputs) ([]mediaTranscriptRecord, error) {
	recs := make([]mediaTranscriptRecord, 0, len(audio))
	for i, r := range audio {
		if r.Transcript == nil || r.AudioRef == "" {
			// The pipeline never returns this for a governed audio item; a
			// result that cannot be recorded is not recorded half.
			return nil, fmt.Errorf("audio item %d carries no transcript description or audio reference", i)
		}
		rec := mediaTranscriptRecord{
			OrgID: orgID, TenantID: tenantID, RequestID: requestID,
			Plane: "process", DecisionID: decisionID, AudioRef: r.AudioRef,
			TranscriberID: r.Transcript.TranscriberID, ModelID: r.Transcript.ModelID,
			ModelVersion: r.Transcript.ModelVersion, Language: r.Transcript.Language,
			DurationMs: r.Transcript.DurationMs, PIITypes: append([]string{}, r.PIITypes...),
		}
		if outputs.Record == media.TranscriptRecordRedacted {
			text, truncated := truncateTranscript(r.ExtractedText, maxRecordedTranscriptBytes)
			rec.RedactedTranscript, rec.Truncated = &text, truncated
		}
		recs = append(recs, rec)
	}
	return recs, nil
}

// recordMediaTranscripts writes a request's records through the installed
// recorder.
func recordMediaTranscripts(ctx context.Context, orgID string, recs []mediaTranscriptRecord) error {
	if len(recs) == 0 {
		return nil
	}
	if mediaTranscripts == nil {
		return errNoTranscriptRecorder
	}
	return mediaTranscripts.Record(ctx, orgID, recs)
}

// pgMediaTranscriptStore writes media_transcripts on the application-role
// pool, inside the organization's row-security scope.
type pgMediaTranscriptStore struct{ db *sql.DB }

const insertMediaTranscriptSQL = `INSERT INTO media_transcripts
	(org_id, tenant_id, request_id, plane, decision_id, audio_ref, transcriber_id, model_id, model_version,
	 language, duration_ms, pii_types, redacted_transcript, truncated)
	VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, $7, $8, $9, $10, $11, $12, $13, $14)`

func (s *pgMediaTranscriptStore) Record(ctx context.Context, orgID string, recs []mediaTranscriptRecord) error {
	return rls.WithOrgScope(ctx, s.db, orgID, func(tx *sql.Tx) error {
		for _, r := range recs {
			if r.OrgID != orgID {
				return fmt.Errorf("a record for organization %q in a write scoped to %q", r.OrgID, orgID)
			}
			if _, err := tx.ExecContext(ctx, insertMediaTranscriptSQL,
				r.OrgID, r.TenantID, r.RequestID, r.Plane, r.DecisionID, r.AudioRef, r.TranscriberID,
				r.ModelID, r.ModelVersion, r.Language, r.DurationMs, pq.Array(r.PIITypes),
				r.RedactedTranscript, r.Truncated); err != nil {
				return err
			}
		}
		return nil
	})
}

// mediaTranscriptsProbeSQL asks whether enterprise/181 is applied.
const mediaTranscriptsProbeSQL = "SELECT to_regclass('media_transcripts') IS NOT NULL"

// wireMediaTranscripts installs the recorder for a process whose audio
// governance is on. It refuses (the orchestrator then refuses to start) when
// there is no database or enterprise/181 is not applied: audio governed with
// nowhere to record it is the half-configuration ADR-077 refuses.
func wireMediaTranscripts(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("audio governance needs the database (media_transcripts, enterprise/181); no database is configured")
	}
	var present bool
	if err := db.QueryRowContext(ctx, mediaTranscriptsProbeSQL).Scan(&present); err != nil {
		return fmt.Errorf("audio governance: probing media_transcripts: %w", err)
	}
	if !present {
		return errors.New("audio governance needs media_transcripts (enterprise migration 181), which is not applied")
	}
	mediaTranscripts = &pgMediaTranscriptStore{db: db}
	return nil
}
