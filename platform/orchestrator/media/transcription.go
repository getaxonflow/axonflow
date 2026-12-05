// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package media

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"axonflow/platform/shared/transcribe"
)

// TranscriptionAnalyzer governs an audio item (ADR-077 sections 2 to 6, phase
// T3a): one configured transcriber turns the canonical samples into text,
// transcribe.Check gates the answer, transcribe.Normalize writes spoken
// numbers and addresses as the detectors read them, and the platform's text
// PII detectors (the PIIDetectorFunc, NewEnginePIIDetector in production) scan
// BOTH forms. The findings become the item's PII signal, which the anchored
// decision reads as signal.media.has_pii (sys_media_pii_block), as it does for
// OCR text.
//
// CUSTODY. The raw transcript never leaves Analyze: the result's
// ExtractedText is the REDACTED transcript (every finding replaced by
// "[redacted:<type>]"), PIIFinding.Value is empty, and no error carries text.
//
// FAILURE. Every failure is an error, never a result with PIIScanned false:
// the pipeline treats an audio item's error as a refusal in every tier
// (ADR-077 section 6). The error's MediaError code is the reason code of the
// section 6 table.
type TranscriptionAnalyzer struct {
	name        string
	transcriber transcribe.Transcriber
	config      transcribe.Config
	policy      transcribe.CheckPolicy
	languages   []string
	piiDetector PIIDetectorFunc
	// slots bounds the transcriptions in flight in this process (ADR-077
	// section 7); over the bound an item is refused as transcriber_busy.
	slots chan struct{}
}

// DefaultMaxConcurrentTranscriptions is the per-process bound when none is
// configured (ADR-077 section 7).
const DefaultMaxConcurrentTranscriptions = 4

// MaxConcurrentTranscriptionsLimit is the largest bound accepted.
const MaxConcurrentTranscriptionsLimit = 64

// NewTranscriptionAnalyzer wraps one built transcriber. languages is the
// allowlist (never empty) and piiDetector the text PII scan (never nil: audio
// with no scan cannot be governed).
func NewTranscriptionAnalyzer(name string, t transcribe.Transcriber, cfg transcribe.Config,
	policy transcribe.CheckPolicy, languages []string, piiDetector PIIDetectorFunc) (*TranscriptionAnalyzer, error) {
	switch {
	case name == "":
		return nil, errors.New("transcription analyzer: a name is required")
	case t == nil:
		return nil, errors.New("transcription analyzer: no transcriber")
	case len(languages) == 0:
		return nil, errors.New("transcription analyzer: the language allowlist is empty")
	case piiDetector == nil:
		return nil, errors.New("transcription analyzer: no PII detector; audio that is not scanned cannot be governed")
	}
	return &TranscriptionAnalyzer{name: name, transcriber: t, config: cfg, policy: policy,
		languages: append([]string(nil), languages...), piiDetector: piiDetector,
		slots: make(chan struct{}, DefaultMaxConcurrentTranscriptions)}, nil
}

// LimitConcurrency sets the per-process bound on transcriptions in flight.
// Call it before the analyzer serves.
func (a *TranscriptionAnalyzer) LimitConcurrency(n int) error {
	if n < 1 || n > MaxConcurrentTranscriptionsLimit {
		return fmt.Errorf("transcription analyzer: concurrency %d is outside 1 to %d", n, MaxConcurrentTranscriptionsLimit)
	}
	a.slots = make(chan struct{}, n)
	return nil
}

// Reason codes an audio failure carries (ADR-077 section 6).
const (
	ReasonTranscriberUnavailable    = "transcriber_unavailable"
	ReasonTranscriberTimeout        = "transcriber_timeout"
	ReasonTranscriberCredentials    = "transcriber_credentials"
	ReasonTranscriberMalformed      = "transcriber_malformed_response"
	ReasonTranscriberModelUnknown   = "transcriber_model_unknown"
	ReasonAudioRejected             = "audio_unsupported_format"
	ReasonAudioNoSpeech             = "audio_no_speech"
	ReasonTranscriptLanguage        = "transcript_language_unsupported"
	ReasonTranscriptPIIScanNotRun   = "transcript_pii_scan_not_run"
	ReasonAudioNotGoverned          = "media_audio_not_governed"
	ReasonAudioReferenceUnavailable = "audio_ref_unavailable"
	ReasonTranscriberBusy           = "transcriber_busy"
)

// IsTranscriberBusy reports whether an analysis error is the concurrency
// bound's refusal: the request may be retried, and is answered 503.
func IsTranscriberBusy(err error) bool {
	var me *MediaError
	return errors.As(err, &me) && me.Code == ErrMediaAnalysisFailed && me.Message == ReasonTranscriberBusy
}

var outcomeReasons = map[transcribe.Outcome]string{
	transcribe.OutcomeAudioRejected:       ReasonAudioRejected,
	transcribe.OutcomeNoSpeech:            ReasonAudioNoSpeech,
	transcribe.OutcomeLanguageUnsupported: ReasonTranscriptLanguage,
	transcribe.OutcomeModelUnknown:        ReasonTranscriberModelUnknown,
	transcribe.OutcomeTimeout:             ReasonTranscriberTimeout,
	transcribe.OutcomeUnavailable:         ReasonTranscriberUnavailable,
	transcribe.OutcomeCredentials:         ReasonTranscriberCredentials,
	transcribe.OutcomeMalformed:           ReasonTranscriberMalformed,
}

// ReasonForTranscribeError is the section 6 reason code for a transcriber or
// Check error.
func ReasonForTranscribeError(err error) string {
	if r, ok := outcomeReasons[transcribe.Classify(err)]; ok {
		return r
	}
	return ReasonTranscriberMalformed
}

func audioFailure(reason string) error {
	return &MediaError{Code: ErrMediaAnalysisFailed, Message: reason}
}

func (a *TranscriptionAnalyzer) Name() string            { return a.name }
func (a *TranscriptionAnalyzer) Type() MediaAnalyzerType { return AnalyzerTypeTranscription }
func (a *TranscriptionAnalyzer) Modalities() []Modality  { return []Modality{ModalityAudio} }
func (a *TranscriptionAnalyzer) HealthCheck(ctx context.Context) error {
	return a.transcriber.Health(ctx)
}
func (a *TranscriptionAnalyzer) Capabilities() []MediaAnalyzerCapability {
	return []MediaAnalyzerCapability{CapabilityTranscription, CapabilityPIIDetection}
}

// Analyze transcribes, checks, normalizes, scans and redacts one audio item.
// A panic below it (a transcriber, the normalizer, a detector) is an error,
// never a crash that skips the pipeline's wipe or answers without a refusal.
func (a *TranscriptionAnalyzer) Analyze(ctx context.Context, mc MediaContent) (result *MediaAnalysisResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, audioFailure(ReasonTranscriberMalformed)
		}
	}()
	start := time.Now()
	pcm, ok := mc.AudioPCM()
	if !ok {
		return nil, audioFailure(ReasonAudioRejected)
	}
	ref, err := AudioRef(pcm)
	if err != nil {
		return nil, audioFailure(ReasonAudioReferenceUnavailable)
	}
	req := transcribe.Request{PCM: pcm, AudioRef: ref, Languages: a.languages}

	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return nil, audioFailure(ReasonTranscriberBusy)
	}

	tctx, cancel := context.WithTimeout(ctx, a.config.Timeout)
	answer, err := a.transcriber.Transcribe(tctx, req)
	cancel()
	if err != nil {
		return nil, audioFailure(ReasonForTranscribeError(err))
	}
	speech, err := transcribe.Check(answer, req, a.config, a.policy)
	if err != nil {
		return nil, audioFailure(ReasonForTranscribeError(err))
	}

	scanned, err := transcribe.Scan(ctx, speech, a.detector())
	if err != nil {
		return nil, audioFailure(ReasonTranscriptPIIScanNotRun)
	}
	findings := make([]PIIFinding, 0, len(scanned.Findings))
	for _, f := range scanned.Findings {
		findings = append(findings, PIIFinding{Type: f.Type, Redacted: f.Redacted, Confidence: f.Confidence, StartIndex: f.StartIndex, EndIndex: f.EndIndex})
	}

	return &MediaAnalysisResult{
		AnalyzerName:  a.name,
		AnalyzerType:  AnalyzerTypeTranscription,
		ExtractedText: scanned.Redacted,
		PIIFindings:   findings,
		TextExtracted: true,
		PIIScanned:    true,
		Transcript: &TranscriptInfo{
			TranscriberID: a.transcriber.ID(),
			Language:      speech.Language,
			ModelID:       speech.ModelID,
			ModelVersion:  speech.ModelVersion,
			DurationMs:    pcm.Duration().Milliseconds(),
			Normalized:    scanned.Normalized,
			Length:        utf8.RuneCountInString(speech.Text),
		},
		AnalysisTimeMs: time.Since(start).Milliseconds(),
	}, nil
}

// detector adapts the analyzer's PIIDetectorFunc to the shared scan. A
// finding's matched text is dropped here: the scan never carries it.
func (a *TranscriptionAnalyzer) detector() transcribe.Detector {
	return func(ctx context.Context, text string) ([]transcribe.Finding, error) {
		found, err := a.piiDetector(ctx, text)
		if err != nil {
			return nil, err
		}
		out := make([]transcribe.Finding, 0, len(found))
		for _, f := range found {
			out = append(out, transcribe.Finding{Type: f.Type, Confidence: f.Confidence, StartIndex: f.StartIndex, EndIndex: f.EndIndex})
		}
		return out, nil
	}
}
