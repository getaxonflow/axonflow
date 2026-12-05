// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package media

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"axonflow/platform/shared/keyedref"
	"axonflow/platform/shared/transcribe"
)

// Environment for audio governance on /api/v1/process (ADR-077 section 2).
// Setting MEDIA_AUDIO_TRANSCRIBER_TYPE turns it on; everything else has a
// default or is required by the transcriber's class.
const (
	EnvAudioTranscriberType     = "MEDIA_AUDIO_TRANSCRIBER_TYPE"
	EnvAudioTranscriberID       = "MEDIA_AUDIO_TRANSCRIBER_ID"
	EnvAudioTranscriberClass    = "MEDIA_AUDIO_TRANSCRIBER_CLASS"
	EnvAudioTranscriberEndpoint = "MEDIA_AUDIO_TRANSCRIBER_ENDPOINT"
	EnvAudioTranscriberRegion   = "MEDIA_AUDIO_TRANSCRIBER_REGION"
	EnvAudioTranscriberEgress   = "MEDIA_AUDIO_TRANSCRIBER_AUDIO_EGRESS"
	EnvAudioTranscriberTimeout  = "MEDIA_AUDIO_TRANSCRIBER_TIMEOUT_MS"
	EnvAudioTranscriberModels   = "MEDIA_AUDIO_TRANSCRIBER_MODELS"
	EnvAudioTranscriberCIDRs    = "AXONFLOW_TRANSCRIBER_ALLOWED_CIDRS"
	EnvAudioLanguages           = "MEDIA_AUDIO_LANGUAGES"
	EnvAudioNoSpeechThreshold   = "MEDIA_AUDIO_NO_SPEECH_THRESHOLD"
	EnvAudioMinLanguageProb     = "MEDIA_AUDIO_MIN_LANGUAGE_PROB"
	EnvAudioMaxConcurrent       = "MEDIA_AUDIO_MAX_CONCURRENT"
	// EnvAudioTranscriptRecord is what media_transcripts keeps: "redacted"
	// (the default, the redacted transcript) or "none" (the decision link,
	// audio_ref and the PII types only). ADR-077 section 8.
	EnvAudioTranscriptRecord = "MEDIA_AUDIO_TRANSCRIPT_RECORD"
	// EnvAudioTranscriptToModel is what the model receives of a transcript.
	// Only "none" is accepted in this version: a transcript the model reads
	// must first be decided as text by the policy engine, which phase T3b
	// adds (ADR-077 section 7). "redacted" refuses the start until then.
	EnvAudioTranscriptToModel = "MEDIA_AUDIO_TRANSCRIPT_TO_MODEL"
	// EnvAudioRefKey is the agent's reference key, shared so both planes
	// write the same reference for the same clip.
	EnvAudioRefKey = "AXONFLOW_VOICE_AUDIO_REF_KEY"
	// EnvHostedPublicBaseURL is the Hosted signal (ADR-075 section 6): only
	// the Hosted template sets it.
	EnvHostedPublicBaseURL = "AXONFLOW_HOSTED_PUBLIC_BASE_URL"
)

const defaultTranscriberTimeout = 8 * time.Second

var audioGovernanceReady atomic.Bool

// Transcript outputs (ADR-077 sections 7 and 8).
const (
	TranscriptRecordRedacted  = "redacted"
	TranscriptRecordNone      = "none"
	TranscriptToModelNone     = "none"
	TranscriptToModelRedacted = "redacted"
)

// TranscriptOutputs is where a governed transcript goes: the record and the
// model. Deployment-wide in this version.
type TranscriptOutputs struct {
	Record  string
	ToModel string
}

var transcriptOutputs atomic.Pointer[TranscriptOutputs]

// AudioTranscriptOutputs is the configured TranscriptOutputs; the defaults
// (record redacted, nothing to the model) until bootstrap sets them.
func AudioTranscriptOutputs() TranscriptOutputs {
	if o := transcriptOutputs.Load(); o != nil {
		return *o
	}
	return TranscriptOutputs{Record: TranscriptRecordRedacted, ToModel: TranscriptToModelNone}
}

// AudioGovernanceReady reports whether this process can govern audio: a
// transcription analyzer was registered at boot. Until it is, every audio item
// is refused before the pipeline (ADR-077 phase C0).
func AudioGovernanceReady() bool { return audioGovernanceReady.Load() }

// ResetAudioGovernance withdraws what BootstrapAudioFromEnv installed (the
// ready flag, the reference key and the transcript outputs), so audio is
// refused again. The registered analyzer stays in its registry; without the
// key it cannot run.
func ResetAudioGovernance() {
	audioGovernanceReady.Store(false)
	SetAudioRefKey(nil)
	transcriptOutputs.Store(nil)
}

// AudioBootstrapEnv reads the environment; a variable so tests can supply one.
var AudioBootstrapEnv = os.Getenv

// BootstrapAudioFromEnv registers the transcription analyzer when
// MEDIA_AUDIO_TRANSCRIBER_TYPE is set; a nil piiDetector means the platform's
// own text PII detectors. It returns an error, which the orchestrator treats
// as a refusal to start, for every configuration it cannot honour: a
// configuration that could not govern audio must stop the process rather than
// leave audio refused for a reason nobody sees, or half-configured. With the
// variable unset it does nothing and audio stays refused.
func BootstrapAudioFromEnv(ctx context.Context, registry *Registry, piiDetector PIIDetectorFunc) (bool, error) {
	env := AudioBootstrapEnv
	typ := strings.TrimSpace(env(EnvAudioTranscriberType))
	if typ == "" {
		return false, nil
	}
	if strings.TrimSpace(env(EnvHostedPublicBaseURL)) != "" {
		return false, fmt.Errorf("%s is set, but %s marks this process as Hosted, where audio governance is not offered (ADR-077 section 11); unset it",
			EnvAudioTranscriberType, EnvHostedPublicBaseURL)
	}
	if DefaultAnalyzerValidator == nil || !DefaultAnalyzerValidator.IsAnalyzerAllowed(ctx, AnalyzerTypeTranscription) {
		return false, fmt.Errorf("%s is set, but audio transcription requires an Enterprise licence (ADR-077 section 11); unset it or install the licence",
			EnvAudioTranscriberType)
	}
	if registry == nil {
		return false, fmt.Errorf("audio governance: no media registry")
	}

	key, err := keyedref.Parse(env(EnvAudioRefKey), AudioRefKeyMinBytes)
	if err != nil {
		return false, fmt.Errorf("audio governance needs %s (the keyed audio reference, ADR-075 section 6): %v", EnvAudioRefKey, err)
	}

	cfg, policy, languages, err := audioConfigFromEnv(env, typ)
	if err != nil {
		return false, err
	}
	tr, err := transcribe.Build(cfg)
	if err != nil {
		return false, fmt.Errorf("audio governance: %w", err)
	}
	if piiDetector == nil {
		// The platform's own text PII detectors (#4300), as local OCR uses.
		piiDetector = NewEnginePIIDetector(globalPIIEngine, "transcription")
	}
	analyzer, err := NewTranscriptionAnalyzer("transcription", tr, cfg, policy, languages, piiDetector)
	if err != nil {
		return false, err
	}
	if raw := strings.TrimSpace(env(EnvAudioMaxConcurrent)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return false, fmt.Errorf("%s=%q is not a whole number", EnvAudioMaxConcurrent, raw)
		}
		if err := analyzer.LimitConcurrency(n); err != nil {
			return false, fmt.Errorf("%s: %w", EnvAudioMaxConcurrent, err)
		}
	}
	outputs := TranscriptOutputs{
		Record:  strings.ToLower(firstNonEmpty(env(EnvAudioTranscriptRecord), TranscriptRecordRedacted)),
		ToModel: strings.ToLower(firstNonEmpty(env(EnvAudioTranscriptToModel), TranscriptToModelNone)),
	}
	if outputs.Record != TranscriptRecordRedacted && outputs.Record != TranscriptRecordNone {
		return false, fmt.Errorf("%s=%q: want %q or %q", EnvAudioTranscriptRecord, outputs.Record, TranscriptRecordRedacted, TranscriptRecordNone)
	}
	if outputs.ToModel == TranscriptToModelRedacted {
		return false, fmt.Errorf("%s=%q is not offered yet: only the PII scan has checked a transcript, and a model reads only text the policy engine decided (ADR-077 phase T3b); use %q",
			EnvAudioTranscriptToModel, outputs.ToModel, TranscriptToModelNone)
	}
	if outputs.ToModel != TranscriptToModelNone {
		return false, fmt.Errorf("%s=%q: want %q", EnvAudioTranscriptToModel, outputs.ToModel, TranscriptToModelNone)
	}
	if err := registry.RegisterAnalyzer(analyzer.Name(), analyzer); err != nil {
		return false, fmt.Errorf("audio governance: %w", err)
	}
	SetAudioRefKey(&key)
	transcriptOutputs.Store(&outputs)
	audioGovernanceReady.Store(true)
	return true, nil
}

func audioConfigFromEnv(env func(string) string, typ string) (transcribe.Config, transcribe.CheckPolicy, []string, error) {
	cfg := transcribe.Config{
		TranscriberID: firstNonEmpty(env(EnvAudioTranscriberID), "transcriber"),
		Class:         transcribe.Class(firstNonEmpty(env(EnvAudioTranscriberClass), string(transcribe.ClassBuiltin))),
		Type:          typ,
		Endpoint:      strings.TrimSpace(env(EnvAudioTranscriberEndpoint)),
		Region:        strings.TrimSpace(env(EnvAudioTranscriberRegion)),
		AudioEgress:   strings.TrimSpace(env(EnvAudioTranscriberEgress)),
		Timeout:       defaultTranscriberTimeout,
		AllowedCIDRs:  splitList(env(EnvAudioTranscriberCIDRs)),
	}
	if raw := strings.TrimSpace(env(EnvAudioTranscriberTimeout)); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil {
			return cfg, transcribe.CheckPolicy{}, nil, fmt.Errorf("%s=%q is not a whole number of milliseconds", EnvAudioTranscriberTimeout, raw)
		}
		cfg.Timeout = time.Duration(ms) * time.Millisecond
	}
	for _, m := range splitList(env(EnvAudioTranscriberModels)) {
		id, version, ok := strings.Cut(m, "@")
		if !ok {
			return cfg, transcribe.CheckPolicy{}, nil, fmt.Errorf("%s entry %q is not <model-id>@<version>", EnvAudioTranscriberModels, m)
		}
		cfg.Models = append(cfg.Models, transcribe.Model{ModelID: id, ModelVersion: version})
	}

	policy := transcribe.DefaultCheckPolicy
	for name, dst := range map[string]*float64{EnvAudioNoSpeechThreshold: &policy.NoSpeechThreshold, EnvAudioMinLanguageProb: &policy.MinLanguageProb} {
		if raw := strings.TrimSpace(env(name)); raw != "" {
			f, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				return cfg, policy, nil, fmt.Errorf("%s=%q is not a number", name, raw)
			}
			*dst = f
		}
	}
	if policy.NoSpeechThreshold <= 0 || policy.NoSpeechThreshold > 1 || policy.MinLanguageProb < 0 || policy.MinLanguageProb >= 1 {
		return cfg, policy, nil, fmt.Errorf("%s must be in (0, 1] and %s in [0, 1)", EnvAudioNoSpeechThreshold, EnvAudioMinLanguageProb)
	}

	languages := splitList(firstNonEmpty(env(EnvAudioLanguages), "en"))
	for _, l := range languages {
		if len(l) < 2 || len(l) > 3 || strings.ToLower(l) != l || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz") != "" {
			return cfg, policy, nil, fmt.Errorf("%s entry %q is not a lowercase primary language tag", EnvAudioLanguages, l)
		}
	}
	return cfg, policy, languages, nil
}

func splitList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a = strings.TrimSpace(a); a != "" {
		return a
	}
	return b
}
