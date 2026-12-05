// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package media

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"

	"axonflow/platform/shared/audio"
	"axonflow/platform/shared/keyedref"
	"axonflow/platform/shared/transcribe"
	"axonflow/platform/shared/transcribe/testtranscriber"
)

// ADR-077 phase T3a: audio items on the media pipeline.

const (
	testRefKey = "k1:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	// spokenCard is what the scripted transcriber "hears": a card read out
	// digit by digit, which no written pattern matches until normalized.
	spokenCard  = "my card is four one one one one one one one one one one one one one one one thanks"
	spokenWords = "four one one one"
)

func wavBase64(t *testing.T, seconds float64, rate int) string {
	t.Helper()
	n := int(seconds * float64(rate))
	samples := make([]byte, 2*n)
	for i := range samples {
		samples[i] = byte(i * 7)
	}
	pcm, err := audio.NewPCM(rate, samples)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pcm.WAV())
}

func audioItem(t *testing.T, seconds float64) MediaContent {
	return MediaContent{Source: MediaSourceBase64, MIMEType: "audio/wav", Base64Data: wavBase64(t, seconds, 16000)}
}

func withRefKey(t *testing.T) {
	t.Helper()
	k, err := keyedref.Parse(testRefKey, AudioRefKeyMinBytes)
	if err != nil {
		t.Fatal(err)
	}
	SetAudioRefKey(&k)
	t.Cleanup(func() { SetAudioRefKey(nil) })
}

// cardDetector stands in for the platform's text PII detectors: a 16-digit
// run is a card. Like the policy engine (shared/policy Engine.EvaluateRequest,
// one Evaluate per detector), it reports only the FIRST match of each type
// per call; finding every occurrence is the analyzer's job.
var cardPattern = regexp.MustCompile(`\b\d{16}\b`)

func cardDetector(_ context.Context, text string) ([]PIIFinding, error) {
	loc := cardPattern.FindStringIndex(text)
	if loc == nil {
		return nil, nil
	}
	return []PIIFinding{{Type: "sys_pii_credit_card", Value: text[loc[0]:loc[1]], Confidence: 1, StartIndex: loc[0], EndIndex: loc[1]}}, nil
}

func testTranscriberConfig() transcribe.Config {
	return transcribe.Config{TranscriberID: "stt", Class: transcribe.ClassTest, Type: testtranscriber.Type,
		AudioEgress: transcribe.EgressNone, Timeout: 5 * time.Second,
		Models: []transcribe.Model{{ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}}}
}

func saying(t *testing.T, text string) {
	t.Helper()
	restore := testtranscriber.SetScript(func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{
			Segments: []transcribe.Segment{{Text: text, StartMs: 0, EndMs: int(req.PCM.Duration().Milliseconds())}},
			Language: "en", LanguageProb: 0.97,
			ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion,
		}, nil
	})
	t.Cleanup(restore)
}

func failing(t *testing.T, err error) {
	t.Helper()
	restore := testtranscriber.SetScript(func(context.Context, transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{}, err
	})
	t.Cleanup(restore)
}

func newTranscription(t *testing.T, detector PIIDetectorFunc) *TranscriptionAnalyzer {
	t.Helper()
	tr, err := transcribe.Build(testTranscriberConfig())
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewTranscriptionAnalyzer("transcription", tr, testTranscriberConfig(), transcribe.DefaultCheckPolicy, []string{"en"}, detector)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// recordingImageAnalyzer counts the items it is asked about.
type recordingImageAnalyzer struct{ calls int }

func (r *recordingImageAnalyzer) Name() string                      { return "image-only" }
func (r *recordingImageAnalyzer) Type() MediaAnalyzerType           { return AnalyzerTypeCustom }
func (r *recordingImageAnalyzer) HealthCheck(context.Context) error { return nil }
func (r *recordingImageAnalyzer) Capabilities() []MediaAnalyzerCapability {
	return []MediaAnalyzerCapability{CapabilityContentSafety}
}
func (r *recordingImageAnalyzer) Analyze(context.Context, MediaContent) (*MediaAnalysisResult, error) {
	r.calls++
	return &MediaAnalysisResult{AnalyzerName: "image-only", ContentSafety: &ContentSafetyResult{IsSafe: true}}, nil
}

type fixedValidator struct{ strategy EnforcementStrategy }

func (v fixedValidator) IsAnalyzerAllowed(context.Context, MediaAnalyzerType) bool {
	return v.strategy == EnforcementFailClosed
}
func (v fixedValidator) GetMaxAnalyzers(context.Context) int { return -1 }
func (v fixedValidator) GetEnforcementStrategy(context.Context) EnforcementStrategy {
	return v.strategy
}

func pipelineWith(t *testing.T, strategy EnforcementStrategy, logBuf *bytes.Buffer, analyzers ...MediaAnalyzer) *Pipeline {
	t.Helper()
	reg := NewRegistry()
	for _, a := range analyzers {
		if err := reg.RegisterAnalyzer(a.Name(), a); err != nil {
			t.Fatal(err)
		}
	}
	opts := []PipelineOption{WithPipelineRegistry(reg), WithPipelineValidator(fixedValidator{strategy})}
	if logBuf != nil {
		opts = append(opts, WithPipelineAuditLogger(NewAuditLogger(WithAuditLoggerEnterprise(true), WithAuditLoggerLogger(log.New(logBuf, "", 0)))),
			WithPipelineLogger(log.New(logBuf, "", 0)))
	}
	return NewPipeline(opts...)
}

// ---------------------------------------------------------------------------

func TestAudioValidation(t *testing.T) {
	ok := audioItem(t, 2)
	if err := ok.Validate(); err != nil {
		t.Fatalf("a 2 s WAV: %v", err)
	}
	if pcm, cached := ok.AudioPCM(); !cached || pcm.Duration() != 2*time.Second {
		t.Fatalf("Validate did not cache the samples: %v %v", cached, pcm.Duration())
	}
	for name, mc := range map[string]MediaContent{
		"mp3":        {Source: MediaSourceBase64, MIMEType: "audio/mpeg", Base64Data: wavBase64(t, 2, 16000)},
		"url source": {Source: MediaSourceURL, MIMEType: "audio/wav", URL: "https://example.com/a.wav"},
		"too short":  audioItem(t, 0.5),
		"too long":   {Source: MediaSourceBase64, MIMEType: "audio/wav", Base64Data: wavBase64(t, 121, 8000)},
		"over 4 MiB": {Source: MediaSourceBase64, MIMEType: "audio/wav", Base64Data: base64.StdEncoding.EncodeToString(make([]byte, MaxAudioSizeBytes+1))},
		"not a WAV":  {Source: MediaSourceBase64, MIMEType: "audio/wav", Base64Data: base64.StdEncoding.EncodeToString([]byte("not audio at all, just text"))},
		"bad base64": {Source: MediaSourceBase64, MIMEType: "audio/wav", Base64Data: "!!!"},
		"empty":      {Source: MediaSourceBase64, MIMEType: "audio/wav"},
	} {
		mc := mc
		if err := mc.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateMediaList([]MediaContent{audioItem(t, 2), audioItem(t, 2)}); err == nil {
		t.Error("two audio items in one request were accepted")
	}
	upper := MediaContent{Source: MediaSourceBase64, MIMEType: "Audio/X-WAV; rate=16000", Base64Data: wavBase64(t, 2, 16000)}
	if err := upper.Validate(); err != nil || upper.Modality() != ModalityAudio {
		t.Errorf("a case-varied audio/x-wav with parameters: %v (modality %s)", err, upper.Modality())
	}
}

func TestASpokenCardIsFoundRedactedAndReferencedNotHashed(t *testing.T) {
	withRefKey(t)
	saying(t, spokenCard)
	var logs bytes.Buffer
	img := &recordingImageAnalyzer{}
	p := pipelineWith(t, EnforcementFailClosed, &logs, newTranscription(t, cardDetector), img)
	items := []MediaContent{audioItem(t, 3)}
	clip, _ := base64.StdEncoding.DecodeString(items[0].Base64Data)

	results, err := p.AnalyzeMedia(context.Background(), "req-audio-1", items)
	if err != nil {
		t.Fatal(err)
	}
	r := results[0]
	if !r.HasPII || len(r.PIITypes) != 1 || r.PIITypes[0] != "sys_pii_credit_card" {
		t.Fatalf("has_pii=%v pii_types=%v, want the spoken card found", r.HasPII, r.PIITypes)
	}
	if strings.Join(r.Scanned, ",") != "pii,text" {
		t.Errorf("scanned = %v, want [pii text]", r.Scanned)
	}
	if r.Modality != ModalityAudio || r.SHA256Hash != "" || !strings.HasPrefix(r.AudioRef, "audio:k1:") || len(r.AudioRef) != len("audio:k1:")+64 {
		t.Errorf("modality=%q sha256=%q audio_ref=%q, want audio, no plain hash, a keyed reference", r.Modality, r.SHA256Hash, r.AudioRef)
	}
	if r.Transcript == nil || r.Transcript.Language != "en" || r.Transcript.ModelID != testtranscriber.ModelID || !r.Transcript.Normalized || r.Transcript.DurationMs != 3000 {
		t.Errorf("transcript info = %+v", r.Transcript)
	}
	want := "my card is [redacted:sys_pii_credit_card] thanks"
	if r.ExtractedText != want {
		t.Errorf("extracted text = %q, want the redacted transcript %q", r.ExtractedText, want)
	}
	if img.calls != 0 {
		t.Errorf("the image-only analyzer ran %d time(s) on an audio item", img.calls)
	}
	for _, f := range r.AnalyzerResults[0].PIIFindings {
		if f.Value != "" {
			t.Errorf("a finding carries its value %q", f.Value)
		}
	}
	if items[0].Base64Data != "" {
		t.Error("the audio item was not wiped after analysis")
	}
	if _, cached := items[0].AudioPCM(); cached {
		t.Error("the samples are still cached after analysis")
	}

	// Custody: neither the raw transcript nor any audio byte is in the result
	// or the audit lines.
	blob, _ := json.Marshal(r)
	for _, place := range []struct{ name, text string }{{"result", string(blob)}, {"audit and pipeline log", logs.String()}} {
		if strings.Contains(place.text, spokenWords) || strings.Contains(place.text, "4111111111111111") {
			t.Errorf("%s carries the spoken card: %s", place.name, place.text)
		}
		if strings.Contains(place.text, base64.StdEncoding.EncodeToString(clip[44:200])) {
			t.Errorf("%s carries audio bytes", place.name)
		}
	}
	if !strings.Contains(logs.String(), "hash="+r.AudioRef) {
		t.Errorf("the audit line does not print the audio reference as its hash: %s", logs.String())
	}
}

func TestACleanSpokenTranscriptIsMeasuredNotAssumed(t *testing.T) {
	withRefKey(t)
	saying(t, "please summarise the quarterly plan")
	p := pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, cardDetector))
	results, err := p.AnalyzeMedia(context.Background(), "req-audio-2", []MediaContent{audioItem(t, 2)})
	if err != nil {
		t.Fatal(err)
	}
	r := results[0]
	if r.HasPII || strings.Join(r.Scanned, ",") != "pii,text" || r.ExtractedText != "please summarise the quarterly plan" {
		t.Fatalf("has_pii=%v scanned=%v text=%q, want a measured clean result", r.HasPII, r.Scanned, r.ExtractedText)
	}
}

// Every failure of an audio item is an error carrying its section 6 reason,
// in a fail-open tier as in a fail-closed one: never an empty result.
func TestEveryAudioFailureIsARefusalInEveryTier(t *testing.T) {
	for _, strategy := range []EnforcementStrategy{EnforcementFailOpen, EnforcementFailClosed} {
		for _, tc := range []struct {
			name      string
			setup     func(t *testing.T)
			analyzers func(t *testing.T) []MediaAnalyzer
			reason    string
		}{
			{"no audio analyzer", func(t *testing.T) { withRefKey(t) },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{&recordingImageAnalyzer{}} }, ReasonAudioNotGoverned},
			{"no analyzer at all", func(t *testing.T) { withRefKey(t) },
				func(t *testing.T) []MediaAnalyzer { return nil }, ""},
			{"no reference key", func(t *testing.T) { saying(t, "hello there") },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{newTranscription(t, cardDetector)} }, ReasonAudioReferenceUnavailable},
			{"transcriber unavailable", func(t *testing.T) { withRefKey(t); failing(t, transcribe.ErrUnavailable) },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{newTranscription(t, cardDetector)} }, ReasonTranscriberUnavailable},
			{"transcriber timeout", func(t *testing.T) { withRefKey(t); failing(t, context.DeadlineExceeded) },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{newTranscription(t, cardDetector)} }, ReasonTranscriberTimeout},
			{"transcriber returns junk error", func(t *testing.T) { withRefKey(t); failing(t, errors.New("boom")) },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{newTranscription(t, cardDetector)} }, ReasonTranscriberMalformed},
			{"audio rejected", func(t *testing.T) { withRefKey(t); failing(t, transcribe.NewAudioRejected(transcribe.RejectTooShort)) },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{newTranscription(t, cardDetector)} }, ReasonAudioRejected},
			{"no speech", func(t *testing.T) { withRefKey(t); saying(t, "   ") },
				func(t *testing.T) []MediaAnalyzer { return []MediaAnalyzer{newTranscription(t, cardDetector)} }, ReasonAudioNoSpeech},
			{"PII scan did not run", func(t *testing.T) { withRefKey(t); saying(t, "hello there") },
				func(t *testing.T) []MediaAnalyzer {
					return []MediaAnalyzer{newTranscription(t, func(context.Context, string) ([]PIIFinding, error) { return nil, ErrPIIScanNotRun })}
				}, ReasonTranscriptPIIScanNotRun},
			{"normalized scan did not run", func(t *testing.T) { withRefKey(t); saying(t, spokenCard) },
				func(t *testing.T) []MediaAnalyzer {
					calls := 0
					return []MediaAnalyzer{newTranscription(t, func(ctx context.Context, s string) ([]PIIFinding, error) {
						calls++
						if calls == 2 {
							return nil, ErrPIIScanNotRun
						}
						return cardDetector(ctx, s)
					})}
				}, ReasonTranscriptPIIScanNotRun},
		} {
			t.Run(string(strategy)+"/"+tc.name, func(t *testing.T) {
				tc.setup(t)
				p := pipelineWith(t, strategy, nil, tc.analyzers(t)...)
				results, err := p.AnalyzeMedia(context.Background(), "req-fail", []MediaContent{audioItem(t, 2)})
				if err == nil {
					t.Fatalf("no error; results %+v", results)
				}
				if tc.reason != "" && !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("err = %v, want it to carry %q", err, tc.reason)
				}
			})
		}
	}
}

// Images are unchanged: the transcription analyzer never runs on an image, and
// a fail-open tier still continues past an image failure.
func TestImagesAreNotRoutedToTheTranscriber(t *testing.T) {
	withRefKey(t)
	calls := 0
	tr := newTranscription(t, func(context.Context, string) ([]PIIFinding, error) { calls++; return nil, nil })
	img := &recordingImageAnalyzer{}
	p := pipelineWith(t, EnforcementFailOpen, nil, tr, img)
	png := MediaContent{Source: MediaSourceBase64, MIMEType: "image/png", Base64Data: onePixelPNGForTest}
	results, err := p.AnalyzeMedia(context.Background(), "req-img", []MediaContent{png})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || img.calls != 1 || results[0].Modality == ModalityAudio || results[0].SHA256Hash == "" {
		t.Fatalf("transcriber scans=%d image calls=%d result=%+v", calls, img.calls, results[0])
	}
}

const onePixelPNGForTest = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

// ---------------------------------------------------------------------------
// Bootstrap.

func withEnv(t *testing.T, env map[string]string) {
	t.Helper()
	prev := AudioBootstrapEnv
	AudioBootstrapEnv = func(k string) string { return env[k] }
	t.Cleanup(func() {
		AudioBootstrapEnv = prev
		ResetAudioGovernance()
	})
}

func withValidator(t *testing.T, v AnalyzerLicenseValidator) {
	t.Helper()
	prev := DefaultAnalyzerValidator
	SetDefaultAnalyzerValidator(v)
	t.Cleanup(func() { SetDefaultAnalyzerValidator(prev) })
}

func goodAudioEnv() map[string]string {
	return map[string]string{
		EnvAudioTranscriberType:   testtranscriber.Type,
		EnvAudioTranscriberClass:  string(transcribe.ClassTest),
		EnvAudioTranscriberEgress: transcribe.EgressNone,
		EnvAudioTranscriberModels: testtranscriber.ModelID + "@" + testtranscriber.ModelVersion,
		EnvAudioRefKey:            testRefKey,
	}
}

func TestBootstrapAudioDoesNothingUnconfigured(t *testing.T) {
	withEnv(t, map[string]string{})
	ok, err := BootstrapAudioFromEnv(context.Background(), NewRegistry(), cardDetector)
	if ok || err != nil || AudioGovernanceReady() {
		t.Fatalf("unconfigured: ok=%v err=%v ready=%v", ok, err, AudioGovernanceReady())
	}
}

func TestBootstrapAudioRegistersTheAnalyzer(t *testing.T) {
	withEnv(t, goodAudioEnv())
	withValidator(t, fixedValidator{EnforcementFailClosed})
	reg := NewRegistry()
	ok, err := BootstrapAudioFromEnv(context.Background(), reg, cardDetector)
	if !ok || err != nil || !AudioGovernanceReady() {
		t.Fatalf("ok=%v err=%v ready=%v", ok, err, AudioGovernanceReady())
	}
	a, err := reg.Get(context.Background(), "transcription")
	if err != nil || !AcceptsModality(a, ModalityAudio) || AcceptsModality(a, ModalityImage) {
		t.Fatalf("registered analyzer %v err %v", a, err)
	}
}

func TestBootstrapAudioRefusesWhatItCannotHonour(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate    func(map[string]string)
		validator AnalyzerLicenseValidator
		want      string
	}{
		"Hosted":                {func(e map[string]string) { e[EnvHostedPublicBaseURL] = "https://app.example.com" }, fixedValidator{EnforcementFailClosed}, "Hosted"},
		"Community":             {func(map[string]string) {}, &CommunityAnalyzerValidator{}, "Enterprise licence"},
		"unpaid tier":           {func(map[string]string) {}, fixedValidator{EnforcementFailOpen}, "Enterprise licence"},
		"no reference key":      {func(e map[string]string) { delete(e, EnvAudioRefKey) }, fixedValidator{EnforcementFailClosed}, EnvAudioRefKey},
		"short reference key":   {func(e map[string]string) { e[EnvAudioRefKey] = "k1:c2hvcnQ=" }, fixedValidator{EnforcementFailClosed}, EnvAudioRefKey},
		"no models":             {func(e map[string]string) { delete(e, EnvAudioTranscriberModels) }, fixedValidator{EnforcementFailClosed}, "no model"},
		"model without version": {func(e map[string]string) { e[EnvAudioTranscriberModels] = "whisper-small" }, fixedValidator{EnforcementFailClosed}, "<model-id>@<version>"},
		"unknown type": {func(e map[string]string) {
			e[EnvAudioTranscriberType] = "whisper-cpp"
			e[EnvAudioTranscriberClass] = "builtin"
			e[EnvAudioTranscriberEgress] = "declared_in_network"
		}, fixedValidator{EnforcementFailClosed}, "no factory"},
		"wrong egress":           {func(e map[string]string) { e[EnvAudioTranscriberEgress] = transcribe.EgressThirdParty }, fixedValidator{EnforcementFailClosed}, "audio_egress"},
		"timeout not a number":   {func(e map[string]string) { e[EnvAudioTranscriberTimeout] = "fast" }, fixedValidator{EnforcementFailClosed}, EnvAudioTranscriberTimeout},
		"timeout over 10 s":      {func(e map[string]string) { e[EnvAudioTranscriberTimeout] = "10001" }, fixedValidator{EnforcementFailClosed}, "timeout"},
		"threshold out of range": {func(e map[string]string) { e[EnvAudioNoSpeechThreshold] = "0" }, fixedValidator{EnforcementFailClosed}, EnvAudioNoSpeechThreshold},
		"bad language":           {func(e map[string]string) { e[EnvAudioLanguages] = "en-US" }, fixedValidator{EnforcementFailClosed}, EnvAudioLanguages},
	} {
		t.Run(name, func(t *testing.T) {
			env := goodAudioEnv()
			tc.mutate(env)
			withEnv(t, env)
			withValidator(t, tc.validator)
			ok, err := BootstrapAudioFromEnv(context.Background(), NewRegistry(), cardDetector)
			if err == nil || ok || AudioGovernanceReady() {
				t.Fatalf("ok=%v err=%v ready=%v, want a refusal", ok, err, AudioGovernanceReady())
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to name %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "MDEyMzQ1Njc4") {
				t.Errorf("the refusal prints the reference key: %v", err)
			}
		})
	}
}

// ADR-077 section 7: transcriptions are bounded per process; over the bound
// an item is refused as transcriber_busy (answered 503 by the route), never
// queued and never passed.
func TestTheTranscriptionBoundRefusesOverflowAsBusy(t *testing.T) {
	withRefKey(t)
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	restore := testtranscriber.SetScript(func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		entered <- struct{}{}
		<-release
		return transcribe.Transcript{Segments: []transcribe.Segment{{Text: "hello there", EndMs: int(req.PCM.Duration().Milliseconds())}},
			Language: "en", LanguageProb: 0.9, ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}, nil
	})
	t.Cleanup(restore)
	a := newTranscription(t, cardDetector)
	if err := a.LimitConcurrency(1); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int{0, -1, MaxConcurrentTranscriptionsLimit + 1} {
		if err := a.LimitConcurrency(bad); err == nil {
			t.Errorf("LimitConcurrency(%d) accepted", bad)
		}
	}
	first := audioItem(t, 2)
	if err := first.Validate(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := a.Analyze(context.Background(), first); done <- err }()
	<-entered

	second := audioItem(t, 2)
	if err := second.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err := a.Analyze(context.Background(), second)
	if !IsTranscriberBusy(err) {
		t.Fatalf("second transcription over a bound of 1: err = %v, want transcriber_busy", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the first transcription: %v", err)
	}
	// The slot is returned: the next one runs.
	if _, err := a.Analyze(context.Background(), second); err != nil {
		t.Fatalf("after the first finished: %v", err)
	}
	if IsTranscriberBusy(audioFailure(ReasonTranscriberUnavailable)) || IsTranscriberBusy(errors.New(ReasonTranscriberBusy)) {
		t.Error("IsTranscriberBusy matched something other than the bound's refusal")
	}
}

func TestTheTranscriptLengthIsReportedNotTheText(t *testing.T) {
	withRefKey(t)
	saying(t, "héllo there")
	p := pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, cardDetector))
	results, err := p.AnalyzeMedia(context.Background(), "req-len", []MediaContent{audioItem(t, 2)})
	if err != nil {
		t.Fatal(err)
	}
	if got := results[0].Transcript.Length; got != 11 {
		t.Fatalf("transcript_length = %d, want 11 characters", got)
	}
}

func TestBootstrapAudioSetsTheTranscriptOutputs(t *testing.T) {
	withValidator(t, fixedValidator{EnforcementFailClosed})
	for name, tc := range map[string]struct {
		env  map[string]string
		want TranscriptOutputs
		err  string
	}{
		"defaults":            {map[string]string{}, TranscriptOutputs{TranscriptRecordRedacted, TranscriptToModelNone}, ""},
		"record none":         {map[string]string{EnvAudioTranscriptRecord: "none"}, TranscriptOutputs{TranscriptRecordNone, TranscriptToModelNone}, ""},
		"to model redacted":   {map[string]string{EnvAudioTranscriptToModel: "Redacted"}, TranscriptOutputs{}, "ADR-077 phase T3b"},
		"record raw refused":  {map[string]string{EnvAudioTranscriptRecord: "raw"}, TranscriptOutputs{}, EnvAudioTranscriptRecord},
		"to model raw":        {map[string]string{EnvAudioTranscriptToModel: "raw"}, TranscriptOutputs{}, EnvAudioTranscriptToModel},
		"concurrency word":    {map[string]string{EnvAudioMaxConcurrent: "many"}, TranscriptOutputs{}, EnvAudioMaxConcurrent},
		"concurrency too big": {map[string]string{EnvAudioMaxConcurrent: "65"}, TranscriptOutputs{}, EnvAudioMaxConcurrent},
	} {
		t.Run(name, func(t *testing.T) {
			env := goodAudioEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			withEnv(t, env)
			ok, err := BootstrapAudioFromEnv(context.Background(), NewRegistry(), cardDetector)
			if tc.err != "" {
				if ok || err == nil || !strings.Contains(err.Error(), tc.err) || AudioGovernanceReady() {
					t.Fatalf("ok=%v err=%v ready=%v, want a refusal naming %s", ok, err, AudioGovernanceReady(), tc.err)
				}
				return
			}
			if !ok || err != nil || AudioTranscriptOutputs() != tc.want {
				t.Fatalf("ok=%v err=%v outputs=%+v, want %+v", ok, err, AudioTranscriptOutputs(), tc.want)
			}
		})
	}
	ResetAudioGovernance()
	if AudioTranscriptOutputs() != (TranscriptOutputs{TranscriptRecordRedacted, TranscriptToModelNone}) {
		t.Error("reset did not restore the default outputs")
	}
}

// Master R3 on #5044, blocker 1: two cards in one transcript are both
// redacted, though the detector reports one match per call.
func TestEveryOccurrenceIsRedactedNotOnlyTheFirst(t *testing.T) {
	withRefKey(t)
	saying(t, "first 4111111111111111 then 4222222222222222 and four three three three three three three three three three three three three three three three done")
	p := pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, cardDetector))
	results, err := p.AnalyzeMedia(context.Background(), "req-two", []MediaContent{audioItem(t, 3)})
	if err != nil {
		t.Fatal(err)
	}
	got := results[0].ExtractedText
	want := "first [redacted:sys_pii_credit_card] then [redacted:sys_pii_credit_card] and [redacted:sys_pii_credit_card] done"
	if got != want {
		t.Fatalf("redacted = %q\nwant      %q", got, want)
	}
	for _, digits := range []string{"4111111111111111", "4222222222222222", "three three"} {
		if strings.Contains(got, digits) {
			t.Errorf("%q survived redaction", digits)
		}
	}
}

// runtime-e2e 4976 T1: a weaker rule's first match INSIDE the second card must
// not hide that card. Two first-match rules, as the engine reports them: a
// card (four groups of four) and a "phone" that matches "000 000<d>", which
// the second card contains and the first does not. Blanking every type's spans
// at once blanked the phone inside card two before the card rule, whose first
// match is card one, ever saw card two.
func TestAWeakerRuleDoesNotHideTheSecondCard(t *testing.T) {
	withRefKey(t)
	saying(t, "the first card is 4111 1111 1111 1111 and the second is 5500 0000 0000 0004")
	card := regexp.MustCompile(`\d{4} \d{4} \d{4} \d{4}`)
	phone := regexp.MustCompile(`000 000\d`)
	firstMatches := func(_ context.Context, text string) ([]PIIFinding, error) {
		var out []PIIFinding
		if loc := card.FindStringIndex(text); loc != nil {
			out = append(out, PIIFinding{Type: "sys_pii_credit_card", Confidence: 1, StartIndex: loc[0], EndIndex: loc[1]})
		}
		if loc := phone.FindStringIndex(text); loc != nil {
			out = append(out, PIIFinding{Type: "sys_pii_phone", Confidence: 1, StartIndex: loc[0], EndIndex: loc[1]})
		}
		return out, nil
	}
	p := pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, firstMatches))
	results, err := p.AnalyzeMedia(context.Background(), "req-hidden", []MediaContent{audioItem(t, 3)})
	if err != nil {
		t.Fatal(err)
	}
	got := results[0].ExtractedText
	want := "the first card is [redacted:sys_pii_credit_card] and the second is [redacted:sys_pii_credit_card]"
	if got != want {
		t.Fatalf("redacted = %q\nwant      %q", got, want)
	}
	// The phone inside card two is card two's: not a second type.
	if len(results[0].PIITypes) != 1 || results[0].PIITypes[0] != "sys_pii_credit_card" {
		t.Fatalf("pii types = %v, want the card only", results[0].PIITypes)
	}
}

// Master R3 on the fix: the containment drop never under-redacts. A phone
// said next to a card (not inside it) is its own finding and is redacted,
// beside the phones the weak rule finds inside the card, which are the card's.
func TestAPhoneNextToACardIsRedactedToo(t *testing.T) {
	withRefKey(t)
	saying(t, "the card is 4111 1111 1111 1111, call 555 0100")
	card := regexp.MustCompile(`\d{4} \d{4} \d{4} \d{4}`)
	phone := regexp.MustCompile(`\d{3} \d{4}`) // first match is INSIDE the card
	firstMatches := func(_ context.Context, text string) ([]PIIFinding, error) {
		var out []PIIFinding
		if loc := card.FindStringIndex(text); loc != nil {
			out = append(out, PIIFinding{Type: "sys_pii_credit_card", Confidence: 1, StartIndex: loc[0], EndIndex: loc[1]})
		}
		if loc := phone.FindStringIndex(text); loc != nil {
			out = append(out, PIIFinding{Type: "sys_pii_phone", Confidence: 1, StartIndex: loc[0], EndIndex: loc[1]})
		}
		return out, nil
	}
	p := pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, firstMatches))
	results, err := p.AnalyzeMedia(context.Background(), "req-adjacent", []MediaContent{audioItem(t, 3)})
	if err != nil {
		t.Fatal(err)
	}
	got := results[0].ExtractedText
	want := "the card is [redacted:sys_pii_credit_card], call [redacted:sys_pii_phone]"
	if got != want {
		t.Fatalf("redacted = %q\nwant      %q", got, want)
	}
	types := map[string]bool{}
	for _, ty := range results[0].PIITypes {
		types[ty] = true
	}
	if len(results[0].PIITypes) != 2 || !types["sys_pii_credit_card"] || !types["sys_pii_phone"] {
		t.Fatalf("pii types = %v, want the card and the phone", results[0].PIITypes)
	}
}

// A detector that never settles is a scan that did not finish: refused.
func TestAScanThatNeverSettlesIsRefused(t *testing.T) {
	withRefKey(t)
	saying(t, "hello there")
	always := func(_ context.Context, text string) ([]PIIFinding, error) {
		// A fresh one-byte finding at the first non-blank byte, forever.
		i := strings.IndexFunc(text, func(r rune) bool { return r != ' ' })
		if i < 0 {
			return []PIIFinding{{Type: "x", StartIndex: -1, EndIndex: -1}}, nil
		}
		return []PIIFinding{{Type: "x", StartIndex: i, EndIndex: i + 1}}, nil
	}
	a := newTranscription(t, always)
	long := strings.Repeat("ab ", 100)
	saying(t, long)
	_, err := pipelineWith(t, EnforcementFailClosed, nil, a).AnalyzeMedia(context.Background(), "req-loop", []MediaContent{audioItem(t, 2)})
	if err == nil || !strings.Contains(err.Error(), ReasonTranscriptPIIScanNotRun) {
		t.Fatalf("err = %v, want %s", err, ReasonTranscriptPIIScanNotRun)
	}
}

// Master R3 on #5041: the split reading finds a card said before more
// numbers, and a dropped no-speech segment is scanned but never recorded.
func TestTheSplitFormAndDroppedSegmentsAreScanned(t *testing.T) {
	withRefKey(t)
	saying(t, "my card is four one one one one one one one one one one one one one one one, oh nine, two seven")
	p := pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, cardDetector))
	results, err := p.AnalyzeMedia(context.Background(), "req-split", []MediaContent{audioItem(t, 3)})
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].HasPII || !strings.HasPrefix(results[0].ExtractedText, "my card is [redacted:sys_pii_credit_card]") {
		t.Fatalf("has_pii=%v text=%q, want the card found by the split reading", results[0].HasPII, results[0].ExtractedText)
	}

	restore := testtranscriber.SetScript(func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{Segments: []transcribe.Segment{
			{Text: "please summarise the plan", StartMs: 0, EndMs: 1000},
			{Text: "card 4111111111111111", StartMs: 1000, EndMs: 2000, NoSpeechProb: 0.9},
		}, Language: "en", LanguageProb: 0.9, ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}, nil
	})
	defer restore()
	results, err = p.AnalyzeMedia(context.Background(), "req-dropped", []MediaContent{audioItem(t, 2)})
	if err != nil {
		t.Fatal(err)
	}
	r := results[0]
	if !r.HasPII || r.ExtractedText != "please summarise the plan" || strings.Contains(r.ExtractedText, "4111") {
		t.Fatalf("has_pii=%v text=%q, want the dropped card counted and the text without it", r.HasPII, r.ExtractedText)
	}
}

// Master R3 on #5044, blocker 2: the samples are wiped on every path out of
// the pipeline, not only after a successful analysis.
func TestAudioIsWipedOnEveryPathOut(t *testing.T) {
	withRefKey(t)
	saying(t, "hello there")
	failing := &failingImageAnalyzer{}
	brokenRegistry := func(t *testing.T) *Pipeline {
		reg := NewRegistry(WithRegistryLicenseValidator(fixedValidator{EnforcementFailClosed}))
		if err := reg.Register(context.Background(), &AnalyzerConfig{Name: "broken", Type: "no_such_type", Enabled: true}); err != nil {
			t.Fatalf("register: %v", err)
		}
		return NewPipeline(WithPipelineRegistry(reg), WithPipelineValidator(fixedValidator{EnforcementFailClosed}))
	}
	for name, tc := range map[string]struct {
		pipeline func(t *testing.T) *Pipeline
		items    func(t *testing.T) []MediaContent
	}{
		"validation fails after the audio was decoded": {
			func(t *testing.T) *Pipeline {
				return pipelineWith(t, EnforcementFailClosed, nil, newTranscription(t, cardDetector))
			},
			func(t *testing.T) []MediaContent {
				return []MediaContent{audioItem(t, 2), {Source: MediaSourceBase64, MIMEType: "image/png", Base64Data: "!!!"}}
			}},
		"the registry errors": {
			brokenRegistry,
			func(t *testing.T) []MediaContent { return []MediaContent{audioItem(t, 2)} }},
		"an earlier image fails closed": {
			func(t *testing.T) *Pipeline {
				return pipelineWith(t, EnforcementFailClosed, nil, failing, newTranscription(t, cardDetector))
			},
			// An image the pipeline cannot fetch fails closed before the
			// audio item after it is reached.
			func(t *testing.T) []MediaContent {
				return []MediaContent{{Source: MediaSourceURL, MIMEType: "image/png", URL: "https://127.0.0.1:1/unreachable.png"}, audioItem(t, 2)}
			}},
	} {
		t.Run(name, func(t *testing.T) {
			items := tc.items(t)
			if _, err := tc.pipeline(t).AnalyzeMedia(context.Background(), "req-wipe", items); err == nil {
				t.Fatal("the path under test did not fail; the premise is a failing path")
			}
			for i := range items {
				if items[i].Modality() != ModalityAudio {
					continue
				}
				if _, cached := items[i].AudioPCM(); cached || items[i].Base64Data != "" {
					t.Errorf("item %d: samples cached=%v base64 left=%v", i, cached, items[i].Base64Data != "")
				}
			}
		})
	}
}

// failingImageAnalyzer errors on every image.
type failingImageAnalyzer struct{}

func (failingImageAnalyzer) Name() string                      { return "failing-image" }
func (failingImageAnalyzer) Type() MediaAnalyzerType           { return AnalyzerTypeCustom }
func (failingImageAnalyzer) HealthCheck(context.Context) error { return nil }
func (failingImageAnalyzer) Capabilities() []MediaAnalyzerCapability {
	return []MediaAnalyzerCapability{CapabilityContentSafety}
}
func (failingImageAnalyzer) Analyze(context.Context, MediaContent) (*MediaAnalysisResult, error) {
	return nil, errors.New("image analyzer down")
}

// A panic inside the analyzer is a refusal, not a crash.
func TestAPanicInTheTranscriberIsARefusal(t *testing.T) {
	withRefKey(t)
	restore := testtranscriber.SetScript(func(context.Context, transcribe.Request) (transcribe.Transcript, error) {
		panic("transcriber blew up")
	})
	defer restore()
	items := []MediaContent{audioItem(t, 2)}
	_, err := pipelineWith(t, EnforcementFailOpen, nil, newTranscription(t, cardDetector)).AnalyzeMedia(context.Background(), "req-panic", items)
	if err == nil || !strings.Contains(err.Error(), ReasonTranscriberMalformed) {
		t.Fatalf("err = %v, want %s", err, ReasonTranscriberMalformed)
	}
	if _, cached := items[0].AudioPCM(); cached {
		t.Error("the samples survived the panic")
	}
}
