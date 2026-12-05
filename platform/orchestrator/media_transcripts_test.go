// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"axonflow/platform/orchestrator/media"
	"axonflow/platform/shared/audio"
	"axonflow/platform/shared/transcribe"
	"axonflow/platform/shared/transcribe/testtranscriber"
)

// ADR-077 section 8, phase T3a: the transcript record, and what the model and
// the caller receive.

const (
	mtSpokenCard = "my card is four one one one one one one one one one one one one one one one thanks"
	mtCardDigits = "4111111111111111"
	mtSpoken     = "four one one one"
)

func TestTruncateTranscriptCutsAtACharacterBoundary(t *testing.T) {
	if s, cut := truncateTranscript("short", 16); s != "short" || cut {
		t.Fatalf("short: %q %v", s, cut)
	}
	// "é" is two bytes; a cut through it backs off to the boundary.
	s, cut := truncateTranscript("abcé", 4)
	if s != "abc" || !cut {
		t.Fatalf("multi-byte cut: %q %v, want \"abc\" true", s, cut)
	}
	long := strings.Repeat("x", maxRecordedTranscriptBytes+5)
	if s, cut := truncateTranscript(long, maxRecordedTranscriptBytes); len(s) != maxRecordedTranscriptBytes || !cut {
		t.Fatalf("16 KiB cut: len %d %v", len(s), cut)
	}
}

func mtAudioResult(text string) *media.AggregatedMediaResult {
	return &media.AggregatedMediaResult{
		Modality: media.ModalityAudio, AudioRef: "audio:k1:" + strings.Repeat("a", 64),
		ExtractedText: text, PIITypes: []string{"sys_pii_credit_card"}, HasPII: true,
		Transcript: &media.TranscriptInfo{TranscriberID: "stt", Language: "en", ModelID: "test-stt", ModelVersion: "1", DurationMs: 3000},
	}
}

func TestMediaTranscriptRecordsHonourTheRecordSetting(t *testing.T) {
	audioItems := []*media.AggregatedMediaResult{mtAudioResult("my card is [redacted:sys_pii_credit_card]")}
	recs, err := mediaTranscriptRecords("org-a", "ten-a", "req-1", "dec-1", audioItems,
		media.TranscriptOutputs{Record: media.TranscriptRecordRedacted, ToModel: media.TranscriptToModelNone})
	if err != nil || len(recs) != 1 {
		t.Fatalf("recs=%v err=%v", recs, err)
	}
	r := recs[0]
	if r.RedactedTranscript == nil || *r.RedactedTranscript != "my card is [redacted:sys_pii_credit_card]" || r.Truncated ||
		r.Plane != "process" || r.DecisionID != "dec-1" || r.AudioRef != audioItems[0].AudioRef || r.DurationMs != 3000 {
		t.Fatalf("record = %+v", r)
	}
	recs, _ = mediaTranscriptRecords("org-a", "ten-a", "req-1", "", audioItems,
		media.TranscriptOutputs{Record: media.TranscriptRecordNone, ToModel: media.TranscriptToModelNone})
	if recs[0].RedactedTranscript != nil || recs[0].Truncated || len(recs[0].PIITypes) != 1 {
		t.Fatalf("transcript_record none kept text or lost the PII types: %+v", recs[0])
	}
	bad := mtAudioResult("x")
	bad.Transcript = nil
	if _, err := mediaTranscriptRecords("org-a", "ten-a", "req-1", "dec-1", []*media.AggregatedMediaResult{bad}, media.AudioTranscriptOutputs()); err == nil {
		t.Fatal("an audio result with no transcript description was recorded")
	}
}

// ---------------------------------------------------------------------------
// The route.

type fakeTranscriptRecorder struct {
	mu   sync.Mutex
	recs []mediaTranscriptRecord
	err  error
}

func (f *fakeTranscriptRecorder) Record(_ context.Context, orgID string, recs []mediaTranscriptRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	for _, r := range recs {
		if r.OrgID != orgID {
			return errors.New("org mismatch")
		}
	}
	f.recs = append(f.recs, recs...)
	return nil
}

var mtCardPattern = regexp.MustCompile(`\b\d{16}\b`)

// mtCardDetector reports the FIRST card only, as the policy engine reports
// one match per detector per evaluation.
func mtCardDetector(_ context.Context, text string) ([]media.PIIFinding, error) {
	loc := mtCardPattern.FindStringIndex(text)
	if loc == nil {
		return nil, nil
	}
	return []media.PIIFinding{{Type: "sys_pii_credit_card", Value: text[loc[0]:loc[1]], Confidence: 1, StartIndex: loc[0], EndIndex: loc[1]}}, nil
}

func mtWAV(t *testing.T, seconds int) string {
	t.Helper()
	samples := make([]byte, 2*16000*seconds)
	for i := range samples {
		samples[i] = byte(i * 13)
	}
	pcm, err := audio.NewPCM(16000, samples)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pcm.WAV())
}

// withGovernedAudio stands up audio governance as boot does: an Enterprise
// validator, the test transcriber saying script, a pipeline with the
// transcription analyzer, and the recorder.
func withGovernedAudio(t *testing.T, env map[string]string, say func(context.Context, transcribe.Request) (transcribe.Transcript, error)) *fakeTranscriptRecorder {
	t.Helper()
	t.Setenv("MEDIA_GOVERNANCE_ENABLED", "true")
	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailClosed})
	base := map[string]string{
		media.EnvAudioTranscriberType:   testtranscriber.Type,
		media.EnvAudioTranscriberClass:  string(transcribe.ClassTest),
		media.EnvAudioTranscriberEgress: transcribe.EgressNone,
		media.EnvAudioTranscriberModels: testtranscriber.ModelID + "@" + testtranscriber.ModelVersion,
		media.EnvAudioRefKey:            "k1:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
	for k, v := range env {
		base[k] = v
	}
	previousEnv := media.AudioBootstrapEnv
	media.AudioBootstrapEnv = func(k string) string { return base[k] }
	t.Cleanup(func() { media.AudioBootstrapEnv = previousEnv; media.ResetAudioGovernance() })
	t.Cleanup(testtranscriber.SetScript(say))

	reg := media.NewRegistry()
	if ok, err := media.BootstrapAudioFromEnv(context.Background(), reg, mtCardDetector); !ok || err != nil {
		t.Fatalf("bootstrap: ok=%v err=%v", ok, err)
	}
	previousPipeline := mediaPipeline
	mediaPipeline = media.NewPipeline(media.WithPipelineRegistry(reg), media.WithPipelineValidator(fixedStrategyValidator{media.EnforcementFailClosed}))
	t.Cleanup(func() { mediaPipeline = previousPipeline })

	rec := &fakeTranscriptRecorder{}
	previousRecorder := mediaTranscripts
	mediaTranscripts = rec
	t.Cleanup(func() { mediaTranscripts = previousRecorder })
	previousAudit := auditLogger
	auditLogger = &AuditLogger{auditQueue: make(chan *AuditEntry, 16)}
	t.Cleanup(func() { auditLogger = previousAudit })
	return rec
}

func mtSaying(text string) func(context.Context, transcribe.Request) (transcribe.Transcript, error) {
	return func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{
			Segments: []transcribe.Segment{{Text: text, EndMs: int(req.PCM.Duration().Milliseconds())}},
			Language: "en", LanguageProb: 0.97, ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion,
		}, nil
	}
}

func mtPostAudio(t *testing.T, handler http.Handler, wav string) *httptest.ResponseRecorder {
	t.Helper()
	return gs3066Post(t, handler, "/api/v1/process",
		map[string]string{"X-Org-ID": gs3066AttackerOrg, "X-Tenant-ID": gs3066AttackerTenat},
		map[string]any{"query": "what did the caller say", "request_type": "llm",
			"media": []map[string]any{{"source": "base64", "base64_data": wav, "mime_type": "audio/wav"}}})
}

// A spoken card is found, the decision that reads it is recorded with the
// redacted transcript, and the caller gets the keyed reference and the
// length, never the text.
func TestTheProcessRouteGovernsAndRecordsAnAudioItem(t *testing.T) {
	rec := withGovernedAudio(t, nil, mtSaying(mtSpokenCard))
	v := routeDenyVerdict("sys_media_pii_block")
	v.Decision.DecisionID = "dec-audio-1"
	_, src := withRouteRequestEngine(t, v)

	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
	wav := mtWAV(t, 3)
	rr := mtPostAudio(t, handler, wav)

	if rr.Code != http.StatusForbidden || len(src.captured) != 1 {
		t.Fatalf("status %d, decisions %d, want the anchored deny (body=%s)", rr.Code, len(src.captured), rr.Body.String())
	}
	if len(rec.recs) != 1 {
		t.Fatalf("records = %d, want 1", len(rec.recs))
	}
	r := rec.recs[0]
	if r.DecisionID != "dec-audio-1" || r.Plane != "process" || !strings.HasPrefix(r.AudioRef, "audio:k1:") ||
		r.RedactedTranscript == nil || *r.RedactedTranscript != "my card is [redacted:sys_pii_credit_card] thanks" ||
		len(r.PIITypes) != 1 || r.PIITypes[0] != "sys_pii_credit_card" || r.Language != "en" || r.DurationMs != 3000 {
		t.Fatalf("record = %+v", r)
	}

	var body struct {
		MediaAnalysis struct {
			Results []struct {
				SHA256Hash string `json:"sha256_hash"`
				Modality   string `json:"modality"`
				AudioRef   string `json:"audio_ref"`
				HasPII     bool   `json:"has_pii"`
				Transcript struct {
					Length int `json:"transcript_length"`
				} `json:"transcript"`
			} `json:"results"`
		} `json:"media_analysis"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || len(body.MediaAnalysis.Results) != 1 {
		t.Fatalf("decode: %v (body=%s)", err, rr.Body.String())
	}
	got := body.MediaAnalysis.Results[0]
	if got.Modality != "audio" || got.AudioRef != r.AudioRef || got.SHA256Hash != "" || !got.HasPII || got.Transcript.Length != len(mtSpokenCard) {
		t.Fatalf("media_analysis = %+v", got)
	}
	for _, leak := range []string{mtSpoken, mtCardDigits, wav[60:120]} {
		if strings.Contains(rr.Body.String(), leak) {
			t.Fatalf("the response carries %q: %s", leak, rr.Body.String())
		}
	}
}

func TestTheProcessRouteRecordsNoTextUnderTranscriptRecordNone(t *testing.T) {
	rec := withGovernedAudio(t, map[string]string{media.EnvAudioTranscriptRecord: "none"}, mtSaying(mtSpokenCard))
	withRouteRequestEngine(t, routeDenyVerdict("sys_media_pii_block"))
	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
	mtPostAudio(t, handler, mtWAV(t, 2))
	if len(rec.recs) != 1 || rec.recs[0].RedactedTranscript != nil || len(rec.recs[0].PIITypes) != 1 || rec.recs[0].DecisionID != "" {
		t.Fatalf("records = %+v, want one with no text, the PII types and no decision id", rec.recs)
	}
}

// A record that cannot be written refuses the request: governed audio with
// no record is a decision nobody can audit.
func TestTheProcessRouteRefusesWhenTheRecordFails(t *testing.T) {
	rec := withGovernedAudio(t, nil, mtSaying("please summarise the plan"))
	rec.err = errors.New("database unavailable")
	withRouteRequestEngine(t, allowedStepVerdict())
	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
	rr := mtPostAudio(t, handler, mtWAV(t, 2))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), mediaTranscriptRecordFailed) {
		t.Fatalf("status %d body %s, want 503 %s", rr.Code, rr.Body.String(), mediaTranscriptRecordFailed)
	}
	if strings.Contains(rr.Body.String(), "database unavailable") {
		t.Errorf("the refusal leaks the store's error: %s", rr.Body.String())
	}
}

// Over the per-process bound the route answers 503 with Retry-After, never a
// policy refusal and never a pass.
func TestTheProcessRouteAnswersBusyOverTheTranscriptionBound(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	withGovernedAudio(t, map[string]string{media.EnvAudioMaxConcurrent: "1"},
		func(ctx context.Context, req transcribe.Request) (transcribe.Transcript, error) {
			entered <- struct{}{}
			<-release
			return mtSaying("hello there")(ctx, req)
		})
	withRouteRequestEngine(t, routeDenyVerdict("pol-a"))
	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)

	first := make(chan int, 1)
	go func() { first <- mtPostAudio(t, handler, mtWAV(t, 2)).Code }()
	<-entered
	rr := mtPostAudio(t, handler, mtWAV(t, 2))
	close(release)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" || !strings.Contains(rr.Body.String(), media.ReasonTranscriberBusy) {
		t.Fatalf("over the bound: status %d Retry-After %q body %s", rr.Code, rr.Header().Get("Retry-After"), rr.Body.String())
	}
	if code := <-first; code != http.StatusForbidden {
		t.Fatalf("the first request: status %d, want the policy deny", code)
	}
}

func TestWireMediaTranscriptsRefusesWithoutADatabase(t *testing.T) {
	previous := mediaTranscripts
	t.Cleanup(func() { mediaTranscripts = previous })
	if err := wireMediaTranscripts(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "enterprise/181") {
		t.Fatalf("err = %v", err)
	}
}

// Master R3 on #5045: no transcript reaches the request's query, so none
// reaches audit_logs, on the refused path or the answered one, and the model
// is sent the caller's query unchanged.
func TestNoTranscriptReachesTheAuditedQuery(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed bool
	}{{"refused", false}, {"answered", true}} {
		t.Run(tc.name, func(t *testing.T) {
			withGovernedAudio(t, nil, mtSaying(mtSpokenCard))
			if tc.allowed {
				withRouteRequestEngine(t, allowedStepVerdict())
			} else {
				withRouteRequestEngine(t, routeDenyVerdict("sys_media_pii_block"))
			}
			router := &capturingRouter{MockLLMRouter: NewMockLLMRouter()}
			previousRouter := llmRouterWrapper
			llmRouterWrapper = router
			t.Cleanup(func() { llmRouterWrapper = previousRouter })

			handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
			mtPostAudio(t, handler, mtWAV(t, 3))

			if tc.allowed && (len(router.got) != 1 || router.got[0].Query != "what did the caller say") {
				t.Fatalf("the model was sent %+v, want the caller's query unchanged", router.got)
			}
			queue := auditLogger.auditQueue
			n := 0
			for len(queue) > 0 {
				entry := <-queue
				n++
				for _, leak := range []string{mtSpoken, mtCardDigits, "[redacted:", "thanks", "transcript"} {
					if strings.Contains(entry.Query, leak) {
						t.Errorf("an audit row's query carries %q: %q", leak, entry.Query)
					}
				}
			}
			if n == 0 {
				t.Fatal("no audit row was queued; the assertion read nothing")
			}
		})
	}
}
