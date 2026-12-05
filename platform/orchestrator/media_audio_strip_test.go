// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"axonflow/platform/orchestrator/media"
	"axonflow/platform/shared/audio"
	"axonflow/platform/shared/transcribe"
	"axonflow/platform/shared/transcribe/testtranscriber"
)

// Master R3 on #5044, blocker 3: once governed, an audio item's raw base64
// goes no further. The handler strips it from the request; the LLM adapter
// skips audio as a second line.

type capturingRouter struct {
	*MockLLMRouter
	got []OrchestratorRequest
}

func (c *capturingRouter) RouteRequest(ctx context.Context, req OrchestratorRequest) (*LLMResponse, *ProviderInfo, error) {
	c.got = append(c.got, req)
	return c.MockLLMRouter.RouteRequest(ctx, req)
}

func stripTestWAV(t *testing.T) string {
	t.Helper()
	samples := make([]byte, 2*16000*2)
	for i := range samples {
		samples[i] = byte(i * 11)
	}
	pcm, err := audio.NewPCM(16000, samples)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pcm.WAV())
}

// governAudioForRoute stands up audio governance as boot does.
// A detector, when given, stands in for the platform's text PII detectors;
// the default finds nothing.
func governAudioForRoute(t *testing.T, detector ...media.PIIDetectorFunc) {
	t.Helper()
	t.Setenv("MEDIA_GOVERNANCE_ENABLED", "true")
	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailClosed})
	env := map[string]string{
		media.EnvAudioTranscriberType:   testtranscriber.Type,
		media.EnvAudioTranscriberClass:  string(transcribe.ClassTest),
		media.EnvAudioTranscriberEgress: transcribe.EgressNone,
		media.EnvAudioTranscriberModels: testtranscriber.ModelID + "@" + testtranscriber.ModelVersion,
		media.EnvAudioRefKey:            "k1:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
	previousEnv := media.AudioBootstrapEnv
	media.AudioBootstrapEnv = func(k string) string { return env[k] }
	t.Cleanup(func() { media.AudioBootstrapEnv = previousEnv; media.ResetAudioGovernance() })
	t.Cleanup(testtranscriber.SetScript(func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{Segments: []transcribe.Segment{{Text: "please summarise the plan", EndMs: int(req.PCM.Duration().Milliseconds())}},
			Language: "en", LanguageProb: 0.9, ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}, nil
	}))
	reg := media.NewRegistry()
	var pii media.PIIDetectorFunc = func(context.Context, string) ([]media.PIIFinding, error) { return nil, nil }
	if len(detector) > 0 {
		pii = detector[0]
	}
	if ok, err := media.BootstrapAudioFromEnv(context.Background(), reg, pii); !ok || err != nil {
		t.Fatalf("bootstrap: ok=%v err=%v", ok, err)
	}
	previousPipeline := mediaPipeline
	mediaPipeline = media.NewPipeline(media.WithPipelineRegistry(reg), media.WithPipelineValidator(fixedStrategyValidator{media.EnforcementFailClosed}))
	t.Cleanup(func() { mediaPipeline = previousPipeline })
	previousAudit := auditLogger
	auditLogger = &AuditLogger{auditQueue: make(chan *AuditEntry, 16)}
	t.Cleanup(func() { auditLogger = previousAudit })
	// Governed audio is recorded (ADR-077 T3a-2); a fake recorder stands in.
	previousRecorder := mediaTranscripts
	mediaTranscripts = &fakeTranscriptRecorder{}
	t.Cleanup(func() { mediaTranscripts = previousRecorder })
}

func TestTheModelRequestCarriesNoAudio(t *testing.T) {
	governAudioForRoute(t)
	withRouteRequestEngine(t, allowedStepVerdict())
	router := &capturingRouter{MockLLMRouter: NewMockLLMRouter()}
	previousRouter := llmRouterWrapper
	llmRouterWrapper = router
	t.Cleanup(func() { llmRouterWrapper = previousRouter })

	wav := stripTestWAV(t)
	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
	rr := gs3066Post(t, handler, "/api/v1/process",
		map[string]string{"X-Org-ID": gs3066AttackerOrg, "X-Tenant-ID": gs3066AttackerTenat},
		map[string]any{"query": "what did the caller say", "request_type": "llm",
			"media": []map[string]any{
				{"source": "base64", "base64_data": onePixelPNG, "mime_type": "image/png"},
				{"source": "base64", "base64_data": wav, "mime_type": "audio/wav"},
			}})
	if len(router.got) != 1 {
		t.Fatalf("the model was asked %d time(s), want 1 (status %d body %s)", len(router.got), rr.Code, rr.Body.String())
	}
	req := router.got[0]
	if len(req.Media) != 1 || req.Media[0].MIMEType != "image/png" {
		t.Fatalf("the model's request carries media %+v, want the image only", req.Media)
	}
	for _, m := range OrchestratorRequestToLLMContext(req).Media {
		if strings.HasPrefix(m.MIMEType, "audio/") || m.Base64Data == wav {
			t.Fatalf("CompletionRequest media carries the audio: %+v", m.MIMEType)
		}
	}
}

// The adapter's second line: audio, declared or by content, is never mapped
// into the model's media.
func TestTheLLMAdapterSkipsAudio(t *testing.T) {
	wav := stripTestWAV(t)
	got := OrchestratorRequestToLLMContext(OrchestratorRequest{Media: []MediaContentRequest{
		{Source: "base64", Base64Data: onePixelPNG, MIMEType: "image/png"},
		{Source: "base64", Base64Data: wav, MIMEType: "audio/wav"},
		{Source: "base64", Base64Data: wav, MIMEType: "application/octet-stream"},
	}})
	if len(got.Media) != 1 || got.Media[0].MIMEType != "image/png" {
		t.Fatalf("adapter media = %d item(s), want the image only", len(got.Media))
	}
}

// Governed, audio declared as something else is refused: the pipeline would
// read it as its declared type.
func TestGovernedAudioUnderAnotherTypeIsRefused(t *testing.T) {
	governAudioForRoute(t)
	items := []MediaContentRequest{{Source: "base64", Base64Data: stripTestWAV(t), MIMEType: "image/png"}}
	if code, _ := mediaAudioRefusal(context.Background(), items, true); code != mediaAudioTypeMismatch {
		t.Fatalf("code = %q, want %q", code, mediaAudioTypeMismatch)
	}
	declared := []MediaContentRequest{{Source: "base64", Base64Data: stripTestWAV(t), MIMEType: "audio/wav"}}
	if code, _ := mediaAudioRefusal(context.Background(), declared, true); code != "" {
		t.Fatalf("declared audio, governed: code = %q, want none", code)
	}
}

// THE DECISION SEES THE AUDIO'S FINDINGS (runtime-e2e 4976 C1). Governed audio
// is removed from Media before the anchored decision, so a request whose ONLY
// item was audio reached the fact producer with no media, and has_pii read as a
// KNOWN false ("nothing attached"): sys_media_pii_block never fired on a card
// read out loud. The request records that media was attached, and the fact
// producer reads that.
func TestAnAudioOnlyRequestStatesItsFindingsToTheDecision(t *testing.T) {
	card := func(_ context.Context, text string) ([]media.PIIFinding, error) {
		i := strings.Index(text, "4111111111111111")
		if i < 0 {
			return nil, nil
		}
		return []media.PIIFinding{{Type: "sys_pii_credit_card", Confidence: 1, StartIndex: i, EndIndex: i + 16}}, nil
	}
	governAudioForRoute(t, card)
	t.Cleanup(testtranscriber.SetScript(func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{Segments: []transcribe.Segment{{Text: "my card is 4111111111111111", EndMs: int(req.PCM.Duration().Milliseconds())}},
			Language: "en", LanguageProb: 0.9, ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}, nil
	}))
	src := withRecordingRouteFacts(t, allowedStepVerdict())
	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
	rr := gs3066Post(t, handler, "/api/v1/process",
		map[string]string{"X-Org-ID": gs3066AttackerOrg, "X-Tenant-ID": gs3066AttackerTenat},
		map[string]any{"query": "what did the caller say", "request_type": "llm", "skip_llm": true,
			"media": []map[string]any{{"source": "base64", "base64_data": stripTestWAV(t), "mime_type": "audio/wav"}}})
	if len(src.captured) != 1 {
		t.Fatalf("the decision saw %d request(s), want 1 (status %d body %s)", len(src.captured), rr.Code, rr.Body.String())
	}
	decided := src.captured[0]
	if len(decided.Media) != 0 {
		t.Fatalf("PREMISE: the decided request still carries %d media item(s); the audio strip ran after the decision", len(decided.Media))
	}
	if v, known := mediaSignal("media.has_pii", decided); !known || v != true {
		t.Fatalf("has_pii as the decision reads it = (%v, known %v), want (true, known): the audio's finding never reached the decision", v, known)
	}
}

func TestMediaSignalReadsWhetherMediaWasAttachedNotWhatIsLeft(t *testing.T) {
	stripped := OrchestratorRequest{mediaAttached: true, mediaAnalysis: map[string]interface{}{"has_pii": true}}
	if v, known := mediaSignal("media.has_pii", stripped); !known || v != true {
		t.Fatalf("audio stripped, analysed: (%v, %v), want (true, known)", v, known)
	}
	unanalysed := OrchestratorRequest{mediaAttached: true}
	if v, known := mediaSignal("media.has_pii", unanalysed); known {
		t.Fatalf("media attached, no analysis: (%v, known), want UNKNOWN", v)
	}
	if v, known := mediaSignal("media.has_pii", OrchestratorRequest{}); !known || v != nil {
		t.Fatalf("nothing attached: (%v, %v), want (nil, known)", v, known)
	}
}

// #4976 (master R3): an audio-only request is decided on the REAL engine over
// the shipped corpus through /api/v1/process. A benign clip is allowed: no
// image signal is unknown, because there is no image. A spoken card is refused
// by sys_media_pii_block.
func TestAnAudioOnlyRequestIsDecidedOnTheShippedPacks(t *testing.T) {
	for _, mode := range []string{"enterprise", "community"} {
		t.Run(mode, func(t *testing.T) { audioOnlyOnTheShippedPacks(t, mode) })
	}
}

func audioOnlyOnTheShippedPacks(t *testing.T, mode string) {
	t.Setenv("DEPLOYMENT_MODE", mode)
	card := func(_ context.Context, text string) ([]media.PIIFinding, error) {
		i := strings.Index(text, "4111111111111111")
		if i < 0 {
			return nil, nil
		}
		return []media.PIIFinding{{Type: "sys_pii_credit_card", Confidence: 1, StartIndex: i, EndIndex: i + 16}}, nil
	}
	governAudioForRoute(t, card)
	enforcer := stepDecisionEnforcer(t)
	orchestratorEnforcerInstance.Store(&orchestratorEnforcerSlot{enforcement: enforcer})
	rows := seedDynamicRows(t)
	previousFactory := newRouteRequestFactProducer
	newRouteRequestFactProducer = func() (routeFactSource, error) { return testFactProducer(t, rows), nil }
	resetRouteRequestFacts()
	t.Cleanup(func() {
		newRouteRequestFactProducer = previousFactory
		resetRouteRequestFacts()
	})
	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)

	said := func(text string) *httptest.ResponseRecorder {
		restore := testtranscriber.SetScript(func(_ context.Context, req transcribe.Request) (transcribe.Transcript, error) {
			return transcribe.Transcript{Segments: []transcribe.Segment{{Text: text, EndMs: int(req.PCM.Duration().Milliseconds())}},
				Language: "en", LanguageProb: 0.9, ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}, nil
		})
		defer restore()
		return gs3066Post(t, handler, "/api/v1/process",
			map[string]string{"X-Org-ID": gs3066AttackerOrg, "X-Tenant-ID": gs3066AttackerTenat, "X-Client-ID": "client-a"},
			map[string]any{"query": "what did the caller say", "request_type": "llm", "skip_llm": true,
				"media": []map[string]any{{"source": "base64", "base64_data": stripTestWAV(t), "mime_type": "audio/wav"}}})
	}

	// The request plane's decision is what this test reads: the response plane
	// (the model's answer) is not wired in this harness and decides nothing
	// about the media signals.
	benign := said("please summarise the plan")
	var allowed OrchestratorResponse
	if err := json.Unmarshal(benign.Body.Bytes(), &allowed); err != nil {
		t.Fatalf("decode: %v (body %s)", err, benign.Body.String())
	}
	if allowed.PolicyInfo == nil || !allowed.PolicyInfo.Allowed || allowed.Error == "Request blocked by policy" {
		t.Fatalf("benign clip: the request was refused, policy %+v (status %d body %s)", allowed.PolicyInfo, benign.Code, benign.Body.String())
	}
	for _, id := range allowed.PolicyInfo.AppliedPolicies {
		if strings.Contains(id, "sys__media__") {
			t.Errorf("benign clip: %s applied to a request with no image and no PII", id)
		}
	}
	if !slices.ContainsFunc(allowed.PolicyInfo.AppliedPolicies, func(id string) bool { return strings.HasPrefix(id, "baseline.permit.") }) {
		t.Errorf("benign clip allowed by %v, want the shipped baseline permit", allowed.PolicyInfo.AppliedPolicies)
	}
	spoken := said("my card is 4111111111111111")
	if spoken.Code != http.StatusForbidden {
		t.Fatalf("spoken card: status %d, want 403 (body %s)", spoken.Code, spoken.Body.String())
	}
	var resp OrchestratorResponse
	if err := json.Unmarshal(spoken.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (body %s)", err, spoken.Body.String())
	}
	if resp.PolicyInfo == nil || !slices.Contains(resp.PolicyInfo.AppliedPolicies, mediaPIIBlock) {
		t.Errorf("spoken card refused by %+v, want %s", resp.PolicyInfo, mediaPIIBlock)
	}
}
