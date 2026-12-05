// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"axonflow/platform/agent"
	"axonflow/platform/orchestrator/media"
	sharedaudit "axonflow/platform/shared/audit"
	"axonflow/platform/shared/transcribe"
	"axonflow/platform/shared/transcribe/testtranscriber"
)

// ADR-077 phase C0 (#4976): an audio item on /api/v1/process is refused in
// every tier, before media governance and whether or not it is enabled. It is
// never dropped while the request proceeds, which is what Community (fail-open)
// and any deployment with media governance off did before.

// fixedStrategyValidator is a media licence validator with a fixed enforcement
// strategy: fail-closed stands for a paid tier, fail-open for Community.
type fixedStrategyValidator struct{ strategy media.EnforcementStrategy }

func (v fixedStrategyValidator) IsAnalyzerAllowed(context.Context, media.MediaAnalyzerType) bool {
	return true
}
func (v fixedStrategyValidator) GetMaxAnalyzers(context.Context) int { return -1 }
func (v fixedStrategyValidator) GetEnforcementStrategy(context.Context) media.EnforcementStrategy {
	return v.strategy
}

func withMediaValidator(t *testing.T, v media.AnalyzerLicenseValidator) {
	t.Helper()
	previous := media.DefaultAnalyzerValidator
	media.SetDefaultAnalyzerValidator(v)
	t.Cleanup(func() { media.SetDefaultAnalyzerValidator(previous) })
}

func TestIsAudioMIMEType(t *testing.T) {
	for declared, want := range map[string]bool{
		"audio/wav":              true,
		"audio/x-wav":            true,
		"Audio/WAV":              true,
		" audio/wave ":           true,
		"audio/ogg; codecs=opus": true,
		"AUDIO/MPEG;rate=8000":   true,
		"image/png":              false,
		"image/jpeg":             false,
		"":                       false,
		"audiox/wav":             false,
		"video/mp4":              false,
		"application/audio":      false,
	} {
		if got := isAudioMIMEType(declared); got != want {
			t.Errorf("isAudioMIMEType(%q) = %v, want %v", declared, got, want)
		}
	}
}

func TestMediaAudioRefusalNamesTheTier(t *testing.T) {
	ctx := context.Background()
	audio := []MediaContentRequest{{Source: "base64", MIMEType: "image/png"}, {Source: "base64", MIMEType: "audio/wav"}}
	images := []MediaContentRequest{{Source: "base64", MIMEType: "image/png", Base64Data: onePixelPNG}}

	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailOpen})
	if code, _ := mediaAudioRefusal(ctx, audio, false); code != mediaAudioRequiresEnterprise {
		t.Errorf("Community, audio among images: code = %q, want %q", code, mediaAudioRequiresEnterprise)
	}
	if code, _ := mediaAudioRefusal(ctx, images, false); code != "" {
		t.Errorf("Community, images only: code = %q, want none", code)
	}
	if code, _ := mediaAudioRefusal(ctx, nil, false); code != "" {
		t.Errorf("no media: code = %q, want none", code)
	}

	media.SetDefaultAnalyzerValidator(fixedStrategyValidator{media.EnforcementFailClosed})
	if code, _ := mediaAudioRefusal(ctx, audio, false); code != mediaAudioNotGoverned {
		t.Errorf("paid tier, audio: code = %q, want %q", code, mediaAudioNotGoverned)
	}
	if code, _ := mediaAudioRefusal(ctx, images, false); code != "" {
		t.Errorf("paid tier, images only: code = %q, want none", code)
	}

	media.SetDefaultAnalyzerValidator(nil)
	if code, _ := mediaAudioRefusal(ctx, audio, false); code != mediaAudioRequiresEnterprise {
		t.Errorf("no validator, audio: code = %q, want %q (fail closed, never pass)", code, mediaAudioRequiresEnterprise)
	}
}

// ADR-077 phase T3a narrows the refusal: a paid tier whose orchestrator
// registered a transcription analyzer at boot hands audio to the pipeline,
// but only when the request reaches it (media governance on). Community is
// refused whatever is registered.
func TestTheAudioRefusalNarrowsOnlyForAGovernedPaidTier(t *testing.T) {
	ctx := context.Background()
	audio := []MediaContentRequest{{Source: "base64", MIMEType: "audio/wav"}}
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

	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailClosed})
	if ok, err := media.BootstrapAudioFromEnv(ctx, media.NewRegistry(), func(context.Context, string) ([]media.PIIFinding, error) { return nil, nil }); !ok || err != nil {
		t.Fatalf("bootstrap: ok=%v err=%v", ok, err)
	}
	if code, msg := mediaAudioRefusal(ctx, audio, true); code != "" {
		t.Errorf("paid tier, transcriber ready, governance on: refused %q (%s), want the pipeline to govern it", code, msg)
	}
	if code, _ := mediaAudioRefusal(ctx, audio, false); code != mediaAudioNotGoverned {
		t.Errorf("paid tier, transcriber ready, governance off: code = %q, want %q", code, mediaAudioNotGoverned)
	}
	media.SetDefaultAnalyzerValidator(fixedStrategyValidator{media.EnforcementFailOpen})
	if code, _ := mediaAudioRefusal(ctx, audio, true); code != mediaAudioRequiresEnterprise {
		t.Errorf("Community with an analyzer registered: code = %q, want %q", code, mediaAudioRequiresEnterprise)
	}
}

// TestTheProcessRouteRefusesAudioAndNeverDropsIt drives /api/v1/process with
// an audio item, in each tier, with media governance OFF and with no media
// pipeline: before C0 the Community request was decided and proceeded with
// the audio ignored. Now it is refused with 403 and a blocked media audit row,
// and the plane never decides it.
func TestTheProcessRouteRefusesAudioAndNeverDropsIt(t *testing.T) {
	for _, tc := range []struct {
		name     string
		strategy media.EnforcementStrategy
		code     string
		mime     string
		data     string
	}{
		{"community", media.EnforcementFailOpen, mediaAudioRequiresEnterprise, "Audio/WAV", "UklGRg=="},
		{"paid tier with no transcriber", media.EnforcementFailClosed, mediaAudioNotGoverned, "Audio/WAV", "UklGRg=="},
		{"community, a WAV declared octet-stream", media.EnforcementFailOpen, mediaAudioRequiresEnterprise, "application/octet-stream", testWAVBase64()},
		{"community, a WAV declared image/png", media.EnforcementFailOpen, mediaAudioRequiresEnterprise, "image/png", testWAVBase64()},
		{"paid tier, a WAV declared image/png", media.EnforcementFailClosed, mediaAudioNotGoverned, "image/png", testWAVBase64()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MEDIA_GOVERNANCE_ENABLED", "false")
			withMediaValidator(t, fixedStrategyValidator{tc.strategy})
			previousPipeline := mediaPipeline
			mediaPipeline = nil
			t.Cleanup(func() { mediaPipeline = previousPipeline })
			recorder := &AuditLogger{auditQueue: make(chan *AuditEntry, 16)}
			previousAudit := auditLogger
			auditLogger = recorder
			t.Cleanup(func() { auditLogger = previousAudit })
			_, src := withRouteRequestEngine(t, allowedStepVerdict())

			handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
			rr := gs3066Post(t, handler, "/api/v1/process",
				map[string]string{"X-Org-ID": gs3066AttackerOrg, "X-Tenant-ID": gs3066AttackerTenat},
				map[string]any{"query": "what did the caller say", "request_type": "llm",
					"media": []map[string]any{{"source": "base64", "base64_data": tc.data, "mime_type": tc.mime}}})

			if rr.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body=%s)", rr.Code, rr.Body.String())
			}
			var body struct {
				Success bool   `json:"success"`
				Error   string `json:"error"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v (body=%s)", err, rr.Body.String())
			}
			if body.Success || !strings.HasPrefix(body.Error, tc.code+": ") {
				t.Errorf("response = %+v, want success false and an error starting %q", body, tc.code+": ")
			}
			if len(src.captured) != 0 {
				t.Errorf("the plane decided %d request(s); an audio request must be refused before the decision", len(src.captured))
			}
			select {
			case entry := <-recorder.auditQueue:
				if entry.PolicyDecision != sharedaudit.DecisionBlocked || entry.Plane != agent.PlaneMedia {
					t.Errorf("audit row decision=%q plane=%q, want blocked on %q", entry.PolicyDecision, entry.Plane, agent.PlaneMedia)
				}
				if !strings.Contains(entry.ErrorMessage, tc.code) {
					t.Errorf("audit row error_message = %q, want it to name %q", entry.ErrorMessage, tc.code)
				}
				if strings.Contains(entry.ErrorMessage, "UklGR") {
					t.Errorf("audit row carries the audio bytes: %q", entry.ErrorMessage)
				}
			default:
				t.Fatal("no audit row was written for the refusal")
			}
		})
	}
}

// TestTheProcessRouteStillDecidesImagesWithGovernanceOff is the negative
// control: an image-only request is not touched by the audio refusal.
func TestTheProcessRouteStillDecidesImagesWithGovernanceOff(t *testing.T) {
	t.Setenv("MEDIA_GOVERNANCE_ENABLED", "false")
	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailOpen})
	previousPipeline := mediaPipeline
	mediaPipeline = nil
	t.Cleanup(func() { mediaPipeline = previousPipeline })
	previousAudit := auditLogger
	auditLogger = NewAuditLogger("")
	t.Cleanup(func() { auditLogger = previousAudit })
	_, src := withRouteRequestEngine(t, routeDenyVerdict("pol-a"))

	handler := gs3066ServedHandler(t, "/api/v1/process", processRequestHandler)
	rr := gs3066Post(t, handler, "/api/v1/process",
		map[string]string{"X-Org-ID": gs3066AttackerOrg, "X-Tenant-ID": gs3066AttackerTenat},
		map[string]any{"query": "describe the image", "request_type": "llm",
			"media": []map[string]any{{"source": "base64", "base64_data": onePixelPNG, "mime_type": "image/png"}}})

	if len(src.captured) != 1 {
		t.Fatalf("the plane decided %d request(s), want 1 (body=%s)", len(src.captured), rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), mediaAudioRequiresEnterprise) || strings.Contains(rr.Body.String(), mediaAudioNotGoverned) {
		t.Errorf("an image-only request was refused as audio: %s", rr.Body.String())
	}
}

// testWAV is a minimal RIFF/WAVE header (no samples needed to sniff it).
func testWAVBase64() string {
	h := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00")
	return base64.StdEncoding.EncodeToString(h)
}

// Audio is recognised by its content, whatever it is declared as (master R3
// on #5040): a WAV sent as application/octet-stream or as image/png is
// refused like a declared one, governed or not.
func TestAudioIsRecognisedByContentNotOnlyByDeclaredType(t *testing.T) {
	ctx := context.Background()
	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailOpen})
	for _, declared := range []string{"application/octet-stream", "image/png", "", "text/plain"} {
		items := []MediaContentRequest{{Source: "base64", MIMEType: declared, Base64Data: testWAVBase64()}}
		for _, governed := range []bool{false, true} {
			if code, _ := mediaAudioRefusal(ctx, items, governed); code != mediaAudioRequiresEnterprise {
				t.Errorf("a WAV declared %q (governed=%v): code = %q, want %q", declared, governed, code, mediaAudioRequiresEnterprise)
			}
		}
	}
	for name, prefix := range map[string]string{
		"id3 mp3":    "ID3\x04\x00\x00\x00\x00\x00\x00",
		"mpeg frame": "\xff\xfb\x90\x64\x00\x00\x00\x00\x00",
		"ogg":        "OggS\x00\x02\x00\x00\x00\x00",
		"flac":       "fLaC\x00\x00\x00\x22\x10\x00",
		"aiff":       "FORM\x00\x00\x00\x00AIFFCOMM",
	} {
		items := []MediaContentRequest{{Source: "base64", MIMEType: "image/png", Base64Data: base64.StdEncoding.EncodeToString([]byte(prefix))}}
		if code, _ := mediaAudioRefusal(ctx, items, true); code != mediaAudioRequiresEnterprise {
			t.Errorf("%s declared image/png: code = %q", name, code)
		}
	}
	// Negative controls: real images of every supported type are not audio.
	for name, b := range map[string][]byte{
		"jpeg": {0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F'},
		"webp": []byte("RIFF\x24\x00\x00\x00WEBPVP8 "),
		"gif":  []byte("GIF89a\x01\x00\x01\x00"),
	} {
		if sniffAudio(b) {
			t.Errorf("%s sniffed as audio", name)
		}
	}
	png, _ := base64.StdEncoding.DecodeString(onePixelPNG)
	if sniffAudio(png) || sniffImage(png) != "image/png" {
		t.Error("the one-pixel PNG is misread")
	}
}

// Where the pipeline will not run, only a supported image whose content
// matches its type passes; anything else is refused rather than carried along
// unchecked.
func TestAnUngovernedRequestCarriesOnlySupportedImages(t *testing.T) {
	ctx := context.Background()
	withMediaValidator(t, fixedStrategyValidator{media.EnforcementFailOpen})
	pdf := base64.StdEncoding.EncodeToString([]byte("%PDF-1.7\n%\xe2\xe3"))
	for name, item := range map[string]MediaContentRequest{
		"pdf":                      {Source: "base64", MIMEType: "application/pdf", Base64Data: pdf},
		"pdf declared png":         {Source: "base64", MIMEType: "image/png", Base64Data: pdf},
		"png declared jpeg":        {Source: "base64", MIMEType: "image/jpeg", Base64Data: onePixelPNG},
		"unsupported image type":   {Source: "base64", MIMEType: "image/tiff", Base64Data: onePixelPNG},
		"video by url":             {Source: "url", MIMEType: "video/mp4", URL: "https://example.com/v.mp4"},
		"undecodable base64 image": {Source: "base64", MIMEType: "image/png", Base64Data: "!!!!"},
	} {
		items := []MediaContentRequest{{Source: "base64", MIMEType: "image/png", Base64Data: onePixelPNG}, item}
		code, msg := mediaAudioRefusal(ctx, items, false)
		if code != mediaItemNotGoverned {
			t.Errorf("ungoverned, %s: code = %q, want %q", name, code, mediaItemNotGoverned)
		}
		// A visible change from silently dropping the item: the answer tells
		// the caller what it may send instead.
		if !strings.Contains(msg, "Send only jpeg, png, gif or webp images") || !strings.Contains(msg, "leave out any other media") {
			t.Errorf("ungoverned, %s: the refusal does not say what to send: %q", name, msg)
		}
		// Governed, the pipeline validates the item; this refusal stays out.
		if code, _ := mediaAudioRefusal(ctx, items, true); code != "" {
			t.Errorf("governed, %s: code = %q, want none (the pipeline judges it)", name, code)
		}
	}
	ok := []MediaContentRequest{
		{Source: "base64", MIMEType: "image/png; charset=binary", Base64Data: onePixelPNG},
		{Source: "url", MIMEType: "image/jpeg", URL: "https://example.com/a.jpg"},
	}
	if code, _ := mediaAudioRefusal(ctx, ok, false); code != "" {
		t.Errorf("ungoverned supported images: code = %q, want none", code)
	}
}
