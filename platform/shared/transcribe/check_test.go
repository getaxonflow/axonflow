// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe_test

import (
	"errors"
	"math"
	"strings"
	"testing"

	"axonflow/platform/shared/transcribe"
	"axonflow/platform/shared/transcribe/testtranscriber"
)

const checkMarker = "zq7marker4111speech"

func answer(segs ...transcribe.Segment) transcribe.Transcript {
	return transcribe.Transcript{Segments: segs, Language: "en", LanguageProb: 0.98,
		ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}
}

func TestCheckKeepsSpeechAndDropsNoSpeech(t *testing.T) {
	req := transcribe.Request{PCM: clip(t, 3), Languages: []string{"en", "hi"}}
	got, err := transcribe.Check(answer(
		transcribe.Segment{Text: "  my card   is ", StartMs: 0, EndMs: 900},
		transcribe.Segment{Text: "[music]", StartMs: 900, EndMs: 1500, NoSpeechProb: 0.9},
		transcribe.Segment{Text: "four one one one", StartMs: 1500, EndMs: 3000, NoSpeechProb: 0.2},
		transcribe.Segment{Text: "   ", StartMs: 3000, EndMs: 3000},
	), req, testConfig(), transcribe.DefaultCheckPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if got.Text != "my card is four one one one" || got.Language != "en" || got.ModelID != testtranscriber.ModelID {
		t.Fatalf("Check = %+v", got)
	}
}

func TestCheckRefusesWithTheRightError(t *testing.T) {
	req := transcribe.Request{PCM: clip(t, 2), Languages: []string{"en"}}
	seg := func(s transcribe.Segment) transcribe.Transcript { return answer(s) }
	ok := transcribe.Segment{Text: checkMarker, StartMs: 0, EndMs: 1000}
	for _, tc := range []struct {
		name string
		t    transcribe.Transcript
		want error
	}{
		{"model not listed", func() transcribe.Transcript { a := seg(ok); a.ModelVersion = "2"; return a }(), transcribe.ErrModelUnknown},
		{"language tag malformed", func() transcribe.Transcript { a := seg(ok); a.Language = "en-US"; return a }(), transcribe.ErrMalformedResponse},
		{"language probability NaN", func() transcribe.Transcript { a := seg(ok); a.LanguageProb = math.NaN(); return a }(), transcribe.ErrMalformedResponse},
		{"language probability over 1", func() transcribe.Transcript { a := seg(ok); a.LanguageProb = 1.5; return a }(), transcribe.ErrMalformedResponse},
		{"segment past the clip", seg(transcribe.Segment{Text: checkMarker, StartMs: 0, EndMs: 2501}), transcribe.ErrMalformedResponse},
		{"segment ends before it starts", seg(transcribe.Segment{Text: checkMarker, StartMs: 900, EndMs: 800}), transcribe.ErrMalformedResponse},
		{"negative start", seg(transcribe.Segment{Text: checkMarker, StartMs: -1, EndMs: 800}), transcribe.ErrMalformedResponse},
		{"segments out of order", answer(transcribe.Segment{Text: "a", StartMs: 1000, EndMs: 1200}, transcribe.Segment{Text: checkMarker, StartMs: 500, EndMs: 900}), transcribe.ErrMalformedResponse},
		{"no-speech probability negative", seg(transcribe.Segment{Text: checkMarker, EndMs: 10, NoSpeechProb: -0.1}), transcribe.ErrMalformedResponse},
		{"invalid UTF-8", seg(transcribe.Segment{Text: checkMarker + "\xff", EndMs: 10}), transcribe.ErrMalformedResponse},
		{"NUL in text", seg(transcribe.Segment{Text: checkMarker + "\x00", EndMs: 10}), transcribe.ErrMalformedResponse},
		{"text over the cap", seg(transcribe.Segment{Text: checkMarker + strings.Repeat("a", transcribe.MaxTranscriptBytes), EndMs: 10}), transcribe.ErrMalformedResponse},
		{"language outside the allowlist", func() transcribe.Transcript { a := seg(ok); a.Language = "fr"; return a }(), transcribe.ErrLanguageUnsupported},
		{"language probability below the minimum", func() transcribe.Transcript { a := seg(ok); a.LanguageProb = 0.3; return a }(), transcribe.ErrLanguageUnsupported},
		{"all segments no-speech", seg(transcribe.Segment{Text: checkMarker, EndMs: 10, NoSpeechProb: 0.61}), transcribe.ErrNoSpeech},
		{"no segments", answer(), transcribe.ErrNoSpeech},
	} {
		_, err := transcribe.Check(tc.t, req, testConfig(), transcribe.DefaultCheckPolicy)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), checkMarker) {
			t.Errorf("%s: the error carries transcript text: %v", tc.name, err)
		}
	}
}

func TestAMalformedAnswerIsNeverReportedAsAnAudioFault(t *testing.T) {
	req := transcribe.Request{PCM: clip(t, 1), Languages: []string{"en"}}
	a := answer(transcribe.Segment{Text: "x", StartMs: 0, EndMs: 99999})
	a.Language = "fr"
	if _, err := transcribe.Check(a, req, testConfig(), transcribe.DefaultCheckPolicy); !errors.Is(err, transcribe.ErrMalformedResponse) {
		t.Fatalf("a malformed answer in a disallowed language: %v, want malformed (the transcriber's fault), not a language fault", err)
	}
}

func TestCheckRefusesABadPolicyOrNoAllowlist(t *testing.T) {
	req := transcribe.Request{PCM: clip(t, 1), Languages: []string{"en"}}
	a := answer(transcribe.Segment{Text: "hello", EndMs: 500})
	for _, p := range []transcribe.CheckPolicy{{NoSpeechThreshold: 0, MinLanguageProb: 0.5}, {NoSpeechThreshold: 1.1}, {NoSpeechThreshold: 0.6, MinLanguageProb: 1}, {NoSpeechThreshold: 0.6, MinLanguageProb: -0.1}} {
		if _, err := transcribe.Check(a, req, testConfig(), p); err == nil {
			t.Errorf("policy %+v was accepted", p)
		}
	}
	if _, err := transcribe.Check(a, transcribe.Request{PCM: req.PCM}, testConfig(), transcribe.DefaultCheckPolicy); err == nil {
		t.Error("a request with no language allowlist was accepted")
	}
}

// Master R3 on #5041: a segment the no-speech threshold drops is not
// recorded, but it is handed back for a PII scan: the model's "probably not
// speech" is no guarantee.
func TestCheckHandsBackDroppedSegmentsForScanning(t *testing.T) {
	cfg := testConfig()
	req := transcribe.Request{PCM: clip(t, 4), AudioRef: "audio:k1:" + strings.Repeat("a", 64), Languages: []string{"en"}}
	sp, err := transcribe.Check(transcribe.Transcript{Segments: []transcribe.Segment{
		{Text: "please  summarise", StartMs: 0, EndMs: 1000},
		{Text: "my ssn is one two three", StartMs: 1000, EndMs: 2000, NoSpeechProb: 0.9},
		{Text: "   ", StartMs: 2000, EndMs: 2500, NoSpeechProb: 0.95},
	}, Language: "en", LanguageProb: 0.9, ModelID: cfg.Models[0].ModelID, ModelVersion: cfg.Models[0].ModelVersion}, req, cfg, transcribe.DefaultCheckPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if sp.Text != "please summarise" || strings.Contains(sp.Text, "ssn") {
		t.Fatalf("text = %q, want the kept segment only", sp.Text)
	}
	if len(sp.Dropped) != 1 || sp.Dropped[0] != "my ssn is one two three" {
		t.Fatalf("dropped = %q, want the one non-empty dropped segment", sp.Dropped)
	}
	if len(sp.Breaks) != 0 {
		t.Fatalf("breaks = %v for one kept segment", sp.Breaks)
	}
}
