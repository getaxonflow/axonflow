// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package testtranscriber

import (
	"context"
	"errors"
	"strings"
	"testing"

	"axonflow/platform/shared/audio"
	"axonflow/platform/shared/transcribe"
)

func clipOf(t *testing.T, ms int) transcribe.Request {
	t.Helper()
	pcm, err := audio.NewPCM(16000, make([]byte, 16000*2*ms/1000))
	if err != nil {
		t.Fatal(err)
	}
	return transcribe.Request{PCM: pcm, Languages: []string{"en"}}
}

func TestTheEnvScriptAnswersByTheClipsDuration(t *testing.T) {
	s, err := ParseScript(`{
		"2000": {"segments": [{"text": "my card is"}, {"text": "four one one one", "no_speech": 0.9}], "language": "en"},
		"2500": {"error": "unavailable"},
		"2600": {"error": "malformed", "detail": "the transcriber heard 4111"}}`)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	got, err := s(ctx, clipOf(t, 2000))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Segments) != 2 || got.Segments[0].Text != "my card is" || got.Segments[1].Text != "four one one one" {
		t.Fatalf("segments: %+v", got.Segments)
	}
	if got.Segments[0].StartMs != 0 || got.Segments[0].EndMs != 1000 || got.Segments[1].EndMs != 2000 || got.Segments[1].NoSpeechProb != 0.9 {
		t.Fatalf("timing or no-speech: %+v", got.Segments)
	}
	if got.ModelID != ModelID || got.Language != "en" {
		t.Fatalf("model or language: %+v", got)
	}

	if _, err := s(ctx, clipOf(t, 2500)); !errors.Is(err, transcribe.ErrUnavailable) {
		t.Fatalf("scripted error: %v", err)
	}
	if _, err := s(ctx, clipOf(t, 2600)); !errors.Is(err, transcribe.ErrMalformedResponse) || !strings.Contains(err.Error(), "heard 4111") {
		t.Fatalf("scripted error with an echo: %v", err)
	}
	// A duration the script does not name gets the default answer.
	got, err = s(ctx, clipOf(t, 3000))
	if err != nil || len(got.Segments) != 1 || got.Segments[0].Text != DefaultText {
		t.Fatalf("default: %+v %v", got, err)
	}
}

func TestAScriptThatCannotBeHonouredIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"not json":      `{`,
		"not a ms key":  `{"two": {"segments": [{"text": "x"}]}}`,
		"zero ms":       `{"0": {"segments": [{"text": "x"}]}}`,
		"unknown error": `{"2000": {"error": "busy"}}`,
		"empty entry":   `{"2000": {}}`,
	} {
		if _, err := ParseScript(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// #5052 R3 F5: the script is read when a transcriber is built, so the variable
// set after package init still reaches a transcriber built later, a bad script
// fails the build (and the boot), and an unset variable leaves the default.
func TestTheEnvScriptIsReadWhenTheTranscriberIsBuilt(t *testing.T) {
	ctx := context.Background()
	t.Setenv(EnvScript, `{"2000": {"segments": [{"text": "from the env"}]}}`)
	tr, err := build(transcribe.Config{TranscriberID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := tr.Transcribe(ctx, clipOf(t, 2000)); err != nil || got.Segments[0].Text != "from the env" {
		t.Fatalf("built with the variable set: %+v %v", got, err)
	}

	t.Setenv(EnvScript, `{"2000": {}}`)
	if _, err := build(transcribe.Config{TranscriberID: "t2"}); err == nil {
		t.Fatal("a script it cannot honour was accepted at build")
	}

	t.Setenv(EnvScript, "")
	plain, err := build(transcribe.Config{TranscriberID: "t3"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := plain.Transcribe(ctx, clipOf(t, 2000)); got.Segments[0].Text != DefaultText {
		t.Fatalf("built with the variable unset: %+v, want the default answer", got)
	}
	// The one built earlier keeps the script it was built with.
	if got, _ := tr.Transcribe(ctx, clipOf(t, 2000)); got.Segments[0].Text != "from the env" {
		t.Fatalf("an earlier transcriber changed its answer: %+v", got)
	}
	// A test's SetScript still wins over the env script.
	restore := SetScript(func(context.Context, transcribe.Request) (transcribe.Transcript, error) {
		return transcribe.Transcript{Segments: []transcribe.Segment{{Text: "from the test"}}}, nil
	})
	defer restore()
	if got, _ := tr.Transcribe(ctx, clipOf(t, 2000)); got.Segments[0].Text != "from the test" {
		t.Fatalf("SetScript did not take precedence: %+v", got)
	}
}
