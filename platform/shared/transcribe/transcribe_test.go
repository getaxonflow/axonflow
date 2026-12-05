// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"axonflow/platform/shared/audio"
	"axonflow/platform/shared/transcribe"
	"axonflow/platform/shared/transcribe/testtranscriber"
)

var testModels = []transcribe.Model{{ModelID: testtranscriber.ModelID, ModelVersion: testtranscriber.ModelVersion}}

func testConfig() transcribe.Config {
	return transcribe.Config{TranscriberID: "t1", Class: transcribe.ClassTest, Type: testtranscriber.Type,
		AudioEgress: transcribe.EgressNone, Timeout: 5 * time.Second, Models: testModels}
}

func clip(t *testing.T, seconds int) audio.PCM {
	t.Helper()
	p, err := audio.NewPCM(16000, make([]byte, 2*16000*seconds))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildRefusesWhatItCannotServe(t *testing.T) {
	ok := testConfig()
	if _, err := transcribe.Build(ok); err != nil {
		t.Fatalf("PREMISE: the test configuration must build: %v", err)
	}
	for name, mutate := range map[string]func(*transcribe.Config){
		"bad id":                    func(c *transcribe.Config) { c.TranscriberID = "Bad ID" },
		"empty id":                  func(c *transcribe.Config) { c.TranscriberID = "" },
		"unknown class":             func(c *transcribe.Config) { c.Class = "cloudish" },
		"egress not stated":         func(c *transcribe.Config) { c.AudioEgress = "" },
		"test class claims network": func(c *transcribe.Config) { c.AudioEgress = transcribe.EgressDeclaredInNetwork },
		"no timeout":                func(c *transcribe.Config) { c.Timeout = 0 },
		"timeout over the window":   func(c *transcribe.Config) { c.Timeout = transcribe.MaxTimeout + time.Millisecond },
		"no model listed":           func(c *transcribe.Config) { c.Models = nil },
		"bad model id": func(c *transcribe.Config) {
			c.Models = []transcribe.Model{{ModelID: "Whisper Small", ModelVersion: "1"}}
		},
		"empty model version": func(c *transcribe.Config) { c.Models = []transcribe.Model{{ModelID: "whisper-small"}} },
		"class mismatch": func(c *transcribe.Config) {
			c.Class, c.AudioEgress = transcribe.ClassBuiltin, transcribe.EgressDeclaredInNetwork
		},
	} {
		c := testConfig()
		mutate(&c)
		if tr, err := transcribe.Build(c); err == nil {
			t.Errorf("%s: Build answered %v, want a refusal", name, tr)
		}
	}
}

func TestEachClassMustStateItsEgress(t *testing.T) {
	for class, want := range map[transcribe.Class]string{
		transcribe.ClassBuiltin:  transcribe.EgressDeclaredInNetwork,
		transcribe.ClassEndpoint: transcribe.EgressDeclaredInNetwork,
		transcribe.ClassVendor:   transcribe.EgressThirdParty,
	} {
		for _, stated := range []string{transcribe.EgressNone, transcribe.EgressDeclaredInNetwork, transcribe.EgressThirdParty} {
			c := testConfig()
			c.Class, c.Type, c.AudioEgress = class, "no-such-type", stated
			_, err := transcribe.Build(c)
			egressRefused := err != nil && strings.Contains(err.Error(), "audio_egress")
			if (stated != want) != egressRefused {
				t.Errorf("class %s stating %q: err = %v; want an audio_egress refusal exactly when the statement is not %q", class, stated, err, want)
			}
		}
	}
}

func TestAnUnregisteredTypeRefusesAndSaysWhy(t *testing.T) {
	c := testConfig()
	c.Class, c.Type, c.AudioEgress = transcribe.ClassBuiltin, "whisper-cpp", transcribe.EgressDeclaredInNetwork
	_, err := transcribe.Build(c)
	if err == nil || !strings.Contains(err.Error(), "Enterprise-only") {
		t.Fatalf("Build of an unregistered type = %v, want a refusal naming the edition", err)
	}
}

func TestRegisteringATypeTwicePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a second registration of the test type did not panic")
		}
	}()
	transcribe.RegisterFactory(testtranscriber.Type, transcribe.ClassTest, nil)
}

func TestTypesListsTheTestTranscriber(t *testing.T) {
	found := false
	for _, typ := range transcribe.Types() {
		found = found || typ == testtranscriber.Type
	}
	if !found {
		t.Fatalf("Types() = %v, want it to list %q", transcribe.Types(), testtranscriber.Type)
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want transcribe.Outcome
	}{
		{nil, transcribe.OutcomeTranscribed},
		{transcribe.NewAudioRejected(transcribe.RejectTooShort), transcribe.OutcomeAudioRejected},
		{fmt.Errorf("wrapped: %w", transcribe.NewAudioRejected(transcribe.RejectUnsupportedFormat)), transcribe.OutcomeAudioRejected},
		{transcribe.ErrNoSpeech, transcribe.OutcomeNoSpeech},
		{transcribe.ErrLanguageUnsupported, transcribe.OutcomeLanguageUnsupported},
		{transcribe.ErrModelUnknown, transcribe.OutcomeModelUnknown},
		{transcribe.ErrTimeout, transcribe.OutcomeTimeout},
		{fmt.Errorf("call: %w", context.DeadlineExceeded), transcribe.OutcomeTimeout},
		{transcribe.ErrUnavailable, transcribe.OutcomeUnavailable},
		{transcribe.ErrCredentials, transcribe.OutcomeCredentials},
		{transcribe.ErrMalformedResponse, transcribe.OutcomeMalformed},
		{errors.New("anything else"), transcribe.OutcomeMalformed},
		{context.Canceled, transcribe.OutcomeMalformed},
	} {
		if got := transcribe.Classify(tc.err); got != tc.want {
			t.Errorf("Classify(%v) = %s, want %s", tc.err, got, tc.want)
		}
	}
}

func TestAnUnknownRejectionReasonIsMalformedNotAnAudioFault(t *testing.T) {
	if err := transcribe.NewAudioRejected("low_quality"); !errors.Is(err, transcribe.ErrMalformedResponse) {
		t.Fatalf("NewAudioRejected(unknown) = %v, want ErrMalformedResponse", err)
	}
	if transcribe.IsAudioFault(transcribe.Classify(transcribe.NewAudioRejected("made_up"))) {
		t.Fatal("an out-of-contract rejection reason was classified as the audio's fault")
	}
}

func TestIsAudioFault(t *testing.T) {
	audioFaults := map[transcribe.Outcome]bool{
		transcribe.OutcomeAudioRejected: true, transcribe.OutcomeNoSpeech: true, transcribe.OutcomeLanguageUnsupported: true,
	}
	for _, o := range []transcribe.Outcome{
		transcribe.OutcomeTranscribed, transcribe.OutcomeAudioRejected, transcribe.OutcomeNoSpeech,
		transcribe.OutcomeLanguageUnsupported, transcribe.OutcomeModelUnknown, transcribe.OutcomeTimeout,
		transcribe.OutcomeUnavailable, transcribe.OutcomeCredentials, transcribe.OutcomeMalformed,
	} {
		if transcribe.IsAudioFault(o) != audioFaults[o] {
			t.Errorf("IsAudioFault(%s) = %v, want %v", o, !audioFaults[o], audioFaults[o])
		}
	}
}

func TestTheTestTranscriberAnswersAndRefusesAnEmptyClip(t *testing.T) {
	tr, err := transcribe.Build(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	req := transcribe.Request{PCM: clip(t, 2), AudioRef: "audio:k1:00", Languages: []string{"en"}}
	got, err := tr.Transcribe(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	speech, err := transcribe.Check(got, req, testConfig(), transcribe.DefaultCheckPolicy)
	if err != nil || speech.Text != testtranscriber.DefaultText || speech.Language != "en" {
		t.Fatalf("Check of the default answer = %+v, %v", speech, err)
	}
	if _, err := tr.Transcribe(context.Background(), transcribe.Request{Languages: []string{"en"}}); transcribe.Classify(err) != transcribe.OutcomeAudioRejected {
		t.Fatalf("an empty clip: %v, want an audio rejection", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tr.Transcribe(ctx, req); transcribe.Classify(err) != transcribe.OutcomeTimeout {
		t.Fatalf("a dead context: %v, want a timeout", err)
	}
}
