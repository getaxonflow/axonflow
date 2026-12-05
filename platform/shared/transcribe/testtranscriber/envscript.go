// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package testtranscriber

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"axonflow/platform/shared/transcribe"
)

// EnvScript names the script a process built with this package answers from
// (a runtime suite's image, ADR-077 T3a-3). Unset, the default answer stands.
// Its value is a JSON object keyed by the clip's duration in milliseconds,
// which the suite controls when it writes the clip:
//
//	{"2000": {"segments": [{"text": "my card is ...", "no_speech": 0.1}], "language": "en"},
//	 "2500": {"error": "unavailable"}}
//
// A duration with no entry gets the default answer. "error" is one of the
// seam's typed errors (timeout, unavailable, credentials, malformed,
// no_speech, language, model). "detail", with an error, is text the error
// carries after the typed error (a transcriber echoing what it heard in its
// error body, as a client that kept the body would hand it on): a suite
// asserts it reaches no response, log line or row. Segments are laid end to
// end over the clip.
const EnvScript = "AXONFLOW_TEST_TRANSCRIBER_SCRIPT"

type envAnswer struct {
	Segments []struct {
		Text     string  `json:"text"`
		NoSpeech float64 `json:"no_speech"`
	} `json:"segments"`
	Language string `json:"language"`
	Error    string `json:"error"`
	Detail   string `json:"detail"`
}

var envErrors = map[string]error{
	"timeout":     transcribe.ErrTimeout,
	"unavailable": transcribe.ErrUnavailable,
	"credentials": transcribe.ErrCredentials,
	"malformed":   transcribe.ErrMalformedResponse,
	"no_speech":   transcribe.ErrNoSpeech,
	"language":    transcribe.ErrLanguageUnsupported,
	"model":       transcribe.ErrModelUnknown,
}

// ParseScript reads an EnvScript value into a Script. It refuses an entry it
// cannot honour, so a suite's typo fails the process at boot rather than
// turning into the default answer.
func ParseScript(raw string) (Script, error) {
	var entries map[string]envAnswer
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, fmt.Errorf("%s: %w", EnvScript, err)
	}
	byMs := make(map[int]envAnswer, len(entries))
	for k, a := range entries {
		ms, err := strconv.Atoi(k)
		if err != nil || ms <= 0 {
			return nil, fmt.Errorf("%s: key %q is not a duration in milliseconds", EnvScript, k)
		}
		if a.Error != "" {
			if _, ok := envErrors[a.Error]; !ok {
				return nil, fmt.Errorf("%s: entry %s: unknown error %q", EnvScript, k, a.Error)
			}
		} else if len(a.Segments) == 0 {
			return nil, fmt.Errorf("%s: entry %s has neither segments nor an error", EnvScript, k)
		}
		byMs[ms] = a
	}
	return func(ctx context.Context, req transcribe.Request) (transcribe.Transcript, error) {
		ms := int(req.PCM.Duration().Milliseconds())
		a, ok := byMs[ms]
		if !ok {
			return defaultAnswer(req)
		}
		if a.Error != "" {
			if a.Detail != "" {
				return transcribe.Transcript{}, fmt.Errorf("%w: %s", envErrors[a.Error], a.Detail)
			}
			return transcribe.Transcript{}, envErrors[a.Error]
		}
		lang := a.Language
		if lang == "" {
			lang = "en"
		}
		t := transcribe.Transcript{Language: lang, LanguageProb: 0.99, ModelID: ModelID, ModelVersion: ModelVersion}
		step := ms / len(a.Segments)
		for i, s := range a.Segments {
			end := (i + 1) * step
			if i == len(a.Segments)-1 {
				end = ms
			}
			t.Segments = append(t.Segments, transcribe.Segment{Text: s.Text, StartMs: i * step, EndMs: end, NoSpeechProb: s.NoSpeech})
		}
		return t, nil
	}, nil
}
