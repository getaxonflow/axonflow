// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	idPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	modelPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	languagePattern = regexp.MustCompile(`^[a-z]{2,3}$`)
)

// MaxTranscriptBytes bounds the text of one answer. A 120 s clip, the longest
// any plane accepts, is far below it at any speaking rate; an answer above it
// is out of contract.
const MaxTranscriptBytes = 64 << 10

// segmentSlackMs is how far past the clip's end a segment may claim to end:
// models round timestamps to their frame. Anything later is out of contract.
const segmentSlackMs = 500

// CheckPolicy is what a plane's reviewed configuration says about trusting an
// answer (ADR-077 section 3).
type CheckPolicy struct {
	// NoSpeechThreshold drops a segment whose NoSpeechProb is above it. In
	// (0, 1]; the default is 0.6.
	NoSpeechThreshold float64
	// MinLanguageProb refuses an answer whose LanguageProb is below it. In
	// [0, 1).
	MinLanguageProb float64
}

// DefaultCheckPolicy is the policy a configuration that states none gets.
var DefaultCheckPolicy = CheckPolicy{NoSpeechThreshold: 0.6, MinLanguageProb: 0.5}

// Speech is what was said in a checked answer: the kept segments' text, in
// order, joined by single spaces.
type Speech struct {
	Text         string
	Language     string
	ModelID      string
	ModelVersion string
	// Breaks are the byte offsets in Text of the space that joins two kept
	// segments, for NormalizeSplit.
	Breaks []int
	// Dropped is the text of each segment the no-speech threshold dropped. A
	// model's "probably not speech" is not a guarantee: a caller scans it for
	// PII and counts what it finds, but never records or forwards it.
	Dropped []string
}

// Check is the one gate between a transcriber's answer and anyone who reads
// it. It refuses with a typed error, never a partial pass:
//
//   - a model the configuration does not list: ErrModelUnknown;
//   - a malformed language tag, a probability outside [0, 1], a segment
//     outside the clip or out of order, text that is not UTF-8 or carries a
//     NUL, or text over MaxTranscriptBytes: ErrMalformedResponse;
//   - a language outside req.Languages or below MinLanguageProb:
//     ErrLanguageUnsupported;
//   - no segment left after the no-speech threshold: ErrNoSpeech.
//
// No error it returns contains transcript text.
func Check(t Transcript, req Request, cfg Config, policy CheckPolicy) (Speech, error) {
	if policy.NoSpeechThreshold <= 0 || policy.NoSpeechThreshold > 1 || policy.MinLanguageProb < 0 || policy.MinLanguageProb >= 1 {
		return Speech{}, fmt.Errorf("transcribe: check policy out of range (no_speech_threshold %v, min_language_prob %v)", policy.NoSpeechThreshold, policy.MinLanguageProb)
	}
	if len(req.Languages) == 0 {
		return Speech{}, fmt.Errorf("transcribe: the request carries no language allowlist")
	}
	if !cfg.AllowsModel(t.ModelID, t.ModelVersion) {
		return Speech{}, ErrModelUnknown
	}
	if !languagePattern.MatchString(t.Language) {
		return Speech{}, fmt.Errorf("%w: language tag is not a primary tag", ErrMalformedResponse)
	}
	if !inUnit(t.LanguageProb) {
		return Speech{}, fmt.Errorf("%w: language probability outside [0, 1]", ErrMalformedResponse)
	}

	durationMs := int(req.PCM.Duration().Milliseconds())
	kept := make([]string, 0, len(t.Segments))
	var dropped []string
	total, lastStart := 0, 0
	for i, s := range t.Segments {
		if s.StartMs < 0 || s.EndMs < s.StartMs || s.EndMs > durationMs+segmentSlackMs || s.StartMs < lastStart {
			return Speech{}, fmt.Errorf("%w: segment %d is outside the clip or out of order", ErrMalformedResponse, i)
		}
		lastStart = s.StartMs
		if !inUnit(s.NoSpeechProb) {
			return Speech{}, fmt.Errorf("%w: segment %d no-speech probability outside [0, 1]", ErrMalformedResponse, i)
		}
		if !utf8.ValidString(s.Text) || strings.ContainsRune(s.Text, 0) {
			return Speech{}, fmt.Errorf("%w: segment %d text is not clean UTF-8", ErrMalformedResponse, i)
		}
		total += len(s.Text)
		if total > MaxTranscriptBytes {
			return Speech{}, fmt.Errorf("%w: transcript exceeds %d bytes", ErrMalformedResponse, MaxTranscriptBytes)
		}
		text := strings.Join(strings.Fields(s.Text), " ")
		if text == "" {
			continue
		}
		if s.NoSpeechProb > policy.NoSpeechThreshold {
			dropped = append(dropped, text)
			continue
		}
		kept = append(kept, text)
	}

	// Language is judged only once the answer is known to be well formed, so
	// a malformed answer is never reported as an audio fault.
	if !contains(req.Languages, t.Language) || t.LanguageProb < policy.MinLanguageProb {
		return Speech{}, ErrLanguageUnsupported
	}
	if len(kept) == 0 {
		return Speech{}, ErrNoSpeech
	}
	var breaks []int
	at := 0
	for i, k := range kept {
		if i > 0 {
			breaks = append(breaks, at)
			at++
		}
		at += len(k)
	}
	return Speech{Text: strings.Join(kept, " "), Language: t.Language, ModelID: t.ModelID, ModelVersion: t.ModelVersion,
		Breaks: breaks, Dropped: dropped}, nil
}

func inUnit(f float64) bool { return f >= 0 && f <= 1 }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
