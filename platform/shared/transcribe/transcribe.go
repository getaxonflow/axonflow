// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package transcribe is the one speech-to-text seam of the platform (ADR-077
// section 2, #4976): the Transcriber interface, its typed errors, the factory
// registry a build fills at init, the checks every answer passes before anyone
// reads it, and the normalizer that writes spoken numbers as digits so the
// text PII detectors can see them.
//
// It is shared because two planes start from the same canonical clip
// (platform/shared/audio): the orchestrator's media pipeline (audio items on
// /api/v1/process) and the agent's voice intake (ADR-075's route). Only those
// two may import it (imports_test.go).
//
// CUSTODY. A Request carries audio and a Transcript carries what was said;
// both are as sensitive as the clip (ADR-077 section 8). Nothing in this
// package logs, stores or formats either: no error it returns contains
// transcript text or audio bytes, and the types have no String method that
// would print them.
//
// EDITION. Transcription is Enterprise-only (ADR-077 Q1). This package
// registers no factory itself; transcriber implementations register from
// Enterprise-build files, so a Community build has the seam and no
// transcriber, and Build refuses every type.
package transcribe

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"axonflow/platform/shared/audio"
)

// Class is the kind of transcriber, which fixes where audio may go.
type Class string

const (
	// ClassBuiltin is the AxonFlow-shipped sidecar inside the deployment.
	ClassBuiltin Class = "builtin"
	// ClassEndpoint is the customer's own service inside their network,
	// speaking the sidecar's contract.
	ClassEndpoint Class = "endpoint"
	// ClassVendor is a cloud speech-to-text service: audio leaves the network.
	ClassVendor Class = "vendor"
	// ClassTest exists only in a build with the transcribe_testtranscriber tag.
	ClassTest Class = "test"
)

// Audio egress statements (ADR-077 section 3). The class decides which one a
// reviewed configuration must state; Build refuses a mismatch.
const (
	EgressNone              = "none"
	EgressDeclaredInNetwork = "declared_in_network"
	EgressThirdParty        = "third_party"
)

// requiredEgress is the statement each class must carry.
var requiredEgress = map[Class]string{
	ClassBuiltin:  EgressDeclaredInNetwork,
	ClassEndpoint: EgressDeclaredInNetwork,
	ClassVendor:   EgressThirdParty,
	ClassTest:     EgressNone,
}

// Request is one clip to transcribe.
type Request struct {
	// PCM is the canonical clip (shared/audio). A transcriber never retains it.
	PCM audio.PCM
	// AudioRef is the keyed reference to the clip (ADR-075 section 6), for the
	// transcriber's own logs; never the plain digest.
	AudioRef string
	// Languages is the allowlist, BCP 47 primary tags ("en", "hi"); never empty.
	Languages []string
}

// Segment is one stretch of recognised speech.
type Segment struct {
	Text    string
	StartMs int
	EndMs   int
	// NoSpeechProb is the model's probability that the segment is not speech,
	// 0 to 1; 0 when the model reports none.
	NoSpeechProb float64
}

// Transcript is a transcriber's answer for one clip.
type Transcript struct {
	Segments     []Segment
	Language     string // detected primary tag
	LanguageProb float64
	ModelID      string
	ModelVersion string
}

// Typed errors. A transcriber returns one of these, wrapped or bare, and
// nothing else: Classify treats anything else as malformed.
var (
	ErrTimeout           = errors.New("transcribe: timeout")
	ErrUnavailable       = errors.New("transcribe: unavailable")
	ErrCredentials       = errors.New("transcribe: credentials refused")
	ErrMalformedResponse = errors.New("transcribe: malformed response")
	// ErrNoSpeech: nothing in the clip is speech after the no-speech
	// threshold. An audio fault, never an empty "clean" transcript.
	ErrNoSpeech = errors.New("transcribe: no speech in the clip")
	// ErrLanguageUnsupported: the detected language is outside the allowlist
	// or below the minimum probability. An audio fault.
	ErrLanguageUnsupported = errors.New("transcribe: language not allowed")
	// ErrModelUnknown: the answering model is not one the configuration lists.
	ErrModelUnknown = errors.New("transcribe: model not allowed")
)

// Audio rejection reasons, the closed set of the sidecar contract's 422.
const (
	RejectUnsupportedFormat = "unsupported_format"
	RejectTooShort          = "too_short"
	RejectTooLong           = "too_long"
)

var rejectReasons = map[string]bool{RejectUnsupportedFormat: true, RejectTooShort: true, RejectTooLong: true}

// AudioRejected is the transcriber saying the audio itself cannot be
// transcribed. Reason is one of the Reject constants.
type AudioRejected struct{ Reason string }

func (e *AudioRejected) Error() string { return "transcribe: audio rejected: " + e.Reason }

// ErrAudioRejected matches any *AudioRejected with errors.Is.
var ErrAudioRejected = errors.New("transcribe: audio rejected")

// Is makes errors.Is(err, ErrAudioRejected) true for every *AudioRejected.
func (e *AudioRejected) Is(target error) bool { return target == ErrAudioRejected }

// NewAudioRejected returns the rejection for a reason in the closed set, and
// ErrMalformedResponse for any other: an unknown reason is an
// out-of-contract answer, not an audio fault.
func NewAudioRejected(reason string) error {
	if !rejectReasons[reason] {
		return ErrMalformedResponse
	}
	return &AudioRejected{Reason: reason}
}

// Outcome is the bounded classification of a Transcribe call: a metric label
// and the input to each plane's failure table (ADR-077 section 6). It carries
// no audio and no text.
type Outcome string

const (
	OutcomeTranscribed         Outcome = "transcribed"
	OutcomeAudioRejected       Outcome = "audio_rejected"
	OutcomeNoSpeech            Outcome = "no_speech"
	OutcomeLanguageUnsupported Outcome = "language_unsupported"
	OutcomeModelUnknown        Outcome = "model_unknown"
	OutcomeTimeout             Outcome = "timeout"
	OutcomeUnavailable         Outcome = "unavailable"
	OutcomeCredentials         Outcome = "credentials"
	OutcomeMalformed           Outcome = "malformed"
)

// Classify maps a Transcribe (or Check) error to its outcome. A nil error is
// OutcomeTranscribed; anything unrecognised is OutcomeMalformed, never a pass.
func Classify(err error) Outcome {
	switch {
	case err == nil:
		return OutcomeTranscribed
	case errors.Is(err, ErrAudioRejected):
		return OutcomeAudioRejected
	case errors.Is(err, ErrNoSpeech):
		return OutcomeNoSpeech
	case errors.Is(err, ErrLanguageUnsupported):
		return OutcomeLanguageUnsupported
	case errors.Is(err, ErrModelUnknown):
		return OutcomeModelUnknown
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return OutcomeTimeout
	case errors.Is(err, ErrUnavailable):
		return OutcomeUnavailable
	case errors.Is(err, ErrCredentials):
		return OutcomeCredentials
	default:
		return OutcomeMalformed
	}
}

// IsAudioFault reports whether an outcome is the audio's fault (the speaker
// controls it) rather than the transcriber's: the voice route sends the
// former to on_audio_fault and the latter to on_transcriber_fault.
func IsAudioFault(o Outcome) bool {
	return o == OutcomeAudioRejected || o == OutcomeNoSpeech || o == OutcomeLanguageUnsupported
}

// Transcriber turns one clip into text.
type Transcriber interface {
	ID() string
	Class() Class
	// Transcribe answers for one clip or returns one of the typed errors. The
	// context carries the deadline; a transcriber never retries inside it.
	Transcribe(ctx context.Context, req Request) (Transcript, error)
	// Health is a cheap probe that sends no audio.
	Health(ctx context.Context) error
}

// Model is one reviewed model version.
type Model struct{ ModelID, ModelVersion string }

// Config is one reviewed transcriber configuration, as a plane hands it to a
// factory. Credential is already resolved; a factory never sees a reference.
type Config struct {
	TranscriberID string
	Class         Class
	Type          string
	Endpoint      string
	Region        string
	Credential    []byte
	AudioEgress   string
	Timeout       time.Duration
	// Models is the allowlist of model versions an answer may name; never empty.
	Models []Model
	// AllowedCIDRs is the dial-time allowlist for declared_in_network.
	AllowedCIDRs []string
}

// MaxTimeout bounds a transcriber's deadline: the voice route shares one 10 s
// window between the spoof detector and the transcriber (ADR-077 section 7).
const MaxTimeout = 10 * time.Second

// AllowsModel reports whether the configuration lists the model version.
func (c Config) AllowsModel(id, version string) bool {
	for _, m := range c.Models {
		if m.ModelID == id && m.ModelVersion == version {
			return true
		}
	}
	return false
}

// validate checks what Build checks before any factory runs.
func (c Config) validate() error {
	if !idPattern.MatchString(c.TranscriberID) {
		return fmt.Errorf("transcriber id %q does not match %s", c.TranscriberID, idPattern)
	}
	want, known := requiredEgress[c.Class]
	if !known {
		return fmt.Errorf("transcriber %s: unknown class %q", c.TranscriberID, c.Class)
	}
	if c.AudioEgress != want {
		return fmt.Errorf("transcriber %s: class %s must state audio_egress %q, the configuration states %q", c.TranscriberID, c.Class, want, c.AudioEgress)
	}
	if c.Timeout <= 0 || c.Timeout > MaxTimeout {
		return fmt.Errorf("transcriber %s: timeout %s outside (0, %s]", c.TranscriberID, c.Timeout, MaxTimeout)
	}
	if len(c.Models) == 0 {
		return fmt.Errorf("transcriber %s: no model is listed; an answer from any model would be accepted", c.TranscriberID)
	}
	for _, m := range c.Models {
		if !modelPattern.MatchString(m.ModelID) || m.ModelVersion == "" || len(m.ModelVersion) > 64 {
			return fmt.Errorf("transcriber %s: model %q version %q is not a valid model entry", c.TranscriberID, m.ModelID, m.ModelVersion)
		}
	}
	return nil
}

// Factory builds a transcriber of one type.
type Factory func(cfg Config) (Transcriber, error)

var (
	factoriesMu sync.RWMutex
	factories   = map[string]factoryEntry{}
)

type factoryEntry struct {
	class Class
	build Factory
}

// RegisterFactory registers the factory for a transcriber type, from an init
// function of an Enterprise-build file. Registering a type twice panics.
func RegisterFactory(typ string, class Class, f Factory) {
	factoriesMu.Lock()
	defer factoriesMu.Unlock()
	if _, dup := factories[typ]; dup {
		panic("transcribe: factory registered twice for type " + typ)
	}
	factories[typ] = factoryEntry{class: class, build: f}
}

// Types lists the registered transcriber types, sorted.
func Types() []string {
	factoriesMu.RLock()
	defer factoriesMu.RUnlock()
	out := make([]string, 0, len(factories))
	for t := range factories {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Build makes one transcriber from its configuration. A configuration that
// fails its checks, a type with no factory in this build (every type, in a
// Community build), or a factory registered for another class refuses: a
// configuration naming a transcriber this build cannot serve must stop the
// process at boot, never fall back to "not transcribed".
func Build(cfg Config) (Transcriber, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	factoriesMu.RLock()
	f, ok := factories[cfg.Type]
	factoriesMu.RUnlock()
	if !ok {
		if cfg.Class == ClassTest {
			return nil, fmt.Errorf("transcriber %s: class test is not available in this build (it exists only with the transcribe_testtranscriber build tag)", cfg.TranscriberID)
		}
		return nil, fmt.Errorf("transcriber %s: no factory for type %q in this build (transcription is Enterprise-only)", cfg.TranscriberID, cfg.Type)
	}
	if f.class != cfg.Class {
		return nil, fmt.Errorf("transcriber %s: type %q is class %s, the configuration says %s", cfg.TranscriberID, cfg.Type, f.class, cfg.Class)
	}
	return f.build(cfg)
}
