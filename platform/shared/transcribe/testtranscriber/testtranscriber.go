// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package testtranscriber is the deterministic test transcriber (ADR-077
// section 2). It registers itself, as type "test" of class test, when
// imported. Today only test files import it. transcribe's
// TestOnlyTheTwoPlanesImportTheSeam fails if a production package imports it
// under the default or the enterprise build tags, so an image that needs it
// (a runtime suite's) must link it from a file behind its own build tag.
package testtranscriber

import (
	"context"
	"os"
	"sync"

	"axonflow/platform/shared/transcribe"
)

// Type is the transcriber type this package registers.
const Type = "test"

// ModelID and ModelVersion name the model every default answer claims.
const (
	ModelID      = "test-stt"
	ModelVersion = "1"
)

// DefaultText is what the default script says was spoken.
const DefaultText = "this is the test transcript"

// Script answers one request. Tests install one with SetScript.
type Script func(ctx context.Context, req transcribe.Request) (transcribe.Transcript, error)

var (
	mu     sync.RWMutex
	script Script
)

// SetScript installs the answer every test transcriber gives and returns a
// function that restores the previous one.
func SetScript(s Script) (restore func()) {
	mu.Lock()
	prev := script
	script = s
	mu.Unlock()
	return func() { mu.Lock(); script = prev; mu.Unlock() }
}

func init() {
	transcribe.RegisterFactory(Type, transcribe.ClassTest, build)
}

// build reads EnvScript when the transcriber is BUILT, not at package init
// (#5052 R3 F5): only a transcriber a configuration asks for sees it, so an
// exported variable cannot change unrelated unit tests that link this
// package. A script it cannot honour fails the build, and with it the boot.
func build(cfg transcribe.Config) (transcribe.Transcriber, error) {
	t := &transcriber{id: cfg.TranscriberID}
	if raw := os.Getenv(EnvScript); raw != "" {
		s, err := ParseScript(raw)
		if err != nil {
			return nil, err
		}
		t.env = s
	}
	return t, nil
}

// transcriber answers from, in order: a script a test installed with
// SetScript, the EnvScript read when it was built, the default answer.
type transcriber struct {
	id  string
	env Script
}

func (t *transcriber) ID() string                   { return t.id }
func (t *transcriber) Class() transcribe.Class      { return transcribe.ClassTest }
func (t *transcriber) Health(context.Context) error { return nil }

func (t *transcriber) Transcribe(ctx context.Context, req transcribe.Request) (transcribe.Transcript, error) {
	if err := ctx.Err(); err != nil {
		return transcribe.Transcript{}, transcribe.ErrTimeout
	}
	mu.RLock()
	s := script
	mu.RUnlock()
	if s != nil {
		return s(ctx, req)
	}
	if t.env != nil {
		return t.env(ctx, req)
	}
	return defaultAnswer(req)
}

// defaultAnswer is DefaultText over the whole clip.
func defaultAnswer(req transcribe.Request) (transcribe.Transcript, error) {
	ms := int(req.PCM.Duration().Milliseconds())
	if ms == 0 {
		return transcribe.Transcript{}, transcribe.NewAudioRejected(transcribe.RejectTooShort)
	}
	lang := "en"
	if len(req.Languages) > 0 {
		lang = req.Languages[0]
	}
	return transcribe.Transcript{
		Segments:     []transcribe.Segment{{Text: DefaultText, StartMs: 0, EndMs: ms}},
		Language:     lang,
		LanguageProb: 0.99,
		ModelID:      ModelID,
		ModelVersion: ModelVersion,
	}, nil
}
