// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package media

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"strings"
	"sync"
	"time"

	"axonflow/platform/shared/audio"
	"axonflow/platform/shared/keyedref"
)

// Modality is the kind of content a media item carries (ADR-077 section 2).
// The pipeline runs on an item only the analyzers that accept its modality.
type Modality string

const (
	ModalityImage Modality = "image"
	ModalityAudio Modality = "audio"
)

// ModalityAnalyzer is implemented by an analyzer that accepts something other
// than images. An analyzer that does not implement it accepts images only,
// which is what every analyzer did before audio existed.
type ModalityAnalyzer interface {
	Modalities() []Modality
}

// AcceptsModality reports whether an analyzer accepts a modality.
func AcceptsModality(a MediaAnalyzer, m Modality) bool {
	ma, ok := a.(ModalityAnalyzer)
	if !ok {
		return m == ModalityImage
	}
	for _, x := range ma.Modalities() {
		if x == m {
			return true
		}
	}
	return false
}

// SupportedAudioMIMETypes are the audio types version 1 accepts: WAV, as
// platform/shared/audio parses it (ADR-077 section 7). Any other audio/* type
// is refused as an unsupported format.
var SupportedAudioMIMETypes = map[string]bool{
	"audio/wav":   true,
	"audio/x-wav": true,
	"audio/wave":  true,
}

// Audio limits for one item on /api/v1/process (ADR-077 section 7).
const (
	MaxAudioSizeBytes  = 4 << 20
	MinAudioDuration   = time.Second
	MaxAudioDuration   = 120 * time.Second
	MaxAudioPerRequest = 1
)

// baseMIMEType is the declared type lowercased, parameters dropped.
func baseMIMEType(declared string) string {
	t := strings.TrimSpace(declared)
	if parsed, _, err := mime.ParseMediaType(t); err == nil {
		t = parsed
	}
	return strings.ToLower(t)
}

// IsAudioMIMEType reports whether a declared type is audio of any kind.
func IsAudioMIMEType(declared string) bool {
	return strings.HasPrefix(baseMIMEType(declared), "audio/")
}

// Modality returns the item's modality from its declared type: audio for any
// audio/* type, image otherwise.
func (m *MediaContent) Modality() Modality {
	if IsAudioMIMEType(m.MIMEType) {
		return ModalityAudio
	}
	return ModalityImage
}

// validateAudio checks an audio item and caches its canonical samples: base64
// only (no URL fetch for audio), WAV as shared/audio parses it, at most
// MaxAudioSizeBytes decoded, MinAudioDuration to MaxAudioDuration long.
func (m *MediaContent) validateAudio() error {
	if !SupportedAudioMIMETypes[baseMIMEType(m.MIMEType)] {
		return &MediaError{Code: ErrMediaUnsupportedFormat,
			Message: fmt.Sprintf("unsupported audio type %q; supported: audio/wav", m.MIMEType)}
	}
	if m.Source != MediaSourceBase64 {
		return &MediaError{Code: ErrMediaInvalidContent, Message: "audio is accepted as base64 only"}
	}
	if m.Base64Data == "" {
		return &MediaError{Code: ErrMediaInvalidContent, Message: "base64_data is required when source is base64"}
	}
	if int64(len(m.Base64Data))*3/4 > MaxAudioSizeBytes+3 {
		return &MediaError{Code: ErrMediaTooLarge, Message: fmt.Sprintf("audio exceeds %d bytes", MaxAudioSizeBytes)}
	}
	decoded, err := base64.StdEncoding.DecodeString(m.Base64Data)
	if err != nil {
		return &MediaError{Code: ErrMediaInvalidContent, Message: "invalid base64 encoding", Cause: err}
	}
	if len(decoded) > MaxAudioSizeBytes {
		wipeBytes(decoded)
		return &MediaError{Code: ErrMediaTooLarge, Message: fmt.Sprintf("audio size %d bytes exceeds maximum %d bytes", len(decoded), MaxAudioSizeBytes)}
	}
	pcm, err := audio.ParseWAV(decoded)
	wipeBytes(decoded)
	if err != nil {
		// The parser's error names the container fault, never sample bytes.
		return &MediaError{Code: ErrMediaUnsupportedFormat, Message: "audio is not a supported WAV clip: " + err.Error()}
	}
	if d := pcm.Duration(); d < MinAudioDuration || d > MaxAudioDuration {
		pcm.Wipe()
		return &MediaError{Code: ErrMediaInvalidContent,
			Message: fmt.Sprintf("audio duration %s is outside %s to %s", d.Round(time.Millisecond), MinAudioDuration, MaxAudioDuration)}
	}
	m.pcm = &pcm
	return nil
}

// AudioPCM returns the canonical samples Validate cached for an audio item.
func (m *MediaContent) AudioPCM() (audio.PCM, bool) {
	if m.pcm == nil {
		return audio.PCM{}, false
	}
	return *m.pcm, true
}

// WipeAudio overwrites the item's cached samples and drops its encoded copy
// (ADR-075 section 6, applied to this plane by ADR-077 section 8). Go gives no
// guarantee that no other copy existed; the claim is "not persisted and not
// emitted".
func (m *MediaContent) WipeAudio() {
	if m.pcm != nil {
		m.pcm.Wipe()
		m.pcm = nil
	}
	m.Base64Data = ""
	m.rawData = nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ---------------------------------------------------------------------------
// The keyed audio reference. An audio item never carries its plain SHA-256
// anywhere (response, audit line, analyzer results): that digest identifies a
// recording. It carries the same reference the agent's voice intake writes,
// "audio:<key-id>:<64 hex>" under AXONFLOW_VOICE_AUDIO_REF_KEY over the
// canonical sample digest (agent/voicerisk.AudioRef), so a customer holding
// the key can match a recording across both planes.

const (
	audioRefTag   = "audio"
	audioRefBytes = sha256.Size
	// AudioRefKeyMinBytes is the shortest reference-key secret accepted,
	// as on the agent (ADR-075 section 6).
	AudioRefKeyMinBytes = 32
)

var (
	audioRefMu  sync.RWMutex
	audioRefKey *keyedref.Key
)

// ErrNoAudioRefKey: no reference key is installed, so an audio item cannot
// be referenced and must not be analyzed.
var ErrNoAudioRefKey = errors.New("media: no audio reference key is installed")

// SetAudioRefKey installs the reference key (nil removes it).
func SetAudioRefKey(k *keyedref.Key) {
	audioRefMu.Lock()
	defer audioRefMu.Unlock()
	audioRefKey = k
}

// AudioRef is the keyed reference of a clip's canonical samples.
func AudioRef(pcm audio.PCM) (string, error) {
	audioRefMu.RLock()
	k := audioRefKey
	audioRefMu.RUnlock()
	if k == nil {
		return "", ErrNoAudioRefKey
	}
	d := pcm.Digest()
	return k.Ref(audioRefTag, audioRefBytes, d[:]), nil
}
