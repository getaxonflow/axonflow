// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package audio holds the plane-neutral audio intake primitives: the one
// canonical in-memory form a clip is reduced to (mono 16-bit linear PCM at a
// known rate), the digest over it, and the canonical WAV written from it.
//
// It is shared, not part of the voice risk pack, because more than one
// consumer reads the same buffer: the voice intake (ADR-075) counts, scores
// and digests it, and a later content-governance path (speech to text, then
// the text policy engine, likely as an audio modality of the media pipeline)
// would start from the same canonical samples. Every consumer then agrees on
// what "this clip" is: the samples, never the container they arrived in.
//
// The container parser (WAV, G.711 expansion) lands here with the intake
// route (ADR-075 phase 3); this package does not depend on any plane.
package audio

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// MaxRate bounds the sample rate a PCM may carry. Consumers narrow it (the
// voice intake accepts 8000 and 16000 Hz only).
const MaxRate = 192000

// DigestDomain prefixes the sample digest, so the digest of a clip cannot
// collide with a SHA-256 taken for any other purpose.
const DigestDomain = "voice-pcm/v1\n"

// PCM is one mono clip of 16-bit little-endian linear PCM samples at a rate.
// It is immutable once built: the constructor copies its input and the
// accessors return copies, so the buffer that is counted is the buffer that
// is scored and digested.
type PCM struct {
	rate    int
	samples []byte
}

// ErrInvalidPCM is returned for an empty clip, an odd byte count (a 16-bit
// sample split in half) or a rate outside 1..MaxRate.
var ErrInvalidPCM = errors.New("audio: invalid PCM")

// NewPCM builds a clip from 16-bit little-endian mono samples.
func NewPCM(rate int, samples []byte) (PCM, error) {
	if rate < 1 || rate > MaxRate {
		return PCM{}, fmt.Errorf("%w: rate %d outside 1..%d", ErrInvalidPCM, rate, MaxRate)
	}
	if len(samples) == 0 || len(samples)%2 != 0 {
		return PCM{}, fmt.Errorf("%w: %d bytes is not a whole number of 16-bit samples", ErrInvalidPCM, len(samples))
	}
	return PCM{rate: rate, samples: append([]byte(nil), samples...)}, nil
}

// Rate is the sample rate in Hz.
func (p PCM) Rate() int { return p.rate }

// Samples returns a copy of the sample bytes.
func (p PCM) Samples() []byte { return append([]byte(nil), p.samples...) }

// Wipe overwrites the clip's samples in place. A PCM shares its buffer
// with its copies (it is a value holding a slice), so after Wipe every copy
// reads silence. The voice intake calls it when a request is done with the
// clip (ADR-075 section 6).
func (p PCM) Wipe() {
	for i := range p.samples {
		p.samples[i] = 0
	}
}

// SampleCount is the number of 16-bit samples.
func (p PCM) SampleCount() int { return len(p.samples) / 2 }

// Duration is computed from the samples held, never from a header field.
func (p PCM) Duration() time.Duration {
	if p.rate == 0 {
		return 0
	}
	return time.Duration(p.SampleCount()) * time.Second / time.Duration(p.rate)
}

// Digest is the sample digest (ADR-075 section 2):
//
//	sha256("voice-pcm/v1\n" + decimal(rate) + "\n" + samples)
//
// over the canonical samples, not over any container. The same samples in two
// containers, or as G.711 and its expansion, digest the same. It is a stable
// identifier of a recording: store only a keyed reference to it.
func (p PCM) Digest() [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(DigestDomain))
	_, _ = h.Write([]byte(strconv.Itoa(p.rate)))
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write(p.samples)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// WAVHeaderSize is the canonical header: RIFF, WAVE, a 16-byte fmt chunk and
// the data chunk header.
const WAVHeaderSize = 44

// WAV writes the canonical WAV of the clip: a 44-byte header (RIFF, WAVE, a
// 16-byte "fmt " chunk with format tag 1, one channel, the rate, 16 bits, and
// one "data" chunk with its exact size) followed by exactly the samples. No
// other chunk, no extensible tag, no streamed size, so any reader agrees with
// the duration the intake counted.
func (p PCM) WAV() []byte {
	n := len(p.samples)
	b := make([]byte, WAVHeaderSize+n)
	copy(b[0:4], "RIFF")
	binary.LittleEndian.PutUint32(b[4:8], uint32(36+n))
	copy(b[8:12], "WAVE")
	copy(b[12:16], "fmt ")
	binary.LittleEndian.PutUint32(b[16:20], 16)
	binary.LittleEndian.PutUint16(b[20:22], 1) // PCM
	binary.LittleEndian.PutUint16(b[22:24], 1) // mono
	binary.LittleEndian.PutUint32(b[24:28], uint32(p.rate))
	binary.LittleEndian.PutUint32(b[28:32], uint32(p.rate*2)) // byte rate
	binary.LittleEndian.PutUint16(b[32:34], 2)                // block align
	binary.LittleEndian.PutUint16(b[34:36], 16)               // bits per sample
	copy(b[36:40], "data")
	binary.LittleEndian.PutUint32(b[40:44], uint32(n))
	copy(b[WAVHeaderSize:], p.samples)
	return b
}
