// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package audio

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func goldenSamples() []byte {
	b := make([]byte, 200)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// The expected header and digest come from Python's wave and hashlib modules,
// an independent writer, not from this package.
func TestCanonicalWAVAndDigestMatchAnIndependentWriter(t *testing.T) {
	cases := []struct {
		rate         int
		header, hash string
	}{
		{8000, "52494646ec00000057415645666d74201000000001000100401f0000803e00000200100064617461c8000000",
			"eb74af239beb1a7af4e573b79aca1be5ef9b40506ade3c892d607984c4a14902"},
		{16000, "52494646ec00000057415645666d74201000000001000100803e0000007d00000200100064617461c8000000",
			"86282a46522557a7cd0a43df6ce15aee623f5531de20c7d2a06d3d78fc07fde2"},
	}
	for _, c := range cases {
		p, err := NewPCM(c.rate, goldenSamples())
		if err != nil {
			t.Fatal(err)
		}
		w := p.WAV()
		if got := hex.EncodeToString(w[:WAVHeaderSize]); got != c.header {
			t.Errorf("%d Hz header\n got %s\nwant %s", c.rate, got, c.header)
		}
		if len(w) != 244 || !bytes.Equal(w[WAVHeaderSize:], goldenSamples()) {
			t.Errorf("%d Hz body: %d bytes", c.rate, len(w))
		}
		if d := p.Digest(); hex.EncodeToString(d[:]) != c.hash {
			t.Errorf("%d Hz digest %x, want %s", c.rate, d, c.hash)
		}
	}
}

func TestNewPCMRefusesWhatIsNotAWholeClip(t *testing.T) {
	for name, c := range map[string]struct {
		rate int
		b    []byte
	}{
		"empty": {8000, nil}, "odd": {8000, []byte{1, 2, 3}}, "zero rate": {0, []byte{1, 2}},
		"negative rate": {-8000, []byte{1, 2}}, "rate too high": {MaxRate + 1, []byte{1, 2}},
	} {
		if _, err := NewPCM(c.rate, c.b); !errors.Is(err, ErrInvalidPCM) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The counted buffer is the scored and digested buffer: neither the caller's
// slice nor a returned copy can change it after construction.
func TestPCMIsImmutable(t *testing.T) {
	in := goldenSamples()
	p, _ := NewPCM(8000, in)
	before := p.Digest()
	in[0] ^= 0xff
	out := p.Samples()
	out[1] ^= 0xff
	if p.Digest() != before || p.Samples()[0] != 0 || p.Samples()[1] != 1 {
		t.Fatal("the clip changed after construction")
	}
}

func TestDurationIsFromTheSamples(t *testing.T) {
	p, _ := NewPCM(8000, make([]byte, 16000)) // 8000 samples
	if p.Duration() != time.Second || p.SampleCount() != 8000 {
		t.Fatalf("duration %v, %d samples", p.Duration(), p.SampleCount())
	}
	q, _ := NewPCM(16000, make([]byte, 16000))
	if q.Duration() != 500*time.Millisecond {
		t.Fatalf("duration %v", q.Duration())
	}
}

// The rate is inside the digest: the same bytes at another rate are another
// recording. The domain prefix separates it from a plain SHA-256.
func TestTheDigestBindsTheRate(t *testing.T) {
	a, _ := NewPCM(8000, goldenSamples())
	b, _ := NewPCM(16000, goldenSamples())
	if a.Digest() == b.Digest() {
		t.Fatal("the rate is not in the digest")
	}
}

// FuzzCanonicalWAV: for any clip the constructor accepts, the canonical WAV
// declares exactly what it carries, read back field by field, and the
// digest depends only on (rate, samples).
func FuzzCanonicalWAV(f *testing.F) {
	f.Add(8000, goldenSamples())
	f.Add(16000, []byte{0, 0})
	f.Add(1, []byte{0xff, 0x7f, 0x00, 0x80})
	f.Fuzz(func(t *testing.T, rate int, samples []byte) {
		p, err := NewPCM(rate, samples)
		if err != nil {
			return
		}
		w := p.WAV()
		le := binary.LittleEndian
		n := len(samples)
		switch {
		case len(w) != WAVHeaderSize+n,
			string(w[0:4]) != "RIFF", le.Uint32(w[4:8]) != uint32(36+n), string(w[8:16]) != "WAVEfmt ",
			le.Uint32(w[16:20]) != 16, le.Uint16(w[20:22]) != 1, le.Uint16(w[22:24]) != 1,
			le.Uint32(w[24:28]) != uint32(rate), le.Uint32(w[28:32]) != uint32(rate*2),
			le.Uint16(w[32:34]) != 2, le.Uint16(w[34:36]) != 16,
			string(w[36:40]) != "data", le.Uint32(w[40:44]) != uint32(n),
			!bytes.Equal(w[WAVHeaderSize:], samples):
			t.Fatalf("canonical WAV does not declare what it carries: rate %d, %d bytes", rate, n)
		}
		q, err := NewPCM(rate, p.Samples())
		if err != nil || q.Digest() != p.Digest() {
			t.Fatal("the digest is not a function of (rate, samples)")
		}
	})
}

// Wipe overwrites the samples every copy of the clip shares (ADR-075
// section 6): the intake's copy and the caller's read silence after it.
func TestWipeOverwritesTheSharedSamples(t *testing.T) {
	p, err := NewPCM(8000, []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	copyOfP := p
	p.Wipe()
	for _, b := range copyOfP.Samples() {
		if b != 0 {
			t.Fatalf("a copy still holds samples: %v", copyOfP.Samples())
		}
	}
	if copyOfP.SampleCount() != 2 {
		t.Fatal("Wipe changed the length")
	}
}
