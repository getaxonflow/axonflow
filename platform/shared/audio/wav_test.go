// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package audio

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// The expected hashes are ffmpeg's decoding of all 256 code points
// (`ffmpeg -f mulaw|alaw -ar 8000 -ac 1 -i all.raw -f s16le`), an
// independent decoder, not read back from this package.
func TestG711TablesMatchAnIndependentDecoder(t *testing.T) {
	for name, c := range map[string]struct {
		table *[256]int16
		hash  string
	}{
		"mu-law": {&muLawTable, "3dab54339e520bb2c924826e3b72a917a2b612e9fd12fc867500f1d983a75827"},
		"A-law":  {&aLawTable, "e04788d110e58ff8c70c93b8480190d973e3b67876b6119abbaec766cc75c174"},
	} {
		b := make([]byte, 512)
		for i, v := range c.table {
			binary.LittleEndian.PutUint16(b[2*i:], uint16(v))
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != c.hash {
			t.Errorf("%s table differs from ffmpeg's decoder", name)
		}
	}
	if muLawTable[0x00] != -32124 || muLawTable[0x80] != 32124 || muLawTable[0xff] != 0 ||
		aLawTable[0xd5] != 8 || aLawTable[0x55] != -8 || aLawTable[0xaa] != 32256 {
		t.Error("G.711 spot values")
	}
}

// chunk is one RIFF chunk: id, declared size and body (the body may be
// shorter or longer than declared, to build malformed inputs).
type chunk struct {
	id   string
	size uint32
	body []byte
}

func ch(id string, body []byte) chunk { return chunk{id, uint32(len(body)), body} }

func fmtBody(tag, channels uint16, rate uint32, bits uint16) []byte {
	b := make([]byte, 16)
	le := binary.LittleEndian
	align := channels * bits / 8
	le.PutUint16(b[0:], tag)
	le.PutUint16(b[2:], channels)
	le.PutUint32(b[4:], rate)
	le.PutUint32(b[8:], rate*uint32(align))
	le.PutUint16(b[12:], align)
	le.PutUint16(b[14:], bits)
	return b
}

func extensibleBody(rate uint32, valid uint16, sub [16]byte) []byte {
	b := fmtBody(formatExtensible, 1, rate, 16)
	ext := make([]byte, 24)
	binary.LittleEndian.PutUint16(ext[0:], 22)
	binary.LittleEndian.PutUint16(ext[2:], valid)
	binary.LittleEndian.PutUint32(ext[4:], 4) // channel mask: front centre
	copy(ext[8:], sub[:])
	return append(b, ext...)
}

// wav assembles a container, padding odd-sized bodies as RIFF does.
func wav(chunks ...chunk) []byte {
	var b bytes.Buffer
	b.WriteString("RIFF")
	_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // not trusted
	b.WriteString("WAVE")
	for _, c := range chunks {
		b.WriteString(c.id)
		_ = binary.Write(&b, binary.LittleEndian, c.size)
		b.Write(c.body)
		if len(c.body)%2 == 1 && c.size == uint32(len(c.body)) {
			b.WriteByte(0xEE) // a pad byte of any value
		}
	}
	return b.Bytes()
}

var samples16 = func() []byte {
	b := make([]byte, 320)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}()

func pcmFmt(rate uint32) chunk { return ch("fmt ", fmtBody(formatPCM, 1, rate, 16)) }

// THE TABLE OF ADR-075 SECTION 2, case by case.
func TestTheParserCases(t *testing.T) {
	want, _ := NewPCM(8000, samples16)
	list := ch("LIST", []byte("INFOISFT\x05\x00\x00\x00tool\x00")) // odd size: padded
	accepted := map[string][]byte{
		"fmt then data":                       wav(pcmFmt(8000), ch("data", samples16)),
		"other chunks before, between, after": wav(list, pcmFmt(8000), ch("bext", make([]byte, 10)), ch("data", samples16), list),
		"data size 0 (streamed)":              wav(pcmFmt(8000), chunk{"data", 0, samples16}),
		"data size 0xFFFFFFFF (streamed)":     wav(pcmFmt(8000), chunk{"data", 0xFFFFFFFF, samples16}),
		"data not last":                       wav(pcmFmt(8000), ch("data", samples16), ch("LIST", make([]byte, 8))),
		"extensible PCM":                      wav(ch("fmt ", extensibleBody(8000, 16, pcmSubFormat)), ch("data", samples16)),
	}
	for name, in := range accepted {
		got, err := ParseWAV(in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Digest() != want.Digest() {
			t.Errorf("%s: other samples than the counted data", name)
		}
	}

	bad := map[string][]byte{
		"not RIFF":                             append([]byte("RIFX"), wav(pcmFmt(8000), ch("data", samples16))[4:]...),
		"truncated data":                       wav(pcmFmt(8000), chunk{"data", uint32(len(samples16) + 2), samples16}),
		"smaller data then garbage":            wav(pcmFmt(8000), chunk{"data", 4, append(append([]byte{}, samples16[:4]...), 'x', 'y', 'z')}),
		"two data chunks":                      wav(pcmFmt(8000), ch("data", samples16), ch("data", samples16)),
		"fmt after data":                       wav(ch("data", samples16), pcmFmt(8000)),
		"no fmt":                               wav(ch("data", samples16)),
		"no data":                              wav(pcmFmt(8000)),
		"two fmt chunks":                       wav(pcmFmt(8000), pcmFmt(8000), ch("data", samples16)),
		"odd byte count for 16-bit":            wav(pcmFmt(8000), ch("data", samples16[:5])),
		"stereo":                               wav(ch("fmt ", fmtBody(formatPCM, 2, 8000, 16)), ch("data", samples16)),
		"two channels, mono-consistent fields": wav(ch("fmt ", func() []byte { b := fmtBody(formatPCM, 1, 8000, 16); b[2] = 2; return b }()), ch("data", samples16)),
		"24-bit":                               wav(ch("fmt ", fmtBody(formatPCM, 1, 8000, 24)), ch("data", samples16[:6])),
		"44.1 kHz":                             wav(pcmFmt(44100), ch("data", samples16)),
		"float format tag":                     wav(ch("fmt ", fmtBody(3, 1, 8000, 32)), ch("data", samples16)),
		"mu-law at 16 kHz":                     wav(ch("fmt ", fmtBody(formatMuLaw, 1, 16000, 8)), ch("data", samples16)),
		"extensible, float subformat":          wav(ch("fmt ", extensibleBody(8000, 16, [16]byte{0x03})), ch("data", samples16)),
		"extensible, 12 valid bits":            wav(ch("fmt ", extensibleBody(8000, 12, pcmSubFormat)), ch("data", samples16)),
		"extensible without its extension":     wav(ch("fmt ", fmtBody(formatExtensible, 1, 8000, 16)), ch("data", samples16)),
		"header fields disagree":               wav(ch("fmt ", func() []byte { b := fmtBody(formatPCM, 1, 8000, 16); b[12] = 4; return b }()), ch("data", samples16)),
		"short fmt":                            wav(ch("fmt ", make([]byte, 14)), ch("data", samples16)),
		"other chunks over 64 KiB":             wav(pcmFmt(8000), ch("LIST", make([]byte, MaxOtherChunkBytes+2)), ch("data", samples16)),
		"a chunk declaring more than present":  wav(pcmFmt(8000), ch("data", samples16), chunk{"LIST", 1 << 20, []byte("x")}),
		"trailing bytes":                       append(wav(pcmFmt(8000), ch("data", samples16)), 1, 2, 3),
	}
	for name, in := range bad {
		if _, err := ParseWAV(in); !errors.Is(err, ErrUnsupportedFormat) {
			t.Errorf("%s: %v (want unsupported format)", name, err)
		}
	}
	if _, err := ParseWAV(wav(pcmFmt(8000), ch("data", nil))); !errors.Is(err, ErrNoSamples) {
		t.Errorf("an empty data chunk: %v", err)
	}
}

// The pad byte after any odd-sized non-data chunk is skipped whatever its
// value, and counts toward the non-audio budget.
func TestPadBytesAndTheOtherChunkBudget(t *testing.T) {
	odd := ch("junk", make([]byte, MaxOtherChunkBytes-1)) // plus its pad = exactly the budget
	if _, err := ParseWAV(wav(pcmFmt(8000), odd, ch("data", samples16))); err != nil {
		t.Fatalf("other chunks at the budget, pad included: %v", err)
	}
	over := ch("junk", make([]byte, MaxOtherChunkBytes+1)) // plus its pad: over
	if _, err := ParseWAV(wav(pcmFmt(8000), over, ch("data", samples16))); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("other chunks over the budget by their pad: %v", err)
	}
	missingPad := wav(pcmFmt(8000), ch("data", samples16))
	missingPad = append(missingPad, []byte("LIST\x03\x00\x00\x00abc")...)
	if _, err := ParseWAV(missingPad); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("an odd chunk without its pad byte: %v", err)
	}
}

// G.711 is expanded before anything else sees it: a mu-law clip and its
// expansion are one clip (one digest, so one audio reference).
func TestG711IsTheSameClipAsItsExpansion(t *testing.T) {
	codes := []byte{0x00, 0x7f, 0x80, 0xff, 0x12, 0xab, 0x55} // odd count: padded on the wire
	for name, c := range map[string]struct {
		tag   uint16
		table *[256]int16
	}{"mu-law": {formatMuLaw, &muLawTable}, "A-law": {formatALaw, &aLawTable}} {
		got, err := ParseWAV(wav(ch("fmt ", fmtBody(c.tag, 1, 8000, 8)), ch("data", codes), ch("LIST", []byte("ab"))))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		lin := expand(codes, c.table)
		direct, err := ParseWAV(wav(pcmFmt(8000), ch("data", lin)))
		if err != nil {
			t.Fatal(err)
		}
		if got.Digest() != direct.Digest() || got.Duration() != direct.Duration() || got.SampleCount() != len(codes) {
			t.Errorf("%s: the clip and its expansion differ", name)
		}
	}
}

// FuzzParseWAV: the parser never panics, and whatever it accepts round-trips
// through the canonical WAV unchanged, with its duration from its samples.
func FuzzParseWAV(f *testing.F) {
	f.Add(wav(pcmFmt(8000), ch("data", samples16)))
	f.Add(wav(pcmFmt(16000), chunk{"data", 0, samples16}))
	f.Add(wav(ch("fmt ", fmtBody(formatMuLaw, 1, 8000, 8)), ch("data", []byte{1, 2, 3})))
	f.Add(wav(ch("LIST", []byte("x")), ch("fmt ", extensibleBody(16000, 16, pcmSubFormat)), ch("data", samples16[:4])))
	f.Add([]byte("RIFF\x00\x00\x00\x00WAVE"))
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := ParseWAV(in)
		if err != nil {
			if !errors.Is(err, ErrUnsupportedFormat) && !errors.Is(err, ErrNoSamples) {
				t.Fatalf("an error outside the two kinds: %v", err)
			}
			return
		}
		again, err := ParseWAV(p.WAV())
		if err != nil || again.Digest() != p.Digest() || again.Rate() != p.Rate() {
			t.Fatalf("the canonical WAV of an accepted clip does not parse back to it: %v", err)
		}
		if p.Rate() != 8000 && p.Rate() != 16000 {
			t.Fatalf("accepted rate %d", p.Rate())
		}
	})
}

// The 3a review's advisory: the fmt chunk is bounded too. A 200 KB fmt (its
// first 16 bytes a valid PCM header) and one byte over the bound are refused;
// the 40-byte extensible form is not.
func TestAnOversizedFmtChunkIsRefused(t *testing.T) {
	for _, n := range []int{MaxFmtChunkBytes + 1, 200 << 10} {
		body := append(fmtBody(formatPCM, 1, 8000, 16), make([]byte, n-16)...)
		if _, err := ParseWAV(wav(ch("fmt ", body), ch("data", samples16))); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("a %d-byte fmt chunk: %v, want ErrUnsupportedFormat", n, err)
		}
	}
	if _, err := ParseWAV(wav(ch("fmt ", extensibleBody(8000, 16, pcmSubFormat)), ch("data", samples16))); err != nil {
		t.Fatalf("the 40-byte extensible fmt: %v", err)
	}
}
