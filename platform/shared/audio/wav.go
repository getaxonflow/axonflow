// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package audio

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrUnsupportedFormat is every container or encoding this parser refuses:
// the voice intake answers it as audio_unsupported_format (ADR-075 section 2).
// The wrapped detail names the case, for logs; it never carries audio.
var ErrUnsupportedFormat = errors.New("audio: unsupported format")

// ErrNoSamples is a well-formed container whose data chunk is empty: a clip
// of zero duration, which the intake answers as too short.
var ErrNoSamples = errors.New("audio: no samples")

// MaxOtherChunkBytes bounds the non-audio chunks (LIST, bext, ...) of one
// clip, pad bytes included: they count toward the byte cap, not toward
// duration, and a clip is not a carrier for metadata.
const MaxOtherChunkBytes = 64 << 10

// MaxFmtChunkBytes bounds the fmt chunk. The largest form accepted is
// WAVE_FORMAT_EXTENSIBLE's 40 bytes; the rest is slack. Without a bound a fmt
// chunk sat outside the other-chunk budget, so a 200 KB fmt was accepted
// (the 3a review's advisory).
const MaxFmtChunkBytes = 64

// Accepted encodings, by WAVE format tag.
const (
	formatPCM        = 1
	formatALaw       = 6
	formatMuLaw      = 7
	formatExtensible = 0xFFFE
)

// pcmSubFormat is KSDATAFORMAT_SUBTYPE_PCM, the GUID a WAVE_FORMAT_EXTENSIBLE
// header carries for linear PCM, as it appears on the wire.
var pcmSubFormat = [16]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}

type encoding int

const (
	encPCM16 encoding = iota
	encMuLaw
	encALaw
)

type format struct {
	enc  encoding
	rate int
}

func unsupported(detail string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrUnsupportedFormat, fmt.Sprintf(detail, args...))
}

// ParseWAV reads one clip into the canonical PCM (ADR-075 section 2): a RIFF
// WAVE container, mono, either linear PCM 16-bit (format tag 1, or
// WAVE_FORMAT_EXTENSIBLE with the PCM subformat) at 8000 or 16000 Hz, or G.711
// mu-law (tag 7) or A-law (tag 6) at 8000 Hz, expanded to 16-bit by table.
//
// Duration is computed from the bytes of the one data chunk actually present,
// never from a header field:
//
//   - fmt before data, one data chunk, other chunks anywhere: accepted; other
//     chunks are skipped by their declared size, plus one pad byte when that
//     size is odd, and together (pads included) may not exceed
//     MaxOtherChunkBytes;
//   - a data size of 0 or 0xFFFFFFFF (a streamed WAV): the chunk runs to the
//     end of the input;
//   - a declared data size larger than the bytes present: refused
//     (truncated);
//   - a declared data size smaller than the rest: what follows must parse as
//     further chunks (after one pad byte when the data size is odd);
//   - data not the last chunk: accepted;
//   - more than one data chunk, fmt after data, no fmt, a repeated fmt, an
//     odd byte count for 16-bit audio, more than one channel, any other format
//     tag, bit depth or rate, or header fields that disagree with each other:
//     refused.
//
// The RIFF size field is not trusted: tools that stream WAV write 0 or
// 0xFFFFFFFF there.
func ParseWAV(b []byte) (PCM, error) {
	if len(b) < 12 || string(b[0:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return PCM{}, unsupported("not a RIFF WAVE container")
	}
	var f *format
	var data []byte
	dataSeen := false
	other := 0
	pos := 12
	for pos < len(b) {
		if len(b)-pos < 8 {
			return PCM{}, unsupported("%d trailing bytes do not form a chunk", len(b)-pos)
		}
		id := string(b[pos : pos+4])
		size := binary.LittleEndian.Uint32(b[pos+4 : pos+8])
		start := pos + 8
		if id == "data" {
			if dataSeen {
				return PCM{}, unsupported("more than one data chunk")
			}
			if f == nil {
				return PCM{}, unsupported("data before fmt, or no fmt")
			}
			dataSeen = true
			if size == 0 || size == 0xFFFFFFFF {
				data = b[start:]
				pos = len(b)
				continue
			}
			end := start + int(size)
			if int64(start)+int64(size) > int64(len(b)) {
				return PCM{}, unsupported("data chunk declares %d bytes, %d present", size, len(b)-start)
			}
			data = b[start:end]
			pos = end
			if size%2 == 1 && pos < len(b) {
				pos++ // RIFF pad byte; not audio
			}
			continue
		}
		if int64(start)+int64(size) > int64(len(b)) {
			return PCM{}, unsupported("%q chunk declares %d bytes, %d present", id, size, len(b)-start)
		}
		body := b[start : start+int(size)]
		pad := int(size % 2)
		if start+int(size)+pad > len(b) {
			return PCM{}, unsupported("%q chunk is missing its pad byte", id)
		}
		if id == "fmt " {
			// A fmt after data needs no case of its own: data is refused
			// unless a fmt came first, so a later fmt is a second one.
			if f != nil {
				return PCM{}, unsupported("more than one fmt chunk")
			}
			parsed, err := parseFmt(body)
			if err != nil {
				return PCM{}, err
			}
			f = &parsed
		} else {
			other += int(size) + pad
			if other > MaxOtherChunkBytes {
				return PCM{}, unsupported("non-audio chunks exceed %d bytes", MaxOtherChunkBytes)
			}
		}
		pos = start + int(size) + pad
	}
	if f == nil {
		return PCM{}, unsupported("no fmt chunk")
	}
	if !dataSeen {
		return PCM{}, unsupported("no data chunk")
	}
	if len(data) == 0 {
		return PCM{}, ErrNoSamples
	}
	var samples []byte
	switch f.enc {
	case encPCM16:
		if len(data)%2 != 0 {
			return PCM{}, unsupported("odd byte count for 16-bit audio")
		}
		samples = data
	case encMuLaw:
		samples = expand(data, &muLawTable)
	case encALaw:
		samples = expand(data, &aLawTable)
	}
	return NewPCM(f.rate, samples)
}

func parseFmt(body []byte) (format, error) {
	if len(body) > MaxFmtChunkBytes {
		return format{}, unsupported("fmt chunk of %d bytes exceeds %d", len(body), MaxFmtChunkBytes)
	}
	if len(body) < 16 {
		return format{}, unsupported("fmt chunk of %d bytes", len(body))
	}
	le := binary.LittleEndian
	tag := le.Uint16(body[0:2])
	channels := le.Uint16(body[2:4])
	rate := le.Uint32(body[4:8])
	byteRate := le.Uint32(body[8:12])
	blockAlign := le.Uint16(body[12:14])
	bits := le.Uint16(body[14:16])
	if channels != 1 {
		return format{}, unsupported("%d channels; mono only", channels)
	}
	var f format
	switch tag {
	case formatPCM, formatExtensible:
		if tag == formatExtensible {
			if len(body) < 40 || le.Uint16(body[16:18]) < 22 {
				return format{}, unsupported("WAVE_FORMAT_EXTENSIBLE without its extension")
			}
			if valid := le.Uint16(body[18:20]); valid != 16 {
				return format{}, unsupported("extensible with %d valid bits", valid)
			}
			var sub [16]byte
			copy(sub[:], body[24:40])
			if sub != pcmSubFormat {
				return format{}, unsupported("extensible with a subformat other than PCM")
			}
		}
		if bits != 16 {
			return format{}, unsupported("linear PCM at %d bits; 16 only", bits)
		}
		if rate != 8000 && rate != 16000 {
			return format{}, unsupported("rate %d; 8000 or 16000 only", rate)
		}
		f = format{encPCM16, int(rate)}
	case formatMuLaw, formatALaw:
		if bits != 8 || rate != 8000 {
			return format{}, unsupported("G.711 at %d bits and %d Hz; 8 bits at 8000 Hz only", bits, rate)
		}
		f = format{encMuLaw, 8000}
		if tag == formatALaw {
			f.enc = encALaw
		}
	default:
		return format{}, unsupported("format tag %#x", tag)
	}
	align := uint32(bits / 8)
	if uint32(blockAlign) != align || byteRate != rate*align {
		return format{}, unsupported("block align %d and byte rate %d disagree with %d bits at %d Hz", blockAlign, byteRate, bits, rate)
	}
	return f, nil
}

func expand(data []byte, table *[256]int16) []byte {
	out := make([]byte, 2*len(data))
	for i, c := range data {
		binary.LittleEndian.PutUint16(out[2*i:], uint16(table[c]))
	}
	return out
}

// The G.711 expansions (ITU-T G.711), computed once from the standard
// decoding rules; TestG711TablesMatchAnIndependentDecoder pins both tables
// against ffmpeg's decoder.
var muLawTable, aLawTable = g711Tables()

func g711Tables() (mu, a [256]int16) {
	for i := 0; i < 256; i++ {
		u := ^byte(i)
		t := (int(u&0x0f) << 3) + 0x84
		t <<= (u & 0x70) >> 4
		if u&0x80 != 0 {
			mu[i] = int16(0x84 - t)
		} else {
			mu[i] = int16(t - 0x84)
		}

		v := byte(i) ^ 0x55
		mant := int(v & 0x0f)
		seg := int(v&0x70) >> 4
		var s int
		switch seg {
		case 0:
			s = (mant << 4) + 8
		default:
			s = ((mant << 4) + 0x108) << (seg - 1)
		}
		if v&0x80 != 0 {
			a[i] = int16(s)
		} else {
			a[i] = int16(-s)
		}
	}
	return mu, a
}
