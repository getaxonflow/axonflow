// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/base64"
	"mime"
	"strings"

	"axonflow/platform/orchestrator/media"
)

// Audio items on /api/v1/process are refused until they can be governed
// (ADR-077 section 6, phase C0, #4976).
//
// Before this, an audio item was never governed: the media pipeline accepts
// images only, so a paid tier (fail-closed) refused it with a generic
// "media analysis failed", and Community (fail-open), or any deployment with
// media governance off, logged the validation error and let the request
// proceed with the audio silently dropped. A caller could not tell that what
// was said had not been checked.
//
// The refusal runs before media governance and whether or not it is enabled:
// audio is fail-closed in every tier. Transcription is Enterprise-only, so a
// Community build or an unpaid tier is told audio governance needs
// Enterprise; a paid tier is told no transcriber is configured, which is
// true until a transcription analyzer is registered (ADR-077 phase T3a); a
// paid tier with one, and media governance on for the request, hands audio to
// the pipeline, which governs it fail-closed.
//
// An item is audio when its declared type is audio/* OR its content is: the
// first decoded bytes carry an audio container's signature (sniffAudio). A
// clip declared image/png or application/octet-stream is audio all the same
// (master R3 on #5040).
//
// Where the media pipeline will not run for a request (no pipeline, or media
// governance off for it), nothing checks an item at all, so every item that is
// not a supported image is refused too: an image MIME type with content that
// is not that image, or any other type (mediaItemNotGoverned).
const (
	mediaAudioRequiresEnterprise = "media_audio_requires_enterprise"
	mediaAudioNotGoverned        = "media_audio_not_governed"
	mediaItemNotGoverned         = "media_item_not_governed"
	// mediaAudioTypeMismatch: content that is audio declared as something
	// else, where audio is governed. The pipeline would read it as its
	// declared type, so it is refused rather than half-governed.
	mediaAudioTypeMismatch = "media_audio_type_mismatch"
)

// isAudioMIMEType reports whether a declared media type is audio: the
// top-level type "audio", case-insensitive, with or without parameters.
func isAudioMIMEType(declared string) bool { return media.IsAudioMIMEType(declared) }

// baseMediaType is a declared type lowercased, parameters dropped.
func baseMediaType(declared string) string {
	t := strings.TrimSpace(declared)
	if parsed, _, err := mime.ParseMediaType(t); err == nil {
		t = parsed
	}
	return strings.ToLower(t)
}

// sniffPrefixChars is how much of a base64 item is decoded to sniff it: 24
// characters, 18 bytes, enough for every signature below.
const sniffPrefixChars = 24

// contentPrefix decodes the first bytes of a base64 item; nil when the item
// is not base64 or its start does not decode.
func contentPrefix(m MediaContentRequest) []byte {
	if m.Source != string(media.MediaSourceBase64) {
		return nil
	}
	s := strings.TrimSpace(m.Base64Data)
	if len(s) > sniffPrefixChars {
		s = s[:sniffPrefixChars]
	}
	s = s[:len(s)/4*4]
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// sniffAudio reports whether content starts like an audio container: WAV or
// any RIFF/WAVE, AIFF, MP3 (an ID3 tag or an MPEG audio frame sync), Ogg, FLAC.
func sniffAudio(b []byte) bool {
	switch {
	case len(b) >= 12 && string(b[0:4]) == "RIFF" && string(b[8:12]) == "WAVE":
		return true
	case len(b) >= 12 && string(b[0:4]) == "FORM" && (string(b[8:12]) == "AIFF" || string(b[8:12]) == "AIFC"):
		return true
	case len(b) >= 3 && string(b[0:3]) == "ID3":
		return true
	case len(b) >= 4 && (string(b[0:4]) == "OggS" || string(b[0:4]) == "fLaC"):
		return true
	case len(b) >= 2 && b[0] == 0xFF && b[1]&0xE0 == 0xE0 && b[1]&0x06 != 0:
		// MPEG audio frame sync with a layer set. JPEG's FF D8 never matches.
		return true
	}
	return false
}

// sniffImage reports the supported image type content starts as, or "".
func sniffImage(b []byte) string {
	switch {
	case len(b) >= 8 && string(b[0:8]) == "\x89PNG\r\n\x1a\n":
		return "image/png"
	case len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "image/jpeg"
	case len(b) >= 6 && (string(b[0:6]) == "GIF87a" || string(b[0:6]) == "GIF89a"):
		return "image/gif"
	case len(b) >= 12 && string(b[0:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "image/webp"
	}
	return ""
}

// isAudioItem: declared audio, or audio by content.
func isAudioItem(m MediaContentRequest) bool {
	return isAudioMIMEType(m.MIMEType) || sniffAudio(contentPrefix(m))
}

// withoutAudio returns items with every audio item (declared or by content)
// removed; items itself when it carries none.
func withoutAudio(items []MediaContentRequest) []MediaContentRequest {
	if !mediaCarriesAudio(items) {
		return items
	}
	kept := make([]MediaContentRequest, 0, len(items))
	for _, m := range items {
		if !isAudioItem(m) {
			kept = append(kept, m)
		}
	}
	return kept
}

// mediaCarriesAudio reports whether any item is audio, declared or by content.
func mediaCarriesAudio(items []MediaContentRequest) bool {
	for _, m := range items {
		if isAudioItem(m) {
			return true
		}
	}
	return false
}

// isSupportedImageItem: a supported image type, and for base64 content that
// starts as that image. A URL item is judged by its declared type; nothing
// fetches it when the pipeline does not run.
func isSupportedImageItem(m MediaContentRequest) bool {
	declared := baseMediaType(m.MIMEType)
	if !media.SupportedMIMETypes[declared] {
		return false
	}
	if m.Source == string(media.MediaSourceBase64) {
		return sniffImage(contentPrefix(m)) == declared
	}
	return true
}

// mediaAudioRefusal answers the refusal code and message for a request whose
// media this process cannot govern, and "" otherwise. governed says the
// request reaches the media pipeline (a pipeline exists and media governance
// is enabled for it).
//
// The tier is read from the media licence validator: its fail-closed strategy
// is exactly the paid tiers (EnterpriseAnalyzerValidator.GetEnforcementStrategy).
func mediaAudioRefusal(ctx context.Context, items []MediaContentRequest, governed bool) (code, message string) {
	if mediaCarriesAudio(items) {
		if media.DefaultAnalyzerValidator == nil ||
			media.DefaultAnalyzerValidator.GetEnforcementStrategy(ctx) != media.EnforcementFailClosed {
			return mediaAudioRequiresEnterprise,
				"audio governance requires an Enterprise licence; this request carries audio and was not processed"
		}
		if !media.AudioGovernanceReady() || !governed {
			return mediaAudioNotGoverned,
				"no audio transcriber is configured or media governance is off, so the audio cannot be governed; this request carries audio and was not processed"
		}
		for _, m := range items {
			if !isAudioMIMEType(m.MIMEType) && sniffAudio(contentPrefix(m)) {
				return mediaAudioTypeMismatch,
					"a media item is audio but is not declared as audio (send it as audio/wav); this request was not processed"
			}
		}
	}
	if !governed {
		for _, m := range items {
			if !isSupportedImageItem(m) {
				return mediaItemNotGoverned,
					"media governance is not running for this request, so only supported images can be sent, and a media item is not one; the request was not processed. Send only jpeg, png, gif or webp images, each declared with the type its content actually has, and leave out any other media"
			}
		}
	}
	return "", ""
}
