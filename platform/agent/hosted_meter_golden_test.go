// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"strings"
	"testing"
)

// The Hosted meter's stored identities, pinned byte for byte (ADR-075 phase 2
// review condition). hosted_governance_events.request_fingerprint and the
// derived event ids are compared against rows already written, so any change
// to their bytes (tag, key-id placement, part separators, truncation, base64
// dialects accepted for the secret) silently turns every replay into a
// conflict or a fresh charge. The expected values were computed outside Go
// (Python hmac/hashlib), not read back from this implementation, so the pin
// cannot drift with the code it guards.
const (
	goldenMeterCurrent  = "g1:Z29sZGVuLW1ldGVyLWN1cnJlbnQtMDEyMzQ1Njc4OWFiY2RlZg==" // std base64, padded
	goldenMeterPrevious = "g0:Z29sZGVuLW1ldGVyLXByZXZpb3VzLTAxMjM0NTY3ODlhYmNkZWY"  // URL-safe base64, unpadded
)

func TestHostedMeterFingerprintIsByteIdenticalToItsGolden(t *testing.T) {
	t.Setenv(hostedMeterKeyEnv, goldenMeterCurrent)
	t.Setenv(hostedMeterPreviousKeyEnv, goldenMeterPrevious)

	fp, err := hostedMeterFingerprintOf([]byte("POST"), []byte("/api/v1/decide"), []byte(""), []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := "hm:g1:84c41aa850698e43acad2dadda15b30c51f3138cd661966a"; fp.current != want {
		t.Errorf("current fingerprint\n got %s\nwant %s", fp.current, want)
	}
	if want := []string{"hm:g0:782ef3fd4b9ef40f81cd88eb8cb0a026cae21c1d91b02e44"}; len(fp.alternates) != 1 || fp.alternates[0] != want[0] {
		t.Errorf("previous-key fingerprint\n got %v\nwant %v", fp.alternates, want)
	}
	if !fp.matches("hm:g0:782ef3fd4b9ef40f81cd88eb8cb0a026cae21c1d91b02e44") || !fp.verifiable("hm:g0:anything") || fp.verifiable("hm:g9:anything") {
		t.Error("matching or verifiability under the previous key changed")
	}

	ev, err := hostedEventKeyOf(strings.Repeat("e", 300))
	if err != nil {
		t.Fatal(err)
	}
	if want := "hk:g1:62a69edf8ec340dfc80e81c187cbee46b0e652f63b693d61"; ev.current != want {
		t.Errorf("derived event id\n got %s\nwant %s", ev.current, want)
	}
	if want := "hk:g0:8663bc7fd24e19ba40da39de9ee3e437f3613a563a2ba45d"; len(ev.alternates) != 1 || ev.alternates[0] != want {
		t.Errorf("derived event id under the previous key\n got %v\nwant %s", ev.alternates, want)
	}

	// The column is VARCHAR(64): the longest key id (8) must still fit.
	t.Setenv(hostedMeterKeyEnv, "g1234567:Z29sZGVuLW1ldGVyLWN1cnJlbnQtMDEyMzQ1Njc4OWFiY2RlZg==")
	t.Setenv(hostedMeterPreviousKeyEnv, "")
	long, err := hostedMeterFingerprintOf([]byte("x"))
	if err != nil || len(long.current) != 60 {
		t.Errorf("an 8-character key id gives a %d-byte fingerprint (%v); the column holds 64", len(long.current), err)
	}
}
