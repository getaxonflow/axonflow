// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// The Hosted meter's fingerprint key (#4766, PRD §6 "The meter must not hash
// content").
//
// hosted_governance_events.request_fingerprint used to be an unsalted SHA-256
// over the request, tool arguments included. For a short value (a phone
// number passed to a redaction tool, an account number in check_output) that
// hash is reversible by enumeration. The fingerprint is now an HMAC-SHA256
// under a key held outside the database, so a row reveals nothing about the
// request without the key.
//
// The fingerprint exists for one comparison: an event id presented again must
// carry the same request, or it is refused as a conflict (an event id cannot
// be reused to buy a second request for free). The monthly count reads rows,
// never fingerprints. So a key rotation neither double-counts nor resets a
// tenant's usage: the rows are unchanged, and during a rotation a replay is
// matched under the previous key too.
//
// Configuration (Secrets Manager -> the Agent task, see
// infrastructure/cloudformation/community-saas-ecs.yaml HostedMeterKeySecretArn):
//
//	AXONFLOW_HOSTED_METER_KEY           <key-id, <= 8 chars>:<base64 secret, >= 32 bytes>
//	AXONFLOW_HOSTED_METER_KEY_PREVIOUS  the same form, only while rotating
//
// No key means the request cannot be metered safely: the paid gate's launch
// readiness requires it (hostedPaidLaunchReady), so an enforcing deployment
// without a key answers launch-unavailable rather than metering with a
// reversible hash.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"strings"
)

const (
	hostedMeterKeyEnv         = "AXONFLOW_HOSTED_METER_KEY"
	hostedMeterPreviousKeyEnv = "AXONFLOW_HOSTED_METER_KEY_PREVIOUS"
	hostedMeterKeyMinBytes    = 32
	hostedMeterFingerprintTag = "hm"
)

var errHostedMeterKeyMissing = errors.New("hosted meter key is not configured")

var hostedMeterKeyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,7}$`)

type hostedMeterKey struct {
	id     string
	secret []byte
}

func parseHostedMeterKey(raw string) (hostedMeterKey, error) {
	raw = strings.TrimSpace(raw)
	id, encoded, ok := strings.Cut(raw, ":")
	if !ok || !hostedMeterKeyIDPattern.MatchString(id) {
		return hostedMeterKey{}, errors.New("hosted meter key must be <key-id>:<base64 secret>")
	}
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		secret, err = base64.RawURLEncoding.DecodeString(encoded)
	}
	if err != nil || len(secret) < hostedMeterKeyMinBytes {
		return hostedMeterKey{}, errors.New("hosted meter key secret must be base64 of at least 32 bytes")
	}
	return hostedMeterKey{id: id, secret: secret}, nil
}

// hostedMeterKeys returns the current key and, while rotating, the previous
// one. A previous key that does not parse, or repeats the current id, is an
// error: a half-configured rotation must not silently drop replay matching.
func hostedMeterKeys() (hostedMeterKey, *hostedMeterKey, error) {
	raw := os.Getenv(hostedMeterKeyEnv)
	if strings.TrimSpace(raw) == "" {
		return hostedMeterKey{}, nil, errHostedMeterKeyMissing
	}
	current, err := parseHostedMeterKey(raw)
	if err != nil {
		return hostedMeterKey{}, nil, err
	}
	prevRaw := os.Getenv(hostedMeterPreviousKeyEnv)
	if strings.TrimSpace(prevRaw) == "" {
		return current, nil, nil
	}
	previous, err := parseHostedMeterKey(prevRaw)
	if err != nil {
		return hostedMeterKey{}, nil, err
	}
	if previous.id == current.id {
		return hostedMeterKey{}, nil, errors.New("hosted meter previous key repeats the current key id")
	}
	return current, &previous, nil
}

// hostedMeterKeyConfigured reports whether the meter can fingerprint safely.
func hostedMeterKeyConfigured() bool {
	_, _, err := hostedMeterKeys()
	return err == nil
}

// fingerprint renders hm:<key-id>:<hex> over the parts, each followed by a
// zero byte so no two part lists collide. The HMAC-SHA256 is truncated to 192
// bits (48 hex characters) so the whole value, with a key id of at most eight
// characters, fits hosted_governance_events.request_fingerprint VARCHAR(64).
// 192 bits is far beyond what replay matching needs.
func (k hostedMeterKey) fingerprint(parts ...[]byte) string {
	mac := hmac.New(sha256.New, k.secret)
	for _, p := range parts {
		_, _ = mac.Write(p)
		_, _ = mac.Write([]byte{0})
	}
	return hostedMeterFingerprintTag + ":" + k.id + ":" + hex.EncodeToString(mac.Sum(nil)[:24])
}

// hostedMeterFingerprint is the fingerprint under the current key and, while
// rotating, under the previous key (the replay alternates).
type hostedMeterFingerprint struct {
	current    string
	alternates []string
}

func hostedMeterFingerprintOf(parts ...[]byte) (hostedMeterFingerprint, error) {
	current, previous, err := hostedMeterKeys()
	if err != nil {
		return hostedMeterFingerprint{}, err
	}
	fp := hostedMeterFingerprint{current: current.fingerprint(parts...)}
	if previous != nil {
		fp.alternates = []string{previous.fingerprint(parts...)}
	}
	return fp, nil
}

func (f hostedMeterFingerprint) matches(stored string) bool {
	if hmac.Equal([]byte(stored), []byte(f.current)) {
		return true
	}
	for _, a := range f.alternates {
		if hmac.Equal([]byte(stored), []byte(a)) {
			return true
		}
	}
	return false
}

// verifiable reports whether a configured key could have written stored: it
// carries the fingerprint tag and the id of the current or previous key. A
// value written before the keyed fingerprint (an untagged hash), or under a
// key whose _PREVIOUS slot has since been cleared, cannot be compared, so a
// mismatch against it says nothing about whether the request differs (#4809).
func (f hostedMeterFingerprint) verifiable(stored string) bool {
	storedKeyID, ok := hostedMeterFingerprintKeyID(stored)
	if !ok {
		return false
	}
	for _, fp := range append([]string{f.current}, f.alternates...) {
		if id, ok := hostedMeterFingerprintKeyID(fp); ok && id == storedKeyID {
			return true
		}
	}
	return false
}

func hostedMeterFingerprintKeyID(fp string) (string, bool) {
	tag, rest, ok := strings.Cut(fp, ":")
	if !ok || tag != hostedMeterFingerprintTag {
		return "", false
	}
	id, _, ok := strings.Cut(rest, ":")
	if !ok || id == "" {
		return "", false
	}
	return id, true
}
