// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testHostedMeterSecret = "test-meter-secret-0123456789abcdef-0123456789"

// setHostedMeterKeyForTest configures a meter key, as a deployment's
// Secrets Manager value does.
func setHostedMeterKeyForTest(t *testing.T) {
	t.Helper()
	t.Setenv(hostedMeterKeyEnv, "k1:"+base64.StdEncoding.EncodeToString([]byte(testHostedMeterSecret)))
	t.Setenv(hostedMeterPreviousKeyEnv, "")
}

// The stored fingerprint for a short value is not the plain SHA-256 a reader
// could reverse by enumeration (#4766, PRD §6).
func TestHostedMeterFingerprintIsAKeyedHMACNotAPlainHash(t *testing.T) {
	setHostedMeterKeyForTest(t)
	body := `{"text":"9876543210"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/mcp/check-input", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	fp, err := hostedRequestFingerprint(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	// What main stored: SHA-256 over method, path, query, content type, body.
	h := sha256.New()
	for _, part := range []string{http.MethodPost, "/api/v1/mcp/check-input", "", "application/json"} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	h.Write([]byte(body))
	plain := hex.EncodeToString(h.Sum(nil))
	if !strings.HasPrefix(fp.current, "hm:k1:") || strings.Contains(fp.current, plain) || strings.Contains(plain, fp.current[len("hm:k1:"):]) || len(fp.current) > 64 {
		t.Fatalf("fingerprint %q must be an HMAC under key k1, never the plain hash %s", fp.current, plain)
	}
	// Another key gives another fingerprint for the same request.
	t.Setenv(hostedMeterKeyEnv, "k2:"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 40))))
	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/mcp/check-input", strings.NewReader(body))
	r2.Header.Set("Content-Type", "application/json")
	fp2, err := hostedRequestFingerprint(r2, nil)
	if err != nil || !strings.HasPrefix(fp2.current, "hm:k2:") ||
		strings.TrimPrefix(fp2.current, "hm:k2:") == strings.TrimPrefix(fp.current, "hm:k1:") {
		t.Fatalf("a different key must give a different digest, not only a different label: %q %q %v", fp.current, fp2.current, err)
	}
	// Nor is it the same construction without a key: the digest depends on
	// the secret.
	u := sha256.New()
	for _, part := range []string{http.MethodPost, "/api/v1/mcp/check-input", "", "application/json", body} {
		u.Write([]byte(part))
		u.Write([]byte{0})
	}
	if unkeyed := hex.EncodeToString(u.Sum(nil)[:24]); strings.HasSuffix(fp.current, unkeyed) {
		t.Fatalf("fingerprint %q is the unkeyed hash of the request", fp.current)
	}
}

func TestHostedMeterWithoutAKeyRefusesToFingerprintAndIsNotLaunchReady(t *testing.T) {
	t.Setenv(hostedMeterKeyEnv, "")
	r := httptest.NewRequest(http.MethodPost, "/api/request", strings.NewReader(`{}`))
	if _, err := hostedRequestFingerprint(r, nil); err == nil {
		t.Fatal("no key must refuse to fingerprint rather than fall back to a plain hash")
	}
	if hostedMeterKeyConfigured() {
		t.Fatal("no key reads as configured")
	}
	// Every other launch condition met, the missing key alone keeps the paid
	// gate from launching.
	t.Setenv(hostedSecurityAcceptanceEnv, "4488")
	t.Setenv(hostedOutcomeWorkflowAcceptanceEnv, "4486")
	t.Setenv(hostedFinCrimeAcceptanceEnv, "4611")
	t.Setenv(hostedModuleCapabilitiesEnv, "fincrime,payment_exception,support_refund")
	t.Setenv(hostedPublicBaseURLEnv, "https://try.example.test")
	t.Setenv(hostedPortalPublicBaseURLEnv, "https://portal.example.test")
	if hostedPaidLaunchReady() {
		t.Fatal("the paid gate must not be launch-ready without a meter key")
	}
	setHostedMeterKeyForTest(t)
	if !hostedPaidLaunchReady() {
		t.Fatal("control: with the key every launch condition holds")
	}
	t.Setenv(hostedMeterKeyEnv, "")
	for _, bad := range []string{"k1", "k1:short", "key-id-too-long:" + base64.StdEncoding.EncodeToString([]byte(testHostedMeterSecret)), "Bad_ID:" + base64.StdEncoding.EncodeToString([]byte(testHostedMeterSecret))} {
		t.Setenv(hostedMeterKeyEnv, bad)
		if hostedMeterKeyConfigured() {
			t.Fatalf("%q must not be accepted as a key", bad)
		}
	}
}

// Rotation: a replay fingerprinted under the previous key still matches, so
// rotating the key never turns an exact retry into a conflict.
func TestHostedMeterRotationMatchesReplaysUnderThePreviousKey(t *testing.T) {
	setHostedMeterKeyForTest(t)
	old, err := hostedMeterFingerprintOf([]byte("a"), []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(hostedMeterPreviousKeyEnv, "k1:"+base64.StdEncoding.EncodeToString([]byte(testHostedMeterSecret)))
	t.Setenv(hostedMeterKeyEnv, "k2:"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 40))))
	rotated, err := hostedMeterFingerprintOf([]byte("a"), []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if rotated.current == old.current || !rotated.matches(old.current) {
		t.Fatalf("a replay stored under k1 must match during the rotation to k2")
	}
	other, _ := hostedMeterFingerprintOf([]byte("a"), []byte("c"))
	if rotated.matches(other.current) {
		t.Fatal("a different request must not match")
	}
	t.Setenv(hostedMeterPreviousKeyEnv, "k2:"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 40))))
	if hostedMeterKeyConfigured() {
		t.Fatal("a previous key repeating the current id must be refused")
	}
}
