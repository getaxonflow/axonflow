// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #4821: a request carrying the retired Plugin Pro licence token is decided as
// if it carried none. The middleware strips the header before any handler
// runs, answers X-Axonflow-Notice: license_token_retired, and logs once per
// client.
func TestRetiredLicenseTokenIsStrippedAndNoticed(t *testing.T) {
	retiredLicenseTokenMu.Lock()
	retiredLicenseTokenLogged = map[string]struct{}{}
	retiredLicenseTokenMu.Unlock()
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	var seen []string
	handler := retiredLicenseTokenNotice(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get(licenseTokenHeader))
		w.WriteHeader(http.StatusOK)
	}))
	send := func(token, user string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/request", strings.NewReader(`{}`))
		if token != "" {
			r.Header.Set(licenseTokenHeader, token)
		}
		if user != "" {
			r.SetBasicAuth(user, "secret-not-logged")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	first := send("AXON-forged.token", "cs_a")
	second := send("AXON-forged.token", "cs_a")
	other := send("AXON-other", "cs_b")
	control := send("", "cs_c")

	for i, got := range seen {
		if got != "" {
			t.Fatalf("handler %d saw X-License-Token %q; it must be stripped before any handler", i, got)
		}
	}
	for name, w := range map[string]*httptest.ResponseRecorder{"first": first, "second": second, "other": other} {
		if got := w.Header().Get(licenseTokenNoticeHeader); got != licenseTokenNoticeValue {
			t.Fatalf("%s: %s = %q, want %q", name, licenseTokenNoticeHeader, got, licenseTokenNoticeValue)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("%s: the request was refused (%d); a retired token must be ignored, not refused", name, w.Code)
		}
	}
	if got := control.Header().Get(licenseTokenNoticeHeader); got != "" {
		t.Fatalf("a request with no token got the notice %q", got)
	}
	out := logs.String()
	if n := strings.Count(out, "X-License-Token ignored for cs_a"); n != 1 {
		t.Fatalf("cs_a logged %d times, want once:\n%s", n, out)
	}
	if n := strings.Count(out, "X-License-Token ignored for cs_b"); n != 1 {
		t.Fatalf("cs_b logged %d times, want once:\n%s", n, out)
	}
	if strings.Contains(out, "AXON-") || strings.Contains(out, "secret-not-logged") {
		t.Fatalf("the log line carries the token or the secret:\n%s", out)
	}
}
