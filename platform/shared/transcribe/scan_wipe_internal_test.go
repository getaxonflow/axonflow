// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// R3 F2 on #5060: the byte copies of the transcript scanAll owns (the first
// pass's buffer and each type's masked buffer) are zero once Scan returns, on
// success and when the detector fails part way.
func TestScanWipesTheBuffersItOwns(t *testing.T) {
	const said = "card 4111111111111111 and mail a.b@example.com and card 5500000000000004"
	var seen [][]byte
	scanBufferWiped = func(b []byte) { seen = append(seen, b) }
	defer func() { scanBufferWiped = func([]byte) {} }()

	calls := 0
	failAt := 0
	detector := func(_ context.Context, text string) ([]Finding, error) {
		calls++
		if failAt > 0 && calls == failAt {
			return nil, errors.New("detector down")
		}
		var out []Finding
		for _, w := range []struct{ typ, val string }{{"card", "4111111111111111"}, {"card", "5500000000000004"}, {"email", "a.b@example.com"}} {
			if i := strings.Index(text, w.val); i >= 0 {
				out = append(out, Finding{Type: w.typ, StartIndex: i, EndIndex: i + len(w.val)})
			}
		}
		return out, nil
	}
	for _, fail := range []int{0, 2, 3} {
		seen, calls, failAt = nil, 0, fail
		_, err := scanAll(context.Background(), detector, said)
		if (fail > 0) != (err != nil) {
			t.Fatalf("failAt %d: err %v", fail, err)
		}
		if len(seen) == 0 {
			t.Fatalf("failAt %d: no buffer was wiped", fail)
		}
		for i, b := range seen {
			if len(b) != len(said) {
				t.Errorf("failAt %d: buffer %d is %d bytes, want the transcript's %d", fail, i, len(b), len(said))
			}
			for _, c := range b {
				if c != 0 {
					t.Fatalf("failAt %d: buffer %d was not wiped: %q", fail, i, b)
				}
			}
		}
	}
}
