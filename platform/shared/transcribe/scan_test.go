// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestOverlappingFindingsRedactOnce(t *testing.T) {
	got := redact("abc 1234 5678 xyz", []span{{4, 8, "a"}, {6, 13, "b"}, {14, 17, "c"}})
	if got != "abc [redacted:a] [redacted:c]" {
		t.Fatalf("redact = %q", got)
	}
}

// The drop removes only a finding WHOLLY inside a LONGER LOCATED finding of
// ANOTHER type; every other finding stays.
func TestDropContainedFindingsDropsOnlyWhatIsWhollyCovered(t *testing.T) {
	f := func(ty string, s, e int) Finding { return Finding{Type: ty, StartIndex: s, EndIndex: e} }
	cases := []struct {
		name    string
		all     []Finding
		located []bool
		want    int // findings kept
	}{
		{"inside another type's longer finding: dropped", []Finding{f("card", 0, 19), f("phone", 5, 13)}, []bool{true, true}, 1},
		{"adjacent, touching the end: kept", []Finding{f("card", 0, 19), f("phone", 19, 27)}, []bool{true, true}, 2},
		{"adjacent, apart: kept", []Finding{f("card", 0, 19), f("phone", 26, 34)}, []bool{true, true}, 2},
		{"overlapping past the end: kept", []Finding{f("card", 0, 19), f("phone", 15, 23)}, []bool{true, true}, 2},
		{"same type inside: kept", []Finding{f("card", 0, 19), f("card", 5, 13)}, []bool{true, true}, 2},
		{"same span, another type: kept", []Finding{f("card", 0, 19), f("phone", 0, 19)}, []bool{true, true}, 2},
		{"cover not located: kept", []Finding{f("card", 0, 19), f("phone", 5, 13)}, []bool{false, true}, 2},
	}
	for _, c := range cases {
		if got := dropContainedFindings(c.all, c.located); len(got) != c.want {
			t.Errorf("%s: kept %v, want %d", c.name, got, c.want)
		}
	}
}

// The shared scan maps a finding in the normalized form back onto the written
// transcript, redacts it there, and carries no matched text.
func TestScanRedactsASpokenCardOnTheWrittenForm(t *testing.T) {
	speech := Speech{Text: "my card is four one one one one one one one one one one one one one one one", Language: "en"}
	detect := func(_ context.Context, text string) ([]Finding, error) {
		i := strings.Index(text, "4111111111111111")
		if i < 0 {
			return nil, nil
		}
		return []Finding{{Type: "sys_pii_credit_card", StartIndex: i, EndIndex: i + 16}}, nil
	}
	got, err := Scan(context.Background(), speech, detect)
	if err != nil {
		t.Fatal(err)
	}
	if got.Redacted != "my card is [redacted:sys_pii_credit_card]" || !got.Normalized {
		t.Fatalf("redacted = %q normalized=%v", got.Redacted, got.Normalized)
	}
	if ty := got.Types(); len(ty) != 1 || ty[0] != "sys_pii_credit_card" {
		t.Fatalf("types = %v", ty)
	}
}

// A detector that cannot scan fails the whole scan as ErrScanNotRun, whatever
// its own error says, and so does no detector at all.
func TestAScanThatDidNotRunIsErrScanNotRun(t *testing.T) {
	failing := func(context.Context, string) ([]Finding, error) { return nil, errors.New("engine down") }
	for name, d := range map[string]Detector{"failing": failing, "nil": nil} {
		if _, err := Scan(context.Background(), Speech{Text: "hello", Language: "en"}, d); !errors.Is(err, ErrScanNotRun) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
