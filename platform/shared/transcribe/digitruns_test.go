// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// The shapes are the ones the T6 recall corpus measured: the model's own
// punctuation of a spoken card or SSN.
func TestDigitRunsRegroupsANumberTheModelPunctuated(t *testing.T) {
	for _, c := range []struct {
		in, want string
		run      string // the written stretch the canonical run maps back to
	}{
		{"My card number is 4905-365-39681-7814.", "My card number is 4905365396817814.", "4905-365-39681-7814"},
		{"My card number is 4096. 586-3632-5284.", "My card number is 409658636325284.", "4096. 586-3632-5284"},
		{"It's 4 9 4 0 4 3 2 8 2 2 9 4 3 3 2 0", "It's 4940432822943320", "4 9 4 0 4 3 2 8 2 2 9 4 3 3 2 0"},
		{"The card is 4041-2028-93138235.", "The card is 4041202893138235.", "4041-2028-93138235"},
		{"Socialist 495829249.", "Socialist 495-82-9249.", "495829249"},
		{"SSN 30747-8317", "SSN 307-47-8317", "30747-8317"},
		{"My Social Security number is 774-430-336.", "My Social Security number is 774-43-0336.", "774-430-336"},
	} {
		n := digitRuns(c.in, nil)
		if !n.Changed || n.Text != c.want {
			t.Errorf("%q: reading %q (changed %v), want %q", c.in, n.Text, n.Changed, c.want)
			continue
		}
		run := firstDigitRun(n.Text)
		at := indexOf(n.Text, run)
		s, e, ok := n.Original(at, at+len(run))
		if !ok || c.in[s:e] != c.run {
			t.Errorf("%q: the canonical run maps back to %q, want %q", c.in, c.in[s:e], c.run)
		}
	}
}

func TestDigitRunsLeavesWhatIsNotAnIdentifier(t *testing.T) {
	for _, in := range []string{
		"a population of 123,456,789 people", // a quantity
		"we sold 1,234 units",                // a quantity, and short
		"call 555-0123 today",                // 7 digits
		"order A123456789 shipped",           // glued to a letter
		"it cost 12.50 and 3.75",             // short runs
		"between 2019 and 2021",              // years
		"a 4096586326325284 card",            // already one group of 16
		"code 1234-5678-9012",                // 12 digits
		"Ages were 35, 42, 18, 67, 3.",       // a spoken list: a comma is no separator
		"Totals 4111, 1111, 1111, 1111.",     // likewise
	} {
		if n := digitRuns(in, nil); n.Changed {
			t.Errorf("%q was rewritten as %q", in, n.Text)
		}
	}
}

// A run never joins across a segment break: "774 | 430 336" is a count said
// in two segments, not one nine-digit number.
func TestDigitRunsNeverJoinsAcrossABreak(t *testing.T) {
	in := "I counted 774 430 336 boxes"
	brk := strings.Index(in, "774 ") + 3
	if n := digitRuns(in, func(at int) bool { return at == brk }); n.Changed {
		t.Fatalf("joined across the break: %q", n.Text)
	}
	if n := digitRuns(in, nil); !n.Changed {
		t.Fatal("premise: without the break the run is regrouped")
	}
}

// contextConfidence stands in for the SSN validator's context rule: strong
// context ("ssn", "social security") near the number, or none.
func contextConfidence(text string) float64 {
	l := strings.ToLower(text)
	if strings.Contains(l, "ssn") || strings.Contains(l, "social security") {
		return 0.95
	}
	return 0.6
}

// Scan reads the digit-run form, takes only DigitRunTypes from it and
// redacts the stretch of the written transcript the run came from.
func TestScanFindsAnSSNTheModelPunctuatedAndRedactsItsWrittenSpan(t *testing.T) {
	ssn := regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	nine := regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)
	detect := func(_ context.Context, text string) ([]Finding, error) {
		var out []Finding
		if m := ssn.FindStringIndex(text); m != nil {
			out = append(out, Finding{Type: "sys_pii_ssn", Confidence: contextConfidence(text), StartIndex: m[0], EndIndex: m[1]})
		}
		// Another type matching the regrouped text is an artefact of the
		// regrouping, and must not be taken from that reading.
		if m := nine.FindStringIndex(text); m != nil {
			out = append(out, Finding{Type: "sys_pii_phone", Confidence: 1, StartIndex: m[0], EndIndex: m[1]})
		}
		return out, nil
	}
	got, err := Scan(context.Background(), Speech{Text: "My Social Security number is 774-430-336, thanks.", Language: "en"}, detect)
	if err != nil {
		t.Fatal(err)
	}
	if ty := got.Types(); len(ty) != 1 || ty[0] != "sys_pii_ssn" {
		t.Fatalf("types %v, want only sys_pii_ssn", ty)
	}
	if got.Redacted != "My Social Security number is [redacted:sys_pii_ssn], thanks." {
		t.Fatalf("redacted %q", got.Redacted)
	}
}

// A dropped segment's digit-run reading counts too (no span: it is not in the
// written transcript).
func TestADroppedSegmentsDigitRunCounts(t *testing.T) {
	ssn := regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	detect := func(_ context.Context, text string) ([]Finding, error) {
		if m := ssn.FindStringIndex(text); m != nil {
			return []Finding{{Type: "sys_pii_ssn", Confidence: contextConfidence(text), StartIndex: m[0], EndIndex: m[1]}}, nil
		}
		return nil, nil
	}
	got, err := Scan(context.Background(), Speech{Text: "hello", Language: "en", Dropped: []string{"SSN 495829249"}}, detect)
	if err != nil {
		t.Fatal(err)
	}
	if ty := got.Types(); len(ty) != 1 || ty[0] != "sys_pii_ssn" || got.Redacted != "hello" {
		t.Fatalf("types %v redacted %q", ty, got.Redacted)
	}
}

// A bare nine-digit run, with no SSN context, is not an SSN from this
// reading: a ZIP+4, a count said across a break or not.
func TestScanTakesADigitRunSSNOnlyWithStrongContext(t *testing.T) {
	ssn := regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	detect := func(_ context.Context, text string) ([]Finding, error) {
		if m := ssn.FindStringIndex(text); m != nil {
			return []Finding{{Type: "sys_pii_ssn", Confidence: contextConfidence(text), StartIndex: m[0], EndIndex: m[1]}}, nil
		}
		return nil, nil
	}
	counted := "I counted 774 430 336 boxes"
	for _, sp := range []Speech{
		{Text: "Ship it to 10001-1234", Language: "en"},
		{Text: counted, Language: "en"},
		{Text: counted, Language: "en", Breaks: []int{strings.Index(counted, "774 ") + 3}},
		{Text: "hello", Language: "en", Dropped: []string{"10001-1234"}},
	} {
		got, err := Scan(context.Background(), sp, detect)
		if err != nil {
			t.Fatal(err)
		}
		if ty := got.Types(); len(ty) != 0 {
			t.Errorf("%q: found %v", sp.Text, ty)
		}
	}
}

// A run regrouped in the SPLIT form (spoken words written as digits, then
// regrouped) maps back through both onto the written words, and a comma pause
// in the speech still ends the number.
func TestScanMapsADigitRunInASpokenFormOntoTheWrittenWords(t *testing.T) {
	card := regexp.MustCompile(`\b\d{16}\b`)
	detect := func(_ context.Context, text string) ([]Finding, error) {
		if m := card.FindStringIndex(text); m != nil {
			return []Finding{{Type: "sys_pii_credit_card", Confidence: 1, StartIndex: m[0], EndIndex: m[1]}}, nil
		}
		return nil, nil
	}
	for _, c := range []struct{ in, redacted string }{
		{"My card is four one one one 111-11111-1111, thanks.", "My card is [redacted:sys_pii_credit_card], thanks."},
		{"My card is four one one one, 111-11111-1111, thanks.", "My card is four one one one, 111-11111-1111, thanks."},
	} {
		got, err := Scan(context.Background(), Speech{Text: c.in, Language: "en"}, detect)
		if err != nil {
			t.Fatal(err)
		}
		if got.Redacted != c.redacted {
			t.Errorf("%q: redacted %q, want %q", c.in, got.Redacted, c.redacted)
		}
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// firstDigitRun is the first stretch of digits and hyphens in s.
func firstDigitRun(s string) string {
	return regexp.MustCompile(`\d[\d-]*\d`).FindString(s)
}

// A spoken "S S N" the model fused onto the digits is the number's label: the
// reading writes it as "SSN" before the canonical SSN, so the validator sees
// the context the speaker gave (#5071). The shapes are the T6 transcripts'.
func TestDigitRunsReadsAFusedSSNLabel(t *testing.T) {
	for _, c := range []struct{ in, want, run string }{
		{"Assess N307-47-8317", "Assess SSN 307-47-8317", "N307-47-8317"},
		{"This is N008952895.", "This is SSN 008-95-2895.", "N008952895"},
		{"SSN008952895.", "SSN 008-95-2895.", "SSN008952895"},
		{"ASSIS N68081 5409", "ASSIS SSN 680-81-5409", "N68081 5409"},
		{"SCS-N424570370", "SCS-SSN 424-57-0370", "N424570370"},
	} {
		n := digitRuns(c.in, nil)
		if !n.Changed || n.Text != c.want {
			t.Errorf("%q: reading %q (changed %v), want %q", c.in, n.Text, n.Changed, c.want)
			continue
		}
		at := strings.Index(n.Text, "SSN ")
		if strings.HasPrefix(c.in, "SSN") {
			at = 0
		}
		s, e, ok := n.Original(at, at+len("SSN 123-45-6789"))
		if !ok || c.in[s:e] != c.run {
			t.Errorf("%q: the label and run map back to %q, want %q", c.in, c.in[s:e], c.run)
		}
	}
}

// Only the fused labels the models produce are read as one; any other
// letters glued to a number keep it a word, and so does a label inside a
// longer word, one glued on the right too, or a run that is not nine digits.
func TestDigitRunsLeavesOtherGluedLetters(t *testing.T) {
	for _, in := range []string{
		"order A123456789 shipped",   // another letter
		"serial SN123456789",         // a serial number's label
		"part S123456789",            // one S
		"badge n123456789",           // lower case
		"code AN307478317",           // N inside a word
		"code 5N307478317",           // N after a digit
		"code N307478317X",           // glued on the right too
		"case N3074783",              // seven digits
		"tracking N3074783171234567", // sixteen digits
	} {
		if n := digitRuns(in, nil); n.Changed {
			t.Errorf("%q was rewritten as %q", in, n.Text)
		}
	}
}
