// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe_test

import (
	"regexp"
	"strings"
	"testing"

	"axonflow/platform/shared/transcribe"
)

// Every rule of ADR-077 section 5 has a positive row and a negative row.
func TestNormalizeRules(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// digits read one by one
		{"my card is four one one one one one one one one one one one one one one one", "my card is 4111111111111111"},
		{"Four, one, one, one.", "4111."},
		{"zero nine", "09"},
		// tens and teens
		{"forty one eleven", "4111"},
		{"forty-one eleven", "4111"},
		{"twenty twenty four", "2024"},
		{"four hundred five", "405"},
		{"nineteen eighty four", "1984"},
		// repeats
		{"double four seven", "447"},
		{"triple oh one", "0001"},
		{"double 4 one", "441"},
		// hundred
		{"call eight hundred five five five one two three four", "call 8005551234"},
		{"four hundred twelve", "412"},
		{"four hundred and five", "405"},
		{"four hundred and five six", "4056"},
		{"eight hundred twelve one two", "8001212"},
		// weak zero among numbers
		{"oh two oh seven", "0207"},
		{"five five oh one", "5501"},
		// separators inside a run
		{"one two three dash four five", "123-45"},
		{"one two three hyphen four five", "123-45"},
		{"one two slash three four", "12/34"},
		{"five five five space one two one two", "555 1212"},
		// spoken mixed with written
		{"4111 one one one", "4111111"},
		// e-mail
		{"write to john dot smith at example dot com please", "write to john.smith@example.com please"},
		{"jane at mail dot example dot org", "jane@mail.example.org"},
		{"jane at example.com", "jane@example.com"},
	} {
		got := transcribe.Normalize(tc.in, "en")
		if got.Text != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got.Text, tc.want)
		}
		if !got.Changed {
			t.Errorf("Normalize(%q) reports no change", tc.in)
		}
	}
}

func TestNormalizeLeavesWordsAlone(t *testing.T) {
	for _, in := range []string{
		"four people came",            // one spoken digit is a word
		"one moment please",           // likewise
		"oh, I see",                   // a weak zero alone
		"oh four people",              // a weak zero with one number
		"no one else",                 // "one" alone
		"meet me at five",             // "at" with no dotted domain
		"look at that",                // likewise
		"the dot is red",              // "dot" with no address
		"4111 1111 1111 1111",         // already written, nothing spoken
		"room 12",                     // a written number alone
		"I paid twenty",               // "twenty" alone is two digits but... see below
		"",                            // empty
		"double trouble",              // a repeat word with no digit
		"one dash",                    // a separator with nothing after it
		"seven hundred thousand oaks", // "thousand" is not a rule; "seven hundred" alone stays? see below
	} {
		got := transcribe.Normalize(in, "en")
		switch in {
		case "I paid twenty":
			// two digits from one spoken word: rewritten, harmless for detection
			if got.Text != "I paid 20" {
				t.Errorf("Normalize(%q) = %q, want %q", in, got.Text, "I paid 20")
			}
			continue
		case "seven hundred thousand oaks":
			if got.Text != "700 thousand oaks" {
				t.Errorf("Normalize(%q) = %q, want %q", in, got.Text, "700 thousand oaks")
			}
			continue
		}
		if got.Text != in || got.Changed {
			t.Errorf("Normalize(%q) = %q (changed %v), want it unchanged", in, got.Text, got.Changed)
		}
	}
}

func TestNormalizeOnlyRewritesEnglish(t *testing.T) {
	in := "four one one one at example dot com"
	for _, lang := range []string{"hi", "es", "", "EN"} {
		if got := transcribe.Normalize(in, lang); got.Text != in || got.Changed {
			t.Errorf("Normalize(_, %q) = %q, want the input unchanged", lang, got.Text)
		}
	}
}

// What the normalizer exists for: a card read aloud matches a card-shaped
// pattern only after normalization.
func TestASpokenCardBecomesVisibleToAPattern(t *testing.T) {
	card := regexp.MustCompile(`\b4\d{15}\b`)
	spoken := "the number is four " + strings.Repeat("one ", 14) + "one thanks"
	if card.MatchString(spoken) {
		t.Fatal("PREMISE: the spoken form must not match the pattern")
	}
	n := transcribe.Normalize(spoken, "en")
	loc := card.FindStringIndex(n.Text)
	if loc == nil {
		t.Fatalf("the normalized form %q does not match the card pattern", n.Text)
	}
	start, end, ok := n.Original(loc[0], loc[1])
	if !ok {
		t.Fatal("Original could not map the finding back")
	}
	if got := spoken[start:end]; got != strings.TrimSpace("four "+strings.Repeat("one ", 15)) {
		t.Fatalf("the finding maps back to %q, want the whole spoken number", got)
	}
}

func TestOriginalMapsEveryPieceAFindingTouches(t *testing.T) {
	in := "mail john dot smith at example dot com now"
	n := transcribe.Normalize(in, "en")
	i := strings.Index(n.Text, "smith@example")
	start, end, ok := n.Original(i, i+len("smith@example"))
	if !ok || in[start:end] != "smith at example" {
		t.Fatalf("Original = %q (%v), want %q", in[start:end], ok, "smith at example")
	}
	// Unchanged text maps to itself; out-of-range and empty ranges do not map.
	id := transcribe.Normalize("plain words", "en")
	if s, e, ok := id.Original(0, 5); !ok || s != 0 || e != 5 {
		t.Fatalf("identity Original(0,5) = %d,%d,%v", s, e, ok)
	}
	for _, r := range [][2]int{{-1, 2}, {2, 2}, {3, 1}, {0, len(n.Text) + 1}} {
		if _, _, ok := n.Original(r[0], r[1]); ok {
			t.Errorf("Original(%d,%d) mapped an invalid range", r[0], r[1])
		}
	}
}

// Master R3 on #5041: joining across commas fuses a card with the numbers
// said after it ("... one, oh nine, two seven" is 20 digits, which no card
// rule matches). NormalizeSplit ends a run at a comma, so the card stands
// alone; a caller scans both forms.
func TestNormalizeSplitKeepsACardApartFromTheNumbersAfterIt(t *testing.T) {
	const said = "my card is four one one one one one one one one one one one one one one one, oh nine, two seven"
	card := regexp.MustCompile(`\b\d{16}\b`)

	joined := transcribe.Normalize(said, "en")
	if card.MatchString(joined.Text) || !strings.Contains(joined.Text, "41111111111111110927") {
		t.Fatalf("joined form = %q; this test's premise is that it fuses the card", joined.Text)
	}
	split := transcribe.NormalizeSplit(said, "en", nil)
	loc := card.FindStringIndex(split.Text)
	if loc == nil || split.Text[loc[0]:loc[1]] != "4111111111111111" {
		t.Fatalf("split form = %q, want the card standing alone", split.Text)
	}
	// The finding maps back onto the spoken card, not past it.
	s, e, ok := split.Original(loc[0], loc[1])
	if !ok || said[s:e] != "four one one one one one one one one one one one one one one one" {
		t.Fatalf("Original = %q (%v)", said[s:e], ok)
	}
	if strings.Contains(split.Text, ",") {
		t.Errorf("a comma survived in the split form: %q", split.Text)
	}
}

// A segment break is a run boundary in the split form too.
func TestNormalizeSplitEndsARunAtASegmentBreak(t *testing.T) {
	cfg := testConfig()
	req := transcribe.Request{PCM: clip(t, 4), AudioRef: "audio:k1:" + strings.Repeat("a", 64), Languages: []string{"en"}}
	sp, err := transcribe.Check(transcribe.Transcript{Segments: []transcribe.Segment{
		{Text: "my card is four one one one one one one one one one one one one one one one", StartMs: 0, EndMs: 2500},
		{Text: "two seven", StartMs: 2500, EndMs: 3500},
	}, Language: "en", LanguageProb: 0.9, ModelID: cfg.Models[0].ModelID, ModelVersion: cfg.Models[0].ModelVersion}, req, cfg, transcribe.DefaultCheckPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if len(sp.Breaks) != 1 || sp.Text[sp.Breaks[0]] != ' ' || sp.Text[sp.Breaks[0]+1:] != "two seven" {
		t.Fatalf("breaks = %v in %q", sp.Breaks, sp.Text)
	}
	card := regexp.MustCompile(`\b\d{16}\b`)
	if card.MatchString(transcribe.Normalize(sp.Text, "en").Text) {
		t.Fatal("premise: the joined form should fuse across the break")
	}
	if !card.MatchString(transcribe.NormalizeSplit(sp.Text, "en", sp.Breaks).Text) {
		t.Fatalf("split form %q does not keep the card apart", transcribe.NormalizeSplit(sp.Text, "en", sp.Breaks).Text)
	}
	// Without the break, the split form joins as before: the break is what
	// splits it.
	if card.MatchString(transcribe.NormalizeSplit(sp.Text, "en", nil).Text) {
		t.Fatal("the split form split a run with no comma and no break")
	}
}

// ADR-077 T6 (the recall control): a number read in groups with pauses ("seven
// seven four, four three, oh three three six") must come out of the split form
// with ONE space between groups. Writing the comma as a space and keeping the
// space after it gave "774  43  0336", which the SSN and phone patterns (one
// separator) never read, so a perfectly transcribed spoken SSN went unfound.
func TestNormalizeSplitWritesOneSpaceForAPause(t *testing.T) {
	ssn := regexp.MustCompile(`\b\d{3}[- ]\d{2}[- ]\d{4}\b`)
	phone := regexp.MustCompile(`\b\d{3}[-\s]\d{3}[-\s]\d{4}\b`)
	for _, c := range []struct {
		said, want string
		re         *regexp.Regexp
	}{
		{"my social security number is seven seven four, four three, oh three three six", "my social security number is 774 43 0336", ssn},
		{"call me on five three eight , five five five ,  oh one oh three", "call me on 538 555 0103", phone},
	} {
		split := transcribe.NormalizeSplit(c.said, "en", nil)
		if split.Text != c.want {
			t.Errorf("split form = %q, want %q", split.Text, c.want)
		}
		loc := c.re.FindStringIndex(split.Text)
		if loc == nil {
			t.Errorf("%q: the pattern does not read the split form", split.Text)
			continue
		}
		// The finding maps back onto the whole spoken number.
		s, e, ok := split.Original(loc[0], loc[1])
		if !ok || !strings.HasPrefix(c.said[s:e], "seven") && !strings.HasPrefix(c.said[s:e], "five") || !strings.HasSuffix(c.said[s:e], "six") && !strings.HasSuffix(c.said[s:e], "three") {
			t.Errorf("Original = %q (%v)", c.said[s:e], ok)
		}
	}
	// A segment break (Check joins segments with one space, at Breaks) is one
	// space too, and with a comma before it still one.
	if got := transcribe.NormalizeSplit("seven seven four four three", "en", []int{16}).Text; got != "774 43" {
		t.Errorf("segment break: %q", got)
	}
	if got := transcribe.NormalizeSplit("seven seven four, four three", "en", []int{17}).Text; got != "774 43" {
		t.Errorf("segment break: %q", got)
	}
}
