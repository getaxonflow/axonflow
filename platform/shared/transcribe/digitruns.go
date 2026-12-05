// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import "strings"

// THE DIGIT-RUN READING (ADR-077 section 10 findings, T6, #4976).
//
// A speech model writes a number it hears with punctuation of its own: a card
// read as four groups of four comes back as "4905-365-39681-7814", an SSN as
// "495829249" or "774-430-336", a number read digit by digit as
// "4 9 4 0 4 3 ...". The digits are right; the grouping is the model's, and
// the detectors' patterns want the canonical one (a card's digits together or
// in fours, an SSN as 3-2-4 with separators). Measured on the T6 recall
// corpus, most of the cards and SSNs the scan missed had every digit right.
//
// digitRuns writes each run of digit groups joined only by separators
// ('-', '.' or spaces, at most two characters between groups, never across a
// segment break) in the canonical form of the identifiers the scan reads it
// for:
//
//   - 9 digits: 3-2-4 ("495-82-9249"), the SSN's;
//   - 13 to 19 digits: the digits together ("4905365396817814"), a card's.
//
// A comma is never a separator: a spoken list ("ages were 35, 42, 18, 67, 3")
// or a quantity ("123,456,789") is not one number, and the split form already
// ends a number at a comma pause. A run of any other length, or one glued to a
// letter ("A123456789"), is left as it is, with one exception: nine digits
// glued to a spoken "S S N" the model fused onto them ("Assess N307-47-8317",
// "SSN008952895", #5071) are written "SSN 307-47-8317", the label as the
// speaker said it. Only the fused labels the models produce are read so
// (fusedSSNPrefixes), and the validator still decides.
//
// It is a transcript reading only: the written-text engine never sees it. And
// only the types in DigitRunTypes are taken from it, each gated by its
// validator (Luhn for a card, the SSA area/group/serial rules for an SSN) and
// held to that type's least confidence. An SSN is believed from this reading
// only where its validator saw strong context ("ssn", "social security" near
// it): a bare nine-digit run (a ZIP+4, a count of things) stays unflagged, as
// the written-text engine leaves it (migration 063).

// DigitRunTypes are the only finding types a digit-run reading may report,
// each with the least validator confidence a finding of that type needs to be
// taken from it. A finding of any other type in that reading is discarded
// (the digits were regrouped for these, so another pattern matching the
// regrouped text is an artefact). platform/shared/policy pins that each has a
// validator, and that the SSN floor is that validator's strong-context
// confidence.
var DigitRunTypes = map[string]float64{
	"sys_pii_credit_card": 0,
	"sys_pii_ssn":         DigitRunSSNMinConfidence,
}

// DigitRunSSNMinConfidence is the SSN validator's strong-context confidence:
// an SSN is taken from a digit-run reading only with "ssn", "social security",
// "tax id" or "taxpayer" near it and nothing that marks it as something else.
const DigitRunSSNMinConfidence = 0.95

// takeDigitRunFinding reports whether a finding in a digit-run reading is
// taken: its type is one the reading regroups for, at that type's confidence.
func takeDigitRunFinding(f Finding) bool {
	least, ok := DigitRunTypes[f.Type]
	return ok && f.Confidence >= least
}

const maxDigitRunSeparator = 2

func isDigitRunSeparator(c byte) bool { return c == '-' || c == '.' || c == ' ' }

// digitRuns returns the digit-run reading of text (see above); Changed is
// false when no run was rewritten. isBreak reports whether the byte at an
// offset of text is a segment break, which no run joins across; nil means
// the text has none.
func digitRuns(text string, isBreak func(at int) bool) Normalized {
	var out []piece
	var b strings.Builder
	last := 0 // end of the text already copied
	emit := func(s string, start, end int) {
		out = append(out, piece{text: s, at: b.Len(), start: start, end: end})
		b.WriteString(s)
	}
	separator := func(at int) bool {
		return isDigitRunSeparator(text[at]) && (isBreak == nil || !isBreak(at))
	}
	for i := 0; i < len(text); {
		if !isDigit(text[i]) || (i > 0 && isDigit(text[i-1])) {
			i++
			continue
		}
		// A run starts here: digit groups joined by short separators.
		start, end := i, i
		var groups []string
		j := i
		for {
			k := j
			for k < len(text) && isDigit(text[k]) {
				k++
			}
			groups = append(groups, text[j:k])
			end = k
			s := k
			for s < len(text) && s-k < maxDigitRunSeparator && separator(s) {
				s++
			}
			if s == k || s >= len(text) || !isDigit(text[s]) {
				break
			}
			j = s
		}
		// A run glued to a letter ("A1234...") is part of a word, not a number,
		// unless the letters are a spoken "S S N" the model fused onto it.
		glued := (start > 0 && isAlnum(text[start-1])) || (end < len(text) && isAlnum(text[end]))
		canon, ok := canonicalRun(groups)
		from := start
		if ok && glued {
			if label, ok2 := fusedSSNLabel(text, start, end); ok2 && len(canon) == len("123-45-6789") {
				from, glued, canon = label, false, "SSN "+canon
			}
		}
		if ok && !glued {
			if from > last {
				emit(text[last:from], last, from)
			}
			emit(canon, from, end)
			last = end
		}
		i = end
	}
	if out == nil {
		return identity(text)
	}
	if last < len(text) {
		emit(text[last:], last, len(text))
	}
	return Normalized{Text: b.String(), Changed: true, pieces: out, original: text}
}

// canonicalRun is the canonical form of a run, or false when the run is left
// as written.
func canonicalRun(groups []string) (string, bool) {
	if len(groups) < 2 && len(groups[0]) != 9 {
		// One unbroken group is already in the form the patterns read,
		// except a 9-digit SSN, which they read only with separators.
		return "", false
	}
	digits := strings.Join(groups, "")
	switch n := len(digits); {
	case n == 9:
		return digits[:3] + "-" + digits[3:5] + "-" + digits[5:], true
	case n >= 13 && n <= 19 && len(groups) > 1:
		return digits, true
	}
	return "", false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool { return isDigit(c) || (c|0x20) >= 'a' && (c|0x20) <= 'z' }

// fusedSSNPrefixes are the letters a speech model writes, glued onto the
// digits, when it hears "S S N" read out before a number: mined from the T6
// transcripts (#5071). "Assess N307-47-8317", "This is N008952895" and
// "SSN008952895" are SSNs whose label the model fused onto the number; any
// other letters glued to digits ("A123456789", "SN123456789") stay a word.
var fusedSSNPrefixes = map[string]bool{"SSN": true, "N": true}

// fusedSSNLabel reports where a fused "S S N" label starts, for a run
// [start, end) glued on its left to letters and not on its right: the letters
// must be a whole word (nothing alphanumeric before them) and one of
// fusedSSNPrefixes, exactly as written.
func fusedSSNLabel(text string, start, end int) (int, bool) {
	if end < len(text) && isAlnum(text[end]) {
		return 0, false
	}
	from := start
	for from > 0 && isLetter(text[from-1]) {
		from--
	}
	if from == start || (from > 0 && isAlnum(text[from-1])) {
		return 0, false
	}
	return from, fusedSSNPrefixes[text[from:start]]
}

func isLetter(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }
