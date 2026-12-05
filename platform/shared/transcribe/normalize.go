// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Normalize writes a transcript the way the text PII detectors expect to read
// it (ADR-077 section 5). The detectors are patterns over written forms, and
// speech arrives as words: "four one one one ..." passes every card pattern.
// Both forms are scanned by the caller, the transcript as the model wrote it
// and this one; a finding in either counts, and Original maps a finding here
// back to the written text for redaction.
//
// Rules, English only in version 1 (any other language comes back unchanged):
//
//   - a run of spoken numbers becomes digits: "four one one one" is 4111,
//     "forty one eleven" is 4111, "double four" is 44, "oh" is 0 inside a run,
//     "eight hundred" is 800 and "four hundred twelve" is 412;
//   - inside such a run "dash" and "hyphen" are "-", "slash" is "/", and the
//     word "space" is a space; plain whitespace and commas between spoken
//     numbers are dropped, because a number read out digit by digit is one
//     number;
//   - a run is rewritten only if it yields at least two digits and at least
//     one of its parts was spoken, so "four people" and "one moment" stay as
//     they are;
//   - "at" and "dot" between words, when what follows "at" has at least one
//     "dot", form an e-mail address: "john dot smith at example dot com" is
//     john.smith@example.com.
//
// Joining across commas has a cost: a card read out and followed, after a
// comma, by more numbers ("... one, oh nine, two seven") becomes one run too
// long for a card detector. NormalizeSplit is the other reading; a caller
// scans both and counts a finding in either.
func Normalize(text, language string) Normalized {
	return normalize(text, language, false, nil)
}

// NormalizeSplit is Normalize where a comma, and the space at each offset in
// breaks (the segment breaks Check reports in Speech.Breaks), end a run
// instead of joining it; each is written as a space. A number spoken across a
// pause is read both ways only by scanning both forms.
func NormalizeSplit(text, language string, breaks []int) Normalized {
	return normalize(text, language, true, breaks)
}

func normalize(text, language string, split bool, breaks []int) Normalized {
	if language != "en" || text == "" {
		return identity(text)
	}
	toks := tokenize(text)
	if split {
		toks = markBreaks(toks, breaks)
	}
	m := newMatcher(toks)
	var out []piece
	changed := false
	for i := 0; i < len(toks); {
		if ps, next, ok := m.matchEmail(i); ok {
			out = append(out, ps...)
			changed = true
			i = next
			continue
		}
		if ps, next, ok := m.matchNumberRun(i); ok {
			out = append(out, ps...)
			changed = true
			i = next
			continue
		}
		t := toks[i]
		out = append(out, piece{text: t.text, start: t.start, end: t.end})
		i++
	}
	if !changed {
		return identity(text)
	}
	var b strings.Builder
	at := 0
	for k := range out {
		out[k].at = at
		b.WriteString(out[k].text)
		at += len(out[k].text)
	}
	return Normalized{Text: b.String(), Changed: true, pieces: out, original: text}
}

// Normalized is a transcript written for detection.
type Normalized struct {
	// Text is the normalized form.
	Text string
	// Changed is false when Text is the input unchanged.
	Changed bool

	pieces   []piece
	original string
}

// piece is one stretch of Text (at, len(text)) and the bytes of the original
// it came from ([start, end)).
type piece struct {
	text       string
	at         int
	start, end int
}

func identity(text string) Normalized {
	return Normalized{Text: text, pieces: []piece{{text: text, at: 0, start: 0, end: len(text)}}, original: text}
}

// Original maps the byte range [start, end) of Text to the smallest range of
// the original transcript covering every piece it touches, so redacting that
// range removes everything the finding was built from. ok is false for a range
// outside Text or an empty one.
func (n Normalized) Original(start, end int) (int, int, bool) {
	if start < 0 || end > len(n.Text) || start >= end {
		return 0, 0, false
	}
	if !n.Changed {
		return start, end, true
	}
	lo, hi, found := 0, 0, false
	for _, p := range n.pieces {
		pEnd := p.at + len(p.text)
		if pEnd <= start || p.at >= end {
			continue
		}
		if !found || p.start < lo {
			lo = p.start
		}
		if !found || p.end > hi {
			hi = p.end
		}
		found = true
	}
	return lo, hi, found
}

// ---------------------------------------------------------------------------
// Tokens.

type tokKind int

const (
	tokWord  tokKind = iota // letters and apostrophes
	tokNum                  // ASCII digits
	tokSpace                // whitespace
	tokPunct                // any other single rune
	// tokBreak is a comma or a segment break in NormalizeSplit: written as a
	// space, crossed by no matcher.
	tokBreak
)

// markBreaks turns every comma, and every whitespace token that starts at an
// offset in breaks, into a tokBreak written as one space. Whitespace on
// either side of a break is part of it: "774, 43, 0336" is "774 43 0336",
// not "774  43  0336", which no single-separator pattern (SSN, phone) reads
// (found by the T6 recall control, ADR-077 section 10). The break keeps the
// whole span's offsets, so Original still maps a finding back to the text.
func markBreaks(toks []token, breaks []int) []token {
	at := make(map[int]bool, len(breaks))
	for _, b := range breaks {
		at[b] = true
	}
	out := make([]token, 0, len(toks))
	for _, t := range toks {
		isBreak := t.text == "," || (t.kind == tokSpace && at[t.start])
		if isBreak {
			t.kind, t.text, t.lower = tokBreak, " ", " "
		}
		if n := len(out); n > 0 {
			prev := &out[n-1]
			switch {
			case isBreak && (prev.kind == tokSpace || prev.kind == tokBreak):
				// Whitespace (or another break) before this break joins it.
				t.start = prev.start
				out[n-1] = t
				continue
			case !isBreak && t.kind == tokSpace && prev.kind == tokBreak:
				// Whitespace after a break joins it.
				prev.end = t.end
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

type token struct {
	kind       tokKind
	text       string
	lower      string
	start, end int
}

func tokenize(s string) []token {
	var toks []token
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		j := i + w
		var kind tokKind
		switch {
		case unicode.IsLetter(r):
			kind = tokWord
			for j < len(s) {
				r2, w2 := utf8.DecodeRuneInString(s[j:])
				if !unicode.IsLetter(r2) && r2 != '\'' && r2 != '’' {
					break
				}
				j += w2
			}
		case r >= '0' && r <= '9':
			kind = tokNum
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
		case unicode.IsSpace(r):
			kind = tokSpace
			for j < len(s) {
				r2, w2 := utf8.DecodeRuneInString(s[j:])
				if !unicode.IsSpace(r2) {
					break
				}
				j += w2
			}
		default:
			kind = tokPunct
		}
		toks = append(toks, token{kind: kind, text: s[i:j], lower: strings.ToLower(s[i:j]), start: i, end: j})
		i = j
	}
	return toks
}

// skipSpace returns the index of the first non-space token at or after i.
func skipSpace(toks []token, i int) int {
	for i < len(toks) && toks[i].kind == tokSpace {
		i++
	}
	return i
}

// ---------------------------------------------------------------------------
// Numbers.

var unitWords = map[string]int{
	"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4,
	"five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
}

// weakZero words read as 0 only between other numbers.
var weakZero = map[string]bool{"oh": true, "o": true}

var teenWords = map[string]int{
	"ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
	"fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
}

var tensWords = map[string]int{
	"twenty": 2, "thirty": 3, "forty": 4, "fifty": 5,
	"sixty": 6, "seventy": 7, "eighty": 8, "ninety": 9,
}

var repeatWords = map[string]int{"double": 2, "triple": 3}

var separatorWords = map[string]string{"dash": "-", "hyphen": "-", "slash": "/", "space": " "}

// unit is one number in a run: its digits and the original bytes it spans.
type unit struct {
	digits     string
	spoken     bool
	weak       bool
	start, end int
}

// matchUnit reads one number starting at toks[i]: a written number, a
// spoken digit, teen or tens word (with an optional unit after a tens word),
// a repeat ("double four"), a "hundred" form, or a weak zero.
func matchUnit(toks []token, i int) (unit, int, bool) {
	if i >= len(toks) {
		return unit{}, i, false
	}
	t := toks[i]
	if t.kind == tokNum {
		return unit{digits: t.text, start: t.start, end: t.end}, i + 1, true
	}
	if t.kind != tokWord {
		return unit{}, i, false
	}
	w := t.lower
	if n, ok := repeatWords[w]; ok {
		j := skipSpace(toks, i+1)
		if j < len(toks) {
			d := ""
			if v, ok := unitWords[toks[j].lower]; ok && toks[j].kind == tokWord {
				d = string(rune('0' + v))
			} else if toks[j].kind == tokNum && len(toks[j].text) == 1 {
				d = toks[j].text
			} else if weakZero[toks[j].lower] {
				d = "0"
			}
			if d != "" {
				return unit{digits: strings.Repeat(d, n), spoken: true, start: t.start, end: toks[j].end}, j + 1, true
			}
		}
		return unit{}, i, false
	}
	if v, ok := unitWords[w]; ok {
		u := unit{digits: string(rune('0' + v)), spoken: true, start: t.start, end: t.end}
		// "four hundred", "four hundred twelve", "four hundred and five"
		j := skipSpace(toks, i+1)
		if j < len(toks) && toks[j].lower == "hundred" && v > 0 {
			u.end = toks[j].end
			next := j + 1
			k := skipSpace(toks, next)
			and := false
			if k < len(toks) && toks[k].lower == "and" {
				k, and = skipSpace(toks, k+1), true
			}
			// "four hundred twelve" is 412, but "eight hundred five five
			// five ..." is a phone number read digit by digit: the number
			// after "hundred" joins it only after an explicit "and", or when
			// no further number follows it.
			if rest, after, ok := matchHundredRest(toks, k); ok {
				if more := unitStarts(toks, skipGap(toks, after)); and || !more {
					u.digits += rest.digits
					u.end = rest.end
					return u, after, true
				}
			}
			u.digits += "00"
			return u, next, true
		}
		return u, i + 1, true
	}
	if under, after, ok := matchUnderHundred(toks, i); ok {
		return under, after, true
	}
	if weakZero[w] {
		return unit{digits: "0", spoken: true, weak: true, start: t.start, end: t.end}, i + 1, true
	}
	return unit{}, i, false
}

// unitStarts reports whether matchUnit(toks, i) succeeds, deciding it from
// the token at i and the one after it only. matchUnit's own look-ahead after
// "hundred" asks this instead of reading the next unit, which asked about the
// unit after that, and so on through every "four hundred twelve" of the text
// (#5072). It must agree with matchUnit; TestUnitStartsAgreesWithMatchUnit
// holds it to that.
func unitStarts(toks []token, i int) bool {
	if i >= len(toks) {
		return false
	}
	t := toks[i]
	if t.kind == tokNum {
		return true
	}
	if t.kind != tokWord {
		return false
	}
	w := t.lower
	if _, ok := repeatWords[w]; ok {
		j := skipSpace(toks, i+1)
		if j >= len(toks) {
			return false
		}
		_, unitWord := unitWords[toks[j].lower]
		return (unitWord && toks[j].kind == tokWord) ||
			(toks[j].kind == tokNum && len(toks[j].text) == 1) || weakZero[toks[j].lower]
	}
	if _, ok := unitWords[w]; ok {
		return true
	}
	if _, ok := teenWords[w]; ok {
		return true
	}
	if _, ok := tensWords[w]; ok {
		return true
	}
	return weakZero[w]
}

// matchHundredRest reads what may follow "hundred": a two-digit spoken
// number, or a single spoken digit 1 to 9 (written as two digits).
func matchHundredRest(toks []token, k int) (unit, int, bool) {
	if rest, after, ok := matchUnderHundred(toks, k); ok {
		return rest, after, true
	}
	if k < len(toks) && toks[k].kind == tokWord {
		if d, ok := unitWords[toks[k].lower]; ok && d > 0 {
			return unit{digits: "0" + string(rune('0'+d)), spoken: true, start: toks[k].start, end: toks[k].end}, k + 1, true
		}
	}
	return unit{}, k, false
}

// skipGap skips what may sit between two numbers of a run: whitespace and
// commas.
func skipGap(toks []token, i int) int {
	for i < len(toks) && (toks[i].kind == tokSpace || toks[i].text == ",") {
		i++
	}
	return i
}

// matchUnderHundred reads a two-digit spoken number: a teen word, or a tens
// word with an optional unit after it ("forty one", "forty-one").
func matchUnderHundred(toks []token, i int) (unit, int, bool) {
	if i >= len(toks) || toks[i].kind != tokWord {
		return unit{}, i, false
	}
	t := toks[i]
	if v, ok := teenWords[t.lower]; ok {
		return unit{digits: itoa2(v), spoken: true, start: t.start, end: t.end}, i + 1, true
	}
	if v, ok := tensWords[t.lower]; ok {
		u := unit{digits: string(rune('0'+v)) + "0", spoken: true, start: t.start, end: t.end}
		j := i + 1
		if j < len(toks) && (toks[j].kind == tokSpace || toks[j].text == "-") {
			k := j + 1
			if toks[j].kind == tokSpace {
				k = skipSpace(toks, j)
			}
			if k < len(toks) && toks[k].kind == tokWord {
				if d, ok := unitWords[toks[k].lower]; ok && d > 0 {
					u.digits = string(rune('0'+v)) + string(rune('0'+d))
					u.end = toks[k].end
					return u, k + 1, true
				}
			}
		}
		return u, i + 1, true
	}
	return unit{}, i, false
}

func itoa2(v int) string { return string(rune('0'+v/10)) + string(rune('0'+v%10)) }

// matcher holds what normalize has learned about a transcript's tokens, so
// that no stretch of tokens is read more than once (#5072). The main loop
// tries a match at every token, and a run (or a dotted chain) that does not
// qualify is not consumed: without these tables the next token reads the same
// run again from one place further on, which is quadratic in the run's length.
// Both tables describe what FOLLOWS a token index, which does not depend on
// where the match started, so a tail is computed once and shared by every
// start that reaches it. A table is made only when some run or chain goes on
// past its first step, so text with none (prose without numbers or dotted
// names) allocates neither.
type matcher struct {
	toks []token
	// runTails[end] is what a number run that has reached token index end
	// still collects; known is false until it is computed.
	runTails []runTail
	// dotTails[end] is the same for a dotted chain.
	dotTails []dotTail
}

func newMatcher(toks []token) *matcher {
	return &matcher{toks: toks}
}

// runTail sums the units a number run collects after a given point, and
// where the run then ends.
type runTail struct {
	units, digits, strong int
	spoken, weak, known   bool
	end                   int
}

// runStep reads the gap after a number run that has reached end (whitespace,
// commas, and at most one separator word or '-' / '/') and the unit after it.
// ok is false when the run ends at end.
func runStep(toks []token, end int) (sep string, sepStart, sepEnd int, u unit, after int, ok bool) {
	j := end
	for j < len(toks) {
		t := toks[j]
		if t.kind == tokSpace || t.text == "," {
			j++
			continue
		}
		if sep == "" {
			if s, ok := separatorWords[t.lower]; ok && t.kind == tokWord {
				sep, sepStart, sepEnd = s, t.start, t.end
				j++
				continue
			}
			if t.text == "-" || t.text == "/" {
				sep, sepStart, sepEnd = t.text, t.start, t.end
				j++
				continue
			}
		}
		break
	}
	u, after, ok = matchUnit(toks, j)
	if !ok || j == end {
		return "", 0, 0, unit{}, end, false
	}
	return sep, sepStart, sepEnd, u, after, true
}

// runTail returns what a run that has reached end still collects. It walks
// forward to the first point already known (or the run's end), then fills
// the table backwards, so each point is read once however many starts reach
// it.
func (m *matcher) runTail(end int) runTail {
	if m.runTails == nil {
		if _, _, _, _, _, ok := runStep(m.toks, end); !ok {
			return runTail{end: end, known: true}
		}
		m.runTails = make([]runTail, len(m.toks)+1)
	}
	var path []int
	var steps []unit
	at := end
	for !m.runTails[at].known {
		_, _, _, u, after, ok := runStep(m.toks, at)
		if !ok {
			m.runTails[at] = runTail{end: at, known: true}
			break
		}
		path = append(path, at)
		steps = append(steps, u)
		at = after
	}
	for k := len(path) - 1; k >= 0; k-- {
		next := m.runTails[at]
		u := steps[k]
		tail := runTail{units: next.units + 1, digits: next.digits + len(u.digits), strong: next.strong,
			spoken: next.spoken || u.spoken, weak: next.weak || u.weak, end: next.end, known: true}
		if !u.weak {
			tail.strong++
		}
		at = path[k]
		m.runTails[at] = tail
	}
	return m.runTails[end]
}

// matchNumberRun reads a maximal run of numbers starting at toks[i], joined
// by whitespace, commas or separators, and rewrites it when it qualifies.
func (m *matcher) matchNumberRun(i int) ([]piece, int, bool) {
	toks := m.toks
	first, next, ok := matchUnit(toks, i)
	if !ok {
		return nil, i, false
	}
	tail := m.runTail(next)
	units := 1 + tail.units
	digits := len(first.digits) + tail.digits
	spoken := first.spoken || tail.spoken
	weak := first.weak || tail.weak
	strong := tail.strong
	if !first.weak {
		strong++
	}
	// "oh" is a zero only among at least two other numbers: "oh, I see" and
	// "oh four people" are words.
	if !spoken || strong == 0 || (weak && strong < 2) || digits < 2 || (units == 1 && !first.spoken) {
		return nil, i, false
	}
	// It qualifies: read it again to write it. The main loop moves past it,
	// so this second reading happens once per token.
	ps := []piece{{text: first.digits, start: first.start, end: first.end}}
	end := next
	for {
		sep, sepStart, sepEnd, u, after, ok := runStep(toks, end)
		if !ok {
			break
		}
		if sep != "" {
			ps = append(ps, piece{text: sep, start: sepStart, end: sepEnd})
		}
		ps = append(ps, piece{text: u.digits, start: u.start, end: u.end})
		end = after
	}
	return ps, end, true
}

// ---------------------------------------------------------------------------
// E-mail addresses.

// atom reports whether a token can be part of an address: a word that is not
// "at" or "dot", or a written number.
func atom(t token) bool {
	return (t.kind == tokWord && t.lower != "at" && t.lower != "dot") || t.kind == tokNum
}

// dotTail is how many dots a dotted chain that has reached a given point
// still collects, and where it then ends.
type dotTail struct {
	dots, end int
	known     bool
}

// dotStep reads one (" dot " | ".") atom after a dotted chain that has
// reached end: the dot token and the index of the atom. ok is false when the
// chain ends at end.
func dotStep(toks []token, end int) (dot token, atomAt int, ok bool) {
	j := end
	if j < len(toks) && toks[j].text == "." {
		dot = toks[j]
		j++
	} else {
		k := skipSpace(toks, j)
		if k < len(toks) && toks[k].lower == "dot" && toks[k].kind == tokWord {
			dot = toks[k]
			j = skipSpace(toks, k+1)
		} else {
			return token{}, end, false
		}
	}
	if j >= len(toks) || !atom(toks[j]) {
		return token{}, end, false
	}
	return dot, j, true
}

// dotTail returns what a chain that has reached end still collects, computed
// once per point the way runTail is.
func (m *matcher) dotTail(end int) dotTail {
	if m.dotTails == nil {
		if _, _, ok := dotStep(m.toks, end); !ok {
			return dotTail{end: end, known: true}
		}
		m.dotTails = make([]dotTail, len(m.toks)+1)
	}
	var path []int
	at := end
	for !m.dotTails[at].known {
		_, j, ok := dotStep(m.toks, at)
		if !ok {
			m.dotTails[at] = dotTail{end: at, known: true}
			break
		}
		path = append(path, at)
		at = j + 1
	}
	for k := len(path) - 1; k >= 0; k-- {
		next := m.dotTails[at]
		at = path[k]
		m.dotTails[at] = dotTail{dots: next.dots + 1, end: next.end, known: true}
	}
	return m.dotTails[end]
}

// dotted reports where the chain atom ((" dot " | ".") atom)* starting at
// toks[i] ends and how many dots it holds; ok is false when toks[i] is not an
// atom.
func (m *matcher) dotted(i int) (end, dots int, ok bool) {
	if i >= len(m.toks) || !atom(m.toks[i]) {
		return i, 0, false
	}
	tail := m.dotTail(i + 1)
	return tail.end, tail.dots, true
}

// dottedPieces writes the chain that starts at toks[i] and ends at end.
func (m *matcher) dottedPieces(i, end int) []piece {
	toks := m.toks
	ps := []piece{{text: toks[i].text, start: toks[i].start, end: toks[i].end}}
	for at := i + 1; at < end; {
		dot, j, _ := dotStep(toks, at)
		ps = append(ps, piece{text: ".", start: dot.start, end: dot.end},
			piece{text: toks[j].text, start: toks[j].start, end: toks[j].end})
		at = j + 1
	}
	return ps
}

// matchEmail reads local " at " domain, where each is a dotted chain and the
// domain holds at least one dot. Pieces are written only for a match, which
// the main loop then moves past.
func (m *matcher) matchEmail(i int) ([]piece, int, bool) {
	toks := m.toks
	next, _, ok := m.dotted(i)
	if !ok {
		return nil, i, false
	}
	k := skipSpace(toks, next)
	if k >= len(toks) || toks[k].lower != "at" || toks[k].kind != tokWord {
		return nil, i, false
	}
	atTok := toks[k]
	d := skipSpace(toks, k+1)
	after, dots, ok := m.dotted(d)
	if !ok || dots == 0 {
		return nil, i, false
	}
	ps := append(m.dottedPieces(i, next), piece{text: "@", start: atTok.start, end: atTok.end})
	return append(ps, m.dottedPieces(d, after)...), after, true
}
