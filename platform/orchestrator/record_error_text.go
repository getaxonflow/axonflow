// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	sharedpolicy "axonflow/platform/shared/policy"
)

// A FAILED REQUEST'S ERROR TEXT NEVER KEEPS A VALUE ITS RECORD MASKED (#4726,
// master R3 rounds 1 and 2).
//
// A provider's error can quote the input it was sent: whole, JSON-escaped,
// truncated, lower-cased, with its whitespace collapsed, or one fragment of it
// (`invalid token near 'IN300...'`). Where the stored prompt masked a value
// this process's detectors cannot find in the error text (a policy pack's
// value the Agent masked; a value echoed in another shape than the one a
// detector matches), this process can still find it by KNOWING it: the query
// and the stored prompt differ exactly where a value was masked. So:
//
//  1. the tokens the record masked are derived by aligning the two texts
//     (recordMaskedTokens);
//  2. a masked token that is one run of letters and digits (an account number,
//     a word) is replaced wherever it stands as a whole run in the error text,
//     in any ASCII letter case (replaceMaskedRuns), and the rest of the error
//     is kept;
//  3. the error text is then compared lower-cased, de-escaped and with its
//     whitespace collapsed, and again with everything but letters and digits
//     removed: if a masked token, one of its runs of letters and digits, or
//     the first or last recordFragmentLen bytes of either could still be
//     present, the error text is not stored at all
//     (sharedpolicy.ErrorWithheldForRecord).
//
// It fails towards the record holding less: an ordinary word the record
// masked (a label, or every word of a prompt that could not be masked) is
// removed from the error text too, and an error text that shares six
// characters with one is withheld.
//
// # COST: LINEAR, AND BOUNDED (master R3 round 2, finding 1)
//
// This runs synchronously where an audit entry is enqueued, on text a client
// (the prompt) and a provider (the error) choose. The first version searched
// the error text once per masked value: 64 KB of prompt echoed by a provider
// cost 643 ms and 1.56 GB, 1 MB 97 s. Now:
//
//   - the error text is normalised ONCE per form, and every masked value is
//     looked up in ONE pass over it: the values' 4-, 5- and 6-byte keys are in
//     hash sets, and a window of each width slides over the text. The work is
//     O(len(prompt) + len(stored prompt) + len(error text)), whatever the
//     number of values;
//   - the alignment trims the common prefix and suffix in linear time and runs
//     its quadratic table (longest common subsequence over TOKENS) only when
//     the table has at most recordAlignmentMaxCells cells; past that, every
//     token between the common ends counts as masked, which is linear;
//   - three budgets, each answered with the withheld text WITHOUT scanning: a
//     prompt over recordErrorPromptMax, an error text over recordErrorTextMax,
//     more than recordErrorMaxMaskedTokens masked tokens.
//
// The audit path keeps at most auditErrorTextMax bytes of an error text in the
// first place (boundedAuditErrorText): a provider's error body is read whole
// by the provider clients (io.ReadAll in orchestrator/llm), and nothing
// bounded what reached the record.

// recordErrorRedaction replaces a masked value in an error text.
const recordErrorRedaction = "[REDACTED]"

const (
	// recordValueMinLen is the shortest masked value, in bytes, the error text
	// is held to.
	recordValueMinLen = 4
	// recordFragmentLen is the length, in bytes, of the prefix or suffix of a
	// longer masked value whose presence withholds the error text.
	recordFragmentLen = 6
	// recordAlignmentMaxCells bounds the alignment's table (4 bytes a cell).
	recordAlignmentMaxCells = 1 << 18
	// recordErrorPromptMax and recordErrorTextMax are the largest prompt and
	// error text this compares; recordErrorMaxMaskedTokens the most masked
	// tokens. Past any of them the error text is withheld without scanning.
	recordErrorPromptMax       = 1 << 20
	recordErrorTextMax         = 64 << 10
	recordErrorMaxMaskedTokens = 4096
	// auditErrorTextMax is how much of an error text an audit entry keeps.
	auditErrorTextMax = 16 << 10
)

// auditErrorTextTruncated ends an error text the audit path cut.
const auditErrorTextTruncated = " ...(error text truncated for the record)"

// auditErrorTextCutBackMax is how far back from the bound a cut may move to
// land between tokens.
const auditErrorTextCutBackMax = 256

// WHERE THE BOUND FALLS (master R3 rounds 3 and 4).
//
// A cut through a value keeps its first bytes (`IN300`, `123-`, the `123 `
// of a spaced `123 45 6789`), too few for the cleaning to recognise. So the
// bound is applied to the error text AFTER this process's mask and the
// cleaning (errorTextForRecord) have run over it: every value the record
// masked was then seen WHOLE, and is replaced, or has withheld the text. What
// remains to cut holds no masked value the cleaning recognises, and the cut
// only keeps the text tidy (it moves back to a token's start).
//
// Before the processing, capErrorTextForProcessing keeps at most
// auditErrorTextProcessMax bytes (twice what is stored), which bounds the cost
// of this process's mask and of the cleaning. Its cut can fall inside a value,
// but that tail is never stored: the stored bound cuts at least
// auditErrorTextMax bytes earlier, and a pre-cut text the processing shrank to
// within the stored bound is withheld (boundedStoredErrorText).

// auditErrorTextProcessMax is the most of an error text that is processed.
const auditErrorTextProcessMax = 2 * auditErrorTextMax

// capErrorTextForProcessing bounds the cost of processing an error text: past
// auditErrorTextProcessMax bytes it keeps that many, at a character boundary,
// and reports that it cut.
func capErrorTextForProcessing(errText string) (string, bool) {
	if len(errText) <= auditErrorTextProcessMax {
		return errText, false
	}
	cut := auditErrorTextProcessMax
	for cut > 0 && !utf8.RuneStart(errText[cut]) {
		cut--
	}
	return errText[:cut], true
}

// boundedStoredErrorText is the error text an entry stores: the processed
// text bounded (boundedAuditErrorText). A text capErrorTextForProcessing cut
// that the processing shrank to within the stored bound would store the cut
// tail, so it is withheld.
func boundedStoredErrorText(errText string, preCut bool) string {
	if preCut && len(errText) <= auditErrorTextMax && errText != "" {
		return sharedpolicy.ErrorWithheldForRecord
	}
	return boundedAuditErrorText(errText)
}

// boundedAuditErrorText is an error text at most auditErrorTextMax bytes, cut
// and marked. It changes nothing a provider returns to its caller; only what
// the record stores.
func boundedAuditErrorText(errText string) string {
	if len(errText) <= auditErrorTextMax {
		return errText
	}
	return cutErrorText(errText, auditErrorTextMax-len(auditErrorTextTruncated))
}

// cutErrorText cuts errText at or before limit and marks it. The cut moves
// back to the start of the token it falls in (after the last whitespace),
// within auditErrorTextCutBackMax bytes; in a text with no whitespace near it,
// to the start of the run of letters and digits it falls in. An unbroken run
// longer than the window is withheld.
func cutErrorText(errText string, limit int) string {
	floor := max(0, limit-auditErrorTextCutBackMax)
	cut := -1
	for i := limit; i > floor; i-- {
		if isASCIISpace(errText[i-1]) {
			cut = i
			break
		}
	}
	if cut < 0 {
		for i := limit; i > floor; {
			for i > floor && !utf8.RuneStart(errText[i]) {
				i--
			}
			r, size := utf8.DecodeLastRuneInString(errText[:i])
			if !isRecordWordRune(r) {
				cut = i
				break
			}
			i -= size
		}
	}
	if cut < 0 {
		return sharedpolicy.ErrorWithheldForRecord
	}
	return errText[:cut] + auditErrorTextTruncated
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\t' || c == '\r' || c == '\f' || c == '\v'
}

// errorTextForRecord is errText as the record of a request stores it, where
// the request's query is stored as record and the two differ.
func errorTextForRecord(errText, forwarded, record string) string {
	if errText == "" || forwarded == record {
		return errText
	}
	if len(forwarded) > recordErrorPromptMax || len(record) > recordErrorPromptMax || len(errText) > recordErrorTextMax {
		return sharedpolicy.ErrorWithheldForRecord
	}
	masked, within := recordMaskedTokens(forwarded, record)
	if !within {
		return sharedpolicy.ErrorWithheldForRecord
	}
	if len(masked) == 0 {
		return errText
	}
	values := newRecordMaskedValues(masked)
	out := values.replaceRuns(errText)
	if values.mayRemainIn(out) {
		return sharedpolicy.ErrorWithheldForRecord
	}
	return out
}

// recordMaskedTokens are the whitespace-delimited tokens of forwarded that the
// alignment of the two texts leaves without a partner in record: what the
// record masked. For a record that is the withheld text, every token of
// forwarded is one. within is false when there are more than
// recordErrorMaxMaskedTokens of them.
func recordMaskedTokens(forwarded, record string) (masked []string, within bool) {
	a := strings.Fields(forwarded)
	var at []int
	if record == sharedpolicy.PromptWithheldForRecord {
		masked = a
		at = make([]int, len(a))
		for i := range a {
			at[i] = i
		}
	} else {
		masked, at = unalignedTokens(a, strings.Fields(record))
	}
	if len(masked) > recordErrorMaxMaskedTokens {
		return masked, false
	}
	return append(masked, maskedTokenPairs(masked, at)...), true
}

// maskedTokenPairs are the adjacent masked tokens, joined by a space, where
// one of the two is shorter than recordValueMinLen and either holds a digit:
// the parts of a value written with spaces in it (`123 45 6789`, a card in
// groups of four), each too short to be held to alone (master R3 round 4). A
// pair is held to like a token, so `123 45` in an error text withholds it.
// Pairs of ordinary words (no digit) are not added: a record that masked a
// whole sentence would otherwise withhold every error that shares a phrase
// with it.
func maskedTokenPairs(masked []string, at []int) []string {
	var out []string
	for i := 0; i+1 < len(masked); i++ {
		if at[i+1] != at[i]+1 {
			continue
		}
		x, y := masked[i], masked[i+1]
		if len(x) >= recordValueMinLen && len(y) >= recordValueMinLen {
			continue
		}
		if strings.IndexFunc(x+y, unicode.IsDigit) < 0 {
			continue
		}
		out = append(out, x+" "+y)
	}
	return out
}

// unalignedTokens are the tokens of a with no partner in b under a longest
// common subsequence alignment, after the common prefix and suffix. The
// prefix and suffix are trimmed in O(len(a)+len(b)); the table over what is
// left is O(len(a)*len(b)) and is built only within recordAlignmentMaxCells.
// Past that every remaining token of a is returned, which names more tokens
// as masked, never fewer.
func unalignedTokens(a, b []string) ([]string, []int) {
	off := 0
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a, b = a[1:], b[1:]
		off++
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	if len(a) == 0 {
		return nil, nil
	}
	all := func(from int) ([]string, []int) {
		at := make([]int, len(a)-from)
		for k := range at {
			at[k] = off + from + k
		}
		return a[from:], at
	}
	if len(b) == 0 || (len(a)+1)*(len(b)+1) > recordAlignmentMaxCells {
		return all(0)
	}
	w := len(b) + 1
	table := make([]int32, (len(a)+1)*w)
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			switch {
			case a[i] == b[j]:
				table[i*w+j] = table[(i+1)*w+j+1] + 1
			case table[(i+1)*w+j] >= table[i*w+j+1]:
				table[i*w+j] = table[(i+1)*w+j]
			default:
				table[i*w+j] = table[i*w+j+1]
			}
		}
	}
	var out []string
	var at []int
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			i, j = i+1, j+1
		case table[(i+1)*w+j] >= table[i*w+j+1]:
			out = append(out, a[i])
			at = append(at, off+i)
			i++
		default:
			j++
		}
	}
	rest, restAt := all(i)
	return append(out, rest...), append(at, restAt...)
}

// recordMaskedValues is what the error text is held to, as sets, so that one
// pass over the error text answers for every value at once.
type recordMaskedValues struct {
	// runs are the masked tokens that are ONE run of letters and digits once
	// their surrounding punctuation is dropped, lower-cased (ASCII): replaced
	// where they stand as a whole run in the error text.
	runs map[string]struct{}
	// keys[n] holds, for n = recordValueMinLen .. recordFragmentLen, the
	// n-byte keys of the values in their compared form: a value of exactly n
	// bytes for n below recordFragmentLen, and for recordFragmentLen the first
	// and last recordFragmentLen bytes of every value at least that long.
	keys [recordFragmentLen + 1]map[string]struct{}
	// squeezed holds the same recordFragmentLen-byte keys of every value with
	// everything but its letters and digits removed (`123-45-6789` as
	// `123456789`), compared against the error text squeezed the same way, so a
	// value echoed with other separators (`123 45 6789`, wrapped over a line)
	// is seen.
	squeezed map[string]struct{}
}

func isRecordWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// newRecordMaskedValues builds the sets from the masked tokens. Each token is
// held to as written, without its surrounding punctuation, and as each run of
// letters and digits inside it (so `("IN30012345678901"),` is found as
// `IN30012345678901`).
func newRecordMaskedValues(masked []string) *recordMaskedValues {
	v := &recordMaskedValues{runs: map[string]struct{}{}, squeezed: map[string]struct{}{}}
	for n := recordValueMinLen; n <= recordFragmentLen; n++ {
		v.keys[n] = map[string]struct{}{}
	}
	notWord := func(r rune) bool { return !isRecordWordRune(r) }
	for _, tok := range masked {
		v.hold(normaliseForRecordComparison(tok))
		core := strings.TrimFunc(tok, notWord)
		lower := asciiLower(core)
		v.hold(normaliseForRecordComparison(core))
		if len(lower) >= recordValueMinLen && strings.IndexFunc(lower, notWord) < 0 {
			v.runs[lower] = struct{}{}
		} else {
			for _, run := range strings.FieldsFunc(strings.ToLower(core), notWord) {
				v.hold(run)
			}
		}
		if sq := squeezeToWordRunes(strings.ToLower(core)); len(sq) >= recordFragmentLen {
			v.squeezed[sq[:recordFragmentLen]] = struct{}{}
			v.squeezed[sq[len(sq)-recordFragmentLen:]] = struct{}{}
		}
	}
	return v
}

// hold adds one value, in its compared form, to the key sets.
func (v *recordMaskedValues) hold(value string) {
	switch n := len(value); {
	case n < recordValueMinLen:
	case n < recordFragmentLen:
		v.keys[n][value] = struct{}{}
	default:
		v.keys[recordFragmentLen][value[:recordFragmentLen]] = struct{}{}
		v.keys[recordFragmentLen][value[n-recordFragmentLen:]] = struct{}{}
	}
}

// replaceRuns replaces, in ONE pass over text, every run of letters and
// digits that is a masked value, compared without regard to ASCII letter case.
// A backslash escape (a backslash and the character after it, or the six
// bytes of a unicode escape) is not part of a run, so a value that follows one
// in a JSON-escaped echo is still a whole run.
func (v *recordMaskedValues) replaceRuns(text string) string {
	if len(v.runs) == 0 {
		return text
	}
	lower := asciiLower(text)
	var out strings.Builder
	last := 0
	flush := func(start, end int) {
		if end-start < recordValueMinLen {
			return
		}
		if _, ok := v.runs[lower[start:end]]; ok {
			out.WriteString(text[last:start])
			out.WriteString(recordErrorRedaction)
			last = end
		}
	}
	start := -1
	for i := 0; i < len(text); {
		if text[i] == '\\' && i+1 < len(text) {
			if start >= 0 {
				flush(start, i)
				start = -1
			}
			if text[i+1] == 'u' && i+6 <= len(text) {
				i += 6
			} else {
				i += 2
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if isRecordWordRune(r) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			flush(start, i)
			start = -1
		}
		i += size
	}
	if start >= 0 {
		flush(start, len(text))
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

// mayRemainIn reports whether text, normalised once and squeezed once, still
// holds a key of a masked value: one window of each width slides over it, each
// step one set lookup.
func (v *recordMaskedValues) mayRemainIn(text string) bool {
	norm := normaliseForRecordComparison(text)
	for n := recordValueMinLen; n <= recordFragmentLen; n++ {
		if containsKey(norm, n, v.keys[n]) {
			return true
		}
	}
	return containsKey(squeezeToWordRunes(norm), recordFragmentLen, v.squeezed)
}

// containsKey reports whether any n-byte window of s is in keys.
func containsKey(s string, n int, keys map[string]struct{}) bool {
	if len(keys) == 0 {
		return false
	}
	for i := 0; i+n <= len(s); i++ {
		if _, ok := keys[s[i:i+n]]; ok {
			return true
		}
	}
	return false
}

// squeezeToWordRunes is s with everything but its letters and digits removed.
func squeezeToWordRunes(s string) string {
	return strings.Map(func(r rune) rune {
		if isRecordWordRune(r) {
			return r
		}
		return -1
	}, s)
}

// asciiLower lower-cases the ASCII letters of s and leaves every other byte,
// so offsets in the result are offsets in s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// normaliseForRecordComparison is s with its backslash escapes resolved (to
// three levels, for an error that quotes an error), lower-cased, and every
// run of whitespace one space. Each step is one pass over s.
func normaliseForRecordComparison(s string) string {
	for i := 0; i < 3 && strings.Contains(s, `\`); i++ {
		s = resolveEscapes(s)
	}
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// resolveEscapes resolves one level of JSON-style backslash escapes: \uXXXX to
// its character, \n \r \t \b \f to a space, and any other escaped character to
// itself.
func resolveEscapes(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			out.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case 'n', 'r', 't', 'b', 'f':
			out.WriteByte(' ')
		case 'u':
			if i+4 < len(s) {
				if r, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					out.WriteRune(rune(r))
					i += 4
					continue
				}
			}
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}
