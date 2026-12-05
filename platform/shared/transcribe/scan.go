// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// THE TRANSCRIPT SCAN (ADR-077 sections 4 and 5), one implementation for both
// planes: the orchestrator's audio items (/api/v1/process) and the agent's
// voice route (/api/v1/decide/voice). A plane supplies the Detector (the
// organization's enabled text PII detectors, through the shared policy
// engine); Scan runs it over every reading of what was said, maps each
// finding onto the written transcript and builds the redacted form.
//
// CUSTODY. A Finding carries no matched text, and no error Scan returns
// carries transcript text. The transcript is not persisted and not emitted:
// only the redacted form leaves Scan. The byte copies Scan owns (the
// per-pass buffers in scanAll) are wiped once read. A Go string cannot be
// wiped, so the transcript's string copies (the caller's, the normalized
// forms, the text handed to the detector) live until the garbage collector
// reclaims them; nothing here claims otherwise.

// Finding is one PII finding in a transcript: its type (the policy id), the
// marker that replaces it and where it lies in the text that was scanned.
type Finding struct {
	Type       string
	Redacted   string
	Confidence float64
	StartIndex int
	EndIndex   int
}

// Detector scans one text. It returns ErrScanNotRun (wrapped) when it could
// not scan, and never a partial answer.
type Detector func(ctx context.Context, text string) ([]Finding, error)

// ErrScanNotRun reports that a transcript was NOT scanned. A caller must read
// it as "unknown", never as "no PII".
var ErrScanNotRun = errors.New("transcribe: the transcript was not scanned for PII")

// Scanned is a scan's outcome: every finding (on the written transcript, its
// normalized forms and the dropped segments) and the written transcript with
// each located finding replaced by "[redacted:<type>]".
type Scanned struct {
	Findings   []Finding
	Redacted   string
	Normalized bool
}

// Types are the distinct finding types, sorted.
func (s Scanned) Types() []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range s.Findings {
		if !seen[f.Type] {
			seen[f.Type] = true
			out = append(out, f.Type)
		}
	}
	sort.Strings(out)
	return out
}

// Scan scans a checked answer with detector, over the written transcript and
// its normalized forms, and redacts it. Any reading that could not be scanned
// fails the whole scan: half a scan is not a scan.
func Scan(ctx context.Context, speech Speech, detector Detector) (Scanned, error) {
	if detector == nil {
		return Scanned{}, fmt.Errorf("%w: no detector", ErrScanNotRun)
	}
	normalized := Normalize(speech.Text, speech.Language)
	findings, spans, err := scan(ctx, detector, speech, normalized)
	if err != nil {
		if !errors.Is(err, ErrScanNotRun) {
			err = fmt.Errorf("%w: %v", ErrScanNotRun, err)
		}
		return Scanned{}, err
	}
	return Scanned{Findings: findings, Redacted: redact(speech.Text, spans), Normalized: normalized.Changed}, nil
}

// span is a stretch of the written transcript a finding covers.
type span struct {
	start, end int
	typ        string
}

// maxScanPasses bounds scanAll: a transcript is at most 64 KiB, and a pass
// that finds something masks at least one byte, but a bound keeps a detector
// that misbehaves from looping. Exceeding it is a scan that did not finish.
const maxScanPasses = 64

// scanAll finds EVERY occurrence of PII in text. The policy engine reports
// one match per detector per evaluation (its first), so the text is scanned
// again until a pass finds nothing new.
//
// The rescan is PER TYPE: for each type the first pass found, the text is
// rescanned with only that type's found spans blanked (same length, so
// offsets hold), taking that type's fresh findings, until there are none.
// Blanking every type's spans at once let a weaker rule hide a stronger one: a
// phone number matched inside the SECOND card of a transcript was blanked
// before the card rule, which reports only its first match, ever saw that
// card (runtime-e2e 4976 T1). Every type with any match is found by the first
// pass, so no type is missed.
//
// A finding wholly inside a LONGER finding of another type is the longer one's
// (the phone number inside a card is the card) and is dropped; its text is
// redacted all the same. A finding whose offsets do not locate it in the text
// covers the whole text, and is never taken as containing another.
func scanAll(ctx context.Context, detector Detector, text string) ([]Finding, error) {
	passes := 0
	detect := func(t []byte) ([]Finding, error) {
		if passes >= maxScanPasses {
			return nil, fmt.Errorf("%w: findings did not settle after %d passes", ErrScanNotRun, maxScanPasses)
		}
		passes++
		return detector(ctx, string(t))
	}
	buf := []byte(text)
	first, err := detect(buf)
	wipe(buf)
	if err != nil {
		return nil, err
	}
	var types []string
	seen := map[string]bool{}
	for _, f := range first {
		if !seen[f.Type] {
			seen[f.Type] = true
			types = append(types, f.Type)
		}
	}

	var all []Finding
	var located []bool
	for _, typ := range types {
		masked := []byte(text)
		err := scanType(detect, typ, first, masked, &all, &located)
		wipe(masked)
		if err != nil {
			return nil, err
		}
	}
	return dropContainedFindings(all, located), nil
}

// wipe zeroes a byte copy of transcript text this file owns.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	scanBufferWiped(b)
}

// scanBufferWiped sees each owned buffer after its wipe; a variable so a test
// can check that every one is zero.
var scanBufferWiped = func([]byte) {}

// scanType finds every occurrence of typ: it blanks each finding in masked and
// scans again until no new finding of typ appears. Findings are appended to
// all, each with whether its offsets located it.
func scanType(detect func([]byte) ([]Finding, error), typ string, first []Finding, masked []byte,
	all *[]Finding, located *[]bool) error {
	take := func(found []Finding) int {
		fresh := 0
		for _, f := range found {
			if f.Type != typ {
				continue
			}
			s, e := f.StartIndex, f.EndIndex
			ok := s >= 0 && e <= len(masked) && s < e
			if !ok {
				s, e = 0, len(masked)
			}
			if strings.TrimSpace(string(masked[s:e])) == "" {
				continue // already blanked
			}
			for k := s; k < e; k++ {
				masked[k] = ' '
			}
			f.StartIndex, f.EndIndex = s, e
			*all = append(*all, f)
			*located = append(*located, ok)
			fresh++
		}
		return fresh
	}
	if take(first) == 0 {
		return nil
	}
	for {
		found, err := detect(masked)
		if err != nil {
			return err
		}
		if take(found) == 0 {
			return nil
		}
	}
}

// dropContainedFindings drops each finding that lies wholly inside a longer,
// located finding of another type.
func dropContainedFindings(all []Finding, located []bool) []Finding {
	out := make([]Finding, 0, len(all))
	for i, f := range all {
		contained := false
		for j, g := range all {
			if i == j || !located[j] || g.Type == f.Type {
				continue
			}
			if g.StartIndex <= f.StartIndex && f.EndIndex <= g.EndIndex && g.EndIndex-g.StartIndex > f.EndIndex-f.StartIndex {
				contained = true
				break
			}
		}
		if !contained {
			out = append(out, f)
		}
	}
	return out
}

// scan runs the PII detector, every occurrence, over each reading of what was
// said, and maps each finding onto the written transcript:
//
//   - the written transcript;
//   - the normalized form (spoken numbers and addresses written as the
//     detectors read them), when it differs;
//   - the split normalized form (a comma or a segment break ends a number, so
//     a card is not fused with the numbers said after it), when it differs;
//   - the digit-run reading (digitRuns) of the written transcript and of the
//     split form, when it differs: a number the model punctuated its own way,
//     regrouped as an SSN or a card reads, never across a segment break (so
//     never of the unsplit form, which joins across them). Only
//     DigitRunTypes are taken from it, validator-gated, at their confidence;
//   - each segment the no-speech threshold dropped, in all of those forms. Its
//     findings count; it has no place in the written transcript, which never
//     carries it, so it adds no span.
//
// Any scan that did not run is an error: half a scan is not a scan.
func scan(ctx context.Context, detector Detector, speech Speech, n Normalized) ([]Finding, []span, error) {
	written := speech.Text
	var findings []Finding
	var spans []span
	add := func(f Finding, s, e int, located bool) {
		findings = append(findings, Finding{Type: f.Type, Redacted: "[redacted:" + f.Type + "]",
			Confidence: f.Confidence, StartIndex: s, EndIndex: e})
		if located {
			spans = append(spans, span{s, e, f.Type})
		}
	}
	raw, err := scanAll(ctx, detector, written)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range raw {
		add(f, f.StartIndex, f.EndIndex, true)
	}
	forms := []Normalized{}
	if n.Changed {
		forms = append(forms, n)
	}
	split := NormalizeSplit(written, speech.Language, speech.Breaks)
	if split.Changed && (!n.Changed || split.Text != n.Text) {
		forms = append(forms, split)
	}
	for _, form := range forms {
		more, err := scanAll(ctx, detector, form.Text)
		if err != nil {
			return nil, nil, err
		}
		for _, f := range more {
			s, e, ok := form.Original(f.StartIndex, f.EndIndex)
			if !ok {
				s, e = 0, len(written)
			}
			add(f, s, e, true)
		}
	}
	// The digit-run readings: of the written transcript and of the split
	// form, each mapped back through its base onto the written transcript.
	bases := []Normalized{identity(written)}
	if split.Changed {
		bases = append(bases, split)
	}
	for _, base := range bases {
		runs := digitRuns(base.Text, breakIn(base, written, speech.Breaks))
		if !runs.Changed {
			continue
		}
		more, err := scanAll(ctx, detector, runs.Text)
		if err != nil {
			return nil, nil, err
		}
		for _, f := range more {
			if !takeDigitRunFinding(f) {
				continue
			}
			s, e, ok := runs.Original(f.StartIndex, f.EndIndex)
			if ok && base.Changed {
				s, e, ok = base.Original(s, e)
			}
			if !ok {
				s, e = 0, len(written)
			}
			add(f, s, e, true)
		}
	}
	for _, d := range speech.Dropped {
		texts := []string{d}
		if dn := Normalize(d, speech.Language); dn.Changed {
			texts = append(texts, dn.Text)
		}
		ds := NormalizeSplit(d, speech.Language, nil)
		if ds.Changed {
			texts = append(texts, ds.Text)
		}
		for _, text := range texts {
			more, err := scanAll(ctx, detector, text)
			if err != nil {
				return nil, nil, err
			}
			for _, f := range more {
				add(f, 0, 0, false)
			}
		}
		// Its digit-run readings: of the segment and of its split form.
		runBases := []Normalized{identity(d)}
		if ds.Changed {
			runBases = append(runBases, ds)
		}
		for _, base := range runBases {
			runs := digitRuns(base.Text, breakIn(base, d, nil))
			if !runs.Changed {
				continue
			}
			more, err := scanAll(ctx, detector, runs.Text)
			if err != nil {
				return nil, nil, err
			}
			for _, f := range more {
				if takeDigitRunFinding(f) {
					add(f, 0, 0, false)
				}
			}
		}
	}
	return findings, spans, nil
}

// breakIn reports, for each byte offset of base's text, whether it stands for
// a pause the digit-run reading must not join across: one of the written
// transcript's segment breaks, or a comma the split form turned into a space.
func breakIn(base Normalized, written string, breaks []int) func(int) bool {
	if !base.Changed && len(breaks) == 0 {
		return nil // the written transcript, with no breaks: its commas are not separators
	}
	return func(at int) bool {
		s, e, ok := base.Original(at, at+1)
		if !ok {
			return false
		}
		for _, b := range breaks {
			if s <= b && b < e {
				return true
			}
		}
		return strings.Contains(written[s:e], ",")
	}
}

// redact replaces every span of the written transcript with its marker;
// overlapping spans merge, and the merged marker names the first type.
func redact(text string, spans []span) string {
	if len(spans) == 0 {
		return text
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	at := 0
	for i := 0; i < len(spans); {
		cur := spans[i]
		j := i + 1
		for j < len(spans) && spans[j].start < cur.end {
			if spans[j].end > cur.end {
				cur.end = spans[j].end
			}
			j++
		}
		if cur.start > at {
			b.WriteString(text[at:cur.start])
		}
		if cur.end > at {
			fmt.Fprintf(&b, "[redacted:%s]", cur.typ)
			at = cur.end
		}
		i = j
	}
	if at < len(text) {
		b.WriteString(text[at:])
	}
	return b.String()
}
