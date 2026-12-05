// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// worstCaseShapes are transcripts, each filled to MaxTranscriptBytes, shaped
// to defeat a matcher that restarts from every token (#5072): long runs that
// never qualify (written digits only), runs that do, "hundred" forms whose
// look-ahead chains through the whole text, and dotted chains with no "at".
var worstCaseShapes = []struct{ name, unit string }{
	{"spaced written digits", "7 "},
	{"written SSN-shaped groups", "774-43-0336 "},
	{"written digits and commas", "7, "},
	{"written digits and dashes", "7-"},
	{"spoken digits", "seven "},
	{"spoken digits and commas", "seven, "},
	{"hundred forms", "four hundred twelve "},
	{"written dotted chain", "x."},
	{"spoken dotted chain", "x dot "},
	{"dotted chain of numbers", "7."},
	{"repeat words", "double "},
	{"weak zeros", "oh "},
}

func fill(unit string) string {
	return strings.Repeat(unit, MaxTranscriptBytes/len(unit))
}

// withBudget runs f, the whole body of the (sub)test t, in a child copy of
// the test binary, and fails t if f has not finished within budget: a
// quadratic regression on these inputs runs for minutes. Only f is timed,
// inside the child, so starting the process (about a second under -race)
// is not charged to the budget. On a cut-off the child fails and exits,
// taking f's goroutine with it, so nothing goes on running (or allocating)
// in this process. f reports through t in the child: a failure there fails
// t here with its output.
func withBudget(t *testing.T, budget time.Duration, f func()) {
	t.Helper()
	if os.Getenv(budgetChildEnv) == t.Name() {
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			f()
		}()
		select {
		case <-done:
			t.Logf("%v", time.Since(start).Round(time.Millisecond))
		case <-time.After(budget):
			// The process exits when this test ends; f's goroutine with it.
			t.Fatalf("did not finish within %v on a %d-byte transcript (#5072)", budget, MaxTranscriptBytes)
		}
		return
	}
	parts := strings.Split(t.Name(), "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(p) + "$"
	}
	// The child bounds itself (-test.timeout) and is killed at the same
	// bound if it does not, so it cannot outlive a parent that dies on its
	// own -timeout. The bound is the budget plus room to start a process.
	limit := budget + budgetChildStart
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run="+strings.Join(parts, "/"), "-test.count=1", "-test.v",
		"-test.timeout="+limit.String())
	cmd.Env = append(os.Environ(), budgetChildEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	switch {
	case ctx.Err() != nil:
		t.Fatalf("the child did not finish within %v (a budget of %v plus %v to start)", limit, budget, budgetChildStart)
	case err != nil:
		t.Fatalf("%v\n%s", err, out)
	case !strings.Contains(string(out), "--- PASS: "+t.Name()):
		t.Fatalf("the child did not run %s:\n%s", t.Name(), out)
	}
}

// budgetChildStart is the room the parent leaves a child to start and exit,
// on top of the budget the child holds f to.
const budgetChildStart = 30 * time.Second

// budgetChildEnv names, in a child withBudget started, the test it runs.
const budgetChildEnv = "TRANSCRIBE_BUDGET_CHILD"

// normalizeBudget is far above what linear work on 64 KiB costs (about a
// millisecond on a laptop, so even a loaded CI runner has a wide margin) and
// far below what the restart-from-every-token matcher costs: about 4 s for
// 16 KiB of spaced digits, so about a minute for 64 KiB.
const normalizeBudget = 2 * time.Second

// Every reading of a transcript at the size limit is computed within a fixed
// budget, whatever its shape (#5072).
func TestNormalizeIsLinearOnWorstCaseTranscripts(t *testing.T) {
	for _, sh := range worstCaseShapes {
		text := fill(sh.unit)
		var everySpace []int
		for i := 0; i < len(text); i++ {
			if text[i] == ' ' {
				everySpace = append(everySpace, i)
			}
		}
		t.Run(sh.name, func(t *testing.T) {
			withBudget(t, normalizeBudget, func() {
				Normalize(text, "en")
				NormalizeSplit(text, "en", nil)
				NormalizeSplit(text, "en", everySpace)
			})
		})
	}
}

// The whole scan (every reading, the digit-run readings and the per-type
// rescans) is bounded the same way: a detector that finds nothing makes the
// scan's cost the readings' cost.
func TestScanIsLinearOnWorstCaseTranscripts(t *testing.T) {
	none := func(context.Context, string) ([]Finding, error) { return nil, nil }
	for _, sh := range worstCaseShapes {
		speech := Speech{Text: fill(sh.unit), Language: "en"}
		t.Run(sh.name, func(t *testing.T) {
			withBudget(t, 2*normalizeBudget, func() {
				if _, err := Scan(context.Background(), speech, none); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

func BenchmarkNormalizeWorstCase(b *testing.B) {
	for _, sh := range worstCaseShapes {
		text := fill(sh.unit)
		b.Run(sh.name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				Normalize(text, "en")
				NormalizeSplit(text, "en", nil)
			}
		})
	}
}

// unitStarts answers matchUnit's question without reading the unit, so it
// must give matchUnit's answer for every token and the token after it.
func TestUnitStartsAgreesWithMatchUnit(t *testing.T) {
	words := []string{"", "7", "12", "four", "Four", "zero", "oh", "o", "OH", "double", "triple",
		"eleven", "forty", "ninety", "hundred", "and", "dash", "at", "dot", "x", "-", ",", ".", " ", "  "}
	n := 0
	for _, a := range words {
		for _, b := range words {
			for _, c := range words {
				for _, sep := range []string{"", " "} {
					toks := tokenize(a + sep + b + sep + c)
					for i := 0; i <= len(toks); i++ {
						_, _, want := matchUnit(toks, i)
						if got := unitStarts(toks, i); got != want {
							t.Fatalf("%q at token %d: unitStarts %v, matchUnit %v", a+sep+b+sep+c, i, got, want)
						}
						n++
					}
				}
			}
		}
	}
	t.Logf("%d positions", n)
}

// maxAllocsPerByte bounds the allocations of both readings of a worst-case
// transcript: about 2 per byte when every token is read a bounded number of
// times, and about 1000 per byte when a look-ahead chains through the text
// (#5072: each "four hundred twelve" asked about the next one). A time budget
// cannot see that case at 64 KiB (about 2 s); this count cannot miss it.
const maxAllocsPerByte = 8

func TestNormalizeAllocatesLinearly(t *testing.T) {
	shapes := append([]struct{ name, unit string }{{"hundred forms, digit rest", "one hundred one "}}, worstCaseShapes...)
	for _, sh := range shapes {
		text := fill(sh.unit)
		t.Run(sh.name, func(t *testing.T) {
			// AllocsPerRun runs f twice, hence twice the budget.
			withBudget(t, 2*normalizeBudget, func() {
				allocs := testing.AllocsPerRun(1, func() {
					Normalize(text, "en")
					NormalizeSplit(text, "en", nil)
				})
				if perByte := allocs / float64(len(text)); perByte > maxAllocsPerByte {
					t.Errorf("%.0f allocations, %.1f per byte, over %d (#5072)", allocs, perByte, maxAllocsPerByte)
				}
			})
		})
	}
}

// A table is made only when a run or a chain goes on past its first step:
// prose with no numbers or dotted names allocates neither (master R3 on
// #5087: two tables of a 64 KiB transcript's tokens are megabytes).
func TestMatcherTablesAreMadeOnlyWhenAChainNeedsThem(t *testing.T) {
	for _, c := range []struct {
		text       string
		runs, dots bool
	}{
		{"he hoped there would be stew for dinner, turnips and carrots. Then four people came.", false, false},
		{"call me at four one one one", true, false},
		{"write to john dot smith", false, true},
		{"seven", false, false},
	} {
		m := newMatcher(tokenize(c.text))
		for i := range m.toks {
			m.matchEmail(i)
			m.matchNumberRun(i)
		}
		if (m.runTails != nil) != c.runs || (m.dotTails != nil) != c.dots {
			t.Errorf("%q: run table %v, dot table %v; want %v, %v", c.text, m.runTails != nil, m.dotTails != nil, c.runs, c.dots)
		}
	}
}
