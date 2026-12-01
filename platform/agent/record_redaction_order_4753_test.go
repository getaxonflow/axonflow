// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"strings"
	"testing"

	sharedpolicy "axonflow/platform/shared/policy"
)

// #4753 round 3 (master R3 round 2, finding 3): A RECORD IS THE SAME EVERY TIME,
// AND WHAT ANY DETECTOR FOUND IS MASKED.
//
// The redactor applied one pattern after another in the iteration order of a Go
// map, each to the text the previous one had rewritten. On the shipped
// detectors (real Postgres) that stored `5500-0000-0000-0004` as
// `550****00-000****04` in about one run in eight, and left the second line of
// `api_key=abc compass\n: north token-value-XYZ123` readable in about seven in
// eight. A value is now masked once, from every detector's occurrences on the
// value as given (sharedpolicy maskOnce), so each input has ONE record.
func TestARecordOfOverlappingDetectionsIsTheSameEveryTime_RealPostgres(t *testing.T) {
	_ = maskWorld(t, false)
	ctx := context.Background()
	opts := sharedpolicy.EvalOptions{TenantID: maskOrg, OrgID: maskOrg, OrgScope: sharedpolicy.OrgScopePtr(maskOrg)}
	for _, c := range []struct {
		name, prompt string
		raws         []string
	}{
		{"a card number two detectors overlap on", "5500-0000-0000-0004", []string{"5500", "0000", "0004", "000"}},
		{"the card number in a sentence", "charge the card 5500-0000-0000-0004 today", []string{"5500", "0000", "0004"}},
		{"an assignment whose line ends inside a second detector's match", "api_key=abc compass\n: north token-value-XYZ123", []string{"abc", "north", "token-value-XYZ123", "XYZ123"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			seen := map[string]int{}
			for i := 0; i < 500; i++ {
				seen[promptForRecord(ctx, c.prompt, opts)]++
			}
			if len(seen) != 1 {
				t.Fatalf("500 record masks of one prompt produced %d different records: %v", len(seen), seen)
			}
			for record := range seen {
				if record == c.prompt {
					t.Fatalf("the record is the prompt as sent: %q", record)
				}
				for _, raw := range c.raws {
					if record != promptWithheldForRecord && strings.Contains(record, raw) {
						t.Fatalf("the record %q keeps %q", record, raw)
					}
				}
				t.Logf("the one record: %q", record)
			}
		})
	}
}
