// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// THE CHECKSUM VALIDATORS MASK RECORDS TOO (#4710 B1).
//
// The India (RBI) and Indonesia (OJK) validators find identifiers no table
// detector does - an unspaced Aadhaar, a UPI ID, an IFSC beside an account
// number, a NIK, an NPWP - and they decide on their own: decide and the gateway
// pre-check refuse a prompt they block before the anchored engine runs. So the
// record transform (sharedpolicy.MaskForRecord) runs them as well, through the
// one registration below. The orchestrator imports this package, so its audit
// logger masks with the same set.
//
// A finding the validator cannot mask (no masked form, or the value still
// detected after masking) makes the record mask incomplete, and the record
// stores the withheld text rather than the value.

import (
	"sort"
	"strings"

	sharedpolicy "axonflow/platform/shared/policy"
)

func init() {
	sharedpolicy.RegisterRecordMasker(maskValidatorPIIForRecord)
}

// recordValidatorFinding is one value a checksum validator found and the form
// it masks it to.
type recordValidatorFinding struct{ value, masked string }

// maskValidatorPIIForRecord masks every finding of the India and Indonesia
// validators. Both read the SAME text, and the findings are applied longest
// value first (#4727 N4): a shorter value inside a longer one (an India phone
// number inside a 16-digit NPWP or an unspaced Aadhaar) masked first would
// leave the longer one partly readable, because the longer value is then no
// longer present to be masked. A build without a detector (Community) finds
// nothing with it.
func maskValidatorPIIForRecord(text string) (string, bool) {
	if text == "" {
		return text, true
	}
	var findings []recordValidatorFinding
	for _, detect := range recordValidatorDetectors() {
		for _, f := range detect(text) {
			if f.value == "" {
				continue
			}
			if f.masked == "" || f.masked == f.value {
				return text, false
			}
			findings = append(findings, f)
		}
	}
	sort.SliceStable(findings, func(i, j int) bool { return len(findings[i].value) > len(findings[j].value) })
	out := text
	for _, f := range findings {
		out = strings.ReplaceAll(out, f.value, f.masked)
	}
	for _, detect := range recordValidatorDetectors() {
		if len(detect(out)) != 0 {
			return text, false
		}
	}
	return out, true
}

// recordValidatorDetectors are the installed checksum validators, each as a
// function from a text to its findings.
func recordValidatorDetectors() []func(string) []recordValidatorFinding {
	var out []func(string) []recordValidatorFinding
	if d := getRBIPIIDetector(); d != nil {
		out = append(out, func(text string) []recordValidatorFinding {
			var fs []recordValidatorFinding
			for _, r := range d.DetectAll(text) {
				fs = append(fs, recordValidatorFinding{r.Value, r.MaskedValue})
			}
			return fs
		})
	}
	if d := getIndonesiaPIIDetector(); d != nil {
		out = append(out, func(text string) []recordValidatorFinding {
			var fs []recordValidatorFinding
			for _, r := range d.DetectAll(text) {
				fs = append(fs, recordValidatorFinding{r.Value, r.MaskedValue})
			}
			return fs
		})
	}
	return out
}
