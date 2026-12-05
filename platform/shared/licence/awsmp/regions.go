// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

//go:embed listing-regions.txt
var listingRegionsFile string

// regionGrammar is the shape of a commercial AWS Region name. It is checked
// BEFORE allowlist membership so that a hostile value is refused for its shape
// even if someone later widens the list carelessly: nothing that contains a
// dot, a slash, a colon or an upper-case letter can ever become a hostname
// label here.
var regionGrammar = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

var listingRegions = parseRegions(listingRegionsFile)

func parseRegions(file string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(file, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !regionGrammar.MatchString(line) {
			panic(fmt.Sprintf("awsmp: listing-regions.txt has an entry that is not a Region name: %q", line))
		}
		out[line] = true
	}
	return out
}

// ListingRegions returns the compiled-in allowlist, sorted.
func ListingRegions() []string {
	out := make([]string, 0, len(listingRegions))
	for r := range listingRegions {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// ValidateRegion returns raw unchanged when it is a Region this build may talk
// to, and a configuration error otherwise. The value is matched exactly: not
// trimmed, not case-folded, because it becomes part of a hostname.
func ValidateRegion(raw string) (string, error) {
	if !regionGrammar.MatchString(raw) {
		return "", &Error{Class: ClassConfiguration, Reason: "region_invalid",
			Message: fmt.Sprintf("AWS Region %q is not a valid Region name; the AWS Marketplace licence source refuses it", raw)}
	}
	if !listingRegions[raw] {
		return "", &Error{Class: ClassConfiguration, Reason: "region_not_listed",
			Message: fmt.Sprintf("AWS Region %q is not a Region the AxonFlow AWS Marketplace listing offers (%s); deploy in a listed Region", raw, strings.Join(ListingRegions(), ", "))}
	}
	return raw, nil
}

// licenseManagerHost and stsHost are the ONLY ways a hostname is formed in this
// package. Both take a value that has passed ValidateRegion.
func licenseManagerHost(region string) string { return "license-manager." + region + ".amazonaws.com" }
func stsHost(region string) string            { return "sts." + region + ".amazonaws.com" }
