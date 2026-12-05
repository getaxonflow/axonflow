// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"errors"
	"reflect"
	"testing"
)

func TestValidateRegion(t *testing.T) {
	for _, ok := range []string{"us-east-1", "eu-central-1", "ap-southeast-2", "me-south-1"} {
		if got, err := ValidateRegion(ok); err != nil || got != ok {
			t.Errorf("ValidateRegion(%q) = %q, %v; want it accepted", ok, got, err)
		}
	}
	hostile := []string{
		"", "attacker.example/x", "us-east-1.evil", "us-east-1.attacker.example",
		"US-EAST-1", " us-east-1", "us-east-1 ", "us-east-1/", "us-east-1:443",
		"us-east-1#", "../us-east-1", "us-gov-west-1", "cn-north-1", "ap-south-2", "us-east-10",
	}
	for _, bad := range hostile {
		_, err := ValidateRegion(bad)
		var e *Error
		if !errors.As(err, &e) || e.Class != ClassConfiguration {
			t.Errorf("ValidateRegion(%q) = %v; want a configuration refusal", bad, err)
		}
	}
}

// The allowlist is the listing's Region list (one source of truth). Every name
// is pinned, not just the count, against the RegionAvailability read from the
// live product entity (prod-ievugvj3gmmas, 2026-12-01). Changing the listing's
// Regions means changing both, deliberately.
func TestListingRegionsIsTheListing(t *testing.T) {
	want := []string{
		"ap-east-1", "ap-northeast-1", "ap-northeast-2", "ap-south-1", "ap-southeast-1", "ap-southeast-2",
		"ca-central-1", "eu-central-1", "eu-north-1", "eu-west-1", "eu-west-2", "eu-west-3",
		"me-south-1", "sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2",
	}
	rs := ListingRegions()
	if !reflect.DeepEqual(rs, want) {
		t.Fatalf("listing-regions.txt = %v\nlisting RegionAvailability = %v", rs, want)
	}
	for _, r := range rs {
		if !regionGrammar.MatchString(r) {
			t.Errorf("listed Region %q fails the grammar", r)
		}
	}
	if licenseManagerHost("us-east-1") != "license-manager.us-east-1.amazonaws.com" || stsHost("eu-west-1") != "sts.eu-west-1.amazonaws.com" {
		t.Fatal("host formation changed")
	}
}
