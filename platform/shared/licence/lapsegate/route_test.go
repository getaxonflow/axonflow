// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package lapsegate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"axonflow/platform/shared/mirrortree"
)

// Every exemption names a route the agent or orchestrator actually registers
// (R3 #4993 N1): an exemption for a route that does not exist promises a
// lapsed buyer something the deployment does not serve.
func TestEveryExemptionIsARegisteredRoute(t *testing.T) {
	routeRe := regexp.MustCompile(`\.Handle(?:Func)?\("([^"]+)"`)
	var routes []string
	for _, dir := range []string{"../../../agent", "../../../orchestrator"} {
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, _ := os.ReadFile(path)
			for _, m := range routeRe.FindAllStringSubmatch(string(b), -1) {
				routes = append(routes, m[1])
			}
			return nil
		})
	}
	if len(routes) < 50 {
		t.Fatalf("found only %d route registrations: the scan is broken", len(routes))
	}
	has := func(match func(string) bool) bool {
		for _, r := range routes {
			if match(r) {
				return true
			}
		}
		return false
	}
	for p := range exemptPaths {
		if !has(func(r string) bool { return r == p }) {
			t.Errorf("exempt path %s is not a registered route", p)
		}
	}
	for p := range readOnlyPOSTs {
		if !has(func(r string) bool { return r == p }) {
			t.Errorf("read-only POST %s is not a registered route", p)
		}
	}
	// The mirror rule (platform/shared/mirrortree): the tree is classified by
	// mirrortree.Classify, a checkout missing ee/ that is not the mirror FAILS,
	// the mirror leaves out only what the sync strips, and a non-empty check
	// over what remains is asserted there.
	kind, err := mirrortree.Classify("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	matchedPrefixes := 0
	for _, prefix := range exemptReadPrefixes {
		if has(func(r string) bool { return strings.HasPrefix(r, prefix) }) {
			matchedPrefixes++
		} else {
			if kind == mirrortree.Mirror {
				// The community sync strips the enterprise route files; the
				// enterprise checkout, which carries them, judges this prefix.
				t.Logf("exempt read prefix %s matches no route in the community mirror", prefix)
				continue
			}
			t.Errorf("exempt read prefix %s matches no registered route", prefix)
		}
	}
	if matchedPrefixes == 0 {
		t.Fatalf("no exempt read prefix matched a registered route (of %d): the check asserted nothing", len(exemptReadPrefixes))
	}
	t.Logf("%d of %d exempt read prefixes matched a registered route", matchedPrefixes, len(exemptReadPrefixes))
}
