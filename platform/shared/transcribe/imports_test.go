// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package transcribe_test

import (
	"os/exec"
	"strings"
	"testing"
)

const (
	pkgTranscribe      = "axonflow/platform/shared/transcribe"
	pkgTestTranscriber = "axonflow/platform/shared/transcribe/testtranscriber"
)

// allowedImporters are the only production packages that may import the seam
// (ADR-077 section 2): the orchestrator's media pipeline (audio items on
// /api/v1/process) and the agent (the ADR-075 voice intake). The test
// transcriber and the HTTP client of the builtin and endpoint transcribers
// (ADR-077 section 3) implement it.
var allowedImporters = map[string]bool{
	"axonflow/platform/orchestrator/media":                true,
	"axonflow/platform/agent":                             true,
	pkgTestTranscriber:                                    true,
	"axonflow/platform/shared/transcribe/httptranscriber": true,
}

// importGraph lists every package of the platform module with its
// production imports (go list's Imports excludes test files), for one tag set.
func importGraph(t *testing.T, tags string) map[string][]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-e", "-tags", tags, "-f", "{{.ImportPath}}|{{join .Imports \",\"}}", "axonflow/platform/...")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list (tags %q): %v", tags, err)
	}
	g := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg, imports, _ := strings.Cut(line, "|")
		if imports == "" {
			g[pkg] = nil
			continue
		}
		g[pkg] = strings.Split(imports, ",")
	}
	return g
}

// Only the two planes import the seam, and no production package imports the
// test transcriber, on the Community and the Enterprise build alike. The
// positive control is the test transcriber's own import of the seam: if the
// listing stopped showing edges, the test would pass on nothing.
func TestOnlyTheTwoPlanesImportTheSeam(t *testing.T) {
	for _, tags := range []string{"", "enterprise"} {
		g := importGraph(t, tags)
		if _, ok := g[pkgTranscribe]; !ok {
			t.Fatalf("PREMISE (tags %q): go list did not list %s", tags, pkgTranscribe)
		}
		control := false
		for _, imp := range g[pkgTestTranscriber] {
			control = control || imp == pkgTranscribe
		}
		if !control {
			t.Fatalf("POSITIVE CONTROL (tags %q): the test transcriber's import of the seam is not in the listing", tags)
		}
		for pkg, imports := range g {
			for _, imp := range imports {
				if imp == pkgTranscribe && !allowedImporters[pkg] {
					t.Errorf("tags %q: %s imports %s; only %v may (ADR-077 section 2)", tags, pkg, pkgTranscribe, keys(allowedImporters))
				}
				if imp == pkgTestTranscriber {
					t.Errorf("tags %q: production package %s imports the test transcriber; link it only from a file built with the transcribe_testtranscriber tag", tags, pkg)
				}
			}
		}
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
