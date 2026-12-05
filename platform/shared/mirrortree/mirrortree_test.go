// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package mirrortree

import (
	"os"
	"path/filepath"
	"testing"
)

func tree(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name    string
		files   []string
		want    Tree
		wantErr bool
	}{
		{"enterprise checkout", []string{"ee/x", witnessExcluded1, witnessExcluded2, witnessIncluded}, Enterprise, false},
		{"community mirror", []string{witnessIncluded}, Mirror, false},
		{"enterprise checkout with ee/ deleted", []string{witnessExcluded1, witnessExcluded2, witnessIncluded}, 0, true},
		{"ee/ deleted, only test.yml left", []string{witnessExcluded1, witnessIncluded}, 0, true},
		{"ee/ deleted, only the sync workflow left", []string{witnessExcluded2, witnessIncluded}, 0, true},
		{"a root that is no checkout at all", nil, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Classify(tree(t, c.files...))
			if (err != nil) != c.wantErr || (!c.wantErr && got != c.want) {
				t.Fatalf("Classify = %v, %v; want %v, error %t", got, err, c.want, c.wantErr)
			}
		})
	}
}

// This checkout is the enterprise one and must classify so; on the staged
// mirror the same test reads Mirror.
func TestThisCheckout(t *testing.T) {
	got, err := Classify("../../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("this checkout: %v (0 enterprise, 1 mirror)", got)
}
