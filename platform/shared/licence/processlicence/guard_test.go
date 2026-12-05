// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package processlicence

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"axonflow/platform/shared/mirrortree"
)

const repoRoot = "../../../.."

// TestOnlyTheMarketplaceBootPathSetsTheProcessLicence pins the single caller
// (and that SetForTest appears in no production file):
// every production Go file under platform/ and ee/ that imports this package
// may call Set only if it lives in AllowedSetterPackage's directory. The
// runtime caller check in Set is the second line; this one fails before
// anything ships.
func TestOnlyTheMarketplaceBootPathSetsTheProcessLicence(t *testing.T) {
	const importPath = "axonflow/platform/shared/licence/processlicence"
	allowedDir := filepath.Join("platform", "shared", "licence", "awsmp")
	fset := token.NewFileSet()
	var setters []string
	scanned := 0
	for _, top := range []string{"platform", "ee"} {
		root := filepath.Join(repoRoot, top)
		if top == "ee" && classify(t) == mirrortree.Mirror {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "node_modules", "testdata", ".git", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			head, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return nil
			}
			name := ""
			for _, imp := range head.Imports {
				if p, _ := strconv.Unquote(imp.Path.Value); p == importPath {
					name = "processlicence"
					if imp.Name != nil {
						name = imp.Name.Name
					}
					// A dot import makes Set/SetForTest unqualified identifiers
					// this selector scan cannot see, and a blank import exists
					// only for side effects: neither is a legitimate way for
					// production code to use this package (R3 #4992 B1).
					if name == "." || name == "_" {
						rel, _ := filepath.Rel(repoRoot, path)
						setters = append(setters, rel+": "+name+"-import of processlicence")
					}
				}
			}
			if name == "" {
				return nil
			}
			scanned++
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Errorf("parse %s: %v", path, err)
				return nil
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Set" && sel.Sel.Name != "SetForTest") {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == name {
					rel, _ := filepath.Rel(repoRoot, path)
					// SetForTest is never allowed in production code; Set only
					// from the Marketplace boot path.
					if sel.Sel.Name == "SetForTest" || filepath.Dir(rel) != allowedDir {
						setters = append(setters, rel+": "+sel.Sel.Name)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(setters) > 0 {
		t.Fatalf("processlicence.Set is named outside %s: %v", allowedDir, setters)
	}
	if scanned == 0 {
		t.Fatal("no importer of processlicence was scanned: the guard asserted nothing")
	}
	t.Logf("scanned %d importer(s)", scanned)
}

// classify applies the mirror rule (platform/shared/mirrortree): on the
// community mirror the guards here leave out only ee/ and the
// enterprise-constrained files the sync strips, and still assert a non-empty
// check over what remains; a checkout missing ee/ that is not the mirror fails.
func classify(t *testing.T) mirrortree.Tree {
	t.Helper()
	kind, err := mirrortree.Classify(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	return kind
}
