// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// #4835 R3 F1: the customer Portal's orchestrator catch-all forwards a session
// request straight to the orchestrator with the internal-service HMAC, so it
// never passes the agent and never reaches the Hosted paid gate. A route the
// agent's census meters (execution, and since PR-B evaluation and
// handler_metered) is therefore unmetered when it arrives that way. On
// Community SaaS the Portal refuses every such route (hostedRefusedProxyRoutes
// in orchestrator_proxy_allowlist.go); this test parses the Portal's allowlist
// source and fails when it forwards a census-metered route that the refusal
// list does not name.

const hostedPortalProxyAPIDir = "../../ee/platform/customer-portal/api"

// hostedPortalRefusedListName is the Portal table of allowlisted routes that
// Community SaaS refuses.
const hostedPortalRefusedListName = "hostedRefusedProxyRoutes"

type hostedPortalProxyRoute struct {
	where  string
	list   string
	method string
	path   string
}

// scanHostedPortalProxyRoutes reads every top-level `var x = []ProxyRoute{...}`
// in the non-test .go files of dir and returns one row per (method, path).
func scanHostedPortalProxyRoutes(dir string) ([]hostedPortalProxyRoute, error) {
	var out []hostedPortalProxyRoute
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.CompositeLit)
					if !ok {
						continue
					}
					arr, ok := lit.Type.(*ast.ArrayType)
					if !ok || hostedCensusExprName(arr.Elt) != "ProxyRoute" {
						continue
					}
					for _, elt := range lit.Elts {
						where := fmt.Sprintf("%s:%d", filepath.Base(path), fset.Position(elt.Pos()).Line)
						methods, routePath, perr := hostedPortalProxyRouteFields(elt)
						if perr != nil {
							problems = append(problems, where+": "+perr.Error())
							continue
						}
						for _, m := range methods {
							out = append(out, hostedPortalProxyRoute{where: where, list: name.Name, method: m, path: routePath})
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return out, errors.New(strings.Join(problems, "\n"))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ProxyRoute entries found under %s: the scan is broken", dir)
	}
	return out, nil
}

// hostedPortalProxyRouteFields reads {Methods, Path, Why}, positional or keyed.
func hostedPortalProxyRouteFields(elt ast.Expr) ([]string, string, error) {
	lit, ok := elt.(*ast.CompositeLit)
	if !ok {
		return nil, "", fmt.Errorf("a ProxyRoute entry is a %T, not a literal", elt)
	}
	var methodsExpr, pathExpr ast.Expr
	for i, field := range lit.Elts {
		if kv, ok := field.(*ast.KeyValueExpr); ok {
			switch hostedCensusExprName(kv.Key) {
			case "Methods":
				methodsExpr = kv.Value
			case "Path":
				pathExpr = kv.Value
			}
			continue
		}
		switch i {
		case 0:
			methodsExpr = field
		case 1:
			pathExpr = field
		}
	}
	methodsLit, ok := methodsExpr.(*ast.CompositeLit)
	if !ok {
		return nil, "", errors.New("Methods is not a []string literal")
	}
	var methods []string
	for _, m := range methodsLit.Elts {
		bl, ok := m.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return nil, "", errors.New("a method is not a string literal")
		}
		v, _ := strconv.Unquote(bl.Value)
		methods = append(methods, v)
	}
	bl, ok := pathExpr.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return nil, "", errors.New("Path is not a string literal")
	}
	p, _ := strconv.Unquote(bl.Value)
	return methods, p, nil
}

// hostedPortalProxyExecutionGaps returns every forwarded (method, path) the
// census classes as execution that the refusal list does not name, and every
// refusal that names a route the Portal does not forward (a stale refusal).
// hostedPortalMustRefuse reports whether a route of census class c, if the
// Portal forwards it, skips a meter the agent applies. Since #4835 PR-B every
// metered class counts: execution, evaluation, and handler_metered (a handler
// the Portal would reach without the handler's own reservation).
func hostedPortalMustRefuse(c hostedMeterClass) bool {
	return c == hostedClassExecution || c == hostedClassEvaluation || c == hostedClassHandlerMetered
}

func hostedPortalProxyExecutionGaps(routes []hostedPortalProxyRoute) []string {
	refused := map[string]bool{}
	forwarded := map[string]bool{}
	for _, r := range routes {
		key := r.method + " " + r.path
		if r.list == hostedPortalRefusedListName {
			refused[key] = true
		} else {
			forwarded[key] = true
		}
	}
	var gaps []string
	for _, r := range routes {
		key := r.method + " " + r.path
		probe := hostedTemplateVar.ReplaceAllString(r.path, "v1")
		if r.list == hostedPortalRefusedListName {
			if !forwarded[key] {
				gaps = append(gaps, fmt.Sprintf("%s (%s) is refused on Community SaaS but is not on the Portal allowlist: remove the stale refusal", key, r.where))
			}
			continue
		}
		if c := hostedMeterClassFor(r.method, probe); hostedPortalMustRefuse(c) && !refused[key] {
			gaps = append(gaps, fmt.Sprintf("%s (%s, %s) is a census-metered route (class %s) the Portal forwards to the orchestrator unmetered; add it to %s", key, r.where, r.list, c, hostedPortalRefusedListName))
		}
	}
	sort.Strings(gaps)
	return gaps
}

func TestHostedPortalProxyRefusesCensusMeteredRoutes(t *testing.T) {
	if _, err := os.Stat("../../ee"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("no ee/ tree (community mirror): the customer Portal is not in this checkout")
	}
	routes, err := scanHostedPortalProxyRoutes(hostedPortalProxyAPIDir)
	if err != nil {
		t.Fatalf("Portal allowlist scan: %v", err)
	}
	// A floor and a known row, so a scan that silently stops matching cannot pass.
	if len(routes) < 100 {
		t.Fatalf("Portal allowlist scan found %d rows; the scan is broken", len(routes))
	}
	found := false
	for _, r := range routes {
		if r.method == "POST" && r.path == "/api/v1/plan" && r.list != hostedPortalRefusedListName {
			found = true
		}
	}
	if !found {
		t.Fatal("Portal allowlist scan did not find POST /api/v1/plan on the allowlist; the scan is broken")
	}
	if gaps := hostedPortalProxyExecutionGaps(routes); len(gaps) > 0 {
		t.Fatalf("%d Portal proxy route(s) break the Community SaaS execution refusal:\n%s", len(gaps), strings.Join(gaps, "\n"))
	}
}

// The check above must be able to fail: a planted execution entry with no
// refusal is reported, the same entry with a refusal is not, and a refusal of
// a route the Portal does not forward is reported as stale.
func TestHostedPortalProxyCensusSelfTest(t *testing.T) {
	write := func(src string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "allow.go"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	scan := func(dir string) []string {
		routes, err := scanHostedPortalProxyRoutes(dir)
		if err != nil {
			t.Fatal(err)
		}
		return hostedPortalProxyExecutionGaps(routes)
	}
	planted := write("package api\nvar portalProxyRoutes = []ProxyRoute{\n" +
		"\t{[]string{\"GET\"}, \"/api/v1/plan/{id}\", \"read\"},\n" +
		"\t{[]string{\"POST\"}, \"/api/v1/plan/execute\", \"planted execution\"},\n}\n")
	if gaps := scan(planted); len(gaps) != 1 || !strings.Contains(gaps[0], "POST /api/v1/plan/execute") {
		t.Fatalf("a planted execution entry with no refusal was not reported: %v", gaps)
	}
	keyed := write("package api\nvar portalProxyRoutes = []ProxyRoute{\n" +
		"\t{Methods: []string{\"POST\"}, Path: \"/api/v1/process\", Why: \"planted\"},\n}\n")
	if gaps := scan(keyed); len(gaps) != 1 || !strings.Contains(gaps[0], "POST /api/v1/process") {
		t.Fatalf("a keyed execution entry was not reported: %v", gaps)
	}
	// PR-B: an evaluation route (the WCP step gate) and a handler-metered one
	// (AuthZEN) are metered at the agent too, so the Portal must refuse them.
	evaluation := write("package api\nvar portalProxyRoutes = []ProxyRoute{\n" +
		"\t{[]string{\"POST\"}, \"/api/v1/workflows/{id}/steps/{step_id}/gate\", \"planted evaluation\"},\n" +
		"\t{[]string{\"POST\"}, \"/api/v1/access/evaluation\", \"planted handler-metered\"},\n" +
		"\t{[]string{\"GET\"}, \"/api/v1/connectors\", \"admin read, not metered\"},\n}\n")
	if gaps := scan(evaluation); len(gaps) != 2 || !strings.Contains(strings.Join(gaps, "\n"), "class evaluation") || !strings.Contains(strings.Join(gaps, "\n"), "class handler_metered") {
		t.Fatalf("planted evaluation and handler-metered entries with no refusal were not both reported (and only them): %v", gaps)
	}
	refused := write("package api\nvar portalProxyRoutes = []ProxyRoute{\n" +
		"\t{[]string{\"POST\"}, \"/api/v1/plan/execute\", \"planted execution\"},\n}\n" +
		"var hostedRefusedProxyRoutes = []ProxyRoute{\n\t{[]string{\"POST\"}, \"/api/v1/plan/execute\", \"refused\"},\n}\n")
	if gaps := scan(refused); len(gaps) != 0 {
		t.Fatalf("a refused execution entry was reported: %v", gaps)
	}
	stale := write("package api\nvar portalProxyRoutes = []ProxyRoute{\n" +
		"\t{[]string{\"GET\"}, \"/api/v1/plan/{id}\", \"read\"},\n}\n" +
		"var hostedRefusedProxyRoutes = []ProxyRoute{\n\t{[]string{\"POST\"}, \"/api/v1/plan\", \"refused\"},\n}\n")
	if gaps := scan(stale); len(gaps) != 1 || !strings.Contains(gaps[0], "stale") {
		t.Fatalf("a stale refusal was not reported: %v", gaps)
	}
	if _, err := scanHostedPortalProxyRoutes(write("package api\n")); err == nil {
		t.Fatal("an empty scan did not fail")
	}
}
