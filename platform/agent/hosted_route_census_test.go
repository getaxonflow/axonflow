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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// #4835: the Hosted paid gate metered seven paths, so every other route a
// paid tenant reached ran free - the orchestrator routes the agent proxies
// (process, plan generate/execute/resume, workflow execute, provider test) and
// the agent's own OpenAI-compatible gateway among them. These tests make the
// census (hosted_route_census.go) complete: every route the agent registers,
// every prefix it proxies, and every orchestrator route under an
// execution-bearing proxied prefix must resolve to a census entry, so a new
// route is classed deliberately instead of being unmetered by default.

// hostedRouteRegistration is one route registration found in source.
type hostedRouteRegistration struct {
	where   string   // file:line
	methods []string // nil = any method
	path    string   // mux template
	prefix  bool     // PathPrefix: the path and anything below it
	// serveMux: registered on a func parameter typed *http.ServeMux. The
	// orchestrator serves one gorilla/mux router; a ServeMux becomes reachable
	// only when mounted on it, which is itself a registration the scan sees.
	serveMux bool
}

// hostedCensusConstants are the identifiers route registrations use for their
// paths. An identifier not listed here FAILS the scan: add it, with its value,
// so its route is censused. TestHostedCensusConstantsMatchTheirDeclarations
// checks every value against the constant's declaration in source.
var hostedCensusConstants = map[string]string{
	"packPoolListPath":                "/api/v1/policy-packs/approval-pools",
	"packPoolBindPath":                "/api/v1/policy-packs/{pack}/approval-pool",
	"packPoolApproversPath":           "/api/v1/policy-packs/{pack}/approvers",
	"packPoolApproverPath":            "/api/v1/policy-packs/{pack}/approvers/{email}",
	"policyPackSummaryPath":           "/api/v1/policy-packs/summary",
	"hostedCheckoutPath":              "/api/v1/billing/checkout",
	"hostedBillingStatusPath":         "/api/v1/billing/status",
	"hostedBillingPortalPath":         "/api/v1/billing/portal",
	"hostedConnectorPacksPath":        "/api/v1/billing/connector-packs",
	"hostedConnectorPackAddPath":      "/api/v1/billing/connector-packs/{pack}/add",
	"hostedConnectorPackCancelPath":   "/api/v1/billing/connector-packs/{pack}/cancel",
	"stripeWebhookPath":               "/api/v1/billing/stripe-webhook",
	"CAEPPushPath":                    "/api/v1/identity/caep/events",
	"stepGateChainEventsPath":         "/api/v1/internal/decision-chain/step-gate-events",
	"openaiCompatPath":                "/v1/chat/completions",
	"decisionHandlerPath":             "/api/v1/decide",
	"voiceIntakePath":                 "/api/v1/decide/voice",
	"authzenHandlerPath":              "/api/v1/access/evaluation",
	"connectorRoutePath":              "/mcp",
	"coworkOTELLogsPath":              "/v1/logs",
	"coworkOTELMetricsPath":           "/v1/metrics",
	"policypath.LegacySystemPolicies": "/api/v1/static-policies",
	"policypath.SystemPolicies":       "/api/v1/system-policies",
	"policypath.PolicyOverrides":      "/api/v1/policy-overrides",
	"policypath.LegacyTenantPolicies": "/api/v1/dynamic-policies",
	"policypath.TenantPolicies":       "/api/v1/tenant-policies",
	"policypath.RBIPolicyTemplates":   "/api/v1/rbi/policies/templates",
}

// hostedCensusMethodConstants resolve `http.MethodX` in a .Methods(...) call.
var hostedCensusMethodConstants = map[string]string{
	"http.MethodGet": "GET", "http.MethodPost": "POST", "http.MethodPut": "PUT",
	"http.MethodPatch": "PATCH", "http.MethodDelete": "DELETE", "http.MethodOptions": "OPTIONS",
	"http.MethodHead": "HEAD",
}

// hostedDynamicRegistrations expands a registration whose path is not a
// constant: the system-policy table registered in a loop over both prefixes.
// The loop variable `rt` is expanded from the table itself, so a route added
// to the table is censused without editing this test.
var hostedDynamicRegistrations = map[string]func() []hostedRouteRegistration{
	"static_policy_api_handlers.go:rt.suffix": func() []hostedRouteRegistration {
		var out []hostedRouteRegistration
		for _, rt := range systemPolicyRoutes(&StaticPolicyAPIHandler{}) {
			out = append(out, hostedRouteRegistration{methods: rt.methods, path: rt.suffix})
		}
		return out
	},
}

var hostedAllMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}

// scanHostedRouteRegistrations parses every non-test .go file under dirs and
// returns the gorilla/mux registrations it finds: .HandleFunc, .Handle and
// .PathPrefix calls, with the .Methods chained onto them and the prefix of
// the subrouter they are made on. constants resolves an identifier path; an
// identifier it does not know is an error, as is a scan that finds nothing.
func scanHostedRouteRegistrations(dirs []string, constants map[string]string) ([]hostedRouteRegistration, error) {
	var regs []hostedRouteRegistration
	var problems []string
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			found, fileProblems, err := scanHostedRouteFile(path, constants)
			if err != nil {
				return err
			}
			regs = append(regs, found...)
			problems = append(problems, fileProblems...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(problems) > 0 {
		return regs, errors.New(strings.Join(problems, "\n"))
	}
	if len(regs) == 0 {
		return nil, fmt.Errorf("no route registrations found under %v: the scan is broken, not the census complete", dirs)
	}
	return regs, nil
}

func scanHostedRouteFile(path string, constants map[string]string) ([]hostedRouteRegistration, []string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, nil, err
	}
	base := filepath.Base(path)
	var regs []hostedRouteRegistration
	var problems []string

	isRegistration := func(call *ast.CallExpr) (string, bool) {
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		switch sel.Sel.Name {
		case "HandleFunc", "Handle", "PathPrefix":
			return sel.Sel.Name, len(call.Args) >= 1
		}
		return "", false
	}
	// rootRegistration descends a chain such as r.PathPrefix(p).HandlerFunc(h)
	// to the registration call at its root.
	var rootRegistration func(expr ast.Expr) *ast.CallExpr
	rootRegistration = func(expr ast.Expr) *ast.CallExpr {
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			return nil
		}
		if _, ok := isRegistration(call); ok {
			return call
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			return rootRegistration(sel.X)
		}
		return nil
	}

	// Pass 1: the .Methods(...) chained onto each registration.
	methodsOf := map[*ast.CallExpr][]string{}
	dynamicMethods := map[*ast.CallExpr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Methods" {
			return true
		}
		root := rootRegistration(sel.X)
		if root == nil {
			return true
		}
		for _, arg := range call.Args {
			switch a := arg.(type) {
			case *ast.BasicLit:
				v, _ := strconv.Unquote(a.Value)
				methodsOf[root] = append(methodsOf[root], v)
			case *ast.SelectorExpr:
				name := hostedCensusExprName(a)
				if v, ok := hostedCensusMethodConstants[name]; ok {
					methodsOf[root] = append(methodsOf[root], v)
				} else if name == "rt.methods" {
					dynamicMethods[root] = true
				} else {
					problems = append(problems, fmt.Sprintf("%s: unknown method expression %s", fset.Position(a.Pos()), name))
				}
			default:
				problems = append(problems, fmt.Sprintf("%s: unknown method expression %T", fset.Position(arg.Pos()), arg))
			}
		}
		return true
	})

	var resolve func(expr ast.Expr) (string, bool, string)
	resolve = func(expr ast.Expr) (string, bool, string) {
		switch a := expr.(type) {
		case *ast.BinaryExpr:
			// A path built by concatenation (a constant + "/{pack}/add").
			if a.Op != token.ADD {
				return "", false, fmt.Sprintf("%T", expr)
			}
			l, ok, unknown := resolve(a.X)
			if !ok {
				return "", false, unknown
			}
			r, ok, unknown := resolve(a.Y)
			if !ok {
				return "", false, unknown
			}
			return l + r, true, ""
		case *ast.ParenExpr:
			return resolve(a.X)
		case *ast.BasicLit:
			if a.Kind != token.STRING {
				return "", false, ""
			}
			v, _ := strconv.Unquote(a.Value)
			return v, true, ""
		case *ast.Ident, *ast.SelectorExpr:
			name := hostedCensusExprName(a)
			if v, ok := constants[name]; ok {
				return v, true, ""
			}
			return "", false, name
		}
		return "", false, fmt.Sprintf("%T", expr)
	}

	// Pass 2, per function: subrouter prefixes, then registrations.
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		prefixes := map[string][]string{} // subrouter variable -> its prefixes
		serveMuxParams := map[string]bool{}
		if fn.Type.Params != nil {
			for _, field := range fn.Type.Params.List {
				if star, ok := field.Type.(*ast.StarExpr); ok && hostedCensusExprName(star.X) == "http.ServeMux" {
					for _, name := range field.Names {
						serveMuxParams[name.Name] = true
					}
				}
			}
		}
		receiverPrefixes := func(x ast.Expr) []string {
			if id, ok := x.(*ast.Ident); ok {
				if p, ok := prefixes[id.Name]; ok {
					return p
				}
			}
			return []string{""}
		}
		definitions := map[*ast.CallExpr]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				if len(node.Lhs) != 1 || len(node.Rhs) != 1 {
					return true
				}
				id, ok := node.Lhs[0].(*ast.Ident)
				if !ok {
					return true
				}
				call, ok := node.Rhs[0].(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Subrouter" {
					return true
				}
				inner, ok := sel.X.(*ast.CallExpr)
				if !ok {
					return true
				}
				innerSel, ok := inner.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch innerSel.Sel.Name {
				case "NewRoute":
					prefixes[id.Name] = receiverPrefixes(innerSel.X)
				case "PathPrefix":
					definitions[inner] = true
					p, ok, unknown := resolve(inner.Args[0])
					if !ok {
						problems = append(problems, fmt.Sprintf("%s: subrouter prefix is the unknown identifier %s; add it to hostedCensusConstants", fset.Position(inner.Pos()), unknown))
						return true
					}
					var joined []string
					for _, rp := range receiverPrefixes(innerSel.X) {
						joined = append(joined, rp+p)
					}
					prefixes[id.Name] = joined
				}
			case *ast.RangeStmt:
				// for _, sub := range []*mux.Router{a, b} { ... }
				id, ok := node.Value.(*ast.Ident)
				lit, isLit := node.X.(*ast.CompositeLit)
				if !ok || !isLit {
					return true
				}
				var all []string
				for _, elt := range lit.Elts {
					if eid, ok := elt.(*ast.Ident); ok {
						if p, ok := prefixes[eid.Name]; ok {
							all = append(all, p...)
						}
					}
				}
				if len(all) > 0 {
					prefixes[id.Name] = all
				}
			case *ast.CallExpr:
				kind, ok := isRegistration(node)
				if !ok || definitions[node] {
					return true
				}
				sel := node.Fun.(*ast.SelectorExpr)
				where := fmt.Sprintf("%s:%d", base, fset.Position(node.Pos()).Line)
				var found []hostedRouteRegistration
				if p, ok, unknown := resolve(node.Args[0]); ok {
					found = []hostedRouteRegistration{{methods: methodsOf[node], path: p}}
				} else if expand, ok := hostedDynamicRegistrations[base+":"+unknown]; ok && dynamicMethods[node] {
					found = expand()
				} else {
					problems = append(problems, fmt.Sprintf("%s: route path is the unknown identifier %s; add it to hostedCensusConstants", where, unknown))
					return true
				}
				for _, reg := range found {
					for _, rp := range receiverPrefixes(sel.X) {
						regs = append(regs, hostedRouteRegistration{
							where: where, methods: reg.methods, path: rp + reg.path, prefix: kind == "PathPrefix",
							serveMux: serveMuxParams[hostedCensusExprName(sel.X)],
						})
					}
				}
			}
			return true
		})
	}
	return regs, problems, nil
}

func hostedCensusExprName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return hostedCensusExprName(e.X) + "." + e.Sel.Name
	}
	return fmt.Sprintf("%T", expr)
}

var hostedTemplateVar = regexp.MustCompile(`\{[^}]*\}`)

// hostedProbePaths are concrete paths a registration serves: its template
// with each variable filled in, and for a prefix, paths one and two segments
// below it.
func hostedProbePaths(reg hostedRouteRegistration) []string {
	path := hostedTemplateVar.ReplaceAllString(reg.path, "v1")
	if !reg.prefix {
		return []string{path}
	}
	trimmed := strings.TrimSuffix(path, "/")
	return []string{path, trimmed + "/p1", trimmed + "/p1/p2"}
}

// hostedCensusOwnPrefixFamily lists the PathPrefix registrations the family
// entry for their own prefix may class (master's ruling on #4855, F2). Today
// that is only the typed-policies refusal handler
// (platform/orchestrator/typed_authoring_route.go, handleUnenumerated), which
// answers every route under the prefix that the typed router does not
// enumerate; widening this set needs a new ruling.
var hostedCensusOwnPrefixFamily = map[string]bool{
	"/api/v1/typed-policies": true,
}

// hostedCensusGaps returns every (method, probe path) of regs that no census
// entry resolves, or, with explicit set, that only a family default (a `/**`
// entry) resolves.
func hostedCensusGaps(regs []hostedRouteRegistration, explicit bool) []string {
	seen := map[string]bool{}
	var gaps []string
	for _, reg := range regs {
		methods := reg.methods
		if len(methods) == 0 {
			methods = hostedAllMethods
		}
		for _, method := range methods {
			for _, probe := range hostedProbePaths(reg) {
				entry, ok := hostedRouteEntryFor(method, probe)
				var gap string
				switch {
				case !ok:
					gap = fmt.Sprintf("%s %s (%s, registered as %q) matches no census entry", method, probe, reg.where, reg.path)
				case explicit && strings.HasSuffix(entry.pattern, "/**") &&
					!(reg.prefix && hostedCensusOwnPrefixFamily[reg.path] && entry.pattern == reg.path+"/**"):
					// RULED 2026-11-29 by master on #4855 (R3 round 1, F2): a
					// PathPrefix registration may be classed by the family entry
					// for exactly its own prefix, and ONLY for the registrations
					// in hostedCensusOwnPrefixFamily. Anything else, a new
					// PathPrefix included, needs its own explicit entry.
					gap = fmt.Sprintf("%s %s (%s, registered as %q) is classed only by the family default %q; give it an explicit entry", method, probe, reg.where, reg.path, entry.pattern)
				default:
					continue
				}
				if !seen[gap] {
					seen[gap] = true
					gaps = append(gaps, gap)
				}
			}
		}
	}
	sort.Strings(gaps)
	return gaps
}

// hostedCensusEntryProblems checks the census's own shape.
func hostedCensusEntryProblems(entries []hostedRouteEntry) []string {
	var problems []string
	for i, e := range entries {
		label := fmt.Sprintf("entry %d %v %s", i, e.methods, e.pattern)
		switch e.class {
		case hostedClassExecution, hostedClassEvaluation:
		case hostedClassHandlerMetered:
			// A handler_metered route is metered only if its handler reserves:
			// each one is listed in hostedHandlerMeteredRoutes, which the
			// handler tests drive, and its reason names the reservation.
			if !hostedHandlerMeteredRoutes[e.pattern] {
				problems = append(problems, label+": a handler_metered entry must be listed in hostedHandlerMeteredRoutes, with a test that its handler reserves")
			}
			if !strings.Contains(e.reason, "reserveHostedGovernanceEventBatch") {
				problems = append(problems, label+": a handler_metered entry must name the reservation its handler makes")
			}
		case hostedClassAdmin, hostedClassExempt:
		default:
			problems = append(problems, fmt.Sprintf("%s: unknown class %q", label, e.class))
		}
		if !e.class.metered() && strings.TrimSpace(e.reason) == "" {
			problems = append(problems, label+": a "+string(e.class)+" entry needs a reason")
		}
		if !strings.HasPrefix(e.pattern, "/") {
			problems = append(problems, label+": a pattern starts with /")
		}
		if idx := strings.Index(e.pattern, "**"); idx >= 0 && idx != len(e.pattern)-2 {
			problems = append(problems, label+": ** is only a trailing /**")
		}
	}
	return problems
}

func mustScan(t *testing.T, dirs []string, constants map[string]string) []hostedRouteRegistration {
	t.Helper()
	regs, err := scanHostedRouteRegistrations(dirs, constants)
	if err != nil {
		t.Fatalf("route scan: %v", err)
	}
	return regs
}

func TestHostedRouteCensusCoversEveryAgentRegistration(t *testing.T) {
	regs := mustScan(t, []string{".", "../../ee/platform/agent"}, hostedCensusConstants)
	// A floor, so a scan that silently stops matching cannot pass: the agent
	// registers well over a hundred routes.
	if len(regs) < 100 {
		t.Fatalf("route scan found %d registrations; the scan is broken", len(regs))
	}
	for _, want := range []string{"/api/request", "/v1/chat/completions", "/api/v1/process", "/api/v1/static-policies/test", "/api/v1/circuit-breaker/trip"} {
		found := false
		for _, reg := range regs {
			if reg.path == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("route scan did not find %s; the scan is broken", want)
		}
	}
	if gaps := hostedCensusGaps(regs, false); len(gaps) > 0 {
		t.Fatalf("%d agent route(s) are not in the Hosted route census (hosted_route_census.go); class each one:\n%s", len(gaps), strings.Join(gaps, "\n"))
	}
}

func TestHostedRouteCensusCoversEveryProxiedRoute(t *testing.T) {
	router := mux.NewRouter()
	(&ReverseProxyHandler{}).RegisterProxyRoutes(router)
	var regs []hostedRouteRegistration
	err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		if err != nil {
			return err
		}
		methods, _ := route.GetMethods()
		regs = append(regs, hostedRouteRegistration{where: "RegisterProxyRoutes", methods: methods, path: tpl, prefix: true})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(regs) < 30 {
		t.Fatalf("RegisterProxyRoutes registered %d routes; the walk is broken", len(regs))
	}
	if gaps := hostedCensusGaps(regs, false); len(gaps) > 0 {
		t.Fatalf("%d proxied route(s) are not in the Hosted route census:\n%s", len(gaps), strings.Join(gaps, "\n"))
	}
}

// hostedProxiedPrefixes are the prefixes RegisterProxyRoutes forwards, each
// with the methods it forwards, read from the router itself.
func hostedProxiedPrefixes(t *testing.T) []hostedRouteRegistration {
	t.Helper()
	router := mux.NewRouter()
	(&ReverseProxyHandler{}).RegisterProxyRoutes(router)
	var out []hostedRouteRegistration
	err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		if err != nil {
			return err
		}
		methods, _ := route.GetMethods()
		out = append(out, hostedRouteRegistration{where: "RegisterProxyRoutes", methods: methods, path: tpl, prefix: true})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// hostedWriteMethods are the methods that must each have an explicit census
// entry under a proxied prefix; GET and DELETE may fall to a family default.
var hostedWriteMethods = []string{"POST", "PUT"}

func hostedMethodIn(method string, methods []string) bool {
	if len(methods) == 0 {
		return true
	}
	for _, m := range methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

// orchestratorProxiedWrites walks the WHOLE orchestrator tree (every non-test
// .go file under platform/orchestrator) and returns, one method each, every
// POST and PUT registration under a prefix the agent proxies with that method.
// A registration with no .Methods serves every method. A net/http ServeMux
// subtree pattern ("/x/") is censused one segment below it ("/x/{sub}"),
// where its handler dispatches on the rest of the path.
func orchestratorProxiedWrites(t *testing.T, dirs []string, prefixes []hostedRouteRegistration) []hostedRouteRegistration {
	t.Helper()
	regs, err := scanHostedRouteRegistrations(dirs, nil)
	if err != nil {
		t.Fatalf("orchestrator route scan: %v", err)
	}
	var out []hostedRouteRegistration
	for _, reg := range regs {
		if reg.serveMux {
			// The compliance modules keep an http.ServeMux RegisterRoutes
			// beside RegisterRoutesWithMux; orchestrator run.go wires only
			// the latter. The one ServeMux that is served, the enterprise
			// agent CRUD (ee/agents/register.go), is mounted by
			// run.go's r.PathPrefix("/api/v1/agents"), a registration this
			// scan sees; the agent does not proxy that prefix.
			continue
		}
		path := reg.path
		if strings.HasSuffix(path, "/") && path != "/" {
			path += "{sub}"
		}
		for _, method := range hostedWriteMethods {
			if !hostedMethodIn(method, reg.methods) {
				continue
			}
			for _, p := range prefixes {
				// gorilla/mux PathPrefix is a plain string prefix.
				if strings.HasPrefix(path, p.path) && hostedMethodIn(method, p.methods) {
					out = append(out, hostedRouteRegistration{where: reg.where, methods: []string{method}, path: path, prefix: reg.prefix})
					break
				}
			}
		}
	}
	return out
}

func TestHostedRouteCensusClassesEveryOrchestratorRouteExplicitly(t *testing.T) {
	prefixes := hostedProxiedPrefixes(t)
	if len(prefixes) < 30 {
		t.Fatalf("RegisterProxyRoutes registered %d prefixes; the walk is broken", len(prefixes))
	}
	regs := orchestratorProxiedWrites(t, []string{"../orchestrator"}, prefixes)
	// Floors and known rows, so a scan that silently stops matching cannot pass.
	if len(regs) < 80 {
		t.Fatalf("orchestrator scan found %d POST/PUT routes under the proxied prefixes; the scan is broken", len(regs))
	}
	for _, want := range []string{"/api/v1/plan/execute", "/api/v1/workflows/{id}/steps/{step_id}/gate", "/api/v1/euaiact/export"} {
		found := false
		for _, reg := range regs {
			if reg.path == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("orchestrator scan did not find POST/PUT %s; the scan is broken", want)
		}
	}
	if gaps := hostedCensusGaps(regs, true); len(gaps) > 0 {
		t.Fatalf("%d orchestrator POST/PUT route(s) under a proxied prefix have no explicit census entry:\n%s", len(gaps), strings.Join(gaps, "\n"))
	}
}

// The whole-tree scan must reach a file no fixed list names: a POST planted in
// a new orchestrator sub-package under a proxied prefix with only a family
// default is reported, and a GET beside it is not.
func TestHostedRouteCensusOrchestratorWalkSelfTest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zzplanted", "deep")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := "package deep\nfunc reg(r *R) {\n\tr.HandleFunc(\"/api/v1/rbi/zz-planted/{id}/run\", nil).Methods(\"POST\")\n\tr.HandleFunc(\"/api/v1/rbi/zz-planted/{id}\", nil).Methods(\"GET\")\n\tr.HandleFunc(\"/api/v1/pricing/zz-planted\", nil).Methods(\"POST\")\n\tmux.HandleFunc(\"/api/v1/sebi/zz-planted/\", nil)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	regs := orchestratorProxiedWrites(t, []string{filepath.Dir(dir)}, hostedProxiedPrefixes(t))
	gaps := hostedCensusGaps(regs, true)
	joined := strings.Join(gaps, "\n")
	if !strings.Contains(joined, "POST /api/v1/rbi/zz-planted/v1/run") {
		t.Fatalf("a planted POST under a proxied prefix was not reported: %v", gaps)
	}
	if strings.Contains(joined, "GET ") {
		t.Fatalf("a GET was required to have an explicit entry: %v", gaps)
	}
	if strings.Contains(joined, "/api/v1/pricing/zz-planted") {
		t.Fatalf("a POST under a prefix the agent proxies for GET only was reported: %v", gaps)
	}
	if !strings.Contains(joined, "POST /api/v1/sebi/zz-planted/v1") || !strings.Contains(joined, "PUT /api/v1/sebi/zz-planted/v1") {
		t.Fatalf("a method-less ServeMux subtree was not censused for POST and PUT: %v", gaps)
	}
}

func TestHostedRouteCensusEntriesAreWellFormed(t *testing.T) {
	if problems := hostedCensusEntryProblems(hostedRouteCensus); len(problems) > 0 {
		t.Fatalf("census entries:\n%s", strings.Join(problems, "\n"))
	}
	// Every execution entry is metered and refuses a replay; every
	// evaluation entry is metered and answers one; no other class is metered.
	for _, e := range hostedRouteCensus {
		methods := e.methods
		if len(methods) == 0 {
			methods = hostedAllMethods
		}
		// A family default is probed deep below its prefix, where no more
		// specific entry applies.
		path := strings.ReplaceAll(e.pattern, "{x}", "v1")
		if strings.HasSuffix(path, "/**") {
			path = strings.TrimSuffix(path, "**") + "zz1/zz2/zz3"
		}
		for _, m := range methods {
			got, _ := hostedRouteEntryFor(m, path)
			if got.pattern != e.pattern || got.class != e.class {
				// A later entry shadowed by an earlier one never applies.
				t.Errorf("%s %s resolves to %v %s (%s), not to its own entry %v %s (%s): reorder the census", m, path, got.methods, got.pattern, got.class, e.methods, e.pattern, e.class)
				continue
			}
			req := httptest.NewRequest(m, path, nil)
			if isMeteredHostedGovernanceRequest(req) != e.class.metered() {
				t.Errorf("%s %s (%s): metered = %v", m, path, e.class, !e.class.metered())
			}
			if e.class == hostedClassExecution && hostedReplayPolicyForRequest(req) != hostedReplayRefused {
				t.Errorf("%s %s is execution but its replay is not refused", m, path)
			}
			if e.class == hostedClassEvaluation && hostedReplayPolicyForRequest(req) != hostedReplayIdempotent {
				t.Errorf("%s %s is evaluation but its replay is not answered again", m, path)
			}
		}
	}
}

func TestHostedMeterClassIsMethodAware(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         hostedMeterClass
	}{
		{"POST", "/api/request", hostedClassExecution},
		{"POST", "/v1/chat/completions", hostedClassExecution},
		{"POST", "/api/v1/process", hostedClassExecution},
		{"POST", "/api/v1/process/sub", hostedClassExecution},
		{"POST", "/api/v1/plan", hostedClassExecution},
		{"GET", "/api/v1/plan/plan-1", hostedClassAdmin},
		{"PUT", "/api/v1/plan/plan-1", hostedClassAdmin},
		{"POST", "/api/v1/plan/execute", hostedClassExecution},
		{"POST", "/api/v1/plan/plan-1/resume", hostedClassExecution},
		{"POST", "/api/v1/plan/plan-1/cancel", hostedClassAdmin},
		{"POST", "/api/v1/plan/plan-1/rollback/2", hostedClassAdmin},
		{"POST", "/api/v1/plans/plan-1/steps/s1/approve", hostedClassAdmin},
		{"POST", "/api/v1/plans/estimate", hostedClassAdmin},
		{"POST", "/api/v1/workflows/execute", hostedClassExecution},
		{"POST", "/api/v1/workflows", hostedClassAdmin},
		{"POST", "/api/v1/workflows/wf-1/resume", hostedClassAdmin},
		{"POST", "/api/v1/workflows/wf-1/steps/s1/approve", hostedClassAdmin},
		{"POST", "/api/v1/workflows/wf-1/steps/s1/gate", hostedClassEvaluation},
		{"POST", "/api/v1/workflows/wf-1/checkpoints/resume", hostedClassEvaluation},
		{"POST", "/api/v1/workflows/wf-1/checkpoints/cp-1/resume", hostedClassEvaluation},
		{"GET", "/api/v1/workflows/executions/ex-1", hostedClassAdmin},
		{"POST", "/api/v1/llm-providers/openai/test", hostedClassExecution},
		{"GET", "/api/v1/llm-providers/openai/health", hostedClassAdmin},
		{"GET", "/api/v1/llm-providers/status", hostedClassAdmin},
		{"GET", "/api/v1/connectors", hostedClassAdmin},
		{"POST", "/api/v1/connectors/pg/install", hostedClassAdmin},
		{"GET", "/mcp/connectors", hostedClassAdmin},
		{"POST", "/api/v1/code-governance/prs", hostedClassAdmin},
		{"POST", "/mcp/resources/query", hostedClassExecution},
		{"GET", "/api/v1/llm-providers/openai", hostedClassAdmin},
		{"POST", "/api/v1/access/evaluation", hostedClassHandlerMetered},
		{"POST", "/api/v1/workflows/wf-1/steps/s-1/gate", hostedClassEvaluation},
		{"GET", "/api/v1/policies", hostedClassAdmin},
		{"POST", "/api/v1/decide", hostedClassEvaluation},
		{"POST", "/api/policy/pre-check", hostedClassEvaluation},
		{"OPTIONS", "/api/v1/process", hostedClassExempt},
		{"GET", "/health", hostedClassExempt},
		{"POST", "/api/v1/billing/checkout", hostedClassExempt},
		{"POST", "/api/v1/audit/tool-call", hostedClassAdmin},
		{"POST", "/api/v1/budgets/check", hostedClassAdmin},
		{"POST", "/api/v1/ojk/breach/notify", hostedClassAdmin},
		{"POST", "/api/v1/rbi/audit-exports/e-1/process", hostedClassAdmin},
		{"PUT", "/api/v1/webhooks/w-1", hostedClassAdmin},
		{"GET", "/api/request", hostedClassUnclassified},
		{"POST", "/api/request/", hostedClassUnclassified},
	} {
		if got := hostedMeterClassFor(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.method, tc.path, got, tc.want)
		}
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if got, want := isMeteredHostedGovernanceRequest(req), tc.want.metered(); got != want {
			t.Errorf("%s %s metered = %v, want %v", tc.method, tc.path, got, want)
		}
	}
}

// The checks above must be able to fail: a planted route is reported, a
// reasonless entry is refused, a shadowed entry is caught, and an empty scan
// is an error rather than a pass.
func TestHostedRouteCensusSelfTest(t *testing.T) {
	planted := []hostedRouteRegistration{{where: "planted.go:1", methods: []string{"POST"}, path: "/api/v1/zz-planted-unknown/{id}/run"}}
	if gaps := hostedCensusGaps(planted, false); len(gaps) != 1 || !strings.Contains(gaps[0], "zz-planted-unknown") {
		t.Fatalf("a planted unknown route was not reported: %v", gaps)
	}
	plantedPrefix := []hostedRouteRegistration{{where: "planted.go:2", path: "/api/v1/zz-planted-prefix", prefix: true}}
	if gaps := hostedCensusGaps(plantedPrefix, false); len(gaps) == 0 {
		t.Fatal("a planted unknown prefix was not reported")
	}
	defaultOnly := []hostedRouteRegistration{{where: "planted.go:3", methods: []string{"POST"}, path: "/api/v1/plan/{id}/zz-new-step"}}
	if gaps := hostedCensusGaps(defaultOnly, false); len(gaps) != 0 {
		t.Fatalf("a route under a family default was reported without explicit: %v", gaps)
	}
	if gaps := hostedCensusGaps(defaultOnly, true); len(gaps) != 1 {
		t.Fatalf("an orchestrator route classed only by a family default was not reported: %v", gaps)
	}
	ownPrefix := []hostedRouteRegistration{{where: "planted.go:4", methods: []string{"POST"}, path: "/api/v1/typed-policies", prefix: true}}
	if gaps := hostedCensusGaps(ownPrefix, true); len(gaps) != 0 {
		t.Fatalf("a PathPrefix registration classed by the family entry for its own prefix was reported: %v", gaps)
	}
	// The ruling is scoped: another PathPrefix with its own family entry is
	// still a gap (/api/v1/audit/** is a real family entry).
	unruledOwnPrefix := []hostedRouteRegistration{{where: "planted.go:6", methods: []string{"POST"}, path: "/api/v1/audit", prefix: true}}
	if gaps := hostedCensusGaps(unruledOwnPrefix, true); len(gaps) == 0 {
		t.Fatal("a PathPrefix registration outside the ruled set was classed by its own family entry")
	}
	otherPrefix := []hostedRouteRegistration{{where: "planted.go:5", methods: []string{"POST"}, path: "/api/v1/rbi/zz-planted", prefix: true}}
	if gaps := hostedCensusGaps(otherPrefix, true); len(gaps) == 0 {
		t.Fatal("a PathPrefix registration under a wider family default was not reported")
	}
	if problems := hostedCensusEntryProblems([]hostedRouteEntry{{hostedPostOnly, "/api/v1/zz", hostedClassAdmin, ""}}); len(problems) == 0 {
		t.Fatal("an admin entry with no reason was accepted")
	}
	if problems := hostedCensusEntryProblems([]hostedRouteEntry{{hostedPostOnly, "/api/v1/zz", hostedClassHandlerMetered, "its handler meters it, reserveHostedGovernanceEventBatch"}}); len(problems) == 0 {
		t.Fatal("a handler_metered entry no handler test covers was accepted")
	}
	if problems := hostedCensusEntryProblems([]hostedRouteEntry{{hostedPostOnly, "/api/v1/access/evaluation", hostedClassHandlerMetered, "later"}}); len(problems) == 0 {
		t.Fatal("a handler_metered entry that names no reservation was accepted")
	}
	if problems := hostedCensusEntryProblems([]hostedRouteEntry{{hostedPostOnly, "/api/v1/zz", hostedMeterClass("evaluation_unmetered"), "metered in PR-B (#4835)"}}); len(problems) == 0 {
		t.Fatal("the retired evaluation_unmetered class was accepted")
	}
	if problems := hostedCensusEntryProblems([]hostedRouteEntry{{hostedPostOnly, "/api/v1/zz", hostedClassExecution, ""}}); len(problems) != 0 {
		t.Fatalf("an execution entry needs no reason: %v", problems)
	}
	empty := t.TempDir()
	if _, err := scanHostedRouteRegistrations([]string{empty}, hostedCensusConstants); err == nil {
		t.Fatal("an empty scan did not fail")
	}
	unknown := t.TempDir()
	src := "package x\nfunc reg(r interface{ HandleFunc(string, any) }) { r.HandleFunc(zzUnknownPath, nil) }\n"
	if err := os.WriteFile(filepath.Join(unknown, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanHostedRouteRegistrations([]string{unknown}, hostedCensusConstants); err == nil || !strings.Contains(err.Error(), "zzUnknownPath") {
		t.Fatalf("a registration with an unknown path identifier did not fail the scan: %v", err)
	}
	sub := t.TempDir()
	src = "package x\nfunc reg(r *R) {\n\ts := r.PathPrefix(\"/api/v1/zz-sub\").Subrouter()\n\ts.HandleFunc(\"/run\", nil).Methods(\"POST\")\n}\n"
	if err := os.WriteFile(filepath.Join(sub, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	regs, err := scanHostedRouteRegistrations([]string{sub}, hostedCensusConstants)
	if err != nil || len(regs) != 1 || regs[0].path != "/api/v1/zz-sub/run" || regs[0].prefix || len(regs[0].methods) != 1 {
		t.Fatalf("a subrouter registration was not joined to its prefix: %+v %v", regs, err)
	}
}

// Each identifier the scan resolves must carry the value its declaration has.
func TestHostedCensusConstantsMatchTheirDeclarations(t *testing.T) {
	declared := map[string]string{}
	for _, dir := range []string{".", "../../ee/platform/agent", "../shared/policypath"} {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if perr != nil {
				return nil
			}
			pkg := file.Name.Name
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							v, _ := strconv.Unquote(lit.Value)
							declared[name.Name] = v
							declared[pkg+"."+name.Name] = v
						}
					}
				}
			}
			return nil
		})
	}
	for name, want := range hostedCensusConstants {
		got, ok := declared[name]
		if !ok {
			t.Errorf("%s is not declared as a string constant anywhere scanned", name)
			continue
		}
		if got != want {
			t.Errorf("%s = %q in source, %q in hostedCensusConstants", name, got, want)
		}
	}
}

// The proxy and the OpenAI-compatible gateway send through this transport: a
// request whose connection was made is marked forwarded (its reservation
// stays whatever happens next); a dial failure leaves it releasable.
func TestHostedForwardMarkingTransportMarksUnlessTheDialFails(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }))
	defer upstream.Close()
	send := func(url string) (*hostedEventReservation, error) {
		res := &hostedEventReservation{}
		req := httptest.NewRequest("POST", url, strings.NewReader("{}"))
		req.RequestURI = ""
		req = req.WithContext(withHostedReservation(req.Context(), res))
		resp, err := hostedForwardMarkingTransport{}.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		return res, err
	}
	if res, err := send(upstream.URL + "/api/v1/process"); err != nil || !res.forwarded.Load() {
		t.Fatalf("a delivered request (upstream 502) was not marked forwarded: err=%v", err)
	}
	if res, err := send("http://127.0.0.1:1/api/v1/process"); err == nil || !isDialFailure(err) || res.forwarded.Load() {
		t.Fatalf("a dial failure was marked forwarded or not reported as one: err=%v", err)
	}
	req := httptest.NewRequest("GET", upstream.URL, nil)
	req.RequestURI = ""
	if resp, err := (hostedForwardMarkingTransport{}).RoundTrip(req); err != nil {
		t.Fatalf("a request with no reservation: %v", err)
	} else {
		_ = resp.Body.Close()
	}
}
