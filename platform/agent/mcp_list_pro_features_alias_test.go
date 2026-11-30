// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
)

// #4821 PR-2, master's ruling C: axonflow_list_hosted_starter_features is the
// listed tool; axonflow_list_pro_features is a deprecated alias for one minor
// (the OpenClaw plugin calls it by name). The alias is never listed, answers
// the same as the new tool, and logs its deprecation once per MCP session.

func TestTheProFeaturesAliasIsNeverListed(t *testing.T) {
	for _, tier := range []string{"", "Free", "HostedStarter"} {
		listed := map[string]bool{}
		for _, tool := range getMCPToolsForCaller(tier) {
			listed[tool.Name] = true
		}
		if listed[mcpToolNameListProFeatures] {
			t.Errorf("tier %q: tools/list carries the deprecated alias %s", tier, mcpToolNameListProFeatures)
		}
		if !listed[mcpToolNameListHostedStarterFeatures] {
			t.Errorf("tier %q: tools/list is missing %s", tier, mcpToolNameListHostedStarterFeatures)
		}
	}
}

func TestTheProFeaturesAliasAnswersLikeTheNewToolAndLogsOncePerSession(t *testing.T) {
	os.Setenv("DEPLOYMENT_MODE", "community")
	defer os.Unsetenv("DEPLOYMENT_MODE")
	mcpDeprecatedToolLogMu.Lock()
	mcpDeprecatedToolSeen = map[string]struct{}{}
	mcpDeprecatedToolLogMu.Unlock()
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	router := setupMCPServerRouter()
	call := func(sessionID, id, name string) map[string]interface{} {
		t.Helper()
		w := mcpServerPost(t, router, "tools/call", id, map[string]interface{}{"name": name, "arguments": map[string]interface{}{}},
			mcpSessionHeaderKey, sessionID)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
		resp := parseJSONRPCResponse(t, w)
		if resp.Error != nil {
			t.Fatalf("%s: JSON-RPC error %v", name, resp.Error)
		}
		result, _ := resp.Result.(map[string]interface{})
		return result
	}
	text := func(result map[string]interface{}) string {
		content, _ := result["content"].([]interface{})
		if len(content) == 0 {
			t.Fatalf("no content in %v", result)
		}
		first, _ := content[0].(map[string]interface{})
		s, _ := first["text"].(string)
		return s
	}

	first := initMCPSession(t, router)
	viaNew := text(call(first, "n1", mcpToolNameListHostedStarterFeatures))
	viaAlias := text(call(first, "a1", mcpToolNameListProFeatures))
	_ = call(first, "a2", mcpToolNameListProFeatures)
	if viaNew != viaAlias {
		t.Fatalf("the alias answered differently from the new tool:\nnew:   %s\nalias: %s", viaNew, viaAlias)
	}
	if !strings.Contains(viaAlias, `"Hosted Starter"`) || strings.Contains(viaAlias, "duration_days") {
		t.Fatalf("the alias answered Plugin Pro's list, not Hosted Starter's: %s", viaAlias)
	}
	if n := strings.Count(logs.String(), "deprecated tool "+mcpToolNameListProFeatures); n != 1 {
		t.Fatalf("one session called the alias twice and logged %d times, want once:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "deprecated tool "+mcpToolNameListHostedStarterFeatures) {
		t.Fatal("the new tool was logged as deprecated")
	}

	second := initMCPSession(t, router)
	_ = call(second, "a3", mcpToolNameListProFeatures)
	if n := strings.Count(logs.String(), "deprecated tool "+mcpToolNameListProFeatures); n != 2 {
		t.Fatalf("a second session's alias call logged %d lines in total, want 2", n)
	}
}
