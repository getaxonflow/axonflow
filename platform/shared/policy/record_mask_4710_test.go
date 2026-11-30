// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// PromptForRecord / MaskForRecord are the ONE record transform the agent and
// the orchestrator share (#4710). Each raw-value assertion is an absence check.
func TestTheRecordTransformMasksEveryValueCategoryAndFailsTowardsLess(t *testing.T) {
	ctx := context.Background()
	opts := EvalOptions{TenantID: "test-tenant", OrgID: "test-tenant",
		// The route's own skips and overrides must not narrow the record.
		SkipCategories: []PolicyCategory{CategoryPIIUS}, ActionOverrides: map[PolicyCategory]Action{CategoryPIIUS: ActionWarn}}

	t.Run("no engine: the error is returned and the record withholds", func(t *testing.T) {
		prev := GetGlobalEngine()
		SetGlobalEngine(nil)
		t.Cleanup(func() { SetGlobalEngine(prev) })
		if _, err := MaskForRecord(ctx, "x 123-45-6789", opts); err == nil {
			t.Fatal("MaskForRecord with no engine returned no error")
		}
		if got := PromptForRecord(ctx, "x 123-45-6789", opts); got != PromptWithheldForRecord {
			t.Fatalf("PromptForRecord stored %q; want the withheld text", got)
		}
	})

	prev := GetGlobalEngine()
	SetGlobalEngine(createTestEngine(redactCategoriesPolicies()))
	t.Cleanup(func() { SetGlobalEngine(prev) })

	t.Run("the pii posture's categories are masked whatever the route skipped", func(t *testing.T) {
		got, err := MaskForRecord(ctx, "DROP TABLE t for 123-45-6789 and bob@example.com", opts)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "123-45-6789") || strings.Contains(got, "bob@example.com") || !strings.Contains(got, "DROP TABLE t") {
			t.Fatalf("masked %q; want both identifiers masked and the SQL kept", got)
		}
		if PromptForRecord(ctx, "DROP TABLE t for 123-45-6789", opts) == "DROP TABLE t for 123-45-6789" {
			t.Fatal("PromptForRecord stored the raw prompt")
		}
	})

	t.Run("empty stays empty", func(t *testing.T) {
		if got, err := MaskForRecord(ctx, "", opts); err != nil || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("only the statement categories stay readable", func(t *testing.T) {
		for _, c := range []PolicyCategory{CategorySecuritySQLi, CategoryLegacySQLInjection, CategorySecurityDangerous, CategoryLegacyDangerousQueries, CategoryAdminAccess, "security-admin", "prompt-injection"} {
			if RecordMasksCategory(c) {
				t.Fatalf("%s is a statement category; a record keeps it readable", c)
			}
		}
		for _, c := range []PolicyCategory{CategoryPIIUS, CategorySensitiveData, "pii_detection", CategoryComplianceGDPR, "tenant-anything"} {
			if !RecordMasksCategory(c) {
				t.Fatalf("%s is a value category; a record masks it", c)
			}
		}
	})
}

// A registered record masker (the agent's checksum validators) runs after the
// engine's pass; one that reports a value it cannot mask withholds the record.
func TestARegisteredRecordMaskerRunsAndAnIncompleteOneWithholds(t *testing.T) {
	ctx := context.Background()
	prev := GetGlobalEngine()
	SetGlobalEngine(createTestEngine(redactCategoriesPolicies()))
	t.Cleanup(func() { SetGlobalEngine(prev) })
	recordMaskersMu.Lock()
	saved := recordMaskers
	recordMaskersMu.Unlock()
	t.Cleanup(func() { recordMaskersMu.Lock(); recordMaskers = saved; recordMaskersMu.Unlock() })
	opts := EvalOptions{TenantID: "test-tenant", OrgID: "test-tenant"}

	recordMaskersMu.Lock()
	recordMaskers = []RecordMasker{func(s string) (string, bool) { return strings.ReplaceAll(s, "VAL-123", "V*****3"), true }}
	recordMaskersMu.Unlock()
	if got := PromptForRecord(ctx, "case VAL-123 for 123-45-6789", opts); strings.Contains(got, "VAL-123") || strings.Contains(got, "123-45-6789") {
		t.Fatalf("stored %q; want both the engine's and the masker's values masked", got)
	}

	recordMaskersMu.Lock()
	recordMaskers = []RecordMasker{func(s string) (string, bool) { return s, false }}
	recordMaskersMu.Unlock()
	if got := PromptForRecord(ctx, "case VAL-123", opts); got != PromptWithheldForRecord {
		t.Fatalf("stored %q; a masker that cannot mask its finding must withhold the record", got)
	}
}

// An assignment detector has its record span extended over the whole value
// assigned (#4710 R3 M1, #4727 N2); any other pattern is used as it is.
func TestARecordMasksTheValueAnAssignmentLabelDetectorPointsAt(t *testing.T) {
	label := &CompiledPolicy{PolicyID: "lbl", Pattern: regexp.MustCompile(`(?i)\b\w*[_-]?(?:api|secret|private|auth|client|encryption|signing|ssh|gpg)[_-]?key\s*[=:]`)}
	plain := &CompiledPolicy{PolicyID: "ssn", Pattern: regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)}
	if got, l := recordSpan(plain); got != plain || l != nil {
		t.Fatal("a pattern that is not an assignment label was changed")
	}
	ext, _ := recordSpan(label)
	if ext == label {
		t.Fatal("an assignment-label pattern was not extended")
	}
	for in, want := range map[string]string{
		"use api_key=sk-live-abc123 now":    "api_key=sk-live-abc123 now",
		`use API_KEY: "sk-live-abc123" now`: `API_KEY: "sk-live-abc123" now`,
	} {
		if m := ext.Pattern.FindString(in); m != want {
			t.Fatalf("on %q the record span is %q; want %q", in, m, want)
		}
	}
	if label.Pattern.FindString("use api_key=sk-live-abc123 now") != "api_key=" {
		t.Fatal("the live policy was changed; only the record's copy may be")
	}
}

// #4727 N2: the shipped assignment shapes, each value whole. The six shipped
// sensitive-data patterns (migrations/core/035), as the loader compiles them.
var shippedAssignmentPatterns = map[string]string{
	"password":    `(?i)\b\w*pass(?:word|wd)?\s*[=:]\s*['"]?[^\s'"]+['"]?`,
	"api_key":     `(?i)\b\w*[_-]?(?:api|secret|private|auth|client|encryption|signing|ssh|gpg)[_-]?key\s*[=:]`,
	"token":       `(?i)\b\w*[_-]?(?:access|auth|bearer|api|secret|session|refresh|jwt|oauth)[_-]?token\s*[=:]`,
	"secret":      `(?i)\b(?:client|app|api|auth|shared)[_-]?secret\s*[=:]`,
	"credentials": `(?i)\b(?:credentials?|creds)\s*[=:]`,
	"connection":  `(?i)\b(?:connection[_-]?string|conn[_-]?str|database[_-]?url|db[_-]?url)\s*[=:]`,
}

func TestEveryShippedAssignmentShapeIsMaskedWholeOrWithheld(t *testing.T) {
	spans := map[string]*CompiledPolicy{}
	labels := map[string]*regexp.Regexp{}
	for id, src := range shippedAssignmentPatterns {
		ext, label := recordSpan(&CompiledPolicy{PolicyID: id, Pattern: regexp.MustCompile(src)})
		if label == nil {
			t.Fatalf("the shipped %s pattern is not read as an assignment", id)
		}
		spans[id], labels[id] = ext, label
	}
	for _, c := range []struct{ name, id, in, span string }{
		{"a bearer token", "token", "auth_token: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ok", "auth_token: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ok"},
		{"a quoted secret with spaces, and the rest of its line", "secret", `client_secret="correct horse battery staple" ok`, `client_secret="correct horse battery staple" ok`},
		{"a bare secret with a comma and a semicolon", "secret", "client_secret=abc,def;ghi ok", "client_secret=abc,def;ghi ok"},
		{"a JSON credentials object, and the rest of its line", "credentials", `credentials: {"user":"bob","pass":"s3cr3tPW"} done`, `credentials: {"user":"bob","pass":"s3cr3tPW"} done`},
		{"a quoted password with spaces", "password", `login password="correct horse battery staple" please`, `password="correct horse battery staple" please`},
		{"a single-quoted password with an escaped quote", "password", `password='it\'s a secret' ok`, `password='it\'s a secret' ok`},
		{"a nested JSON array", "credentials", `creds=[{"k":["a","b]"]},{"k":"c"}] tail`, `creds=[{"k":["a","b]"]},{"k":"c"}] tail`},
		{"a JSON object across lines, the next line kept", "credentials", "credentials: {\n  \"user\": \"bob\",\n  \"pass\": \"s3cr3tPW\"\n}\nnext line", "credentials: {\n  \"user\": \"bob\",\n  \"pass\": \"s3cr3tPW\"\n}"},
		{"a doubled SQL quote", "password", `SET password='corr''ect horse'`, `password='corr''ect horse'`},
		{"two quoted parts joined", "secret", `client_secret="correct" + "horse"`, `client_secret="correct" + "horse"`},
		{"a value after an empty quoted one", "secret", `client_secret="" realS3cret`, `client_secret="" realS3cret`},
		{"multi-line: the value ends at its line", "api_key", "api_key=sk-live-abc123\nsecond line stays", "api_key=sk-live-abc123"},
		{"the value at the end of input", "api_key", "the key is api_key=sk-live-abc123", "api_key=sk-live-abc123"},
		{"a connection string", "connection", "database_url=postgres://u:p@h:5432/db?sslmode=require", "database_url=postgres://u:p@h:5432/db?sslmode=require"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !recordAssignmentExtentsKnown(labels[c.id], spans[c.id].Pattern, c.in) {
				t.Fatalf("the extent of %q is reported unknown", c.in)
			}
			if got := spans[c.id].Pattern.FindString(c.in); got != c.span {
				t.Fatalf("the record span is %q; want %q", got, c.span)
			}
		})
	}
	t.Run("two assignments on one line are both inside the span", func(t *testing.T) {
		in := "api_key=sk-1 client_secret=s3cr3t done"
		m := spans["api_key"].Pattern.FindString(in)
		if !strings.Contains(m, "sk-1") || !strings.Contains(m, "s3cr3t") {
			t.Fatalf("the record span is %q; want both values", m)
		}
	})
	for _, c := range []struct{ name, id, in string }{
		{"a comment after the colon with nothing below is one line", "secret", "client_secret: # set in vault"},
		{"a tag with no block indicator is a one-line value", "secret", "client_secret: !!str s3cr3tXYZ"},
		{"a quoted value with a backslash inside it", "secret", `client_secret="a\\b" ok`},
	} {
		t.Run("known: "+c.name, func(t *testing.T) {
			if !recordAssignmentExtentsKnown(labels[c.id], spans[c.id].Pattern, c.in) {
				t.Fatalf("the extent of %q is reported unknown", c.in)
			}
			if got := spans[c.id].Pattern.FindString(c.in); got != c.in {
				t.Fatalf("the record span is %q; want the whole line %q", got, c.in)
			}
		})
	}
	t.Run("a label with nothing after it at the end of input is known and masks nothing more", func(t *testing.T) {
		if !recordAssignmentExtentsKnown(labels["api_key"], spans["api_key"].Pattern, "what is my api_key=") {
			t.Fatal("reported unknown")
		}
	})
	for _, c := range []struct{ name, id, in string }{
		{"an unterminated quote", "secret", `client_secret="correct horse battery staple`},
		{"a JSON object that does not close", "credentials", `credentials: {"user":"bob","pass":"s3cr3tPW"`},
		{"a JSON object nested deeper than the span states", "credentials", `creds={"a":{"b":{"c":{"d":{"e":{"f":"s3cr3t"}}}}}}`},
		{"a label ending its line with the value below", "api_key", "api_key=\n  sk-live-abc123"},
		{"a YAML literal block", "api_key", "private_key: |\n  MIIEowIBAAKCAQEA\n  s3cr3tbody"},
		{"a YAML folded block", "secret", "client_secret: >-\n  s3cr3t\n  more"},
		{"a backslash line continuation", "secret", "client_secret=\\\n  s3cr3t"},
		{"a PEM block", "api_key", "private_key: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"},
		{"single quotes inside a bracket", "credentials", "credentials: {'user':'bob','pass':'s3}cr3tPW'}"},
		{"an escaped quote that leaves the bracket unclosed", "credentials", "credentials: {\"a\": \"x\\\"}\n\"pass\": \"s3cr3t\"}"},
		// #4753 round 2 (master R3 round 1, finding 3): the value continues below.
		{"a YAML tag before the block indicator", "api_key", "private_key: !!binary |\n  s3cr3tXYZ"},
		{"a YAML anchor before the block indicator", "secret", "client_secret: &prod >-\n  s3cr3tXYZ"},
		{"a YAML tag and an anchor before the block indicator", "secret", "client_secret: !!str &prod |\n  s3cr3tXYZ"},
		{"a comment after the colon, the value below", "secret", "client_secret: # the production one\n  s3cr3tXYZ"},
		{"a double-quoted value followed by a line continuation", "secret", "client_secret=\"part\" \\\n  s3cr3tXYZ"},
		{"a single-quoted value followed by a line continuation", "secret", "client_secret='part' \\\ns3cr3tXYZ"},
		{"a JSON value followed by a line continuation", "credentials", "credentials: {\"user\":\"bob\"} \\\n  s3cr3tXYZ"},
	} {
		t.Run("withheld: "+c.name, func(t *testing.T) {
			if recordAssignmentExtentsKnown(labels[c.id], spans[c.id].Pattern, c.in) {
				t.Fatalf("the extent of %q is reported known; the record must be withheld", c.in)
			}
		})
	}
}
