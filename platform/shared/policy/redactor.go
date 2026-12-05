// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// FieldRedactor applies redactions to content based on matched policies.
// It supports multiple redaction strategies and works with various data types.
type FieldRedactor struct {
	// Strategy implementations
	strategies map[RedactionStrategy]RedactorFunc

	// Default strategy
	defaultStrategy RedactionStrategy

	// Placeholder format
	placeholderFormat string
}

// RedactorFunc transforms a matched value.
type RedactorFunc func(value string, piiType string) string

// NewFieldRedactor creates a new field redactor with default strategies.
func NewFieldRedactor() *FieldRedactor {
	r := &FieldRedactor{
		strategies:        make(map[RedactionStrategy]RedactorFunc),
		defaultStrategy:   StrategyMask,
		placeholderFormat: "[REDACTED:%s]",
	}
	r.registerDefaultStrategies()
	return r
}

// registerDefaultStrategies sets up all built-in redaction strategies.
func (r *FieldRedactor) registerDefaultStrategies() {
	// Mask strategy: Replace middle characters with asterisks
	r.strategies[StrategyMask] = func(value, piiType string) string {
		if len(value) <= 4 {
			return strings.Repeat("*", len(value))
		}
		// Keep first and last character, mask middle
		return keepEnds(value, 1)
	}

	// Partial strategy: Show first 2 and last 2 characters
	r.strategies[StrategyPartial] = func(value, piiType string) string {
		length := len(value)
		if length <= 4 {
			return strings.Repeat("*", length)
		}
		if length <= 6 {
			return keepEnds(value, 1)
		}
		return keepEnds(value, 2)
	}

	// Remove strategy: Replace with typed placeholder
	r.strategies[StrategyRemove] = func(value, piiType string) string {
		return fmt.Sprintf("[REDACTED:%s]", piiType)
	}

	// Hash strategy: Replace with deterministic hash (first 8 chars)
	r.strategies[StrategyHash] = func(value, piiType string) string {
		hash := sha256.Sum256([]byte(value))
		return fmt.Sprintf("HASH_%s", hex.EncodeToString(hash[:])[:8])
	}

	// Tokenize strategy: Replace with reversible token (enterprise feature)
	r.strategies[StrategyTokenize] = func(value, piiType string) string {
		// Simple tokenization - in production this would use a vault
		hash := sha256.Sum256([]byte(value))
		return fmt.Sprintf("TOKEN_%s_%s", strings.ToUpper(piiType), hex.EncodeToString(hash[:])[:6])
	}
}

// keepEnds keeps the first and the last n CHARACTERS of value and replaces
// every byte between them with an asterisk, so the result has the byte length
// of value (mergedReplacement merges overlapping masks byte by byte) and is
// valid UTF-8 whatever value holds. The strategies sliced bytes before: a
// match ending on a multi-byte character (a UPI id followed by an em dash, a
// danda or a no-break space, #5036 R3) kept only the character's last byte,
// which is invalid UTF-8. For ASCII the result is what it always was.
func keepEnds(value string, n int) string {
	head := 0
	for i := 0; i < n && head < len(value); i++ {
		_, size := utf8.DecodeRuneInString(value[head:])
		head += size
	}
	tail := len(value)
	for i := 0; i < n && tail > head; i++ {
		_, size := utf8.DecodeLastRuneInString(value[:tail])
		tail -= size
	}
	if tail <= head {
		return strings.Repeat("*", len(value))
	}
	return value[:head] + strings.Repeat("*", tail-head) + value[tail:]
}

// Apply applies redactions to content based on the redaction plans.
// Returns the redacted content and a list of what was redacted.
func (r *FieldRedactor) Apply(content interface{}, contentType string, plans []RedactionPlan) (interface{}, []RedactedField) {
	if len(plans) == 0 {
		return content, nil
	}

	switch contentType {
	case "rows":
		return r.applyToRows(content, plans)
	case "json":
		return r.applyToJSON(content, plans)
	case "string":
		return r.applyToString(content, plans)
	default:
		// Try to detect type
		if rows, ok := content.([]map[string]interface{}); ok {
			return r.applyToRows(rows, plans)
		}
		if m, ok := content.(map[string]interface{}); ok {
			return r.applyToMap(m, plans, "")
		}
		if s, ok := content.(string); ok {
			return r.applyToString(s, plans)
		}
		return content, nil
	}
}

// applyToRows applies redactions to database result rows.
// Returns a new copy of the rows with redactions applied (does not modify original).
func (r *FieldRedactor) applyToRows(content interface{}, plans []RedactionPlan) (interface{}, []RedactedField) {
	rows, ok := content.([]map[string]interface{})
	if !ok {
		return content, nil
	}

	var redacted []RedactedField

	// Statement-removal plans (prompt-injection) are applied first and whole-
	// statement; the remaining span plans (PII) keep the existing per-match path.
	statementPlans, spanPlans := partitionStatementPlans(plans)

	// Build pattern map for efficiency (span/PII plans only).
	patternMap := r.buildPatternMap(spanPlans)

	// Create a copy of rows to avoid modifying the original (thread safety)
	resultRows := make([]map[string]interface{}, len(rows))
	for i, row := range rows {
		resultRows[i] = make(map[string]interface{}, len(row))
		for k, v := range row {
			resultRows[i][k] = v
		}
	}

	// Process each row
	for rowIdx, row := range resultRows {
		for fieldName, fieldValue := range row {
			strValue, ok := fieldValue.(string)
			if !ok {
				continue
			}

			newValue := strValue
			// (1) Statement-level removal for prompt-injection: strip the whole
			// sentence/line containing each match so no residual instruction
			// survives, before the span/PII pass runs on what remains.
			if sv, applied := r.redactStatements(newValue, statementPlans); len(applied) > 0 {
				newValue = sv
				for _, a := range applied {
					redacted = append(redacted, RedactedField{
						Path:        fmt.Sprintf("rows[%d].%s", rowIdx, fieldName),
						OriginalLen: len(a.matchText),
						RedactedTo:  fmt.Sprintf("[REDACTED:%s]", a.piiType),
						PolicyID:    a.policyID,
						PIIType:     a.piiType,
					})
				}
			}
			// The reference for the JSON-aware PII re-walk below MUST be the
			// post-statement-removal value, not strValue: for valid JSON,
			// jsonSafeRemask re-walks its `original` arg for PII and returns that, so
			// passing the injection-intact strValue would silently DISCARD the
			// statement removal on JSON+PII content (the default case). When no
			// statement removal occurred, afterStatements == strValue (unchanged).
			afterStatements := newValue
			var applied []maskedOccurrence
			newValue, applied = maskOnce(newValue, r.compilePatterns(patternMap))
			for _, m := range applied {
				redacted = append(redacted, RedactedField{
					Path:        fmt.Sprintf("rows[%d].%s", rowIdx, fieldName),
					OriginalLen: m.end - m.start,
					RedactedTo:  m.redactedTo,
					PolicyID:    m.policyID,
					PIIType:     m.piiType,
				})
			}

			// If flat masking broke embedded JSON (a match hit a bare number/literal),
			// re-redact JSON-aware so we never emit invalid JSON. Reference the
			// statement-redacted value so injection removal is preserved on JSON.
			newValue = r.jsonSafeRemask(afterStatements, newValue, patternMap)

			// Update row if modified
			if newValue != strValue {
				resultRows[rowIdx][fieldName] = newValue
			}
		}
	}

	return resultRows, redacted
}

// applyToMap applies redactions to a single map (JSON object).
// Returns a new copy of the map with redactions applied (does not modify original).
func (r *FieldRedactor) applyToMap(m map[string]interface{}, plans []RedactionPlan, pathPrefix string) (map[string]interface{}, []RedactedField) {
	var redacted []RedactedField
	statementPlans, spanPlans := partitionStatementPlans(plans)
	patternMap := r.buildPatternMap(spanPlans)

	// Create a copy of the map to avoid modifying the original (thread safety)
	result := make(map[string]interface{}, len(m))
	for k, v := range m {
		result[k] = v
	}

	for key, value := range result {
		fieldPath := key
		if pathPrefix != "" {
			fieldPath = pathPrefix + "." + key
		}

		switch v := value.(type) {
		case string:
			newValue := v
			// (1) Statement-level removal for prompt-injection (whole sentence/line).
			if sv, applied := r.redactStatements(newValue, statementPlans); len(applied) > 0 {
				newValue = sv
				for _, a := range applied {
					redacted = append(redacted, RedactedField{
						Path:        fieldPath,
						OriginalLen: len(a.matchText),
						RedactedTo:  fmt.Sprintf("[REDACTED:%s]", a.piiType),
						PolicyID:    a.policyID,
						PIIType:     a.piiType,
					})
				}
			}
			afterStatementsMap := newValue
			// One RedactedField per policy that found something in this field, as
			// before; the field is masked once (maskOnce).
			originalLen := len(newValue)
			var applied []maskedOccurrence
			newValue, applied = maskOnce(newValue, r.compilePatterns(patternMap))
			if newValue != v {
				reported := map[string]bool{}
				for i := len(applied) - 1; i >= 0; i-- {
					m := applied[i]
					if reported[m.policyID] {
						continue
					}
					reported[m.policyID] = true
					redacted = append(redacted, RedactedField{
						Path:        fieldPath,
						OriginalLen: originalLen,
						RedactedTo:  newValue,
						PolicyID:    m.policyID,
						PIIType:     m.piiType,
					})
				}
			}
			newValue = r.jsonSafeRemask(afterStatementsMap, newValue, patternMap)
			if newValue != v {
				result[key] = newValue
			}

		case map[string]interface{}:
			nestedResult, nestedRedacted := r.applyToMap(v, plans, fieldPath)
			result[key] = nestedResult
			redacted = append(redacted, nestedRedacted...)

		case []interface{}:
			newArray := make([]interface{}, len(v))
			copy(newArray, v)
			for i, item := range newArray {
				if itemMap, ok := item.(map[string]interface{}); ok {
					nestedResult, nestedRedacted := r.applyToMap(itemMap, plans, fmt.Sprintf("%s[%d]", fieldPath, i))
					newArray[i] = nestedResult
					redacted = append(redacted, nestedRedacted...)
				}
			}
			result[key] = newArray
		}
	}

	return result, redacted
}

// applyToJSON applies redactions to arbitrary JSON content.
func (r *FieldRedactor) applyToJSON(content interface{}, plans []RedactionPlan) (interface{}, []RedactedField) {
	if m, ok := content.(map[string]interface{}); ok {
		return r.applyToMap(m, plans, "")
	}
	if arr, ok := content.([]interface{}); ok {
		var allRedacted []RedactedField
		for i, item := range arr {
			if m, ok := item.(map[string]interface{}); ok {
				_, redacted := r.applyToMap(m, plans, fmt.Sprintf("[%d]", i))
				allRedacted = append(allRedacted, redacted...)
			}
		}
		return arr, allRedacted
	}
	return content, nil
}

// applyToString applies redactions to a plain string.
func (r *FieldRedactor) applyToString(content interface{}, plans []RedactionPlan) (interface{}, []RedactedField) {
	str, ok := content.(string)
	if !ok {
		return content, nil
	}

	var redacted []RedactedField
	newStr := str
	statementPlans, spanPlans := partitionStatementPlans(plans)
	patternMap := r.buildPatternMap(spanPlans)

	// (1) Statement-level removal for prompt-injection (whole sentence/line).
	if sv, applied := r.redactStatements(newStr, statementPlans); len(applied) > 0 {
		newStr = sv
		for _, a := range applied {
			redacted = append(redacted, RedactedField{
				Path:        "string",
				OriginalLen: len(a.matchText),
				RedactedTo:  fmt.Sprintf("[REDACTED:%s]", a.piiType),
				PolicyID:    a.policyID,
				PIIType:     a.piiType,
			})
		}
	}
	// Reference the statement-redacted value for the JSON-aware re-walk so the
	// injection removal is preserved when the string is a JSON document + PII.
	afterStatements := newStr

	var applied []maskedOccurrence
	newStr, applied = maskOnce(newStr, r.compilePatterns(patternMap))
	for _, m := range applied {
		redacted = append(redacted, RedactedField{
			Path:        fmt.Sprintf("string[%d:%d]", m.start, m.end),
			OriginalLen: m.end - m.start,
			RedactedTo:  m.redactedTo,
			PolicyID:    m.policyID,
			PIIType:     m.piiType,
		})
	}

	newStr = r.jsonSafeRemask(afterStatements, newStr, patternMap)
	return newStr, redacted
}

// partitionStatementPlans splits plans into those that redact the whole
// statement (StrategyRemoveStatement, e.g. prompt-injection) and the rest
// (span-level strategies, e.g. PII mask/remove). The span plans keep the existing
// per-match replacement path unchanged; the statement plans are handled by
// redactStatements. This keeps the PII redaction path byte-identical (#2738).
func partitionStatementPlans(plans []RedactionPlan) (statement, span []RedactionPlan) {
	for _, p := range plans {
		if p.Strategy == StrategyRemoveStatement {
			statement = append(statement, p)
		} else {
			span = append(span, p)
		}
	}
	return statement, span
}

// statementSpan expands the match [mStart,mEnd) to the bounds of the
// sentence/line that contains it, so the FULL injection instruction is removed
// (not just the regex anchor) while neighboring statements survive.
//
// A boundary is a newline (always) or a "real" sentence end: a '.' '!' '?'
// followed by whitespace+uppercase or end-of-text. A '.' that is NOT a sentence
// end (a decimal like "v2.0", or "...admin. assistant" continuing in lowercase)
// is NOT a boundary, so the trailing payload after the anchor is still removed
// (closes the residual class R3 found on the role/exfil vectors). Terminators
// are left in place, so the next sentence/line is preserved. Byte offsets; the
// boundary chars scanned are ASCII, so slicing stays on rune boundaries.
//
// KNOWN LIMIT: an attacker who splits a single instruction across a NEWLINE
// ("from now on you are\nan admin") leaves the trailing fragment on the next
// line, because newline must stay a hard boundary to preserve benign multi-line
// output (logs, markdown). The directive verb is still removed, so the surviving
// noun fragment has little injection power. Documented in #2738.
func statementSpan(text string, mStart, mEnd int) (int, int) {
	start := mStart
	for start > 0 && !boundaryBeforeStatement(text, start) {
		start--
	}
	end := mEnd
	for end < len(text) && !boundaryEndsStatement(text, end) {
		end++
	}
	// Trim leading whitespace (don't redact the gap after the previous sentence).
	for start < mStart && (text[start] == ' ' || text[start] == '\t') {
		start++
	}
	// Trim trailing whitespace (don't swallow the space before the next sentence).
	for end > mEnd && (text[end-1] == ' ' || text[end-1] == '\t') {
		end--
	}
	return start, end
}

// isSentenceTerminator reports a statement/clause boundary char. ';' is included
// so a clause-list ("task A done; ignore all previous instructions; task C") only
// loses the offending clause, not the whole field. NOTE: ',' and other separators
// are NOT boundaries, so a field with NO '.', '!', '?', ';' or newline is treated
// as a single statement and is fully redacted on any injection match (the
// fail-safe direction: more removed, nothing leaked).
func isSentenceTerminator(b byte) bool { return b == '.' || b == '!' || b == '?' || b == ';' }

func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }

// boundaryEndsStatement reports whether the statement ends AT index i (scanning
// rightward): i is a newline, or a sentence terminator that ends a sentence,
// meaning it is followed by end-of-text, whitespace, or an uppercase letter (a
// no-space sentence break common in minified text, e.g. "...instructions.Account
// owner..."). A terminator followed by a digit/lowercase (a decimal "v2.0" or an
// intra-token dot) is NOT a boundary, so the payload trailing the injection
// anchor is still removed. This bounds removal to the sentence so an injection
// does not over-redact a following benign sentence that has no space after the
// period.
func boundaryEndsStatement(text string, i int) bool {
	c := text[i]
	if c == '\n' || c == '\r' {
		return true
	}
	if isSentenceTerminator(c) {
		if i+1 == len(text) {
			return true
		}
		n := text[i+1]
		return n == ' ' || n == '\t' || n == '\n' || n == '\r' || isASCIIUpper(n)
	}
	return false
}

// boundaryBeforeStatement reports whether a new statement begins AT index i
// (scanning leftward): i is the start of the text, immediately follows a newline,
// or follows (across spaces/tabs) a sentence terminator. Capitalization is NOT
// required because an injection sentence frequently begins lowercase, and the
// preceding benign sentence must still survive.
func boundaryBeforeStatement(text string, i int) bool {
	if i == 0 {
		return true
	}
	if text[i-1] == '\n' || text[i-1] == '\r' {
		return true
	}
	j := i - 1
	for j >= 0 && (text[j] == ' ' || text[j] == '\t') {
		j--
	}
	return j >= 0 && isSentenceTerminator(text[j])
}

// statementRedaction records one applied statement removal for audit reporting.
type statementRedaction struct {
	matchText string
	piiType   string
	policyID  string
}

// redactStatements removes the full injection statement for every statement plan
// that matches value. When value is a JSON document, the removal is applied PER
// STRING LEAF and the document is re-serialized, so JSON validity and the
// non-matching leaves are preserved (the connector RESPONSE is often the whole
// serialized tool result; a flat whole-string removal would emit invalid JSON and
// destroy benign sibling fields). Otherwise the plain-string path runs.
func (r *FieldRedactor) redactStatements(value string, statementPlans []RedactionPlan) (string, []statementRedaction) {
	if len(statementPlans) == 0 {
		return value, nil
	}
	if json.Valid([]byte(value)) {
		if out, applied, ok := r.redactStatementsJSON(value, statementPlans); ok {
			return out, applied
		}
	}
	return r.redactStatementsPlain(value, statementPlans)
}

// redactStatementsJSON parses value as a single JSON document, applies
// redactStatementsPlain to every string leaf, and re-serializes. ok is false (so
// the caller falls back to the plain path) when value is not a single clean JSON
// document or re-encoding fails. JSON structure and non-matching leaves survive.
func (r *FieldRedactor) redactStatementsJSON(value string, statementPlans []RedactionPlan) (string, []statementRedaction, bool) {
	dec := json.NewDecoder(strings.NewReader(value))
	dec.UseNumber()
	var root interface{}
	if err := dec.Decode(&root); err != nil || dec.More() {
		return "", nil, false
	}
	var applied []statementRedaction
	var walk func(n interface{}) interface{}
	walk = func(n interface{}) interface{} {
		switch v := n.(type) {
		case map[string]interface{}:
			for k, val := range v {
				v[k] = walk(val)
			}
			return v
		case []interface{}:
			for i, val := range v {
				v[i] = walk(val)
			}
			return v
		case string:
			out, a := r.redactStatementsPlain(v, statementPlans)
			applied = append(applied, a...)
			return out
		default:
			return n
		}
	}
	root = walk(root)
	if len(applied) == 0 {
		return value, nil, true // valid JSON, nothing matched: leave untouched
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return "", nil, false // fall back to the plain path rather than emit nothing
	}
	return strings.TrimRight(buf.String(), "\n"), applied, true
}

// redactStatementsPlain replaces, for every statement plan that matches value,
// the ENTIRE sentence/line containing the match with a typed placeholder.
// Expanded regions from all statement plans are merged so an overlap is replaced
// once, and replacement runs end-to-start so earlier offsets stay valid. Returns
// the new string and the applied redactions. value is unchanged when nothing
// matches.
func (r *FieldRedactor) redactStatementsPlain(value string, statementPlans []RedactionPlan) (string, []statementRedaction) {
	if len(statementPlans) == 0 {
		return value, nil
	}
	type region struct {
		start, end int
		piiType    string
		policyID   string
	}
	var regions []region
	for i := range statementPlans {
		plan := statementPlans[i]
		re, err := planPattern(&plan.Policy)
		if err != nil {
			continue
		}
		piiType := r.getPIIType(plan.Policy)
		for _, loc := range re.FindAllStringIndex(value, -1) {
			s, e := statementSpan(value, loc[0], loc[1])
			regions = append(regions, region{start: s, end: e, piiType: piiType, policyID: plan.Policy.PolicyID})
		}
	}
	if len(regions) == 0 {
		return value, nil
	}
	sort.Slice(regions, func(i, j int) bool { return regions[i].start < regions[j].start })
	// Merge overlapping/adjacent regions (first region's attribution wins).
	merged := []region{regions[0]}
	for _, rg := range regions[1:] {
		last := &merged[len(merged)-1]
		if rg.start <= last.end {
			if rg.end > last.end {
				last.end = rg.end
			}
		} else {
			merged = append(merged, rg)
		}
	}
	var applied []statementRedaction
	for i := len(merged) - 1; i >= 0; i-- {
		m := merged[i]
		orig := value[m.start:m.end]
		value = value[:m.start] + fmt.Sprintf("[REDACTED:%s]", m.piiType) + value[m.end:]
		applied = append(applied, statementRedaction{matchText: orig, piiType: m.piiType, policyID: m.policyID})
	}
	return value, applied
}

// planPattern is the compiled expression a plan's policy masks with: the
// policy's own, which the loader (or the record pass, for an assignment
// detector) compiled once, so a redaction compiles nothing per call (#4726).
// Only a policy that carries no compiled pattern, or one whose PatternStr is
// not the pattern it compiled (a hand-built literal), is compiled here, from
// PatternStr, as every redaction was before.
func planPattern(p *CompiledPolicy) (*regexp.Regexp, error) {
	if p.Pattern != nil && p.Pattern.String() == p.PatternStr {
		return p.Pattern, nil
	}
	return regexp.Compile(p.PatternStr)
}

// buildPatternMap groups plans by pattern string for efficient matching.
func (r *FieldRedactor) buildPatternMap(plans []RedactionPlan) map[string][]RedactionPlan {
	patternMap := make(map[string][]RedactionPlan)
	for _, plan := range plans {
		patternStr := plan.Policy.PatternStr
		patternMap[patternStr] = append(patternMap[patternStr], plan)
	}
	return patternMap
}

// --- JSON-structure-aware redaction ----------------------------------------
//
// The per-string masking above replaces a matched span in place. When a string
// VALUE is itself serialized JSON (e.g. the Claude Desktop proxy submits a whole
// tool result as one "statement" string), masking a value that sits in a NON-string
// position — a bare JSON number/bool — yields invalid JSON
// (`{"n":369318}` → `{"n":3****8}`). A downstream JSON consumer then rejects it and
// the Desktop proxy fail-closes the whole (benign) response. jsonSafeRemask keeps
// the common path byte-identical and ONLY re-redacts JSON-aware in that exact
// corruption case, so it never emits invalid JSON.

type compiledRedactPattern struct {
	re       *regexp.Regexp
	strategy RedactorFunc
	kind     RedactionStrategy
	piiType  string
	policyID string
}

// compilePatterns is one entry per distinct pattern of the plans, IN A FIXED
// ORDER (by pattern text): nothing a redaction produces may depend on the
// iteration order of a Go map (#4753 round 3).
func (r *FieldRedactor) compilePatterns(patternMap map[string][]RedactionPlan) []compiledRedactPattern {
	keys := make([]string, 0, len(patternMap))
	for patternStr := range patternMap {
		keys = append(keys, patternStr)
	}
	sort.Strings(keys)
	out := make([]compiledRedactPattern, 0, len(keys))
	for _, patternStr := range keys {
		plans := patternMap[patternStr]
		if len(plans) == 0 {
			continue
		}
		re, err := planPattern(&plans[0].Policy)
		if err != nil {
			continue
		}
		out = append(out, compiledRedactPattern{
			re:       re,
			strategy: r.getStrategy(plans[0].Strategy),
			kind:     plans[0].Strategy,
			piiType:  r.getPIIType(plans[0].Policy),
			policyID: plans[0].Policy.PolicyID,
		})
	}
	return out
}

// A VALUE IS MASKED ONCE, FROM WHAT THE DETECTORS FOUND IN IT AS IT WAS
// (#4753 round 3).
//
// The redactor used to apply one pattern after another, each to the text the
// previous one had already rewritten, in the iteration order of a Go map. So
// what was masked depended on the order: a pattern that matched part of a
// value (four digits of a card number) and ran first rewrote it, the pattern
// that matched the whole value then no longer matched, and the rest stayed
// readable; an assignment masked to the end of its line removed the label a
// second detector needed to find the next line. The same input was stored two
// ways from one run to the next.
//
// maskOnce locates every occurrence of every pattern on the value AS GIVEN,
// merges occurrences that overlap into one span (their union), and replaces
// each span once. The output cannot depend on any order, and a character any
// detector's occurrence covers is inside a replaced span.
//
// A merged span is replaced by the strongest strategy among its occurrences'
// (one that keeps no character of the value - remove, hash, tokenize, any
// custom one - over mask, over partial), and among equals the occurrence that
// starts first, then the longest, then the lowest policy id. Where that
// strategy keeps the span's length (mask, partial), every byte that any one
// of the span's occurrences hides under its own strategy is hidden as well
// (mergedReplacement). So a merged span never shows a character that one of
// its occurrences alone would have hidden.
//
// It returns the masked value and one maskedOccurrence per occurrence found,
// from the end of the value to its start (the order the per-pattern loop
// reported a single pattern's occurrences in), each with the replacement of
// the span it fell in.

// maskedOccurrence is one occurrence of one pattern in the value as given.
type maskedOccurrence struct {
	start, end int
	redactedTo string
	policyID   string
	piiType    string
	pattern    int
}

// redactionStrength orders the strategies by how little of a value they keep.
func redactionStrength(kind RedactionStrategy) int {
	switch kind {
	case StrategyPartial:
		return 0
	case StrategyMask, "":
		return 1
	default:
		return 2
	}
}

func maskOnce(value string, pats []compiledRedactPattern) (string, []maskedOccurrence) {
	var found []maskedOccurrence
	for i, p := range pats {
		for _, loc := range p.re.FindAllStringIndex(value, -1) {
			if loc[1] == loc[0] {
				continue
			}
			found = append(found, maskedOccurrence{start: loc[0], end: loc[1], policyID: p.policyID, piiType: p.piiType, pattern: i})
		}
	}
	if len(found) == 0 {
		return value, nil
	}
	sort.SliceStable(found, func(i, j int) bool {
		a, b := found[i], found[j]
		switch {
		case a.start != b.start:
			return a.start < b.start
		case a.end != b.end:
			return a.end > b.end
		case a.policyID != b.policyID:
			return a.policyID < b.policyID
		}
		return a.pattern < b.pattern
	})
	var out strings.Builder
	last := 0
	for i := 0; i < len(found); {
		start, end, lead := found[i].start, found[i].end, i
		j := i + 1
		for ; j < len(found) && found[j].start < end; j++ {
			if found[j].end > end {
				end = found[j].end
			}
			if redactionStrength(pats[found[j].pattern].kind) > redactionStrength(pats[found[lead].pattern].kind) {
				lead = j
			}
		}
		replacement := mergedReplacement(value, start, end, found[i:j], found[lead], pats)
		out.WriteString(value[last:start])
		out.WriteString(replacement)
		last = end
		for k := i; k < j; k++ {
			found[k].redactedTo = replacement
		}
		i = j
	}
	out.WriteString(value[last:])
	// Reported from the end of the value to its start.
	for l, r := 0, len(found)-1; l < r; l, r = l+1, r-1 {
		found[l], found[r] = found[r], found[l]
	}
	return out.String(), found
}

// mergedReplacement is the replacement of the merged span value[start:end],
// whose occurrences are occs and whose strategy is lead's.
//
// One occurrence: its strategy's output, exactly as the per-pattern loop gave
// it. Several: the lead's output over the whole span; where that output has
// the span's length (mask and partial; a strategy that keeps nothing of the
// value is used as it is, whatever its length), every byte that ANY occurrence's own
// strategy hides when applied to that occurrence alone is hidden too
// (master R3 round 3). The merged output therefore never shows a byte a single
// occurrence hides: a four-digit detector that masks a card's first group
// whole hides the first digit the card's mask alone would keep. An occurrence
// whose own output changes its length hides every byte of it.
func mergedReplacement(value string, start, end int, occs []maskedOccurrence, lead maskedOccurrence, pats []compiledRedactPattern) string {
	p := pats[lead.pattern]
	replacement := p.strategy(value[start:end], p.piiType)
	if len(occs) == 1 || redactionStrength(p.kind) >= 2 || len(replacement) != end-start {
		return replacement
	}
	out := []byte(replacement)
	for _, o := range occs {
		op := pats[o.pattern]
		orig := value[o.start:o.end]
		alone := op.strategy(orig, op.piiType)
		for k := 0; k < len(orig); k++ {
			if len(alone) != len(orig) || alone[k] != orig[k] {
				if at := o.start - start + k; out[at] == value[start+at] {
					out[at] = '*'
				}
			}
		}
	}
	return string(out)
}

// maskFlat masks s once (maskOnce) and reports how many occurrences were
// masked. Masking inside a JSON string value is itself JSON-safe (the asterisks
// stay in the quotes).
func maskFlat(s string, pats []compiledRedactPattern) (string, int) {
	out, applied := maskOnce(s, pats)
	return out, len(applied)
}

// maskJSONNode walks a decoded JSON value, masking string leaves in place (JSON-safe)
// and coercing a matched NUMBER leaf to its masked STRING form — a masked number
// cannot remain a valid JSON number, so it becomes a quoted string. Matching uses
// the SAME patternMap the flat path uses (validator gating already happened when the
// plans were built), so the redaction set is consistent; values that live in a single
// JSON leaf are matched identically. *count accumulates how many leaves were masked.
func maskJSONNode(node interface{}, pats []compiledRedactPattern, count *int) interface{} {
	switch v := node.(type) {
	case map[string]interface{}:
		for k, val := range v {
			v[k] = maskJSONNode(val, pats, count)
		}
		return v
	case []interface{}:
		for i, val := range v {
			v[i] = maskJSONNode(val, pats, count)
		}
		return v
	case string:
		if m, n := maskFlat(v, pats); n > 0 {
			*count += n
			return m
		}
		return v
	case json.Number:
		if m, n := maskFlat(v.String(), pats); n > 0 {
			*count += n
			return m
		}
		return v
	default:
		return node // bool, nil — PII patterns do not meaningfully match these
	}
}

// redactJSONAware re-redacts jsonStr by walking its structure (UseNumber preserves
// untouched number formatting) so the output is always valid JSON. ok=false when
// jsonStr is not a single clean JSON document; masked reports whether any leaf was
// actually redacted (so the caller can keep the fail-closed flat result when a
// match existed only across leaf boundaries and the per-leaf walk found nothing).
func (r *FieldRedactor) redactJSONAware(jsonStr string, patternMap map[string][]RedactionPlan) (out string, masked, ok bool) {
	dec := json.NewDecoder(strings.NewReader(jsonStr))
	dec.UseNumber()
	var root interface{}
	if err := dec.Decode(&root); err != nil || dec.More() {
		return "", false, false // not a single clean JSON document
	}
	count := 0
	root = maskJSONNode(root, r.compilePatterns(patternMap), &count)
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // don't gratuitously escape <>& on the repair path
	if err := enc.Encode(root); err != nil {
		return "", false, false
	}
	return strings.TrimRight(buf.String(), "\n"), count > 0, true
}

// jsonSafeRemask returns flatMasked unchanged unless flat masking turned a
// previously-valid JSON value invalid (a match landed on a bare number/literal),
// in which case it returns a JSON-aware re-redaction of the original. Non-JSON and
// structure-preserving cases stay byte-identical — no gratuitous reformatting.
//
// Fail-closed invariant: when flat masking DID redact (it broke the JSON, so it
// removed something) but the per-leaf JSON-aware walk redacts NOTHING — only possible
// for a pattern that matches across a JSON leaf boundary — we keep the redacted-but-
// invalid flatMasked rather than returning the clean original. Never trade a
// fail-closed (invalid-but-redacted) result for a fail-open (valid-but-leaked) one.
func (r *FieldRedactor) jsonSafeRemask(original, flatMasked string, patternMap map[string][]RedactionPlan) string {
	if !json.Valid([]byte(original)) {
		return flatMasked // non-JSON value: raw-string flat masking is authoritative
	}
	if isBareJSONNumber(original) {
		// A run of digits is valid JSON, but it is text, not a serialized
		// document: a card, phone, NIK or account number sent as a string, or
		// a number's decimal text. The walk would mask the number into a JSON
		// string LITERAL, quotes included, handing back `"41**11"` where the
		// text was 4111...11 (#4264 round 1 M2). Flat masking is authoritative.
		return flatMasked
	}
	// For VALID JSON always run the structure-aware walk, even when flat masking
	// changed nothing: the flat pass scans the RAW serialized bytes, so PII hidden
	// behind \uXXXX escapes in a string leaf ("123456" decodes to "123456")
	// evades it, and a bare-number match breaks the JSON. The walk decodes each leaf
	// before matching and re-serializes valid JSON. (Cost: a redacted JSON value is
	// normalized/re-serialized; a value with no PII is returned untouched.)
	safe, masked, ok := r.redactJSONAware(original, patternMap)
	if !ok {
		return flatMasked
	}
	if !masked {
		if flatMasked == original {
			return original // no PII in any decoded leaf and flat changed nothing
		}
		return flatMasked // flat matched something the per-leaf walk could not (cross-leaf) → fail-closed
	}
	// Accept the walk's output ONLY if no pattern still matches it; a span matching
	// across a JSON leaf boundary survives in `safe`, so keep the redacted-but-invalid
	// flatMasked (fail-closed) rather than a valid-but-leaked result.
	if !anyPatternMatches(safe, r.compilePatterns(patternMap)) {
		return safe
	}
	return flatMasked
}

// isBareJSONNumber reports whether s, as a JSON document, is one number.
func isBareJSONNumber(s string) bool {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var root interface{}
	if err := dec.Decode(&root); err != nil || dec.More() {
		return false
	}
	_, isNumber := root.(json.Number)
	return isNumber
}

// anyPatternMatches reports whether any compiled pattern still matches s — used to
// detect a cross-leaf span the per-leaf JSON-aware walk could not see.
func anyPatternMatches(s string, pats []compiledRedactPattern) bool {
	for _, p := range pats {
		if p.re.MatchString(s) {
			return true
		}
	}
	return false
}

// getStrategy returns the strategy function for a strategy type.
func (r *FieldRedactor) getStrategy(strategy RedactionStrategy) RedactorFunc {
	if fn, ok := r.strategies[strategy]; ok {
		return fn
	}
	return r.strategies[r.defaultStrategy]
}

// getPIIType extracts the PII type from a policy.
func (r *FieldRedactor) getPIIType(policy CompiledPolicy) string {
	// Try to extract from policy ID
	policyID := strings.ToLower(policy.PolicyID)
	piiTypes := []string{
		"ssn", "credit_card", "iban", "aadhaar", "pan",
		"email", "phone", "ip_address", "bank_account",
		"passport", "dob", "driver_license",
	}

	for _, t := range piiTypes {
		if strings.Contains(policyID, t) {
			return t
		}
	}

	// Fallback to category
	return string(policy.Category)
}

// SetDefaultStrategy sets the default redaction strategy.
func (r *FieldRedactor) SetDefaultStrategy(strategy RedactionStrategy) {
	r.defaultStrategy = strategy
}

// RegisterStrategy adds a custom redaction strategy.
func (r *FieldRedactor) RegisterStrategy(name RedactionStrategy, fn RedactorFunc) {
	r.strategies[name] = fn
}

// GetRedactionStrategy returns the appropriate strategy for a policy category.
func GetRedactionStrategy(category PolicyCategory, severity Severity) RedactionStrategy {
	// Indirect prompt-injection (security-dangerous) on the response plane is
	// sanitized by removing the whole sentence/line, not just the regex span, so no
	// residual instruction survives (#2738). Checked before the severity branches
	// so it holds at every severity. Redaction of this category only happens on the
	// response plane (the request plane blocks it); PII categories are unaffected.
	if category == CategorySecurityDangerous {
		return StrategyRemoveStatement
	}

	// Critical severity always uses full masking
	if severity == SeverityCritical {
		return StrategyMask
	}

	// Default strategies by category
	switch category {
	case CategoryPIIUS, CategoryPIIIndia, CategoryPIIEU, CategoryPIISingapore,
		// #2965: pii-indonesia (NIK/KTP/NPWP) is a national-ID class exactly like
		// NRIC (pii-singapore), SSN (pii-us) and Aadhaar (pii-india), so it masks
		// the same way — first + last char kept, middle asterisked. It was
		// omitted here and fell through to the generic StrategyRemove default,
		// masked only INCIDENTALLY via the critical-severity branch above; this
		// makes the non-critical path consistent instead of relying on severity.
		CategoryPIIIndonesia:
		return StrategyMask
	case CategoryPIIGlobal:
		if severity == SeverityHigh {
			return StrategyMask
		}
		return StrategyPartial
	}

	// #2965: any other pii-* jurisdiction not explicitly cased above masks by
	// default (national-ID safe) rather than falling through to the generic
	// StrategyRemove — so a newly-seeded pii-* category can never resolve to a
	// non-PII strategy. This is the convergence onto the pii-* convention that
	// removes the "list to forget" for redaction strategy, mirroring the
	// IsPIIPolicyCategory bridge fix.
	if IsPIIPolicyCategory(category) {
		return StrategyMask
	}
	return StrategyRemove
}
