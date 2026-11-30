#!/usr/bin/env bash
# Regression test for #4821: NO PRODUCT CODE READS plugin_user_licenses.
#
# Plugin Pro (the prepaid 90-day plugin licence) is retired; none was sold.
# The table stays until the next major drops it, because migrations never
# lose a table mid-major. A table that stays is a table a new check can read
# again. #4818's connector pack rung inherited "a live licence row = paid"
# through hasHostedPaidEntitlement exactly that way, which is why this exists.
#
# THE RULE. Outside migrations/ and test code, the table's name may appear
# only in a comment or at one of the ALLOWED sites below, each with its
# reason. The name is matched case-insensitively (SQL identifiers are), and
# so is either half of it (`plugin_user_` or `user_licenses`). Before the
# match, the code text is normalised so a built name is still seen (#4857):
#   - adjacent string literals are joined: a closing quote, `+` (or nothing
#     but blanks), then an opening quote is removed, so
#     "plugin_" + "user" + "_licenses" reads as one name; a line ending (or
#     the next line starting) with `+` joins the two lines into one statement;
#   - escapes are decoded: \x5f, _, \U0000005f and octal \137 become `_`
#     (any \xHH, \uHHHH, \UHHHHHHHH and three-digit octal is decoded).
#
# What counts as a comment, by file type:
#   - .go: `//` line comments and `/* */` block comments, found by a scanner
#     that tracks "...", '...' and `...` literals across lines. A `//` inside
#     a string is string, and a line starting with `*` or `--` inside a raw
#     string is SQL, not a comment.
#   - .sql: `--` comments outside '...' literals.
#   - JS/TS, Java, Rust, C-family, Kotlin, Swift, proto and other `//`
#     languages: a line whose first non-blank character is `//` or `#`, and a
#     trailing `//` outside quotes that starts the line or follows a blank.
#     A `//` after anything else (`postgres://`, `https://`, `a//b`) is code.
#   - shell, yaml, python and everything else: a line whose first non-blank
#     character is `#`. `//` is never a comment there, so
#     `psql postgres://h/db -c "... plugin_user_licenses"` is a read (#4857).
# Prose (.md, and the .tsv ledgers whose rows describe suites) is not code.
# Test code (_test.go, runtime-e2e/, tests/) may seed and inspect the table:
# proving that a live row earns nothing needs one.
#
# Self-test first: planted reads must be caught (a Go read, a shell read, and
# the four evasions R3 found on PR #4853: an upper-case name, a `//` inside a
# string before the name, a concatenated name, and a raw-string line starting
# with `*`); comment-only mentions must not be; and an empty scan must refuse
# to pass.
#
# Run: bash tests/regression-test-required/plugin_user_licenses_is_read_by_no_code_test.sh

set -uo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT" || exit 1

# file :: fixed text of the allowed line, then the reason. The text must match
# the line exactly (whitespace trimmed), so a new statement in an allowed file
# is still caught.
ALLOWED=$(cat <<'EOF'
platform/agent/hosted_rls_boot.go::"evidence_exports", "plugin_user_licenses", "community_saas_daily_usage",::the table still exists, so the Hosted RLS boot census must keep proving its RLS until the next major drops it
platform/agent/tenant_delete.go::`DELETE FROM plugin_user_licenses WHERE tenant_id = $1`, tenantID)::the tenant cascade must still remove any row the table holds; it deletes and never reads
scripts/v9_dry_run/preflight.sh::"plugin_user_licenses:tenant_id" \::v9 schema preflight, an operator-run migration readiness check: it counts rows whose client_id 088-092 would backfill and never reads an entitlement
scripts/v9_rollback/088_rollback.sql::IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'plugin_user_licenses') THEN::migration 088's rollback (schema, not data); a migration in all but location
scripts/v9_rollback/088_rollback.sql::ALTER TABLE plugin_user_licenses DROP COLUMN IF EXISTS client_id;::migration 088's rollback (schema, not data)
scripts/v9_rollback/088_rollback.sql::RAISE NOTICE 'Migration 088 DOWN: plugin_user_licenses.client_id + indexes dropped';::migration 088's rollback (schema, not data)
EOF
)

# scan <root>: reads relative paths on stdin and prints every hit outside a
# comment and the allowlist as path:line:text.
scan() {
  ALLOWED="$ALLOWED" python3 -I -c '
import os, re, sys

root = sys.argv[1]
NAME = re.compile(r"plugin_user_|user_licenses", re.IGNORECASE)
allowed = set()
for row in os.environ["ALLOWED"].splitlines():
    parts = row.split("::")
    if len(parts) >= 2:
        allowed.add((parts[0], parts[1]))

def go_code_lines(src):
    """Per line, the text that is not inside a Go comment."""
    out, cur = [], []
    i, n, state = 0, len(src), "code"  # code | line | block | dq | sq | raw
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "\n":
            out.append("".join(cur)); cur = []
            if state in ("line", "dq", "sq"):
                state = "code"  # an interpreted literal cannot span lines
            i += 1
            continue
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; i += 2; continue
            if c == "\"": state = "dq"
            elif c == "\x27": state = "sq"
            elif c == "`": state = "raw"
            cur.append(c)
        elif state == "line":
            pass
        elif state == "block":
            if c == "*" and nxt == "/":
                state = "code"; i += 2; continue
        elif state in ("dq", "sq"):
            cur.append(c)
            if c == "\\" and nxt and nxt != "\n":
                cur.append(nxt); i += 2; continue
            if (state == "dq" and c == "\"") or (state == "sq" and c == "\x27"):
                state = "code"
        elif state == "raw":
            cur.append(c)
            if c == "`":
                state = "code"
        i += 1
    out.append("".join(cur))
    return out

def cut_outside_quotes(line, marker, quotes, after_blank=False):
    """The line up to the first marker that is outside every quote pair.
    With after_blank, only a marker at the start of the line or right after
    a blank counts, so the // of postgres:// or https:// is never a cut."""
    q = None
    i = 0
    while i < len(line):
        c = line[i]
        if q:
            if c == "\\" and q != "`":
                i += 2; continue
            if c == q:
                q = None
        elif c in quotes:
            q = c
        elif line.startswith(marker, i) and (
                not after_blank or i == 0 or line[i - 1] in " \t"):
            return line[:i]
        i += 1
    return line

# Languages whose comments start with //. Everywhere else // is code.
SLASH_COMMENT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
                 ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle",
                 ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift",
                 ".dart", ".proto", ".jsonc", ".php")

def code_lines(rel, src):
    lines = src.split("\n")
    if rel.endswith(".go"):
        return go_code_lines(src)
    if rel.endswith(".sql"):
        return [cut_outside_quotes(l, "--", "\x27") for l in lines]
    slash = rel.endswith(SLASH_COMMENT)
    out = []
    for l in lines:
        t = l.strip()
        if t.startswith("#") or (slash and t.startswith("//")):
            out.append("")
        elif slash:
            out.append(cut_outside_quotes(l, "//", "\"\x27`", after_blank=True))
        else:
            out.append(l)
    return out

# A closing quote, then `+` or only blanks, then an opening quote: the seam
# between two literals that the language joins into one string.
SEAM = re.compile(r"""["\x27`]\s*\+?\s*["\x27`]""")
ESC = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([0-7]{3}))")

def decode(m):
    h = m.group(1) or m.group(2) or m.group(3)
    try:
        return chr(int(h, 16)) if h else chr(int(m.group(4), 8))
    except (ValueError, OverflowError):
        return m.group(0)

def normalise(text):
    return SEAM.sub("", ESC.sub(decode, text))

def hit(text):
    return bool(NAME.search(text) or NAME.search(normalise(text)))

def hit_lines(code):
    """Line indexes to report. Lines joined by a trailing `+` (or a next line
    leading with `+`) form one statement. A line that names the table on its
    own is reported; a statement that names it only once its lines are joined
    is reported at its first line."""
    out, i = [], 0
    while i < len(code):
        j = i
        while j + 1 < len(code) and (code[j].rstrip().endswith("+")
                                     or code[j + 1].lstrip().startswith("+")):
            j += 1
        own = [k for k in range(i, j + 1) if hit(code[k])]
        if own:
            out.extend(own)
        elif j > i and hit(" ".join(code[k].strip() for k in range(i, j + 1))):
            out.append(i)
        i = j + 1
    return out

for rel in sys.stdin.read().splitlines():
    if not rel:
        continue
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            src = fh.read()
    except OSError:
        continue
    if not hit(src):
        continue
    raw = src.split("\n")
    for idx in hit_lines(code_lines(rel, src)):
        trimmed = raw[idx].strip()
        if (rel, trimmed) in allowed:
            continue
        print("%s:%d:%s" % (rel, idx + 1, trimmed))
' "$1"
}

# tools/, docker/, init-db/, grafana/ and examples/ joined the scan in #4857:
# each holds code that ships or runs (CLIs, image builds, the init SQL, the
# dashboards' queries, the customer-facing examples) and none of them names
# the table today, so each is scanned rather than excluded. configs/, infra/,
# client-workflows/, demo-workflows/, minio/, nginx/, the root compose files
# and the Makefile joined for the same reason. What stays out is prose, the
# migrations (which create and alter the table), and test code.
tree_files() {
  git ls-files -- platform ee scripts .github config infrastructure \
    tools docker init-db grafana examples \
    configs infra client-workflows demo-workflows minio nginx \
    'docker-compose*.yml' Makefile \
    | grep -vE '(^|/)migrations/|_test\.go$|(^|/)testdata/|^runtime-e2e/|^tests/|\.(md|tsv)$'
}

fail=0

# --- self-test ---------------------------------------------------------------
FIX=$(mktemp -d)
trap 'rm -rf "$FIX"' EXIT
mkdir -p "$FIX/platform/agent" "$FIX/scripts"
cat > "$FIX/platform/agent/planted_read.go" <<'EOF'
package agent
// plugin_user_licenses is mentioned here only in a comment: allowed.
const q = `SELECT 1 FROM plugin_user_licenses WHERE tenant_id = $1`
EOF
printf '#!/bin/sh\n# plugin_user_licenses in a shell comment: allowed\npsql -c "SELECT count(*) FROM plugin_user_licenses"\n' > "$FIX/scripts/planted.sh"
# R3's four evasions on PR #4853, verbatim: lines 2, 3, 4 and 6 must be seen.
cat > "$FIX/platform/agent/evade.go" <<'EOF'
package agent
const a = `SELECT expires_at FROM PLUGIN_USER_LICENSES WHERE tenant_id = $1`
const b = "SELECT 'https://x' AS u FROM plugin_user_licenses WHERE tenant_id = $1"
const c = `SELECT 1 FROM plugin_user_` + `licenses`
const d = `SELECT 1
  * FROM plugin_user_licenses`
EOF
# #4857's evasions: a three-part concatenation, Go escapes spelling the
# underscore (\x5f, \u005f, octal \137), and a concatenation split across a
# line ending in `+` whose lines name neither half on their own. Lines 2-6
# must be seen; line 7 (the continuation) is reported at line 6, not twice.
cat > "$FIX/platform/agent/evade2.go" <<'EOF'
package agent
const e = "SELECT 1 FROM " + "plugin_" + "user" + "_licenses"
const f = "SELECT 1 FROM plugin\x5fuser\x5flicenses WHERE tenant_id = $1"
const g = "SELECT 1 FROM plugin\u005fuser\u005flicenses"
const h = "SELECT 1 FROM plugin\137user\137licenses"
const i = "SELECT 1 FROM plugin_" + "us" +
	"er_lic" + "enses"
EOF
# #4857: in shell // is not a comment, so postgres:// must not hide the read.
printf '#!/bin/sh\npsql postgres://app@db/axonflow -c "SELECT count(*) FROM plugin_user_licenses"\n# postgres://h/db plugin_user_licenses in a shell comment: allowed\n' > "$FIX/scripts/evade2.sh"
# JS/TS: a // comment after a blank is a comment; a // in a URL string is not.
cat > "$FIX/platform/agent/evade.ts" <<'EOF'
const db = "postgres://app@db/axonflow"; // a trailing comment naming plugin_user_licenses
const q = "SELECT 1 FROM plugin_user_licenses"; // and a comment
// plugin_user_licenses in a line comment: allowed
EOF
printf -- "-- plugin_user_licenses in a SQL comment: allowed\nSELECT '--' AS x FROM plugin_user_licenses;\n" > "$FIX/scripts/planted.sql"
cat > "$FIX/platform/agent/comment_only.go" <<'EOF'
package agent
// only a comment names plugin_user_licenses
const ok = "https://example.test" // a trailing comment naming plugin_user_licenses
/*
 * a block comment naming plugin_user_licenses
 */
const alsoOK = 1 /* PLUGIN_USER_LICENSES in an inline block comment */
// "plugin_" + "user" + "_licenses" and plugin\x5fuser\x5flicenses in a comment
EOF
selftest=$( (cd "$FIX" && find . -type f | sed 's#^\./##') | scan "$FIX")
want_red="platform/agent/planted_read.go:3: scripts/planted.sh:3: platform/agent/evade.go:2: platform/agent/evade.go:3: platform/agent/evade.go:4: platform/agent/evade.go:6: scripts/planted.sql:2: platform/agent/evade2.go:2: platform/agent/evade2.go:3: platform/agent/evade2.go:4: platform/agent/evade2.go:5: platform/agent/evade2.go:6: scripts/evade2.sh:2: platform/agent/evade.ts:2:"
selftest_ok=1
for want in $want_red; do
  if ! printf '%s\n' "$selftest" | grep -qF -- "$want"; then
    echo "FAIL: self-test did not report $want"
    selftest_ok=0
  fi
done
if printf '%s\n' "$selftest" | grep -qE 'comment_only\.go|evade\.go:1:|planted_read\.go:2:|planted\.sh:2:|planted\.sql:1:|evade2\.go:[17]:|evade2\.sh:[13]:|evade\.ts:[13]:'; then
  echo "FAIL: self-test reported a comment-only mention"
  selftest_ok=0
fi
if [ "$selftest_ok" -eq 1 ]; then
  echo "self-test ok: RED on planted Go, shell and SQL reads and on R3's four evasions (upper case, // in a string, concatenation, a * line in a raw string) and #4857's (three-part and multi-line concatenation, \\x5f/\\u005f/\\137 escapes, postgres:// in shell, a JS/TS read); GREEN on comment-only mentions (line, trailing and block comments, JS/TS // after a URL string)"
else
  printf '%s\n' "$selftest" | sed 's/^/  self-test output: /'
  fail=1
fi

# --- the real tree -------------------------------------------------------------
scanned=$(tree_files | wc -l | tr -d ' ')
if [ "$scanned" -lt 1000 ]; then
  echo "FAIL: only $scanned tracked files scanned; the scan is not looking at the tree"
  fail=1
fi
hits=$(tree_files | scan "$REPO_ROOT")
if [ -n "$hits" ]; then
  echo "FAIL: product code names plugin_user_licenses outside a comment and the allowlist (#4821):"
  printf '%s\n' "$hits" | sed 's/^/  /'
  echo "  Plugin Pro is retired: paid Hosted is an active hosted_subscriptions row only."
  fail=1
else
  echo "ok: $scanned tracked files scanned; plugin_user_licenses appears in product code only at the $(printf '%s\n' "$ALLOWED" | grep -c .) allowed sites"
fi

# Every allowed site must still exist, or the allowlist has gone stale.
while IFS= read -r row; do
  [ -n "$row" ] || continue
  f=${row%%::*}; rest=${row#*::}; text=${rest%%::*}
  if ! grep -qF -- "$text" "$f" 2>/dev/null; then
    echo "FAIL: allowed site no longer present (remove it from ALLOWED): $f :: $text"
    fail=1
  fi
done <<<"$ALLOWED"

if [ "$fail" -eq 0 ]; then
  echo "PASS: no product code reads plugin_user_licenses"
fi
exit "$fail"
