#!/usr/bin/env bash
# ee/examples/payment-exception-shadow/Dockerfile (the `case-workflows` release
# image) keeps krb5-libs at or above 1.22.3-r0: the pinned python:3.12-alpine3.23
# base ships 1.22.1-r0, which carries sixteen HIGH CVEs the release scan
# (HIGH,CRITICAL, exit-code 1, no ignore list) refuses (#4486). The pin is a
# versioned apk constraint plus an independent readback that prints the
# installed version and compares it to the floor with apk's own ordering, so a
# vulnerable library fails the build loudly and names what it saw, while a later
# rebuild of the fixed package passes. Mutations of a COPY must fail this
# contract.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
DOCKERFILE="${CASE_WORKFLOWS_DOCKERFILE:-$ROOT/ee/examples/payment-exception-shadow/Dockerfile}"
FLOOR=1.22.3-r0
# zlib: the same base ships 1.3.2-r1 (CVE-2026-4738), fixed in 1.4-r0 (#5015).
ZFLOOR=1.4-r0
# busybox (with busybox-binsh and ssl_client): 1.37.0-r30 carries CVE-2026-140044,
# fixed in 1.37.0-r31 on alpine 3.23. OpenSSL: 3.5.9-r1, fixed in 3.5.10-r0 (v11.8.0).
BFLOOR=1.37.0-r31
SFLOOR=3.5.10-r0
# sqlite-libs: REMOVED, not floored (#5136). Nothing in the service uses SQLite,
# and CVE-2026-119586 (sqlite <= 3.54.1) has no fix in any release, so the
# library is taken out of the base's .python-rundeps virtual package and
# purged, with CPython's _sqlite3 extension, behind a readback that refuses the
# image if any of it survives.
QREMOVE='RUN deps="$(apk info -R .python-rundeps | grep '"'"'^so:'"'"' | grep -v '"'"'^so:libsqlite3\.'"'"' | tr '"'"'\n'"'"' '"'"' '"'"')" && test -n "$deps" && apk add --no-cache --virtual .python-rundeps $deps && rm -f /usr/local/lib/python3.12/lib-dynload/_sqlite3.*.so && if apk info -e sqlite-libs >/dev/null; then echo "sqlite-libs is still installed"; false; fi && if ls /usr/lib/libsqlite3.so* >/dev/null 2>&1; then echo "libsqlite3 is still present"; false; fi && if python3 -c '"'"'import sqlite3'"'"' 2>/dev/null; then echo "import sqlite3 still works"; false; fi && python3 -c '"'"'import ssl, ctypes, lzma, bz2, zlib, readline, uuid'"'"' && echo "sqlite-libs removed; .python-rundeps keeps: $deps"'

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

test -f "$DOCKERFILE" || fail "the case-workflows Dockerfile is missing"
# A byte-order mark is stripped by BuildKit and would reach every check below as
# a stray byte; refuse it first so the reason is honest. Line 1 is the pinned
# FROM: this file sets no parser directive, so a `# syntax=` that pointed at
# another frontend, or any directive at all, is a difference here.
test "$(head -c 3 "$DOCKERFILE" | od -An -tx1 | tr -d ' \n')" != "efbbbf" \
  || fail "the file starts with a byte-order mark, which BuildKit strips and the checks below do not"
test "$(head -n 1 "$DOCKERFILE")" = 'FROM public.ecr.aws/docker/library/python:3.12-alpine3.23@sha256:e0e17c55a255d32e515d3ae66577578f2a439ebe92cd4a8b69fc29421bbdba7d' \
  || fail "line 1 must be the digest-pinned FROM (no parser directive is used here), got: $(head -n 1 "$DOCKERFILE")"
# BuildKit parses INSTRUCTIONS, not lines: it accepts leading whitespace and
# lowercase keywords, joins a `\`+newline continuation by appending the next
# line verbatim (a token may be split across lines), and treats `\` followed by
# blanks as a continuation. Refuse those forms, then read ONE normalised text
# (comments dropped, continuations joined verbatim, spaces squeezed) everywhere.
if grep -nE '\\[[:space:]]+$' "$DOCKERFILE" >/dev/null; then
  fail "a continuation backslash is followed by blanks (BuildKit still continues the line)"
fi
joined="$(grep -Ev '^[[:space:]]*#' "$DOCKERFILE" | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' | tr -s ' ')"
# A SHELL override would run every RUN through another interpreter (or none)
# while the text below still matched; the image has no reason to set one. Read
# raw (any case, any indent) AND joined (a keyword split across a continuation).
if grep -Eiq '^[[:space:]]*SHELL ' "$DOCKERFILE" || grep -Eiq '^[[:space:]]*SHELL( |$)' <<<"$joined"; then
  fail "a SHELL instruction would neuter the RUN chain; the image must not set one"
fi
while IFS= read -r instr; do
  [ -n "$instr" ] || continue
  grep -Eq '^(FROM|ARG|ENV|RUN|COPY|ADD|WORKDIR|USER|ENTRYPOINT|CMD|HEALTHCHECK|EXPOSE|VOLUME|LABEL)( |$)' <<<"$instr" \
    || fail "an instruction is not in canonical form (column-0 uppercase keyword), which the checks below cannot see: ${instr:0:120}"
done <<<"$joined"
# Two forms BuildKit honours that detach executed text from read text: an
# `# escape=` directive (a backslash becomes literal) and a heredoc whose
# delimiter is a keyword (`RUN <<CMD ... CMD`, body is shell). Neither is used.
if grep -Eiq '^#[[:space:]]*escape[[:space:]]*=' "$DOCKERFILE"; then
  fail "a '# escape=' parser directive would change which lines BuildKit continues; this file must not set one"
fi
if grep -Eq '^(RUN|COPY|ADD) .*<<' <<<"$joined"; then
  fail "a heredoc instruction would run text the keyword gate cannot classify; this Dockerfile uses none (BuildKit accepts spellings such as <<\\CMD, so << is refused outright)"
fi
grep -Eq '^FROM public\.ecr\.aws/docker/library/python:3\.12-alpine3\.23@sha256:[0-9a-f]{64}$' <<<"$joined" \
  || fail "the base image is not the digest-pinned python:3.12-alpine3.23"
# Exact line, not a substring: a trailing `|| true` or `;` would ride along.
# Every occurrence of the floor is derived from FLOOR, so a bump is one edit.
expected="RUN apk add --no-cache --upgrade 'krb5-libs>=${FLOOR}' && v=\"\$(apk list -I krb5-libs | sed -n 's/^krb5-libs-\\([^ ]*\\) .*/\\1/p')\" && c=\"\$(apk version -t \"\$v\" ${FLOOR} 2>/dev/null || true)\" && echo \"krb5-libs installed=\${v:-none} floor=${FLOOR} compare=\${c:-unparseable}\" && case \"\$c\" in '='|'>') true ;; *) false ;; esac"
run_line="$(grep -F "apk add --no-cache --upgrade 'krb5-libs" <<<"$joined" || true)"
test "$run_line" = "$expected" \
  || fail "krb5-libs is not upgraded to >=${FLOOR} with a printing, positively floor-comparing readback in one exact && chain, got: ${run_line}"
zexpected="RUN apk add --no-cache --upgrade 'zlib>=${ZFLOOR}' && v=\"\$(apk list -I zlib | sed -n 's/^zlib-\\([^ ]*\\) .*/\\1/p')\" && c=\"\$(apk version -t \"\$v\" ${ZFLOOR} 2>/dev/null || true)\" && echo \"zlib installed=\${v:-none} floor=${ZFLOOR} compare=\${c:-unparseable}\" && case \"\$c\" in '='|'>') true ;; *) false ;; esac"
zrun_line="$(grep -F "apk add --no-cache --upgrade 'zlib" <<<"$joined" || true)"
test "$zrun_line" = "$zexpected" \
  || fail "zlib is not upgraded to >=${ZFLOOR} with a printing, positively floor-comparing readback in one exact && chain, got: ${zrun_line}"
bexpected="RUN apk add --no-cache --upgrade 'busybox>=${BFLOOR}' 'busybox-binsh>=${BFLOOR}' 'ssl_client>=${BFLOOR}' && v=\"\$(apk list -I busybox | sed -n 's/^busybox-\\([^ ]*\\) .*/\\1/p')\" && c=\"\$(apk version -t \"\$v\" ${BFLOOR} 2>/dev/null || true)\" && echo \"busybox installed=\${v:-none} floor=${BFLOOR} compare=\${c:-unparseable}\" && case \"\$c\" in '='|'>') true ;; *) false ;; esac"
brun_line="$(grep -F "apk add --no-cache --upgrade 'busybox" <<<"$joined" || true)"
test "$brun_line" = "$bexpected" \
  || fail "busybox is not upgraded to >=${BFLOOR} with a printing, positively floor-comparing readback in one exact && chain, got: ${brun_line}"
sexpected="RUN apk add --no-cache --upgrade 'libssl3>=${SFLOOR}' 'libcrypto3>=${SFLOOR}' && v=\"\$(apk list -I libssl3 | sed -n 's/^libssl3-\\([^ ]*\\) .*/\\1/p')\" && c=\"\$(apk version -t \"\$v\" ${SFLOOR} 2>/dev/null || true)\" && echo \"libssl3 installed=\${v:-none} floor=${SFLOOR} compare=\${c:-unparseable}\" && case \"\$c\" in '='|'>') true ;; *) false ;; esac"
srun_line="$(grep -F "apk add --no-cache --upgrade 'libssl3" <<<"$joined" || true)"
test "$srun_line" = "$sexpected" \
  || fail "libssl3 is not upgraded to >=${SFLOOR} with a printing, positively floor-comparing readback in one exact && chain, got: ${srun_line}"
qrun_line="$(grep -F '.python-rundeps' <<<"$joined" || true)"
test "$qrun_line" = "$QREMOVE" \
  || fail "sqlite-libs is not removed from .python-rundeps with a refusing readback in one exact && chain, got: ${qrun_line}"
# No instruction may bring SQLite back (a floor, an add, another repository).
if grep -v -F "$QREMOVE" <<<"$joined" | grep -Eiq 'sqlite'; then
  fail "an instruction other than the removal names sqlite"
fi
# The upgrade must run as root, before the switch to the unprivileged user.
upgrade_line="$(grep -n "apk add --no-cache --upgrade 'krb5-libs" <<<"$joined" | cut -d: -f1 | head -1)"
user_line="$(grep -n '^USER ' <<<"$joined" | cut -d: -f1 | head -1)"
test -n "$upgrade_line" && test -n "$user_line" && test "$upgrade_line" -lt "$user_line" \
  || fail "the krb5-libs upgrade must run as root, before USER"
zupgrade_line="$(grep -n "apk add --no-cache --upgrade 'zlib" <<<"$joined" | cut -d: -f1 | head -1)"
test -n "$zupgrade_line" && test "$zupgrade_line" -lt "$user_line" \
  || fail "the zlib upgrade must run as root, before USER"
bupgrade_line="$(grep -n "apk add --no-cache --upgrade 'busybox" <<<"$joined" | cut -d: -f1 | head -1)"
test -n "$bupgrade_line" && test "$bupgrade_line" -lt "$user_line" \
  || fail "the busybox upgrade must run as root, before USER"
supgrade_line="$(grep -n "apk add --no-cache --upgrade 'libssl3" <<<"$joined" | cut -d: -f1 | head -1)"
test -n "$supgrade_line" && test "$supgrade_line" -lt "$user_line" \
  || fail "the libssl3 upgrade must run as root, before USER"
qremove_line="$(grep -nF '.python-rundeps' <<<"$joined" | cut -d: -f1 | head -1)"
test -n "$qremove_line" && test "$qremove_line" -lt "$user_line" \
  || fail "the sqlite-libs removal must run as root, before USER"

# The whole normalised Dockerfile, pinned: this image is twelve instructions plus the #5069 provenance block,
# so the durable guard is equality, and a path the shell spells or an extra
# instruction anywhere is a difference here. Re-pin deliberately with a change.
expected_canon="$(cat <<'GOLDEN'
FROM public.ecr.aws/docker/library/python:3.12-alpine3.23@sha256:e0e17c55a255d32e515d3ae66577578f2a439ebe92cd4a8b69fc29421bbdba7d
RUN apk add --no-cache --upgrade 'krb5-libs>=1.22.3-r0' && v="$(apk list -I krb5-libs | sed -n 's/^krb5-libs-\([^ ]*\) .*/\1/p')" && c="$(apk version -t "$v" 1.22.3-r0 2>/dev/null || true)" && echo "krb5-libs installed=${v:-none} floor=1.22.3-r0 compare=${c:-unparseable}" && case "$c" in '='|'>') true ;; *) false ;; esac
RUN apk add --no-cache --upgrade 'zlib>=1.4-r0' && v="$(apk list -I zlib | sed -n 's/^zlib-\([^ ]*\) .*/\1/p')" && c="$(apk version -t "$v" 1.4-r0 2>/dev/null || true)" && echo "zlib installed=${v:-none} floor=1.4-r0 compare=${c:-unparseable}" && case "$c" in '='|'>') true ;; *) false ;; esac
RUN apk add --no-cache --upgrade 'busybox>=1.37.0-r31' 'busybox-binsh>=1.37.0-r31' 'ssl_client>=1.37.0-r31' && v="$(apk list -I busybox | sed -n 's/^busybox-\([^ ]*\) .*/\1/p')" && c="$(apk version -t "$v" 1.37.0-r31 2>/dev/null || true)" && echo "busybox installed=${v:-none} floor=1.37.0-r31 compare=${c:-unparseable}" && case "$c" in '='|'>') true ;; *) false ;; esac
RUN apk add --no-cache --upgrade 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0' && v="$(apk list -I libssl3 | sed -n 's/^libssl3-\([^ ]*\) .*/\1/p')" && c="$(apk version -t "$v" 3.5.10-r0 2>/dev/null || true)" && echo "libssl3 installed=${v:-none} floor=3.5.10-r0 compare=${c:-unparseable}" && case "$c" in '='|'>') true ;; *) false ;; esac
RUN deps="$(apk info -R .python-rundeps | grep '^so:' | grep -v '^so:libsqlite3\.' | tr '\n' ' ')" && test -n "$deps" && apk add --no-cache --virtual .python-rundeps $deps && rm -f /usr/local/lib/python3.12/lib-dynload/_sqlite3.*.so && if apk info -e sqlite-libs >/dev/null; then echo "sqlite-libs is still installed"; false; fi && if ls /usr/lib/libsqlite3.so* >/dev/null 2>&1; then echo "libsqlite3 is still present"; false; fi && if python3 -c 'import sqlite3' 2>/dev/null; then echo "import sqlite3 still works"; false; fi && python3 -c 'import ssl, ctypes, lzma, bz2, zlib, readline, uuid' && echo "sqlite-libs removed; .python-rundeps keeps: $deps"
ARG AXONFLOW_VERSION=unreleased
ENV AXONFLOW_VERSION=$AXONFLOW_VERSION
WORKDIR /app
RUN pip install --no-cache-dir 'psycopg[binary]==3.2.10'
COPY *.py /app/
COPY fixtures /app/fixtures
COPY schemas /app/schemas
USER 65532:65532
EXPOSE 8765
ENTRYPOINT ["python3", "hosted_service.py", "--host", "127.0.0.1"]
ARG AXONFLOW_VERSION
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.revision="${GIT_COMMIT}" org.opencontainers.image.version="${AXONFLOW_VERSION}" org.opencontainers.image.created="${BUILD_DATE}" org.opencontainers.image.source="https://github.com/getaxonflow/axonflow-enterprise"
GOLDEN
)"
test "$(printf '%s\n' "$joined" | grep -v '^$')" = "$expected_canon" \
  || fail "the normalised Dockerfile differs from its pin: $(diff <(printf '%s\n' "$expected_canon") <(printf '%s\n' "$joined" | grep -v '^$') | head -5 | tr '\n' '|')"

if [ -z "${CASE_WORKFLOWS_CONTRACT_NO_MUTATE:-}" ]; then
  work="$(mktemp -d "${TMPDIR:-/tmp}/case-workflows-contract.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  mutations=0
  expect_mutant_fails() {
    local name="$1" expected_reason="$2" mutant="$work/$1.Dockerfile" out
    cmp -s "$DOCKERFILE" "$mutant" && fail "mutation '$name' did not change the copy"
    if out="$(CASE_WORKFLOWS_CONTRACT_NO_MUTATE=1 CASE_WORKFLOWS_DOCKERFILE="$mutant" bash "${BASH_SOURCE[0]}" 2>&1)"; then
      fail "mutation '$name' was NOT caught"
    fi
    [[ "$out" == *"$expected_reason"* ]] || fail "mutation '$name' failed for the wrong reason: $out"
    mutations=$((mutations + 1))
  }
  floor_re="${FLOOR//./\\.}"
  # 1. the upgrade removed entirely (the whole RUN instruction, continuations included)
  awk '/^RUN apk add --no-cache --upgrade .krb5-libs/ { skip = 1 } skip { if ($0 !~ /\\$/) skip = 0; next } { print }' "$DOCKERFILE" > "$work/no-upgrade.Dockerfile"
  expect_mutant_fails no-upgrade "is not upgraded"
  # 2. the floor lowered to the vulnerable version, everywhere it appears
  sed "s/${floor_re}/1.22.1-r0/g" "$DOCKERFILE" > "$work/lower-floor.Dockerfile"
  expect_mutant_fails lower-floor "is not upgraded"
  # 3. the comparison dropped (the readback would only print)
  grep -v "case \"\$c\" in" "$DOCKERFILE" | sed 's/^  && echo "krb5-libs installed=\(.*\)" \\$/  \&\& echo "krb5-libs installed=\1"/' > "$work/no-compare.Dockerfile"
  expect_mutant_fails no-compare "is not upgraded"
  # 4. the comparison made unable to fail (the catch-all passes too)
  sed "s/\*) false ;; esac\$/*) true ;; esac/" "$DOCKERFILE" > "$work/or-true.Dockerfile"
  expect_mutant_fails or-true "is not upgraded"
  # 5. the comparison widened to accept '<' (a vulnerable version)
  sed "s/in '='|'>') true/in '='|'>'|'<') true/" "$DOCKERFILE" > "$work/inverted.Dockerfile"
  expect_mutant_fails inverted "is not upgraded"
  # 5b. a SHELL override that makes every RUN a no-op
  # lowercase on purpose: Docker's instruction parser is case-insensitive
  awk '{ print } /^FROM / && !d { print "shell [\"/bin/sh\", \"-c\", \"true\"]"; d = 1 }' "$DOCKERFILE" > "$work/shell-override.Dockerfile"
  expect_mutant_fails shell-override "SHELL instruction would neuter"
  # 6. the base moved to a floating tag
  sed 's|^FROM public.ecr.aws/docker/library/python:3.12-alpine3.23@sha256:[0-9a-f]*$|FROM public.ecr.aws/docker/library/python:3.12-alpine3.23|' "$DOCKERFILE" > "$work/floating-base.Dockerfile"
  expect_mutant_fails floating-base "digest-pinned"
  # 7. the upgrade moved below USER
  python3 - "$DOCKERFILE" "$work/after-user.Dockerfile" <<'PY'
import sys
src=open(sys.argv[1]).read().split('\n')
start=next(i for i,l in enumerate(src) if l.startswith("RUN apk add --no-cache --upgrade 'krb5-libs"))
end=start
while src[end].endswith('\\'): end+=1
block=src[start:end+1]; rest=src[:start]+src[end+1:]
u=next(i for i,l in enumerate(rest) if l.startswith('USER '))
out=rest[:u+1]+block+rest[u+1:]
open(sys.argv[2],'w').write('\n'.join(out))
PY
  expect_mutant_fails after-user "must run as root, before USER"
  # 8. the SHELL keyword split across a continuation (BuildKit joins it verbatim)
  awk '{ print } /^FROM / && !d { print "SHE\\"; print "LL [\"/bin/sh\", \"-c\", \"true\"]"; d = 1 }' "$DOCKERFILE" > "$work/split-shell.Dockerfile"
  expect_mutant_fails split-shell "SHELL instruction would neuter"
  # 9. an indented lowercase RUN that downgrades after the upgrade
  awk '{ print } /^RUN pip install/ && !d { print "  run apk add --no-cache krb5-libs=1.22.1-r0"; d = 1 }' "$DOCKERFILE" > "$work/indented-lowercase-run.Dockerfile"
  expect_mutant_fails indented-lowercase-run "not in canonical form"
  # 10. an escape directive turning a continued line into a new instruction
  awk 'NR == 1 { print; print "# escape=`"; next } { print }' "$DOCKERFILE" > "$work/escape-directive.Dockerfile"
  expect_mutant_fails escape-directive "escape="
  # 11. a keyword-delimited heredoc downgrading after the upgrade
  awk '{ print } /^RUN pip install/ && !d { print "RUN <<CMD"; print "ENV ;apk add --no-cache krb5-libs=1.22.1-r0"; print "CMD"; d = 1 }' "$DOCKERFILE" > "$work/heredoc-downgrade.Dockerfile"
  expect_mutant_fails heredoc-downgrade "heredoc instruction"
  # 12. an extra canonical instruction the literal checks do not name: only the pin sees it
  awk '{ print } /^RUN pip install/ && !d { print "RUN cp /bin/busybox /usr/local/bin/python3"; d = 1 }' "$DOCKERFILE" > "$work/extra-instruction.Dockerfile"
  expect_mutant_fails extra-instruction "differs from its pin"
  # 13. a parser directive inserted as line 1 (another program would read this file)
  { echo '# syntax=docker.io/someone/evil-frontend:latest'; cat "$DOCKERFILE"; } > "$work/syntax-directive.Dockerfile"
  expect_mutant_fails syntax-directive "line 1 must be the digest-pinned FROM"
  # 14. a byte-order mark
  { printf '\357\273\277'; cat "$DOCKERFILE"; } > "$work/bom.Dockerfile"
  expect_mutant_fails bom "byte-order mark"
  # 15. a backslash-escaped heredoc delimiter (BuildKit accepts it)
  awk '{ print } /^RUN pip install/ && !d { print "RUN <<\\CMD"; print "ENV ;apk add --no-cache krb5-libs=1.22.1-r0"; print "CMD"; d = 1 }' "$DOCKERFILE" > "$work/heredoc-escaped.Dockerfile"
  expect_mutant_fails heredoc-escaped "heredoc instruction"
  # 16. the zlib upgrade removed entirely
  awk '/^RUN apk add --no-cache --upgrade .zlib/ { skip = 1 } skip { if ($0 !~ /\\$/) skip = 0; next } { print }' "$DOCKERFILE" > "$work/no-zlib.Dockerfile"
  expect_mutant_fails no-zlib "zlib is not upgraded"
  # 17. the zlib floor lowered to the vulnerable version, everywhere it appears
  zfloor_re="${ZFLOOR//./\\.}"
  sed "s/'zlib>=${zfloor_re}'/'zlib>=1.3.2-r1'/; s/ ${zfloor_re} 2>/ 1.3.2-r1 2>/; s/floor=${zfloor_re} /floor=1.3.2-r1 /" "$DOCKERFILE" > "$work/zlib-lower-floor.Dockerfile"
  expect_mutant_fails zlib-lower-floor "zlib is not upgraded"
  # 18. the busybox upgrade removed entirely
  awk '/^RUN apk add --no-cache --upgrade .busybox/ { skip = 1 } skip { if ($0 !~ /\\$/) skip = 0; next } { print }' "$DOCKERFILE" > "$work/no-busybox.Dockerfile"
  expect_mutant_fails no-busybox "busybox is not upgraded"
  # 19. the busybox floor lowered to the vulnerable version, everywhere it appears
  bfloor_re="${BFLOOR//./\\.}"
  sed "s/${bfloor_re}/1.37.0-r30/g" "$DOCKERFILE" > "$work/busybox-lower-floor.Dockerfile"
  expect_mutant_fails busybox-lower-floor "busybox is not upgraded"
  # 20. ssl_client dropped from the busybox constraint
  sed "s/ 'ssl_client>=${bfloor_re}'//" "$DOCKERFILE" > "$work/busybox-no-ssl-client.Dockerfile"
  expect_mutant_fails busybox-no-ssl-client "busybox is not upgraded"
  # 21. the OpenSSL upgrade removed entirely
  awk '/^RUN apk add --no-cache --upgrade .libssl3/ { skip = 1 } skip { if ($0 !~ /\\$/) skip = 0; next } { print }' "$DOCKERFILE" > "$work/no-libssl3.Dockerfile"
  expect_mutant_fails no-libssl3 "libssl3 is not upgraded"
  # 22. the OpenSSL floor lowered to the vulnerable version, everywhere it appears
  sfloor_re="${SFLOOR//./\\.}"
  sed "s/${sfloor_re}/3.5.9-r1/g" "$DOCKERFILE" > "$work/libssl3-lower-floor.Dockerfile"
  expect_mutant_fails libssl3-lower-floor "libssl3 is not upgraded"
  # 23. the sqlite-libs removal dropped entirely
  awk '/^RUN deps="\$\(apk info -R \.python-rundeps/ { skip = 1 } skip { if ($0 !~ /\\$/) skip = 0; next } { print }' "$DOCKERFILE" > "$work/no-sqlite-removal.Dockerfile"
  expect_mutant_fails no-sqlite-removal "sqlite-libs is not removed"
  # 24. libsqlite3 kept in the re-declared virtual package
  sed "s/ | grep -v '\^so:libsqlite3\\\\\.'//" "$DOCKERFILE" > "$work/sqlite-kept.Dockerfile"
  expect_mutant_fails sqlite-kept "sqlite-libs is not removed"
  # 25. the _sqlite3 extension left in place
  sed 's|  && rm -f /usr/local/lib/python3.12/lib-dynload/_sqlite3.\*.so \\||' "$DOCKERFILE" | grep -v '^$' > "$work/sqlite-ext-kept.Dockerfile"
  expect_mutant_fails sqlite-ext-kept "sqlite-libs is not removed"
  # 26. the old v3.25 floor brought back next to the removal
  awk '{ print } /^ARG AXONFLOW_VERSION=unreleased$/ && !d { print "RUN apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/v3.25/main sqlite-libs"; d = 1 }' "$DOCKERFILE" > "$work/sqlite-readded.Dockerfile"
  expect_mutant_fails sqlite-readded "names sqlite"
  echo "PASS: case-workflows keeps krb5-libs >= ${FLOOR}, zlib >= ${ZFLOOR}, busybox >= ${BFLOOR} and libssl3 >= ${SFLOOR} with a printing, floor-comparing readback, and ships no sqlite-libs; ${mutations} mutations caught"
else
  echo "PASS (mutant run)"
fi
