#!/usr/bin/env bash
# Regression test (#4789): runtime-e2e/lib/compose_project.sh grants a compose
# project to exactly one run, refuses every other, and never tears down a
# project its run does not hold.
#
# Docker is replaced by a fake on PATH that reports a project as running when
# FAKE_RUNNING names it, so every case is deterministic and touches no daemon.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB="$ROOT/runtime-e2e/lib/compose_project.sh"
PASS=0; FAIL=0
ok() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

[ -f "$LIB" ] || { echo "  FAIL: $LIB not found - this guard cannot vacuously pass"; echo "  passed: 0   failed: 1"; exit 1; }

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"
cat > "$T/bin/docker" <<'FAKE'
#!/usr/bin/env bash
# ps -q --filter label=com.docker.compose.project=<name>
for a in "$@"; do
  case "$a" in label=com.docker.compose.project=*) n="${a#label=com.docker.compose.project=}";; esac
done
[ -n "${FAKE_RUNNING:-}" ] && [ "${n:-}" = "$FAKE_RUNNING" ] && echo "c0ffee"
exit 0
FAKE
chmod +x "$T/bin/docker"
export PATH="$T/bin:$PATH" E2E_OWNER_DIR="$T/owners"

# run_claim <name> [env...]: claim in a fresh run; prints the exit code. The
# claimer stays alive for HOLD seconds, so a live holder can be observed.
run_claim() {
  local name="$1"; shift
  env -u E2E_RUN_ID "$@" bash -c '
    [ -z "${STRICT:-}" ] || set -euo pipefail
    . "'"$LIB"'"
    trap "touch \"$T_TRAPPED\"" EXIT
    e2e_claim "'"$name"'"
    trap - EXIT
    sleep "${HOLD:-0}"
  ' >/dev/null 2>&1
  echo $?
}
export T_TRAPPED="$T/trapped"

# 1. A fresh claim is granted and records its run, pid, start time and worktree.
rc="$(run_claim p1 E2E_WORKTREE=/wt/a)"
m="$E2E_OWNER_DIR/p1"
if [ "$rc" = 0 ] && grep -q '^run=' "$m" && grep -q '^pid=' "$m" && grep -q '^started=.' "$m" && grep -q '^worktree=/wt/a$' "$m"; then
  ok "a fresh claim is granted and the marker records run, pid, start time and worktree"
else
  bad "fresh claim: rc=$rc marker=$(cat "$m" 2>/dev/null | tr '\n' ' ')"
fi

# 2. A live holder refuses a second run, which exits 75 WITHOUT its EXIT trap
#    running (so its cleanup cannot tear the holder's stack down).
rm -rf "$E2E_OWNER_DIR"
HOLD=3 run_claim p2 E2E_WORKTREE=/wt/a >/dev/null &
holder=$!
for _ in $(seq 1 30); do [ -f "$E2E_OWNER_DIR/p2" ] && break; sleep 0.1; done
rm -f "$T_TRAPPED"
rc="$(run_claim p2 E2E_WORKTREE=/wt/b)"
if [ "$rc" = 75 ] && [ ! -e "$T_TRAPPED" ]; then
  ok "a second run is refused (75) while a live run holds the name, and its EXIT trap does not run"
else
  bad "live holder: second run rc=$rc trapped=$([ -e "$T_TRAPPED" ] && echo yes || echo no)"
fi
wait "$holder"

# 3. RACE: many runs claim one fresh name at once; exactly one wins, each round.
races_ok=1
for round in $(seq 1 15); do
  rm -rf "$E2E_OWNER_DIR"; mkdir -p "$T/race"; rm -f "$T/race/"*
  for i in $(seq 1 6); do
    ( rc="$(HOLD=1 run_claim race E2E_WORKTREE=/wt/r$i)"; echo "$rc" > "$T/race/$i" ) &
  done
  wait
  wins="$(grep -lx 0 "$T/race/"* | wc -l | tr -d ' ')"
  refused="$(grep -lx 75 "$T/race/"* | wc -l | tr -d ' ')"
  [ "$wins" = 1 ] && [ "$refused" = 5 ] || { races_ok=0; echo "    round $round: $wins won, $refused refused"; }
done
[ "$races_ok" = 1 ] && ok "6 runs racing for one name: exactly one wins and five are refused, in each of 15 rounds" \
  || bad "a race for one name did not produce exactly one winner"

# 4. A stale marker (its claimer is gone) from THIS worktree is reclaimed.
rm -rf "$E2E_OWNER_DIR"; mkdir -p "$E2E_OWNER_DIR"
printf 'run=old\npid=999999\nstarted=Mon Jan  1 00:00:00 2001\nworktree=/wt/a\n' > "$E2E_OWNER_DIR/p4"
rc="$(run_claim p4 E2E_WORKTREE=/wt/a FAKE_RUNNING=p4)"
[ "$rc" = 0 ] && ! grep -q '^run=old$' "$E2E_OWNER_DIR/p4" && ok "a stale claim from this worktree is reclaimed, even with its stack running (KEEP_STACK, SKIP_BRINGUP, teardown)" \
  || bad "stale same-worktree reclaim: rc=$rc"

# 5. PID REUSE: the marker's pid is a LIVE process, but not the one that
#    claimed (its start time differs). It is stale, and is reclaimed.
printf 'run=old\npid=%s\nstarted=Mon Jan  1 00:00:00 2001\nworktree=/wt/a\n' "$$" > "$E2E_OWNER_DIR/p5"
rc="$(run_claim p5 E2E_WORKTREE=/wt/a)"
[ "$rc" = 0 ] && ok "a reused pid (live process, other start time) does not hold the claim" || bad "pid reuse: rc=$rc"

# 6. A stale claim from ANOTHER worktree whose stack is still running is
#    refused: that worktree kept it.
printf 'run=old\npid=999999\nstarted=x\nworktree=/wt/other\n' > "$E2E_OWNER_DIR/p6"
rc="$(run_claim p6 E2E_WORKTREE=/wt/a FAKE_RUNNING=p6)"
[ "$rc" = 75 ] && grep -q '^worktree=/wt/other$' "$E2E_OWNER_DIR/p6" && ok "a stack another worktree kept is refused and its claim left in place" \
  || bad "kept by another worktree: rc=$rc"
#    ...and reclaimed once its stack is gone.
rc="$(run_claim p6 E2E_WORKTREE=/wt/a)"
[ "$rc" = 0 ] && ok "the same stale claim is reclaimed once no container of the project runs" || bad "stale other-worktree, no stack: rc=$rc"

# 7. A running stack that NO claim accounts for (another tool's, or one started
#    before this file existed) is refused, and no marker is left behind.
rm -f "$E2E_OWNER_DIR/otherstack"
rc="$(run_claim otherstack E2E_WORKTREE=/wt/a FAKE_RUNNING=otherstack)"
[ "$rc" = 75 ] && [ ! -e "$E2E_OWNER_DIR/otherstack" ] && ok "a running stack no claim accounts for is refused and left without a marker" \
  || bad "unclaimed running stack: rc=$rc"

#    ...unless the operator says it is theirs (E2E_ADOPT=1, a stack left by a
#    run from before #4789).
rc="$(run_claim otherstack E2E_WORKTREE=/wt/a FAKE_RUNNING=otherstack E2E_ADOPT=1)"
[ "$rc" = 0 ] && ok "E2E_ADOPT=1 takes over a running stack no claim accounts for" || bad "E2E_ADOPT: rc=$rc"
rm -f "$E2E_OWNER_DIR/otherstack"

# 8. STALE RECLAIM RACE: several runs reclaim one stale marker at once; exactly
#    one wins.
races_ok=1
for round in $(seq 1 10); do
  printf 'run=old\npid=999999\nstarted=x\nworktree=/wt/s\n' > "$E2E_OWNER_DIR/p8"
  rm -f "$T/race/"*
  for i in $(seq 1 5); do
    ( rc="$(HOLD=1 run_claim p8 E2E_WORKTREE=/wt/s _E2E_RECLAIM_DELAY=0.3)"; echo "$rc" > "$T/race/$i" ) &
  done
  wait
  wins="$(grep -lx 0 "$T/race/"* | wc -l | tr -d ' ')"
  [ "$wins" = 1 ] || { races_ok=0; echo "    round $round: $wins reclaimers won"; }
  rm -f "$E2E_OWNER_DIR/p8"
done
[ "$races_ok" = 1 ] && ok "5 runs reclaiming one stale claim, with the reclaim window held open: exactly one wins, in each of 10 rounds" || bad "a stale-reclaim race did not produce exactly one winner"

# 8b. THE SAME RACE UNDER `set -euo pipefail` (#4810 R3 F4): a loser that reads
#     the marker while the winner replaces it must still end in a refusal (75),
#     never in a silent exit 1 that fires its EXIT trap.
strict_ok=1
for round in $(seq 1 15); do
  printf 'run=old\npid=999999\nstarted=x\nworktree=/wt/s\n' > "$E2E_OWNER_DIR/p8"
  rm -f "$T/race/"*
  for i in $(seq 1 6); do
    ( rc="$(STRICT=1 HOLD=1 run_claim p8 E2E_WORKTREE=/wt/s _E2E_RECLAIM_DELAY=0.05)"; echo "$rc" > "$T/race/$i" ) &
  done
  wait
  odd="$(grep -LxE '0|75' "$T/race/"* | wc -l | tr -d ' ')"
  wins="$(grep -lx 0 "$T/race/"* | wc -l | tr -d ' ')"
  { [ "$odd" = 0 ] && [ "$wins" = 1 ]; } || { strict_ok=0; echo "    round $round: $wins won, $odd ended neither granted nor refused: $(cat "$T/race/"* | tr '\n' ' ')"; }
  rm -f "$E2E_OWNER_DIR/p8"
done
[ "$strict_ok" = 1 ] && ok "under set -euo pipefail, 6 runs reclaiming one stale claim each end granted (one) or refused (75), in each of 15 rounds" \
  || bad "a stale-reclaim race under set -euo pipefail ended a run neither granted nor refused"
out="$(bash -c 'set -euo pipefail; . "'"$LIB"'"; v="$(_e2e_marker_field "'"$T"'/no-such-marker" run)"; echo "continued:$v"' 2>&1)"
[ "$out" = "continued:" ] && ok "reading a vanished marker under set -euo pipefail is empty and the run continues" || bad "vanished marker read: $out"

# 8c. A RECLAIM LOCK LEFT BY A KILLED RUN (#4810 R3 F5): it is cleared only when
#     its recorded holder is gone, or when it records none and is over a minute
#     old. A holder still running keeps it, however old.
stale_marker() { printf 'run=old\npid=999999\nstarted=x\nworktree=/wt/s\n' > "$E2E_OWNER_DIR/p8c"; }
old() { touch -t "$(date -v-3M +%Y%m%d%H%M.%S 2>/dev/null || date -d '-3 min' +%Y%m%d%H%M.%S)" "$1"; }
stale_marker; mkdir -p "$E2E_OWNER_DIR/p8c.reclaim"
rc="$(run_claim p8c E2E_WORKTREE=/wt/s)"
[ "$rc" = 75 ] && ok "a fresh reclaim lock that records no holder refuses (a run is between its mkdir and its write)" || bad "fresh holderless lock: rc=$rc"
old "$E2E_OWNER_DIR/p8c.reclaim"
rc="$(run_claim p8c E2E_WORKTREE=/wt/s)"
[ "$rc" = 0 ] && [ ! -e "$E2E_OWNER_DIR/p8c.reclaim" ] && ! grep -q '^run=old$' "$E2E_OWNER_DIR/p8c" \
  && ok "a holderless reclaim lock older than a minute is cleared and the stale claim reclaimed" || bad "old holderless lock: rc=$rc"
stale_marker; mkdir -p "$E2E_OWNER_DIR/p8c.reclaim"
printf 'pid=999999\nstarted=x\n' > "$E2E_OWNER_DIR/p8c.reclaim/owner"
rc="$(run_claim p8c E2E_WORKTREE=/wt/s)"
[ "$rc" = 0 ] && [ ! -e "$E2E_OWNER_DIR/p8c.reclaim" ] && ok "a reclaim lock whose holder is gone is cleared at once" || bad "dead-holder lock: rc=$rc"
stale_marker; mkdir -p "$E2E_OWNER_DIR/p8c.reclaim"
printf 'pid=%s\nstarted=%s\n' "$$" "$(ps -o lstart= -p $$ | sed 's/^ *//; s/ *$//')" > "$E2E_OWNER_DIR/p8c.reclaim/owner"
old "$E2E_OWNER_DIR/p8c.reclaim"
rc="$(run_claim p8c E2E_WORKTREE=/wt/s)"
[ "$rc" = 75 ] && [ -f "$E2E_OWNER_DIR/p8c.reclaim/owner" ] && grep -q '^run=old$' "$E2E_OWNER_DIR/p8c" \
  && ok "a reclaim lock whose holder still runs is kept however old (a frozen holder), and the claim refused" || bad "live-holder old lock: rc=$rc"
rm -rf "$E2E_OWNER_DIR/p8c" "$E2E_OWNER_DIR/p8c.reclaim"

# 9. A nested run (same E2E_RUN_ID, as 4477 starting 3329) inherits the claim.
rm -rf "$E2E_OWNER_DIR"
out="$(E2E_WORKTREE=/wt/a bash -c '. "'"$LIB"'"; e2e_claim p9; bash -c ". \"'"$LIB"'\"; e2e_claim p9 && echo nested-ok"' 2>&1)"
[ "$out" = "nested-ok" ] && ok "a run the claimer starts (same E2E_RUN_ID) inherits the claim" || bad "nested claim: $out"

# 10. e2e_down tears down only what this run holds, and passes --rmi local.
rm -rf "$E2E_OWNER_DIR"; mkdir -p "$E2E_OWNER_DIR"
printf 'run=other\npid=999999\nstarted=x\nworktree=/wt/other\n' > "$E2E_OWNER_DIR/p10"
out="$(E2E_WORKTREE=/wt/a bash -c '. "'"$LIB"'"; e2e_down p10 echo COMPOSE; echo "rc=$?"' 2>/dev/null)"
[ "$out" = "rc=1" ] && [ -f "$E2E_OWNER_DIR/p10" ] && ok "e2e_down refuses a project another worktree holds, runs nothing, keeps its claim" \
  || bad "e2e_down on a foreign claim: $out"
out="$(E2E_WORKTREE=/wt/a bash -c '. "'"$LIB"'"; e2e_claim p11; e2e_down p11 echo COMPOSE; echo "rc=$?"' 2>/dev/null)"
[ "$out" = "COMPOSE down -v --rmi local --remove-orphans
rc=0" ] && [ ! -e "$E2E_OWNER_DIR/p11" ] && ok "e2e_down on its own claim runs 'down -v --rmi local --remove-orphans' and drops the claim" \
  || bad "e2e_down on its own claim: $out"

# 11. e2e_project is stable per worktree, distinct across worktrees, overridable.
a1="$(E2E_WORKTREE=/wt/a bash -c '. "'"$LIB"'"; e2e_project WT3329FC')"
a2="$(E2E_WORKTREE=/wt/a bash -c '. "'"$LIB"'"; e2e_project WT3329FC')"
b1="$(E2E_WORKTREE=/wt/b bash -c '. "'"$LIB"'"; e2e_project WT3329FC')"
o1="$(E2E_PROJECT=chosen bash -c '. "'"$LIB"'"; e2e_project WT3329FC')"
if [ "$a1" = "$a2" ] && [ "$a1" != "$b1" ] && [[ "$a1" =~ ^wt3329fc-[0-9a-f]{6}$ ]] && [ "$o1" = chosen ]; then
  ok "e2e_project: stable per worktree ($a1), distinct across worktrees ($b1), lowercase, E2E_PROJECT overrides"
else
  bad "e2e_project: a1=$a1 a2=$a2 b1=$b1 override=$o1"
fi

# 12. THE OWNER DIRECTORY IS MACHINE-WIDE (#4810 R3 F1): it does not follow
#     TMPDIR, which differs between shells, so two runs see one claim.
d1="$(env -u E2E_OWNER_DIR TMPDIR=/var/one bash -c '. "'"$LIB"'"; _e2e_init; echo "$E2E_OWNER_DIR"')"
d2="$(env -u E2E_OWNER_DIR TMPDIR=/var/two bash -c '. "'"$LIB"'"; _e2e_init; echo "$E2E_OWNER_DIR"')"
d3="$(E2E_OWNER_DIR=/chosen bash -c '. "'"$LIB"'"; _e2e_init; echo "$E2E_OWNER_DIR"')"
[ "$d1" = /tmp/axonflow-e2e-owners ] && [ "$d2" = "$d1" ] && [ "$d3" = /chosen ] \
  && ok "the owner directory is /tmp/axonflow-e2e-owners whatever TMPDIR is, and E2E_OWNER_DIR overrides it" \
  || bad "owner dir: TMPDIR=/var/one -> $d1, TMPDIR=/var/two -> $d2, override -> $d3"

echo ""
echo "  passed: $PASS   failed: $FAIL"
[ "$FAIL" -eq 0 ]
