#!/usr/bin/env bash
#
# Scenario runner (regtest tier). Builds target/debug/neutrino once, runs every regtest
# scenario script one at a time (they share bitcoind port 18443 and test-regtest/),
# measures wall time and peak RSS of the neutrino process, and compares each result
# with scenarios/baseline.json (better / same / worse).
#
# Usage:
#   scenarios/run.sh                          run once and compare with the baseline
#   scenarios/run.sh --update-baseline [--runs N]   rewrite the baseline from N runs
#   scenarios/run.sh --only engine,persistence      run a subset
#
# Exit 0 = nothing worse and no unexpected failure; 1 = regression; 2 = setup error.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
SCEN_DIR="$ROOT/scenarios"
BASELINE="$SCEN_DIR/baseline.json"
RESULTS_DIR="$SCEN_DIR/results"
NEUTRINO_ABS="$ROOT/target/debug/neutrino"
BITCOIN_REL="bin/bitcoin-31.1/bin"
BITCOIND_PORT=18443
PORT_WAIT_S="${PORT_WAIT_S:-600}"
POLL_S=0.2

# Regtest tier: scenario name -> existing script (wrapped unchanged).
SCENARIOS=(engine persistence ranges reconnect send-change multiwallet wallet-states late-wallet parallel-gaps store-gap gap-resume store-gap-resume headers-retry resume checkpoint send-no-engine mempool rbf)
# Sparrow tier: a real Sparrow Server driven through tmux (scenarios/sparrow/). Skipped when
# SPARROW_BIN (default below) is missing.
SPARROW_SCENARIOS=(sparrow-types sparrow-live sparrow-spend sparrow-opreturn sparrow-nido-restart
  sparrow-next-day sparrow-two-wallets sparrow-gap-limit sparrow-encrypted sparrow-remove-again sparrow-reimport-tip sparrow-rbf)
SPARROW_BIN="${SPARROW_BIN:-$HOME/.local/opt/sparrowserver-2.5.6/Sparrow/bin/Sparrow}"
export SPARROW_BIN
# Known failures: reported as "known-fail", flagged as "better" if they start passing.
# mempool: an unconfirmed tx is not delivered by gossip yet.
KNOWN_FAIL=(mempool)

UPDATE=0
RUNS=1
ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --update-baseline) UPDATE=1 ;;
    --runs) RUNS="${2:-}"; shift ;;
    --only) ONLY="${2:-}"; shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$RUNS" =~ ^[1-9][0-9]*$ ]] || { echo "--runs needs a positive integer" >&2; exit 2; }
HAVE_SPARROW=0
if [ -x "$SPARROW_BIN" ] && command -v tmux >/dev/null; then
  HAVE_SPARROW=1
fi
# The command that runs scenario $1.
scenario_cmd(){
  case "$1" in
    sparrow-*) echo "python3 -I scenarios/sparrow/scenarios.py ${1#sparrow-}" ;;
    gap-resume) echo "env GAP_FAIL=1 bash scripts/test-late-wallet-regtest.sh" ;;
    store-gap-resume) echo "env GAP_FAIL=1 bash scripts/test-store-gap-regtest.sh" ;;
    *) echo "bash scripts/test-$1-regtest.sh" ;;
  esac
}
if [ -n "$ONLY" ]; then
  IFS=',' read -r -a SCENARIOS <<< "$ONLY"
  for s in "${SCENARIOS[@]}"; do
    case "$s" in
      sparrow-*) [[ " ${SPARROW_SCENARIOS[*]} " == *" $s "* ]] ;;
      *) [ -f "scripts/test-$s-regtest.sh" ] ;;
    esac || { echo "unknown scenario: $s" >&2; exit 2; }
    if [[ "$s" == sparrow-* ]] && [ "$HAVE_SPARROW" -eq 0 ]; then
      echo "$s needs tmux and Sparrow Server at $SPARROW_BIN" >&2; exit 2
    fi
  done
elif [ "$HAVE_SPARROW" -eq 1 ]; then
  SCENARIOS+=("${SPARROW_SCENARIOS[@]}")
else
  echo "skipping the Sparrow scenarios: no tmux or no Sparrow Server at $SPARROW_BIN"
fi

# The scripts expect bin/bitcoin-31.1 in the repo root (gitignored). In a git worktree,
# link it from the main checkout when it is missing there.
if [ ! -x "$BITCOIN_REL/bitcoind" ]; then
  MAIN_ROOT="$(cd "$(git rev-parse --git-common-dir)/.." 2>/dev/null && pwd)"
  if [ ! -e bin/bitcoin-31.1 ] && [ -n "$MAIN_ROOT" ] && [ -x "$MAIN_ROOT/$BITCOIN_REL/bitcoind" ]; then
    # A real bin/ directory stays covered by the "/bin/" ignore rule.
    mkdir -p bin && ln -s "$MAIN_ROOT/bin/bitcoin-31.1" bin/bitcoin-31.1
    echo "linked bin/bitcoin-31.1 -> $MAIN_ROOT/bin/bitcoin-31.1"
  else
    echo "missing $BITCOIN_REL/bitcoind (gitignored; see scripts/test-engine-regtest.sh)" >&2
    exit 2
  fi
fi

port_busy(){ ss -ltnH "sport = :$1" 2>/dev/null | grep -q .; }

# Wait until no other regtest suite holds the bitcoind port.
wait_port_free(){
  local waited=0
  while port_busy "$BITCOIND_PORT"; do
    [ "$waited" -eq 0 ] && echo "  port $BITCOIND_PORT busy (another regtest suite?); waiting up to ${PORT_WAIT_S}s"
    [ "$waited" -ge "$PORT_WAIT_S" ] && return 1
    sleep 2; waited=$((waited + 2))
  done
}

# Peak VmHWM (kB) over every neutrino process in session $1, until pid $1 exits.
poll_rss(){
  local sid="$1" out="$2" max=0 pid kb
  while kill -0 "$sid" 2>/dev/null; do
    for pid in $(pgrep -s "$sid" -x neutrino 2>/dev/null); do
      kb=$(awk '/^VmHWM:/{print $2}' "/proc/$pid/status" 2>/dev/null)
      [ -n "$kb" ] && [ "$kb" -gt "$max" ] && max="$kb"
    done
    echo "$max" > "$out"
    sleep "$POLL_S"
  done
}

echo "### build (nice cargo build)"
nice cargo build 2>&1 | tail -n 2
[ "${PIPESTATUS[0]}" -eq 0 ] || { echo "build failed" >&2; exit 2; }
[ -x "$NEUTRINO_ABS" ] || { echo "missing $NEUTRINO_ABS after build" >&2; exit 2; }

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RESULTS_DIR/$TS"
RAW="$(mktemp)"
trap 'rm -f "$RAW"' EXIT
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
KNOWN_CSV="$(IFS=,; echo "${KNOWN_FAIL[*]}")"

for run in $(seq 1 "$RUNS"); do
  for name in "${SCENARIOS[@]}"; do
    log="$RESULTS_DIR/$TS/$name.$run.log"
    rss_file="$RESULTS_DIR/$TS/$name.$run.rss"
    echo "### [$run/$RUNS] $name"
    if ! wait_port_free; then
      echo "  port $BITCOIND_PORT still busy after ${PORT_WAIT_S}s; recording failure"
      echo "port $BITCOIND_PORT busy" > "$log"
      printf '{"scenario":"%s","run":%d,"exit_code":%d,"wall_s":0,"rss_kb":null,"log":"%s","commit":"%s"}\n' \
        "$name" "$run" 125 "${log#$ROOT/}" "$COMMIT" >> "$RAW"
      continue
    fi
    echo 0 > "$rss_file"
    start=$(date +%s.%N)
    # Own session (non-interactive bash: the child is not a group leader, so setsid
    # does not fork and $! is the session id) to find this scenario's neutrino.
    # shellcheck disable=SC2046
    setsid nice $(scenario_cmd "$name") > "$log" 2>&1 &
    sid=$!
    poll_rss "$sid" "$rss_file" &
    poller=$!
    wait "$sid"; code=$?
    end=$(date +%s.%N)
    wait "$poller" 2>/dev/null
    # Leftovers of this scenario's own session only (never a broad kill).
    pkill -s "$sid" 2>/dev/null
    wall=$(awk -v a="$start" -v b="$end" 'BEGIN{printf "%.2f", b-a}')
    rss=$(cat "$rss_file" 2>/dev/null); rm -f "$rss_file"
    [ -n "$rss" ] && [ "$rss" -gt 0 ] || rss=null
    echo "  exit=$code wall=${wall}s rss_kb=$rss  ($(grep -E '^(PASS|FAIL)' "$log" | tail -n 1))"
    printf '{"scenario":"%s","run":%d,"exit_code":%d,"wall_s":%s,"rss_kb":%s,"log":"%s","commit":"%s"}\n' \
      "$name" "$run" "$code" "$wall" "$rss" "${log#$ROOT/}" "$COMMIT" >> "$RAW"
  done
done

OUT="$RESULTS_DIR/$TS.jsonl"
echo
if [ "$UPDATE" -eq 1 ]; then
  python3 -I "$SCEN_DIR/report.py" baseline "$RAW" "$OUT" "$BASELINE" "$KNOWN_CSV" "$COMMIT"
else
  python3 -I "$SCEN_DIR/report.py" compare "$RAW" "$OUT" "$BASELINE" "$KNOWN_CSV"
fi
rc=$?
echo "results: ${OUT#$ROOT/}"
exit "$rc"
