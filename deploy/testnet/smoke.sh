#!/usr/bin/env bash
# End-to-end testnet check:
#   1. every node reaches height >= TARGET_HEIGHT,
#   2. all nodes agree on the block hash at TARGET_HEIGHT and report the expected chain id,
#   3. (--crash) with validator-3 stopped (f = 1), the remaining 3/4 quorum keeps
#      finalizing and every live node agrees again; validator-3 is then restarted
#      and must catch up,
#   4. every node validated its gossip before relay with zero rejections (/metrics).
#
#   ./smoke.sh [--crash]
#
# Env: NODES (space-separated base URLs), TARGET_HEIGHT (default 5),
#      QTREEXO_CHAIN_ID (read from .env if unset, default 0x51545354),
#      TIMEOUT_SECS (default 120), QTREEXO_API_TOKEN (read from .env if unset),
#      CRASH_STOP_CMD / CRASH_START_CMD (how to stop/start the last node; default:
#      docker compose stop/start validator-3).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRASH=false
[[ "${1:-}" == "--crash" ]] && CRASH=true

if [[ -z "${QTREEXO_API_TOKEN:-}" && -f "$HERE/.env" ]]; then
  QTREEXO_API_TOKEN="$(sed -n 's/^QTREEXO_API_TOKEN=//p' "$HERE/.env")"
fi
NODES="${NODES:-http://127.0.0.1:8080 http://127.0.0.1:8081 http://127.0.0.1:8082 http://127.0.0.1:8083 http://127.0.0.1:8084}"
if [[ -z "${QTREEXO_CHAIN_ID:-}" && -f "$HERE/.env" ]]; then
  QTREEXO_CHAIN_ID="$(sed -n 's/^QTREEXO_CHAIN_ID=//p' "$HERE/.env")"
fi
EXPECTED_CHAIN_ID="$((${QTREEXO_CHAIN_ID:-0x51545354}))" # decimal, as served by /health
TARGET_HEIGHT="${TARGET_HEIGHT:-5}"
TIMEOUT_SECS="${TIMEOUT_SECS:-120}"
CRASH_STOP_CMD="${CRASH_STOP_CMD:-docker compose -f '$HERE/docker-compose.yml' stop validator-3}"
CRASH_START_CMD="${CRASH_START_CMD:-docker compose -f '$HERE/docker-compose.yml' start validator-3}"

auth=()
[[ -n "${QTREEXO_API_TOKEN:-}" ]] && auth=(-H "Authorization: Bearer $QTREEXO_API_TOKEN")

# A node that is down/restarting is an expected state here, not a script error: under
# `set -e -o pipefail` a failing curl (refused, or reset by docker's port proxy while the
# container is still binding) would otherwise abort the whole run.
height_of() {
  curl -fsS --max-time 3 "$1/health" 2>/dev/null | sed -n 's/.*"height":\([0-9]*\).*/\1/p' || true
}
hash_at() {
  local out=""
  for _ in 1 2 3 4 5; do
    out="$(curl -fsS --max-time 5 "${auth[@]}" "$1/blocks/$2" 2>/dev/null \
      | sed -n 's/^{"hash":"\([0-9a-f]*\)".*/\1/p' || true)"
    [[ -n "$out" ]] && break
    sleep 1
  done
  echo "$out"
}

# wait_all_at_least <height> <nodes...>
wait_all_at_least() {
  local want="$1"; shift
  local deadline=$((SECONDS + TIMEOUT_SECS))
  while :; do
    local line="" ok=true
    for n in "$@"; do
      local h; h="$(height_of "$n")"
      line+=" ${n##*:}=${h:-down}"
      [[ -n "$h" && "$h" -ge "$want" ]] || ok=false
    done
    printf '\r  heights:%s   ' "$line"
    $ok && { echo; return 0; }
    if (( SECONDS >= deadline )); then
      echo; echo "FAIL: not all nodes reached height $want within ${TIMEOUT_SECS}s" >&2
      return 1
    fi
    sleep 2
  done
}

# assert_same_hash <height> <nodes...>
assert_same_hash() {
  local h="$1"; shift
  local ref=""
  for n in "$@"; do
    local got; got="$(hash_at "$n" "$h")"
    if [[ -z "$got" ]]; then echo "FAIL: $n has no block $h" >&2; return 1; fi
    if [[ -z "$ref" ]]; then ref="$got"
    elif [[ "$got" != "$ref" ]]; then
      echo "FAIL: fork at height $h: $n has $got, expected $ref" >&2; return 1
    fi
  done
  echo "  block $h hash agreed by $# nodes: ${ref:0:16}…"
}

# assert_chain_id <nodes...>: /health must report the chain id the testnet was configured with.
assert_chain_id() {
  for n in "$@"; do
    local got; got="$(curl -fsS --max-time 3 "$n/health" 2>/dev/null \
      | sed -n 's/.*"chain_id":\([0-9]*\).*/\1/p' || true)"
    if [[ "$got" != "$EXPECTED_CHAIN_ID" ]]; then
      echo "FAIL: $n reports chain_id '${got:-?}', expected $EXPECTED_CHAIN_ID" >&2; return 1
    fi
  done
  printf '  chain id 0x%08x on %d nodes\n' "$EXPECTED_CHAIN_ID" "$#"
}

# metric_sum <metric> <label substring> <nodes...>: sums a Prometheus counter over all nodes.
# Metrics live on the REST port at /metrics (bearer token) — /health carries no metrics.
metric_sum() {
  local metric="$1" label="$2"; shift 2
  local total=0
  for n in "$@"; do
    local v; v="$(curl -fsS --max-time 3 "${auth[@]}" "$n/metrics" 2>/dev/null \
      | awk -v m="$metric" -v l="$label" 'index($0, m) == 1 && index($0, l) { s += $NF } END { printf "%d", s }' || true)"
    total=$(( total + ${v:-0} ))
  done
  echo "$total"
}

# assert_gossip_validation <nodes...>: every gossip message is validated before relay; an
# honest testnet must accept them all. Zero accepts means the metrics were not read at all.
assert_gossip_validation() {
  local accepted rejected
  accepted="$(metric_sum qtreexo_p2p_messages_total 'kind="validation_accept"' "$@")"
  rejected="$(metric_sum qtreexo_p2p_messages_total 'kind="validation_reject"' "$@")"
  if [[ "$accepted" -eq 0 ]]; then
    echo "FAIL: no validation_accept in /metrics (wrong endpoint or token?)" >&2; return 1
  fi
  if [[ "$rejected" -ne 0 ]]; then
    echo "FAIL: $rejected gossip messages rejected on an honest testnet" >&2; return 1
  fi
  echo "  gossip validation: $accepted accepted, 0 rejected"
}

max_height() {
  local m=0
  for n in "$@"; do local h; h="$(height_of "$n")"; [[ -n "$h" && "$h" -gt "$m" ]] && m="$h"; done
  echo "$m"
}

read -r -a ALL <<<"$NODES"

echo "[1/2] waiting for ${#ALL[@]} nodes to finalize height >= $TARGET_HEIGHT"
wait_all_at_least "$TARGET_HEIGHT" "${ALL[@]}"
assert_same_hash "$TARGET_HEIGHT" "${ALL[@]}"
assert_chain_id "${ALL[@]}"

if $CRASH; then
  LIVE=("${ALL[@]:0:${#ALL[@]}-1}")
  echo "[2/2] crash fault: stopping validator-3 (quorum 3/4 must keep going)"
  bash -c "$CRASH_STOP_CMD" >/dev/null
  target=$(( $(max_height "${LIVE[@]}") + 3 ))
  wait_all_at_least "$target" "${LIVE[@]}"
  assert_same_hash "$target" "${LIVE[@]}"

  echo "      restarting validator-3 (must catch up via sync)"
  bash -c "$CRASH_START_CMD" >/dev/null
  wait_all_at_least "$target" "${ALL[@]}"
  assert_same_hash "$target" "${ALL[@]}"
else
  echo "[2/2] crash-fault phase skipped (pass --crash to run it)"
fi
assert_gossip_validation "${ALL[@]}"

echo "OK: testnet healthy"
