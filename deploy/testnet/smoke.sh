#!/usr/bin/env bash
# End-to-end testnet check:
#   1. every node reaches height >= TARGET_HEIGHT,
#   2. all nodes agree on the block hash at TARGET_HEIGHT and report the expected chain id,
#   3. (--crash) with validator-3 stopped (f = 1), the remaining 3/4 quorum keeps
#      finalizing and every live node agrees again; validator-3 is then restarted
#      and must catch up,
#   4. (--rotate) on-chain committee rotation: validator-3 is swapped for the spare
#      validator-4 (propose -> possession proof -> 3 approvals -> submit, all with the
#      `qtreexo committee` CLI inside the containers); after activation validator-2 and
#      validator-3 are stopped, so blocks can only be finalized if validator-4 votes;
#      then validator-0 burns part of its rewards in a Peg-Out signed and submitted remotely
#      (`qtreexo peg-out --rpc-url` against the Bridge), and the Bridge's proof of that burn
#      (signed by committee epoch 1) must carry a 1-step epoch chain and pass
#      `qtreexo verify-peg-out-proof` against the genesis alone,
#   5. every node validated its gossip before relay with zero rejections (/metrics).
#
#   ./smoke.sh [--crash] [--rotate]
#
# Env: NODES (space-separated base URLs), TARGET_HEIGHT (default 5),
#      QTREEXO_CHAIN_ID (read from .env if unset, default 0x51545354),
#      TIMEOUT_SECS (default 120), QTREEXO_API_TOKEN (read from .env if unset),
#      CRASH_STOP_CMD / CRASH_START_CMD (how to stop/start the last node; default:
#      docker compose stop/start validator-3), SPARE_NODE (validator-4 REST URL).
#      --rotate needs jq and a fresh chain (genesis committee still in force).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRASH=false
ROTATE=false
for arg in "$@"; do
  case "$arg" in
    --crash) CRASH=true ;;
    --rotate) ROTATE=true ;;
    *) echo "usage: $0 [--crash] [--rotate]" >&2; exit 2 ;;
  esac
done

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
SPARE_NODE="${SPARE_NODE:-http://127.0.0.1:8085}"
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

# Runs in this directory so COMPOSE_FILE (e.g. the L1 overlay) is honoured.
dc() { (cd "$HERE" && docker compose "$@"); }
env_value() { sed -n "s/^$1=//p" "$HERE/.env"; }
committee_json() { curl -fsS --max-time 5 "${auth[@]}" "$1/committee" 2>/dev/null || true; }

# rotate_committee: validator-3 -> validator-4 through an on-chain committee update.
rotate_committee() {
  local pk4 peer4 peer3 proposal
  pk4="$(env_value VALIDATOR_PK_4)"; peer4="$(env_value VALIDATOR_PEER_ID_4)"
  peer3="$(env_value VALIDATOR_PEER_ID_3)"
  if [[ -z "$pk4" || -z "$peer4" || -z "$peer3" ]]; then
    echo "FAIL: .env has no spare validator-4 (re-run ./gen-keys.sh --force)" >&2; return 1
  fi
  local before; before="$(committee_json "${ALL[0]}" | jq -r '.current_epoch')"
  if [[ "$before" != "0" ]]; then
    echo "FAIL: --rotate needs a fresh chain (committee epoch is '${before}')" >&2; return 1
  fi

  echo "      propose (validator-0) -> possession proof (validator-4) -> approve (validator-0..2)"
  proposal="$(mktemp)"
  dc exec -T validator-0 qtreexo committee propose \
      --add "$pk4:$peer4" --remove "$peer3" --valid-for 500 \
    | dc exec -T validator-4 qtreexo committee pop --proposal - \
      --wallet /keys/validator-4.key --p2p-key /keys/validator-4-p2p.key \
    | dc exec -T validator-0 qtreexo committee approve --proposal - --wallet /keys/validator-0.key \
    | dc exec -T validator-1 qtreexo committee approve --proposal - --wallet /keys/validator-1.key \
    | dc exec -T validator-2 qtreexo committee approve --proposal - --wallet /keys/validator-2.key \
    > "$proposal"
  dc exec -T validator-0 qtreexo committee show --proposal - < "$proposal" | sed 's/^/        /'
  if ! dc exec -T validator-0 qtreexo committee show --proposal - < "$proposal" \
      | grep -q 'ready to submit'; then
    echo "FAIL: the proposal is not fully authorized" >&2; rm -f "$proposal"; return 1
  fi
  # Submitted to a stateless validator: the update reaches the Bridge (builder) via gossip.
  echo "      submit (validator-1): $(dc exec -T validator-1 qtreexo committee submit --proposal - < "$proposal")"
  rm -f "$proposal"

  local deadline=$((SECONDS + TIMEOUT_SECS)) activation=""
  while :; do
    activation="$(committee_json "${ALL[0]}" \
      | jq -r '.epochs[] | select(.epoch == 1) | .activation_height' 2>/dev/null || true)"
    [[ -n "$activation" ]] && break
    if (( SECONDS >= deadline )); then
      echo "FAIL: the committee update was not included within ${TIMEOUT_SECS}s" >&2; return 1
    fi
    sleep 2
  done
  echo "      epoch 1 scheduled, activates at height $activation"
  wait_all_at_least "$((activation + 2))" "${WITH_SPARE[@]}"
  assert_same_hash "$((activation + 2))" "${WITH_SPARE[@]}"
  for n in "${WITH_SPARE[@]}"; do
    local cur; cur="$(committee_json "$n" | jq -r '.current_epoch')"
    if [[ "$cur" != "1" ]]; then
      echo "FAIL: $n reports committee epoch '${cur}', expected 1" >&2; return 1
    fi
  done
  echo "      every node signs with committee epoch 1"

  echo "      stopping validator-2 and validator-3: quorum 3 of {0,1,2,4} needs validator-4"
  dc stop validator-2 validator-3 >/dev/null
  local live=("${ALL[0]}" "${ALL[1]}" "${ALL[2]}" "$SPARE_NODE")
  local target=$(( $(max_height "${live[@]}") + 3 ))
  wait_all_at_least "$target" "${live[@]}"
  assert_same_hash "$target" "${live[@]}"

  echo "      restarting them (validator-3 is now an observer and must still catch up)"
  dc start validator-2 validator-3 >/dev/null
  wait_all_at_least "$target" "${WITH_SPARE[@]}"
  assert_same_hash "$target" "${WITH_SPARE[@]}"
}

# pegout_after_rotation: a remote Peg-Out burn signed by committee epoch 1, proven to a
# verifier that only knows the genesis committee (R4).
pegout_after_rotation() {
  local bridge="${ALL[0]}" bridge_rpc="http://172.28.0.10:8080" pkh0 addr out txid proof
  pkh0="$(env_value VALIDATOR_PKH_0)"
  local deadline=$((SECONDS + TIMEOUT_SECS)) bal=0
  while :; do
    bal="$(curl -fsS --max-time 5 "${auth[@]}" "$bridge/address/$pkh0/balance" 2>/dev/null \
      | jq -r '.spendable // 0' || echo 0)"
    (( bal >= 10200 )) && break
    if (( SECONDS >= deadline )); then
      echo "FAIL: validator-0 has no rewards to burn (balance ${bal})" >&2; return 1
    fi
    sleep 2
  done
  addr="$(dc exec -T validator-0 qtreexo l1-keygen --btc-network regtest | jq -r '.p2tr_address')"
  # Signed inside validator-0 (keystore password from its environment), UTXOs and submission
  # through the Bridge's REST API: no key leaves the container, no database is opened.
  out="$(dc exec -T validator-0 qtreexo peg-out --rpc-url "$bridge_rpc" \
    --wallet /keys/validator-0.key --btc-address "$addr" --btc-network regtest \
    --amount 10000 --fee 200)"
  txid="${out##* }"
  echo "      remote Peg-Out burn $txid (10000 sats -> $addr)"

  local h=""
  deadline=$((SECONDS + TIMEOUT_SECS))
  while :; do
    h="$(curl -fsS --max-time 5 "${auth[@]}" "$bridge/l1/pegouts" 2>/dev/null \
      | jq -r --arg t "$txid" \
        '.[] | select((.l2_txid | map(. as $b | "0123456789abcdef"[($b / 16 | floor):($b / 16 | floor) + 1] + "0123456789abcdef"[($b % 16):($b % 16) + 1]) | join("")) == $t) | .l2_block_height' \
      2>/dev/null || true)"
    [[ -n "$h" ]] && break
    if (( SECONDS >= deadline )); then
      echo "FAIL: the Peg-Out burn was not finalized within ${TIMEOUT_SECS}s" >&2; return 1
    fi
    sleep 2
  done

  proof="$(mktemp)"
  curl -fsS --max-time 10 "${auth[@]}" "$bridge/l1/pegouts/$txid/0/proof" > "$proof"
  local epoch steps
  epoch="$(jq -r '.committee.epoch' "$proof")"; steps="$(jq -r '.epoch_chain | length' "$proof")"
  if [[ "$epoch" != 1 || "$steps" != 1 ]]; then
    echo "FAIL: proof of the burn at height $h: committee epoch '$epoch', $steps chain step(s)" \
      "(expected epoch 1 with 1 step)" >&2
    rm -f "$proof"; return 1
  fi
  echo "      finalized at height $h by committee epoch 1; proof carries 1 epoch-chain step"
  echo "      $(dc exec -T validator-1 qtreexo verify-peg-out-proof --proof - < "$proof")"
  # Without the chain, a verifier that only knows the genesis must reject the rotated signer.
  if jq 'del(.epoch_chain)' "$proof" \
      | dc exec -T validator-1 qtreexo verify-peg-out-proof --proof - >/dev/null 2>&1; then
    echo "FAIL: a proof without its epoch chain was accepted" >&2; rm -f "$proof"; return 1
  fi
  local recent
  recent="$(curl -fsS --max-time 10 "${auth[@]}" "$bridge/l1/pegouts/$txid/0/proof?from_epoch=1" \
    | jq -r '.epoch_chain | length')"
  if [[ "$recent" != 0 ]]; then
    echo "FAIL: ?from_epoch=1 returned $recent chain step(s), expected 0" >&2; rm -f "$proof"; return 1
  fi
  echo "      without the chain: rejected; ?from_epoch=1: 0 steps"
  rm -f "$proof"
}

read -r -a ALL <<<"$NODES"
WITH_SPARE=("${ALL[@]}" "$SPARE_NODE")
STEPS=2; $ROTATE && STEPS=3

echo "[1/$STEPS] waiting for ${#ALL[@]} nodes to finalize height >= $TARGET_HEIGHT"
wait_all_at_least "$TARGET_HEIGHT" "${ALL[@]}"
assert_same_hash "$TARGET_HEIGHT" "${ALL[@]}"
assert_chain_id "${ALL[@]}"

if $CRASH; then
  LIVE=("${ALL[@]:0:${#ALL[@]}-1}")
  echo "[2/$STEPS] crash fault: stopping validator-3 (quorum 3/4 must keep going)"
  bash -c "$CRASH_STOP_CMD" >/dev/null
  target=$(( $(max_height "${LIVE[@]}") + 3 ))
  wait_all_at_least "$target" "${LIVE[@]}"
  assert_same_hash "$target" "${LIVE[@]}"

  echo "      restarting validator-3 (must catch up via sync)"
  bash -c "$CRASH_START_CMD" >/dev/null
  wait_all_at_least "$target" "${ALL[@]}"
  assert_same_hash "$target" "${ALL[@]}"
else
  echo "[2/$STEPS] crash-fault phase skipped (pass --crash to run it)"
fi
if $ROTATE; then
  echo "[3/$STEPS] committee rotation: validator-3 -> validator-4"
  rotate_committee
  echo "      remote Peg-Out after the rotation, proven from the genesis (R4)"
  pegout_after_rotation
  assert_gossip_validation "${WITH_SPARE[@]}"
else
  assert_gossip_validation "${ALL[@]}"
fi

echo "OK: testnet healthy"
