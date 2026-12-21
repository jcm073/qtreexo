#!/usr/bin/env bash
# End-to-end Bitcoin L1 (regtest) check for docker-compose.l1.yml:
#   1. every node follows the L1 tip: finalized L2 headers carry l1_anchor_height > 0 and
#      all nodes agree on the same block,
#   2. the Bridge publishes anchors at every L1_ANCHOR_INTERVAL blocks: a plain `QTRX`
#      anchor and, at a ZK epoch boundary, a `QTRZ` anchor embedding the epoch proof;
#      each anchor tx must be confirmed on L1 and pay the recorded Taproot output,
#   3. (--pegin) a `QPI1` Peg-In deposit to the vault is minted on L2 after 6 confirmations.
#
#   ./smoke-l1.sh [--pegin]
#
# Env: BRIDGE / NODES (base URLs), ESPLORA (default http://127.0.0.1:3002),
#      L1_ANCHOR_INTERVAL (4), ZK_EPOCH_BLOCKS (8), TIMEOUT_SECS (300),
#      COMPOSE (command prefix used to reach the miner's bitcoin-cli).
# Requires: curl, jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PEGIN=false
[[ "${1:-}" == "--pegin" ]] && PEGIN=true

env_val() { sed -n "s/^$1=//p" "$HERE/.env"; }
QTREEXO_API_TOKEN="${QTREEXO_API_TOKEN:-$(env_val QTREEXO_API_TOKEN)}"
BRIDGE="${BRIDGE:-http://127.0.0.1:8080}"
NODES="${NODES:-$BRIDGE http://127.0.0.1:8081 http://127.0.0.1:8082 http://127.0.0.1:8083 http://127.0.0.1:8084}"
ESPLORA="${ESPLORA:-http://127.0.0.1:3002}"
INTERVAL="${L1_ANCHOR_INTERVAL:-4}"
EPOCH="${ZK_EPOCH_BLOCKS:-8}"
TIMEOUT_SECS="${TIMEOUT_SECS:-300}"
COMPOSE="${COMPOSE:-docker compose -f $HERE/docker-compose.yml -f $HERE/docker-compose.l1.yml}"

if (( EPOCH % INTERVAL != 0 || EPOCH == INTERVAL )); then
  echo "error: need ZK_EPOCH_BLOCKS ($EPOCH) to be a multiple (> 1x) of L1_ANCHOR_INTERVAL ($INTERVAL)" >&2
  echo "       so that both a QTRX and a QTRZ anchor occur" >&2
  exit 2
fi

auth=(-H "Authorization: Bearer $QTREEXO_API_TOKEN")
api() { curl -fsS --max-time 10 "${auth[@]}" "$@" 2>/dev/null || true; }
esplora() { curl -fsS --max-time 10 "$ESPLORA$1" 2>/dev/null || true; }
btc_cli() { $COMPOSE exec -T l1-miner bitcoin-cli -regtest -rpcconnect=172.28.0.20 \
  -rpccookiefile=/bitcoin/regtest/.cookie "$@"; }

# wait_for <description> <command...>: polls until the command succeeds.
wait_for() {
  local what="$1"; shift
  local deadline=$((SECONDS + TIMEOUT_SECS))
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo; echo "FAIL: timed out after ${TIMEOUT_SECS}s waiting for: $what" >&2
      return 1
    fi
    sleep 2
  done
}

read -r -a ALL <<<"$NODES"

# ---------------------------------------------------------------------------------------
echo "[1/3] L1 tip tracking"
l1_tip="$(esplora /blocks/tip/height)"
[[ -n "$l1_tip" ]] || { echo "FAIL: Esplora at $ESPLORA is not answering" >&2; exit 1; }
echo "  Esplora tip: $l1_tip"

all_track_l1() {
  local line="" ok=true
  for n in "${ALL[@]}"; do
    local s h a
    s="$(curl -fsS --max-time 3 "$n/health" 2>/dev/null || true)"
    h="$(jq -r '.height // empty' <<<"$s" 2>/dev/null || true)"
    a="$(jq -r '.l1_anchor_height // empty' <<<"$s" 2>/dev/null || true)"
    line+=" ${n##*:}=${h:-down}/l1:${a:-?}"
    [[ -n "$h" && -n "$a" && "$h" -ge "$((EPOCH + 1))" && "$a" -gt 100 ]] || ok=false
  done
  printf '\r  height/l1_anchor_height:%s   ' "$line"
  $ok
}
wait_for "all nodes past L2 height $((EPOCH + 1)) with l1_anchor_height > 100" all_track_l1
echo

ref=""
for n in "${ALL[@]}"; do
  got="$(api "$n/blocks/$EPOCH" | jq -r '.hash // empty')"
  [[ -n "$got" ]] || { echo "FAIL: $n has no block $EPOCH" >&2; exit 1; }
  if [[ -z "$ref" ]]; then ref="$got"
  elif [[ "$got" != "$ref" ]]; then echo "FAIL: fork at $EPOCH: $n has $got, expected $ref" >&2; exit 1
  fi
done
echo "  block $EPOCH agreed by ${#ALL[@]} nodes: ${ref:0:16}…"

# ---------------------------------------------------------------------------------------
echo "[2/3] Bridge L1 anchors (every $INTERVAL blocks; QTRZ at epoch boundary $EPOCH)"
anchors_ready() {
  local list
  list="$(api "$BRIDGE/l1/anchors")"
  jq -e --argjson i "$INTERVAL" --argjson e "$EPOCH" '
      (map(select(.commitment.l2_height == $i and .commitment.zk_anchor == null)) | length > 0)
      and (map(select(.commitment.l2_height == $e and .commitment.zk_anchor != null)) | length > 0)
    ' <<<"$list" >/dev/null 2>&1
}
wait_for "QTRX anchor at L2 $INTERVAL and QTRZ anchor at L2 $EPOCH" anchors_ready
anchors="$(api "$BRIDGE/l1/anchors")"

check_anchor() {
  local l2h="$1" kind="$2" rec txid spk
  rec="$(jq -c --argjson h "$l2h" 'map(select(.commitment.l2_height == $h)) | last' <<<"$anchors")"
  txid="$(jq -r '.bitcoin_txid_display' <<<"$rec")"
  spk="$(jq -r '.taproot_script_pubkey_hex' <<<"$rec")"
  confirmed() { [[ "$(esplora "/tx/$txid/status" | jq -r '.confirmed // false')" == "true" ]]; }
  wait_for "anchor tx $txid confirmed on L1" confirmed
  local tx; tx="$(esplora "/tx/$txid")"
  jq -e --arg spk "$spk" 'any(.vout[]; .scriptpubkey == $spk)' <<<"$tx" >/dev/null \
    || { echo "FAIL: anchor tx $txid does not pay the recorded Taproot output" >&2; return 1; }
  jq -e 'any(.vout[]; .scriptpubkey_type == "op_return")' <<<"$tx" >/dev/null \
    || { echo "FAIL: anchor tx $txid has no OP_RETURN commitment" >&2; return 1; }
  local bh; bh="$(esplora "/tx/$txid/status" | jq -r '.block_height')"
  echo "  $kind L2 $l2h -> L1 tx ${txid:0:16}… confirmed in L1 block $bh"
}
check_anchor "$INTERVAL" QTRX
check_anchor "$EPOCH" QTRZ

zk_hash="$(jq -r --argjson h "$EPOCH" 'map(select(.commitment.l2_height == $h)) | last
  | .commitment.zk_anchor.zk_proof_hash | map(. as $b | "0123456789abcdef"[($b / 16 | floor):($b / 16 | floor) + 1] + "0123456789abcdef"[($b % 16):($b % 16) + 1]) | join("")' <<<"$anchors")"
api "$BRIDGE/zk/epochs/1/$EPOCH/proof" | jq -e '.public_inputs.end_height' >/dev/null \
  || { echo "FAIL: bridge does not serve the epoch proof 1..$EPOCH" >&2; exit 1; }
echo "  epoch 1..$EPOCH proof served by the Bridge; QTRZ zk_proof_hash ${zk_hash:0:16}…"

# ---------------------------------------------------------------------------------------
if ! $PEGIN; then
  echo "[3/3] Peg-In phase skipped (pass --pegin to run it)"
  echo "OK: L1 regtest integration healthy"
  exit 0
fi

echo "[3/3] Peg-In QPI1 -> L2 mint"
vault="$(env_val L1_VAULT_ADDRESS)"
# Fresh recipient: validator PK hashes also receive coinbase rewards, which would mask the mint.
pkh="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
chain_id="${QTREEXO_CHAIN_ID:-$(env_val QTREEXO_CHAIN_ID)}"
chain_id="${chain_id:-0x51545354}" # testnet default, must match docker-compose.yml
chain_id_hex="$(printf '%08x' "$((chain_id))")" # big-endian u32
data="51504931${chain_id_hex}${pkh}" # "QPI1" || chain_id || recipient_pk_hash
dep_txid="$(btc_cli -rpcwallet=miner -named send \
  outputs="[{\"$vault\":0.005},{\"data\":\"$data\"}]" | jq -r '.txid')"
[[ -n "$dep_txid" && "$dep_txid" != null ]] || { echo "FAIL: deposit was not broadcast" >&2; exit 1; }
echo "  deposit $dep_txid -> $vault (500000 sats, recipient $pkh)"

dep_confirmed() { [[ "$(esplora "/tx/$dep_txid/status" | jq -r '.confirmed // false')" == "true" ]]; }
wait_for "deposit confirmed" dep_confirmed
dep_h="$(esplora "/tx/$dep_txid/status" | jq -r '.block_height')"
echo "  confirmed at L1 $dep_h; matures at L1 $((dep_h + 6))"

minted() {
  local b; b="$(api "$BRIDGE/address/$pkh/balance" | jq -r '.confirmed // 0')"
  printf '\r  recipient L2 balance: %s sats   ' "${b:-?}"
  [[ "$b" == 500000 ]]
}
wait_for "Peg-In minted on L2" minted
echo
echo "OK: L1 regtest integration healthy (anchors + Peg-In)"
