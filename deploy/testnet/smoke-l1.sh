#!/usr/bin/env bash
# End-to-end Bitcoin L1 (regtest) check for docker-compose.l1.yml:
#   1. every node follows the L1 tip: finalized L2 headers carry l1_anchor_height > 0 and
#      all nodes agree on the same block,
#   2. the Bridge publishes anchors at every L1_ANCHOR_INTERVAL blocks: a plain `QTRX`
#      anchor and, at a ZK epoch boundary, a `QTRZ` anchor embedding the epoch proof;
#      each anchor tx must be confirmed on L1 and pay the recorded Taproot output, and every
#      node must index the authorized anchors (R6) with no anchor conflict,
#   3. (--pegin) a `QPI1` Peg-In deposit to the vault is minted on L2 after 6 confirmations,
#   4. (--vault-rotate) on-chain vault replacement (normal path: committee quorum + consent of
#      the current vault key + possession of the new keys): deposits to the new vault and to
#      the old one inside its grace window are minted, a deposit to the old vault after the
#      window is not, and every node agrees.
#
#   ./smoke-l1.sh [--pegin] [--vault-rotate]
#
# Env: BRIDGE / NODES (base URLs), ESPLORA (default http://127.0.0.1:3002),
#      L1_ANCHOR_INTERVAL (4), ZK_EPOCH_BLOCKS (8), TIMEOUT_SECS (300),
#      COMPOSE (command prefix used to reach the miner's bitcoin-cli).
# Requires: curl, jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PEGIN=false
VAULT_ROTATE=false
for arg in "$@"; do
  case "$arg" in
    --pegin) PEGIN=true ;;
    --vault-rotate) PEGIN=true; VAULT_ROTATE=true ;;
    *) echo "usage: $0 [--pegin] [--vault-rotate]" >&2; exit 2 ;;
  esac
done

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
echo "[1/4] L1 tip tracking"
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
echo "[2/4] Bridge L1 anchors (every $INTERVAL blocks; QTRZ at epoch boundary $EPOCH)"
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

# R6: every node indexes the authorized anchors (6 L1 confirmations) and agrees with them.
all_indexed() {
  local line="" ok=true
  for n in "${ALL[@]}"; do
    local s a c
    s="$(curl -fsS --max-time 3 "$n/health" 2>/dev/null || true)"
    a="$(jq -r '.anchored_height // empty' <<<"$s" 2>/dev/null || true)"
    c="$(jq -c '.anchor_conflict' <<<"$s" 2>/dev/null || true)"
    if [[ -n "$c" && "$c" != "null" ]]; then
      echo; echo "FAIL: node $n reports an anchor conflict: $c" >&2; exit 1
    fi
    line+=" ${n##*:}=${a:-none}"
    [[ -n "$a" && "$a" -ge "$EPOCH" ]] || ok=false
  done
  printf '\r  anchored_height:%s   ' "$line"
  $ok
}
wait_for "every node indexed the L1 anchor of L2 $EPOCH without conflicts" all_indexed
echo

# ---------------------------------------------------------------------------------------
if ! $PEGIN; then
  echo "[3/4] Peg-In phase skipped (pass --pegin to run it)"
  echo "OK: L1 regtest integration healthy"
  exit 0
fi

chain_id="${QTREEXO_CHAIN_ID:-$(env_val QTREEXO_CHAIN_ID)}"
chain_id="${chain_id:-0x51545354}" # testnet default, must match docker-compose.yml
chain_id_hex="$(printf '%08x' "$((chain_id))")" # big-endian u32
vaults_json() { api "$BRIDGE/vaults"; }
l1_tip() { esplora /blocks/tip/height; }

# deposit <address> <sats>: QPI1 deposit to a fresh recipient; prints "<txid> <pk_hash>".
# Fresh recipients: validator PK hashes also receive coinbase rewards, which would mask a mint.
deposit() {
  local addr="$1" sats="$2" pkh data btc txid
  pkh="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  data="51504931${chain_id_hex}${pkh}" # "QPI1" || chain_id || recipient_pk_hash
  btc="$(awk -v s="$sats" 'BEGIN { printf "%.8f", s / 100000000 }')"
  txid="$(btc_cli -rpcwallet=miner -named send \
    outputs="[{\"$addr\":$btc},{\"data\":\"$data\"}]" | jq -r '.txid')"
  [[ -n "$txid" && "$txid" != null ]] || { echo "FAIL: deposit to $addr was not broadcast" >&2; return 1; }
  echo "$txid $pkh"
}
confirmed_height() {
  local st; st="$(esplora "/tx/$1/status")"
  [[ "$(jq -r '.confirmed // false' <<<"$st")" == "true" ]] && jq -r '.block_height' <<<"$st"
}
balance() { api "$BRIDGE/address/$1/balance" | jq -r '.confirmed // 0'; }

echo "[3/4] Peg-In QPI1 -> L2 mint"
vault="$(vaults_json | jq -r '.deposit_address // empty')"
[[ -n "$vault" ]] || { echo "FAIL: the Bridge reports no deposit address (GET /vaults)" >&2; exit 1; }
read -r dep_txid pkh < <(deposit "$vault" 500000)
echo "  deposit $dep_txid -> $vault (500000 sats, recipient $pkh)"

dep_confirmed() { [[ -n "$(confirmed_height "$dep_txid")" ]]; }
wait_for "deposit confirmed" dep_confirmed
dep_h="$(confirmed_height "$dep_txid")"
echo "  confirmed at L1 $dep_h; matures at L1 $((dep_h + 6))"

minted() {
  local b; b="$(balance "$pkh")"
  printf '\r  recipient L2 balance: %s sats   ' "${b:-?}"
  [[ "$b" == 500000 ]]
}
wait_for "Peg-In minted on L2" minted
echo

if ! $VAULT_ROTATE; then
  echo "[4/4] vault rotation skipped (pass --vault-rotate to run it)"
  echo "OK: L1 regtest integration healthy (anchors + Peg-In)"
  exit 0
fi

# ---------------------------------------------------------------------------------------
echo "[4/4] on-chain vault replacement (normal path)"
dc() { (cd "$HERE" && docker compose -f docker-compose.yml -f docker-compose.l1.yml "$@"); }
old_vault="$vault"
before="$(vaults_json)"
if [[ "$(jq '.vaults | length' <<<"$before")" != 1 ]]; then
  echo "FAIL: --vault-rotate needs a fresh chain (genesis vault only)" >&2; exit 1
fi
proposal="$(mktemp)"
echo "  propose (validator-0) -> possession (new keys) -> consent (current key) -> approve (validator-0..2)"
dc exec -T validator-0 qtreexo vault propose \
    --internal-key "$(env_val L1_VAULT2_INTERNAL_XONLY)" \
    --recovery-key "$(env_val L1_VAULT2_RECOVERY_XONLY)" --valid-for 500 \
  | dc exec -T -e QTREEXO_VAULT_INTERNAL_SK="$(env_val L1_VAULT2_INTERNAL_SK)" \
      -e QTREEXO_VAULT_RECOVERY_SK="$(env_val L1_VAULT2_RECOVERY_SK)" \
      validator-0 qtreexo vault pop --proposal - \
  | dc exec -T -e QTREEXO_VAULT_CURRENT_SK="$(env_val L1_VAULT_INTERNAL_SK)" \
      validator-0 qtreexo vault sign-current --proposal - \
  | dc exec -T validator-0 qtreexo vault approve --proposal - --wallet /keys/validator-0.key \
  | dc exec -T validator-1 qtreexo vault approve --proposal - --wallet /keys/validator-1.key \
  | dc exec -T validator-2 qtreexo vault approve --proposal - --wallet /keys/validator-2.key \
  > "$proposal"
dc exec -T validator-0 qtreexo vault show --proposal - < "$proposal" | sed 's/^/    /'
if ! dc exec -T validator-0 qtreexo vault show --proposal - < "$proposal" | grep -q 'ready to submit'; then
  echo "FAIL: the vault proposal is not fully authorized" >&2; rm -f "$proposal"; exit 1
fi
# Vault updates are not gossiped: they go to the block builder (the Bridge).
echo "  submit (Bridge): $(dc exec -T validator-0 qtreexo vault submit --proposal - \
  --rpc-url http://172.28.0.10:8080 < "$proposal")"
rm -f "$proposal"

replaced() { [[ "$(vaults_json | jq '.vaults | length')" == 2 ]]; }
wait_for "vault update included" replaced
after="$(vaults_json)"
new_vault="$(jq -r '.deposit_address' <<<"$after")"
start_new="$(jq -r '.vaults[1].start_l1' <<<"$after")"
close_old="$(jq -r '.vaults[0].end_l1' <<<"$after")"
[[ "$new_vault" != "$old_vault" && -n "$new_vault" ]] \
  || { echo "FAIL: deposit address did not move to the new vault" >&2; exit 1; }
echo "  new vault $new_vault accepts from L1 $start_new; old vault $old_vault until L1 $close_old (exclusive)"
for n in "${ALL[@]}"; do
  got="$(api "$n/vaults" | jq -r '.vault_state_hash')"
  [[ "$got" == "$(jq -r '.vault_state_hash' <<<"$after")" ]] \
    || { echo "FAIL: $n disagrees on the vault state" >&2; exit 1; }
done
echo "  all ${#ALL[@]} nodes agree on the vault schedule"

# Old vault inside the grace window, and the new vault.
tip="$(l1_tip)"
(( tip + 3 < close_old )) || { echo "FAIL: grace window too short to test (tip $tip, close $close_old)" >&2; exit 1; }
read -r in_txid in_pkh < <(deposit "$old_vault" 210000)
read -r new_txid new_pkh < <(deposit "$new_vault" 220000)
echo "  deposits: old vault in window $in_txid, new vault $new_txid"
both_confirmed() { [[ -n "$(confirmed_height "$in_txid")" && -n "$(confirmed_height "$new_txid")" ]]; }
wait_for "in-window deposits confirmed" both_confirmed
in_h="$(confirmed_height "$in_txid")"
(( in_h < close_old )) || { echo "FAIL: in-window deposit confirmed at $in_h >= $close_old" >&2; exit 1; }

# Old vault after the window closed.
window_over() { (( $(l1_tip) >= close_old )); }
wait_for "L1 past the old vault's window ($close_old)" window_over
read -r late_txid late_pkh < <(deposit "$old_vault" 230000)
late_confirmed() { [[ -n "$(confirmed_height "$late_txid")" ]]; }
wait_for "late deposit confirmed" late_confirmed
late_h="$(confirmed_height "$late_txid")"
echo "  late deposit $late_txid to the old vault confirmed at L1 $late_h (window closed at $close_old)"

both_minted() {
  local a b; a="$(balance "$in_pkh")"; b="$(balance "$new_pkh")"
  printf '\r  minted: old-vault-in-window=%s new-vault=%s   ' "$a" "$b"
  [[ "$a" == 210000 && "$b" == 220000 ]]
}
wait_for "in-window and new-vault deposits minted" both_minted
echo
past_late_maturity() {
  local a; a="$(curl -fsS --max-time 3 "$BRIDGE/health" | jq -r '.l1_anchor_height // 0')"
  (( a >= late_h + 6 + 2 ))
}
wait_for "L2 anchored past the late deposit's maturity" past_late_maturity
late_bal="$(balance "$late_pkh")"
[[ "$late_bal" == 0 ]] || { echo "FAIL: deposit after the window was minted ($late_bal sats)" >&2; exit 1; }
echo "  late deposit not minted (L2 balance 0), as required"

h="$(curl -fsS --max-time 3 "$BRIDGE/health" | jq -r '.height')"
ref=""
for n in "${ALL[@]}"; do
  got="$(api "$n/blocks/$((h - 1))" | jq -r '.hash // empty')"
  [[ -n "$got" ]] || { echo "FAIL: $n has no block $((h - 1))" >&2; exit 1; }
  if [[ -z "$ref" ]]; then ref="$got"
  elif [[ "$got" != "$ref" ]]; then echo "FAIL: fork at $((h - 1)) after the vault replacement" >&2; exit 1
  fi
done
echo "  block $((h - 1)) agreed by ${#ALL[@]} nodes after the replacement"
echo "OK: L1 regtest integration healthy (anchors + Peg-In + vault rotation)"
