#!/usr/bin/env bash
# End-to-end Bitcoin L1 (regtest) check for docker-compose.l1.yml:
#   1. every node follows the L1 tip: finalized L2 headers carry l1_anchor_height > 0 and
#      all nodes agree on the same block,
#   2. the Bridge publishes anchors at every L1_ANCHOR_INTERVAL blocks: a plain `QTRX`
#      anchor and, at a ZK epoch boundary, a `QTRZ` anchor embedding the epoch proof;
#      each anchor tx must be confirmed on L1 and pay the recorded Taproot output, and every
#      node must index the authorized anchors (R6) with no anchor conflict; the anchors
#      spend the genesis 2-of-3 signer script with exactly 2 signatures and one signer
#      alone is rejected by Bitcoin (R8); the signatures come from the remote signers
#      anchor-signer-0..2 (the Bridge holds no A key), anchoring goes on with one of them
#      stopped, and a poisoned anchor (future height) is refused by all of them (R8b),
#   3. (--pegin) a `QPI1` Peg-In deposit to the vault is minted on L2 after 6 confirmations,
#   4. (--vault-rotate) on-chain vault replacement (normal path: committee quorum + consent of
#      the current vault key + possession of the new keys): deposits to the new vault and to
#      the old one inside its grace window are minted, a deposit to the old vault after the
#      window is not, and every node agrees,
#   5. (--anchored-pegout) validator-0 burns rewards in a remote Peg-Out; the Bridge answers
#      202 until the burn's L1 anchor is mature, then a proof linked to it, which a validator
#      verifies with `verify-peg-out-proof --esplora-url` (R6b); a proof without its link
#      or with a tampered link is refused,
#   6. (--anchor-recovery, R7) the 2-of-3 recovery quorum replaces the genesis anchor
#      signers A (2 of 3) with the 1-of-1 policy B on Bitcoin (planned); a leaked B then anchors a future L2 height: the live nodes
#      quarantine it and keep going, while a node joining afterwards (late-node) stops at
#      that height until its operator restarts it with --quarantine-anchor (txids from the
#      Bridge's GET /anchoring), when it syncs past it; a recovery B -> C revoking from the
#      leak clears the alert everywhere, and the Bridge
#      anchors with C (runs before 5, so the Peg-Out proof crosses the recovery chain),
#   7. (--anchor-amendment, R7b; implies --anchor-recovery) the anchor signer in force (C) leaks
#      and the recovery quorum is lost: the live nodes quarantine the poisoned anchor, a node
#      syncing from scratch stops; the operators build a release (`checkpoints export` from
#      Bitcoin + the Bridge, `checkpoints amend` installing the signer policy D and a new quorum,
#      revoking from the leak) and roll it out node by node (docker-compose.release.yml):
#      every node reports the same amendment hash, the stuck node syncs, the Bridge anchors
#      with D and the chain state (blocks, vaults) is preserved; runs before 5, whose proof
#      is then verified with the release file,
#   8. (--late-node) an observer started mid-run syncs from the Bridge, indexes the L1
#      anchors and agrees with the chain, without anchor conflicts (R6a).
#
#   ./smoke-l1.sh [--pegin] [--vault-rotate] [--anchor-recovery] [--anchor-amendment]
#                 [--anchored-pegout] [--late-node] | --all
#
# Env: BRIDGE / NODES (base URLs), ESPLORA (default http://127.0.0.1:3002),
#      L1_ANCHOR_INTERVAL (4), ZK_EPOCH_BLOCKS (8), TIMEOUT_SECS (300),
#      COMPOSE (command prefix used to reach the miner's bitcoin-cli).
# Requires: curl, jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PEGIN=false
VAULT_ROTATE=false
ANCHORED_PEGOUT=false
ANCHOR_RECOVERY=false
ANCHOR_AMENDMENT=false
LATE_NODE=false
for arg in "$@"; do
  case "$arg" in
    --pegin) PEGIN=true ;;
    --vault-rotate) PEGIN=true; VAULT_ROTATE=true ;;
    --anchored-pegout) ANCHORED_PEGOUT=true ;;
    --anchor-recovery) ANCHOR_RECOVERY=true ;;
    --anchor-amendment) ANCHOR_RECOVERY=true; ANCHOR_AMENDMENT=true ;;
    --late-node) LATE_NODE=true ;;
    --all) PEGIN=true; VAULT_ROTATE=true; ANCHOR_RECOVERY=true; ANCHOR_AMENDMENT=true; ANCHORED_PEGOUT=true; LATE_NODE=true ;;
    *) echo "usage: $0 [--pegin] [--vault-rotate] [--anchor-recovery] [--anchor-amendment] [--anchored-pegout] [--late-node] | --all" >&2; exit 2 ;;
  esac
done
done_phases="anchors"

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
# Compose files of the running nodes (the release overlay joins after a release amendment).
COMPOSE_FILES=(-f docker-compose.yml -f docker-compose.l1.yml)
dc() { (cd "$HERE" && docker compose "${COMPOSE_FILES[@]}" "$@"); }
VERIFY_RELEASE=()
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
echo "[1/8] L1 tip tracking"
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
echo "[2/8] Bridge L1 anchors (every $INTERVAL blocks; QTRZ at epoch boundary $EPOCH)"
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

# R8: the genesis anchor signers are a 2-of-3 `multi_a` script under the NUMS key. Every
# Bridge anchor spends it through the script path: witness = [sig3, sig2, sig1, script,
# control] with exactly 2 signatures; one signer alone cannot anchor.
for h in "$INTERVAL" "$EPOCH"; do
  txid="$(jq -r --argjson h "$h" 'map(select(.commitment.l2_height == $h)) | last | .bitcoin_txid_display' <<<"$anchors")"
  esplora "/tx/$txid" | jq -e --arg a "$(env_val L1_ANCHOR_ADDRESS)" '.vin[0]
      | .prevout.scriptpubkey_address == $a and (.witness | length) == 5
        and ([.witness[0:3][] | select(length == 128)] | length) == 2
        and ([.witness[0:3][] | select(length == 0)] | length) == 1' >/dev/null \
    || { echo "FAIL: anchor tx $txid does not spend the 2-of-3 signer script with 2 signatures" >&2; exit 1; }
done
echo "  anchors spend the 2-of-3 signer script ($(env_val L1_ANCHOR_ADDRESS)) with 2 of 3 signatures"
lone=""
for _ in 1 2 3 4 5; do
  if lone="$(dc exec -T -e QTREEXO_L1_ANCHOR_SK="$(env_val L1_ANCHOR_SK)" validator-0 \
      qtreexo anchoring publish-raw --genesis /genesis/genesis-l1.json \
      --esplora-url http://172.28.0.21:3002 --l2-height 999999 \
      --l2-block-hash "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')" 2>&1)"; then
    echo "FAIL: one signer of the 2-of-3 policy published an anchor: $lone" >&2; exit 1
  fi
  # A conflict with the Bridge spending the same output is not the rejection under test.
  grep -q 'drill: 1 of 2 signatures' <<<"$lone" && grep -qi 'script' <<<"$lone" && break
  lone=""; sleep 3
done
[[ -n "$lone" ]] || { echo "FAIL: the lone-signer anchor was not rejected by script validation" >&2; exit 1; }
echo "  one signer alone is rejected by Bitcoin script validation (1 of 2 signatures)"

# R8b: the Bridge holds none of A1..A3; the remote anchor signers (each next to its own
# validator) signed those anchors, the QTRZ one after their stateless nodes verified the
# epoch proof chain.
for i in 0 1 2; do
  dc logs --no-color "anchor-signer-$i" 2>/dev/null | grep -q 'signed an anchor' \
    || { echo "FAIL: anchor-signer-$i never signed an anchor" >&2; exit 1; }
done
echo "  the remote signers anchor-signer-0..2 signed the anchors (the Bridge holds no A key)"
# One signer down: the other two still anchor.
last_anchor() { api "$BRIDGE/l1/anchors" | jq -r 'map(.commitment.l2_height) | max // 0'; }
dc stop anchor-signer-2 >/dev/null 2>&1
down_from="$(last_anchor)"
newer_anchor() { (( $(last_anchor) > down_from )); }
wait_for "an anchor above L2 $down_from with anchor-signer-2 stopped" newer_anchor
txid="$(api "$BRIDGE/l1/anchors" | jq -r 'max_by(.commitment.l2_height) | .bitcoin_txid_display')"
confirmed_tx() { [[ "$(esplora "/tx/$txid/status" | jq -r '.confirmed // false')" == "true" ]]; }
wait_for "anchor $txid confirmed" confirmed_tx
esplora "/tx/$txid" | jq -e '.vin[0].witness | ([.[0:3][] | select(length == 128)] | length) == 2' >/dev/null \
  || { echo "FAIL: the anchor made with one signer down does not carry 2 signatures" >&2; exit 1; }
dc start anchor-signer-2 >/dev/null 2>&1
echo "  with anchor-signer-2 stopped the other two keep anchoring (L2 $(last_anchor))"
# A compromised Bridge asks for a future height: every signer's own node refuses it.
drill="$(dc exec -T bridge qtreexo --chain-id "$(env_val QTREEXO_CHAIN_ID)" anchoring signer-drill \
  --signer http://172.28.0.30:7400 --signer http://172.28.0.31:7400 --signer http://172.28.0.32:7400 \
  --signer-token "$(env_val L1_SIGNER_TOKEN_0)" --signer-token "$(env_val L1_SIGNER_TOKEN_1)" \
  --signer-token "$(env_val L1_SIGNER_TOKEN_2)" --policy "$(env_val L1_ANCHOR_POLICY)" \
  --l2-height 999999 2>&1)" \
  || { echo "FAIL: a signer signed an anchor for a future height: $drill" >&2; exit 1; }
[[ "$(grep -c 'refused: height_above_tip' <<<"$drill")" -ge 2 ]] \
  || { echo "FAIL: the poisoned anchor was not refused by the own nodes: $drill" >&2; exit 1; }
for i in 0 1; do
  dc logs --no-color "anchor-signer-$i" 2>/dev/null | grep -q 'contradicts the own node' \
    || { echo "FAIL: anchor-signer-$i did not alert on the poisoned anchor" >&2; exit 1; }
done
echo "  a poisoned anchor (future height) is refused by every signer, which alerts"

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
  echo "[3/8] Peg-In phase skipped (pass --pegin to run it)"
else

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

echo "[3/8] Peg-In QPI1 -> L2 mint"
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

done_phases+=" + Peg-In"
fi # PEGIN

if ! $VAULT_ROTATE; then
  echo "[4/8] vault rotation skipped (pass --vault-rotate to run it)"
else
# ---------------------------------------------------------------------------------------
echo "[4/8] on-chain vault replacement (normal path)"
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
done_phases+=" + vault rotation"
fi # VAULT_ROTATE

# ---------------------------------------------------------------------------------------
if ! $ANCHOR_RECOVERY; then
  echo "[5/8] anchor signer recovery skipped (pass --anchor-recovery to run it)"
else
echo "[5/8] anchor signer recovery on Bitcoin: planned rotation, leaked key, revocation (R7)"
LATE="${LATE:-http://127.0.0.1:8086}"
if curl -fsS --max-time 3 "$LATE/health" >/dev/null 2>&1; then
  echo "FAIL: --anchor-recovery needs the late node not started yet" >&2; exit 1
fi
ESPLORA_IN="http://172.28.0.21:3002"
GENESIS_IN="/genesis/genesis-l1.json"
health() { curl -fsS --max-time 3 "$1/health" 2>/dev/null || true; }
height_of() { health "$1" | jq -r '.height // 0'; }

# recover <new anchor x-only> <revoke_from_l1>: build -> 2 of 3 signatures -> broadcast.
recover() {
  dc exec -T validator-0 qtreexo anchoring recover build --genesis "$GENESIS_IN" \
      --esplora-url "$ESPLORA_IN" --new-anchor-signers "1:$1" --revoke-from-l1 "$2" \
    | dc exec -T -e QTREEXO_RECOVERY_SK="$(env_val L1_RECOVERY1_SK)" validator-0 \
      qtreexo anchoring recover sign --package - \
    | dc exec -T -e QTREEXO_RECOVERY_SK="$(env_val L1_RECOVERY3_SK)" validator-0 \
      qtreexo anchoring recover sign --package - \
    | dc exec -T validator-0 qtreexo anchoring recover finalize --package - \
      --broadcast-esplora-url "$ESPLORA_IN"
}
# key_installed <recovery txid> <expected address> <count>: every node enforces the key the
# recovery's first output pays (output key = witness program) after <count> recoveries.
key_installed() {
  local spk key line="" ok=true
  spk="$(esplora "/tx/$1" | jq -r --arg a "$2" '.vout[0] | select(.scriptpubkey_address == $a) | .scriptpubkey')"
  [[ -n "$spk" ]] || return 1
  key="${spk:4}"
  for n in "${ALL[@]}"; do
    local st
    st="$(api "$n/anchoring")"
    line+=" ${n##*:}=$(jq -r '.recoveries | length' <<<"$st" 2>/dev/null)"
    jq -e --arg k "$key" --argjson c "$3" \
      '.anchor_keys == [$k] and (.recoveries | length) == $c' <<<"$st" >/dev/null 2>&1 || ok=false
  done
  printf '\r  recoveries applied:%s   ' "$line"
  $ok
}
# anchored_past <height>: every node indexed an anchor above <height>, without conflicts.
anchored_past() {
  local line="" ok=true
  for n in "${ALL[@]}"; do
    local s a c
    s="$(health "$n")"
    a="$(jq -r '.anchored_height // 0' <<<"$s" 2>/dev/null || echo 0)"
    c="$(jq -c '.anchor_conflict' <<<"$s" 2>/dev/null || true)"
    line+=" ${n##*:}=$a"
    [[ "$c" == "null" && "$a" -gt "$1" ]] || ok=false
  done
  printf '\r  anchored_height:%s   ' "$line"
  $ok
}

# (a) Planned rotation A -> B (nothing revoked).
rec1="$(recover "$(env_val L1_ANCHOR2_XONLY)" 0)"
echo "  planned recovery A -> B broadcast: $rec1"
wait_for "every node enforces the anchor policy B" key_installed "$rec1" "$(env_val L1_ANCHOR2_ADDRESS)" 1
echo
h_rot="$(height_of "$BRIDGE")"
wait_for "the Bridge anchoring with B (anchored past L2 $h_rot)" anchored_past "$h_rot"
echo

# (b) B leaks: an anchor for a future height P commits to a block that will never exist.
P=$(( $(height_of "$BRIDGE") + 60 ))
fake="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
poisoned=""
for _ in 1 2 3 4 5; do
  if poisoned="$(dc exec -T -e QTREEXO_L1_ANCHOR_SK="$(env_val L1_ANCHOR2_SK)" validator-0 \
      qtreexo anchoring publish-raw --genesis "$GENESIS_IN" --esplora-url "$ESPLORA_IN" \
      --policy "$(env_val L1_ANCHOR2_POLICY)" --l2-height "$P" --l2-block-hash "$fake" 2>&1)"; then break; fi
  poisoned=""; sleep 3 # the Bridge may have spent the same B output: retry
done
[[ -n "$poisoned" ]] || { echo "FAIL: could not publish the poisoned anchor" >&2; exit 1; }
echo "  leaked key B anchored L2 $P -> ${fake:0:16}… ($(jq -r '.bitcoin_txid_display' <<<"$poisoned"))"
X=""
all_quarantined() {
  local line="" ok=true
  for n in "${ALL[@]}"; do
    local s ah
    s="$(health "$n")"
    ah="$(jq -r '.anchor_ahead_of_tip.l2_height // empty' <<<"$s" 2>/dev/null || true)"
    line+=" ${n##*:}=${ah:-none}"
    if [[ "$ah" == "$P" ]]; then X="$(jq -r '.anchor_ahead_of_tip.l1_height' <<<"$s")"; else ok=false; fi
  done
  printf '\r  quarantined anchor above the tip:%s   ' "$line"
  $ok
}
wait_for "every live node quarantined the anchor of L2 $P" all_quarantined
echo
echo "  mined at L1 $X; live nodes keep finalizing"

# (c) A node joining now saw the anchor before it was live: it enforces it and stops at P.
dc --profile late up -d --no-build late-node >/dev/null 2>&1
late_stuck() {
  local b l
  b="$(height_of "$BRIDGE")"; l="$(height_of "$LATE")"
  printf '\r  bridge=%s late-node=%s (poisoned height %s)   ' "$b" "$l" "$P"
  (( b >= P + 3 && l == P - 1 ))
}
wait_for "the network past L2 $P and the late node stopped at $((P - 1))" late_stuck
echo
sleep 6
(( $(height_of "$LATE") == P - 1 )) || { echo "FAIL: the late node went past the poisoned height" >&2; exit 1; }
echo "  late node refuses L2 $P (anchored by the leaked key); the live network went on"

# (c2) Its operator unblocks it before the recovery: --quarantine-anchor with the txids the
#      live Bridge quarantined. The live nodes keep serving sync past a conflict that rests
#      only on quarantined anchors (PROTOCOL.md §4.5).
qtx="$(api "$BRIDGE/anchoring" | jq -r '[.quarantined[].l1_txid] | join(",")')"
[[ -n "$qtx" ]] || { echo "FAIL: the Bridge lists no quarantined anchor" >&2; exit 1; }
dc --profile late rm -sf late-node >/dev/null 2>&1
(cd "$HERE" && QTREEXO_QUARANTINE_ANCHORS="$qtx" docker compose "${COMPOSE_FILES[@]}" \
  -f docker-compose.quarantine.yml --profile late up -d --no-build late-node >/dev/null 2>&1)
late_unblocked() {
  local b l c
  b="$(height_of "$BRIDGE")"; l="$(height_of "$LATE")"
  c="$(health "$LATE" | jq -r '.anchor_conflict.height // empty')"
  printf '\r  bridge=%s late-node=%s conflict=%s   ' "$b" "$l" "${c:-none}"
  [[ "$c" == "$P" ]] && (( l > P && l + 2 >= b ))
}
wait_for "the late node synced past L2 $P with the operator quarantine" late_unblocked
echo
echo "  late node caught up before the recovery (operator quarantine $qtx)"

# (d) Recovery B -> C revoking B's anchors from the leak on.
rec2="$(recover "$(env_val L1_ANCHOR3_XONLY)" "$X")"
echo "  recovery B -> C (revoke_from_l1 $X) broadcast: $rec2"
wait_for "every node enforces the anchor policy C" key_installed "$rec2" "$(env_val L1_ANCHOR3_ADDRESS)" 2
echo
late_recovered() {
  local b l c
  b="$(height_of "$BRIDGE")"; l="$(height_of "$LATE")"
  c="$(health "$LATE" | jq -c '.anchor_conflict')"
  printf '\r  bridge=%s late-node=%s   ' "$b" "$l"
  [[ "$c" == "null" ]] && (( l > P && l + 2 >= b ))
}
wait_for "the late node synced past L2 $P" late_recovered
echo
h_rec="$(height_of "$BRIDGE")"
wait_for "the Bridge anchoring with C (anchored past L2 $h_rec)" anchored_past "$h_rec"
echo
late_hash="$(api "$LATE/blocks/$P" | jq -r '.hash // empty')"
[[ -n "$late_hash" && "$late_hash" == "$(api "$BRIDGE/blocks/$P" | jq -r '.hash // empty')" ]] \
  || { echo "FAIL: the late node disagrees with the Bridge at L2 $P" >&2; exit 1; }
echo "  block $P agreed by the late node: ${late_hash:0:16}…"
done_phases+=" + anchor recovery"
fi # ANCHOR_RECOVERY

# ---------------------------------------------------------------------------------------
if ! $ANCHOR_AMENDMENT; then
  echo "[6/8] release amendment skipped (pass --anchor-amendment to run it)"
else
echo "[6/8] release amendment: leaked anchor signer + lost recovery quorum, hard fork (R7b)"
url_of() { # <service> -> REST base URL on the host
  case "$1" in
    bridge) echo "http://127.0.0.1:8080" ;;
    validator-*) echo "http://127.0.0.1:$((8081 + ${1#validator-}))" ;;
    late-node) echo "$LATE" ;;
  esac
}
running="$(dc ps --services --status running | grep -E '^(bridge|validator-[0-9]+)$' | sort -r)"

# (a) A fresh node: the late node forgets its chain and will sync from scratch.
dc --profile late rm -sf late-node >/dev/null 2>&1
find "$HERE/data/late-node" -mindepth 1 -delete

# (b) C leaks and anchors a future height P2; no recovery follows (the quorum is lost).
P2=$(( $(height_of "$BRIDGE") + 60 ))
fake="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
poisoned=""
for _ in 1 2 3 4 5; do
  if poisoned="$(dc exec -T -e QTREEXO_L1_ANCHOR_SK="$(env_val L1_ANCHOR3_SK)" validator-0 \
      qtreexo anchoring publish-raw --genesis "$GENESIS_IN" --esplora-url "$ESPLORA_IN" \
      --policy "$(env_val L1_ANCHOR3_POLICY)" --l2-height "$P2" --l2-block-hash "$fake" 2>&1)"; then break; fi
  poisoned=""; sleep 3
done
[[ -n "$poisoned" ]] || { echo "FAIL: could not publish the poisoned anchor" >&2; exit 1; }
echo "  leaked key C anchored L2 $P2 ($(jq -r '.bitcoin_txid_display' <<<"$poisoned")); no recovery quorum"
P="$P2"; X=""
wait_for "every live node quarantined the anchor of L2 $P2" all_quarantined
echo
X2="$X"
echo "  mined at L1 $X2"
dc --profile late up -d --no-build late-node >/dev/null 2>&1
wait_for "the network past L2 $P2 and the fresh node stopped at $((P2 - 1))" late_stuck
echo
echo "  fresh node refuses L2 $P2; without a recovery quorum only a release can fix it"

# (c) The release: checkpoints confirmed by Bitcoin and the Bridge, plus the amendment.
release="$HERE/release/checkpoints.json"
dc exec -T validator-0 qtreexo checkpoints export --rpc-url http://172.28.0.10:8080 \
  --genesis "$GENESIS_IN" --esplora-url "$ESPLORA_IN" --every 8 > "$release.tmp"
Y="$(esplora /blocks/tip/height)"
dc exec -T validator-0 qtreexo checkpoints amend --file - --genesis "$GENESIS_IN" \
  --from-l1-height "$Y" --revoke-from-l1 "$X2" --anchor-signers "$(env_val L1_ANCHOR4_POLICY)" \
  --recovery-key "$(env_val L1_RECOVERY4_XONLY)" --recovery-key "$(env_val L1_RECOVERY5_XONLY)" \
  --recovery-threshold 2 --max-revoke-l1-blocks 144 \
  --reason "smoke: anchor key C leaked and recovery quorum lost" \
  --esplora-url "$ESPLORA_IN" < "$release.tmp" > "$release" 2> "$HERE/release/amend.log"
rm -f "$release.tmp"
amend_hash="$(sed -n 's/^amendment \([0-9a-f]*\) appended.*/\1/p' "$HERE/release/amend.log")"
[[ -n "$amend_hash" ]] || { echo "FAIL: amend did not report the amendment" >&2; cat "$HERE/release/amend.log" >&2; exit 1; }
if grep -q WARNING "$HERE/release/amend.log"; then
  echo "FAIL: the exported checkpoints do not cover the history before the leak" >&2; exit 1
fi
cps="$(jq '.checkpoints | length' "$release")"
echo "  release: $cps checkpoints (highest $(jq '.checkpoints[-1].height' "$release")), amendment ${amend_hash:0:16}… (revoke from L1 $X2, D from L1 $((Y + 1)))"

# (d) Rolling upgrade: one node at a time, each back and caught up before the next.
h0=$(( P2 - 5 ))
hash0="$(api "$BRIDGE/blocks/$h0" | jq -r '.hash')"
vaults0="$(api "$BRIDGE/vaults" | jq -c '.vaults')"
COMPOSE_FILES+=(-f docker-compose.release.yml)
VERIFY_RELEASE=(--checkpoints-file /release/checkpoints.json)
upgraded() { # <service>
  local u st
  u="$(url_of "$1")"
  st="$(api "$u/anchoring")"
  printf '\r  %s: height=%s (bridge %s)   ' "$1" "$(height_of "$u")" "$(height_of "$BRIDGE")"
  jq -e --arg h "$amend_hash" '.amendments | length == 1 and .[0].hash == $h' <<<"$st" >/dev/null 2>&1 \
    && (( $(height_of "$u") + 3 >= $(height_of "$BRIDGE") ))
}
for svc in $running; do
  dc up -d --no-build "$svc" >/dev/null 2>&1
  wait_for "$svc back with the release" upgraded "$svc"
  echo
done
dc --profile late up -d --no-build late-node >/dev/null 2>&1

# (e) Same amendment and keys everywhere; the fresh node syncs; the Bridge anchors with D.
same_rules() {
  local keys="" ok=true
  for n in "${ALL[@]}" "$LATE"; do
    local st k
    st="$(api "$n/anchoring")"
    k="$(jq -c '.anchor_keys' <<<"$st" 2>/dev/null || true)"
    [[ -z "$keys" ]] && keys="$k"
    [[ -n "$k" && "$k" == "$keys" ]] || ok=false
    jq -e --arg h "$amend_hash" '.amendments[0].hash == $h and (.recoveries | length) == 2' \
      <<<"$st" >/dev/null 2>&1 || ok=false
  done
  $ok
}
wait_for "every node enforcing the amendment" same_rules
P="$P2"
wait_for "the fresh node synced past L2 $P2" late_recovered
echo
h_am="$(height_of "$BRIDGE")"
wait_for "the Bridge anchoring with D (anchored past L2 $h_am)" anchored_past "$h_am"
echo
d_txs="$(esplora "/address/$(env_val L1_ANCHOR4_ADDRESS)/txs" | jq '[.[] | select(.vin[0].prevout.scriptpubkey_address == "'"$(env_val L1_ANCHOR4_ADDRESS)"'")] | length')"
(( ${d_txs:-0} > 0 )) || { echo "FAIL: no anchor spent from D" >&2; exit 1; }
echo "  the Bridge anchors with D ($d_txs anchor tx(s) spent from D)"

# (f) The chain state survived the hard fork.
for n in "${ALL[@]}" "$LATE"; do
  [[ "$(api "$n/blocks/$h0" | jq -r '.hash')" == "$hash0" ]] \
    || { echo "FAIL: $n changed block $h0 across the upgrade" >&2; exit 1; }
done
[[ "$(api "$BRIDGE/vaults" | jq -c '.vaults')" == "$vaults0" ]] \
  || { echo "FAIL: the vault schedule changed across the upgrade" >&2; exit 1; }
late_p2="$(api "$LATE/blocks/$P2" | jq -r '.hash // empty')"
[[ -n "$late_p2" && "$late_p2" == "$(api "$BRIDGE/blocks/$P2" | jq -r '.hash // empty')" ]] \
  || { echo "FAIL: the fresh node disagrees with the Bridge at L2 $P2" >&2; exit 1; }
echo "  block $h0 and the vaults unchanged on every node; block $P2 agreed by the fresh node"
done_phases+=" + release amendment"
fi # ANCHOR_AMENDMENT

# ---------------------------------------------------------------------------------------
hex_of() { # JSON byte array -> hex
  jq -r 'map(. as $b | "0123456789abcdef"[($b / 16 | floor):($b / 16 | floor) + 1] + "0123456789abcdef"[($b % 16):($b % 16) + 1]) | join("")'
}
if ! $ANCHORED_PEGOUT; then
  echo "[7/8] anchored Peg-Out proof skipped (pass --anchored-pegout to run it)"
else
echo "[7/8] Peg-Out proof linked to an authorized L1 anchor (R6b)"
pkh0="$(env_val VALIDATOR_PKH_0)"
has_rewards() {
  local b; b="$(api "$BRIDGE/address/$pkh0/balance" | jq -r '.spendable // 0')"
  (( ${b:-0} >= 10200 ))
}
wait_for "validator-0 rewards to burn" has_rewards
btc_addr="$(dc exec -T validator-0 qtreexo l1-keygen --btc-network regtest | jq -r '.p2tr_address')"
out="$(dc exec -T validator-0 qtreexo peg-out --rpc-url http://172.28.0.10:8080 \
  --wallet /keys/validator-0.key --btc-address "$btc_addr" --btc-network regtest \
  --amount 10000 --fee 200)"
burn_txid="${out##* }"
echo "  remote Peg-Out burn $burn_txid (10000 sats -> $btc_addr)"
burn_h=""
finalized() {
  burn_h="$(api "$BRIDGE/l1/pegouts" | jq -r --arg t "$burn_txid" \
    '.[] | select((.l2_txid | map(. as $b | "0123456789abcdef"[($b / 16 | floor):($b / 16 | floor) + 1] + "0123456789abcdef"[($b % 16):($b % 16) + 1]) | join("")) == $t) | .l2_block_height')"
  [[ -n "$burn_h" ]]
}
wait_for "Peg-Out burn finalized" finalized
echo "  finalized at L2 $burn_h"
proof="$(mktemp)"
saw_pending=false
proof_ready() {
  local code
  code="$(curl -sS --max-time 10 "${auth[@]}" -o "$proof" -w '%{http_code}' \
    "$BRIDGE/l1/pegouts/$burn_txid/0/proof" 2>/dev/null || echo 000)"
  if [[ "$code" == 202 ]]; then
    $saw_pending || echo "  202 pending: $(jq -r '.reason' "$proof")"
    saw_pending=true; return 1
  fi
  [[ "$code" == 200 ]] && jq -e '.anchor_link != null' "$proof" >/dev/null
}
wait_for "proof linked to a mature L1 anchor" proof_ready
$saw_pending || echo "  (the anchor was already mature at the first request)"
link_h="$(jq -r '.anchor_link.headers | length' "$proof")"
anchor_txid="$(jq -r '.anchor_link.l1_txid' "$proof" | hex_of)"
echo "  linked through $link_h header(s) to the anchor at L2 $((burn_h + link_h)) (L1 tx ${anchor_txid:0:16}…, internal byte order)"
verified="$(dc exec -T validator-1 qtreexo verify-peg-out-proof --proof - \
  --esplora-url http://172.28.0.21:3002 "${VERIFY_RELEASE[@]}" < "$proof")" \
  || { echo "FAIL: the anchored proof was rejected" >&2; exit 1; }
[[ "$verified" == *"verified via Esplora"* ]] \
  || { echo "FAIL: unexpected verifier output: $verified" >&2; exit 1; }
echo "  $verified"
if jq 'del(.anchor_link)' "$proof" | dc exec -T validator-1 qtreexo verify-peg-out-proof \
    --proof - --esplora-url http://172.28.0.21:3002 "${VERIFY_RELEASE[@]}" >/dev/null 2>&1; then
  echo "FAIL: a proof without its anchor link was accepted on an anchored network" >&2; exit 1
fi
echo "  proof without its anchor link refused"
if (( link_h > 0 )); then
  if jq '.anchor_link.headers[-1].timestamp += 1' "$proof" | dc exec -T validator-1 \
      qtreexo verify-peg-out-proof --proof - --esplora-url http://172.28.0.21:3002 \
      "${VERIFY_RELEASE[@]}" >/dev/null 2>&1; then
    echo "FAIL: a proof with a tampered link header was accepted" >&2; exit 1
  fi
  echo "  proof with a tampered link header refused"
fi
rm -f "$proof"
done_phases+=" + anchored Peg-Out proof"
fi # ANCHORED_PEGOUT

# ---------------------------------------------------------------------------------------
if ! $LATE_NODE; then
  echo "[8/8] late-joining node skipped (pass --late-node to run it)"
else
echo "[8/8] late-joining node syncs against the L1 anchors (R6a)"
LATE="${LATE:-http://127.0.0.1:8086}"
target_anchored="$(curl -fsS --max-time 3 "$BRIDGE/health" | jq -r '.anchored_height // 0')"
dc --profile late up -d --no-build late-node >/dev/null 2>&1
echo "  late-node started; Bridge anchored height at start: $target_anchored"
late_synced() {
  local s b h a c
  s="$(curl -fsS --max-time 3 "$LATE/health" 2>/dev/null || true)"
  b="$(curl -fsS --max-time 3 "$BRIDGE/health" | jq -r '.height // 0')"
  h="$(jq -r '.height // empty' <<<"$s" 2>/dev/null || true)"
  a="$(jq -r '.anchored_height // empty' <<<"$s" 2>/dev/null || true)"
  c="$(jq -c '.anchor_conflict' <<<"$s" 2>/dev/null || true)"
  if [[ -n "$c" && "$c" != "null" ]]; then
    echo; echo "FAIL: the late node reports an anchor conflict: $c" >&2; exit 1
  fi
  printf '\r  late-node height=%s anchored=%s (bridge %s)   ' "${h:-down}" "${a:-none}" "$b"
  [[ -n "$h" && -n "$a" ]] && (( h + 2 >= b && a >= target_anchored ))
}
wait_for "late node synced with the anchors indexed" late_synced
echo
check_h="$(curl -fsS --max-time 3 "$LATE/health" | jq -r '.anchored_height')"
late_hash="$(api "$LATE/blocks/$check_h" | jq -r '.hash // empty')"
bridge_hash="$(api "$BRIDGE/blocks/$check_h" | jq -r '.hash // empty')"
[[ -n "$late_hash" && "$late_hash" == "$bridge_hash" ]] \
  || { echo "FAIL: late node block $check_h ($late_hash) differs from the Bridge ($bridge_hash)" >&2; exit 1; }
echo "  anchored block $check_h agreed with the Bridge: ${late_hash:0:16}…"
done_phases+=" + late node"
fi # LATE_NODE

echo "OK: L1 regtest integration healthy ($done_phases)"

