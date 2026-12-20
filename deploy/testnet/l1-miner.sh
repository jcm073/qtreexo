#!/bin/sh
# Regtest miner for docker-compose.l1.yml (runs inside the bitcoin/bitcoin image).
# Idempotent: safe to restart against an existing ./data/bitcoind.
set -eu

# Cookie auth: bitcoind rewrites /bitcoin/regtest/.cookie (mounted read-only) on every start.
cli() {
  bitcoin-cli -regtest -rpcconnect=172.28.0.20 -rpccookiefile=/bitcoin/regtest/.cookie "$@"
}
json_num() { sed -n "s/.*\"$1\": *\([0-9.]*\).*/\1/p" | head -n1; }
json_str() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }

rm -f /tmp/l1-ready
until cli getblockchaininfo >/dev/null 2>&1; do sleep 1; done  # also waits for .cookie

cli -named createwallet wallet_name=miner load_on_startup=true >/dev/null 2>&1 \
  || cli loadwallet miner >/dev/null 2>&1 || true
wcli() { cli -rpcwallet=miner "$@"; }
MINER_ADDR="$(wcli getnewaddress miner bech32m)"

# The node derives its anchor address as a BIP-341 key-path P2TR with no script tree,
# i.e. the `tr(<x-only key>)` descriptor: cross-check it against Bitcoin Core.
desc="$(cli getdescriptorinfo "tr($L1_ANCHOR_XONLY)" | json_str descriptor)"
derived="$(cli deriveaddresses "$desc" | sed -n 's/.*"\(bcrt1[a-z0-9]*\)".*/\1/p' | head -n1)"
if [ "$derived" != "$L1_ANCHOR_ADDRESS" ]; then
  echo "l1-miner: anchor address mismatch: node=$L1_ANCHOR_ADDRESS core=$derived" >&2
  exit 1
fi

height="$(cli getblockcount)"
if [ "$height" -lt 101 ]; then
  echo "l1-miner: mining $((101 - height)) blocks to mature coinbase"
  wcli generatetoaddress $((101 - height)) "$MINER_ADDR" >/dev/null
fi

# Each anchor spends one confirmed UTXO (its change is unconfirmed until the next block),
# so give the anchor key several independent UTXOs.
funded="$(cli scantxoutset start "[\"addr($L1_ANCHOR_ADDRESS)\"]" | json_num total_amount)"
if [ -z "$funded" ] || [ "$(echo "$funded" | tr -d '0.')" = "" ]; then
  echo "l1-miner: funding anchor key $L1_ANCHOR_ADDRESS"
  i=0
  while [ "$i" -lt 20 ]; do
    wcli sendtoaddress "$L1_ANCHOR_ADDRESS" 0.001 >/dev/null
    i=$((i + 1))
  done
  wcli generatetoaddress 1 "$MINER_ADDR" >/dev/null
fi

touch /tmp/l1-ready
echo "l1-miner: ready at height $(cli getblockcount); one block every ${L1_BLOCK_SECS}s"
while :; do
  sleep "$L1_BLOCK_SECS"
  wcli generatetoaddress 1 "$MINER_ADDR" >/dev/null
done
