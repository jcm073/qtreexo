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
# so give every anchor key (A in force; B, C for recoveries, R7; D for a release amendment,
# R7b) several independent UTXOs,
# and the recovery script one output to spend.
# One block after each address: all sends chain on the same change output, and the mempool
# refuses chains of more than 25 unconfirmed transactions.
fund() { # <address> <count> <btc each>
  funded="$(cli scantxoutset start "[\"addr($1)\"]" | json_num total_amount)"
  if [ -n "$funded" ] && [ "$(echo "$funded" | tr -d '0.')" != "" ]; then
    return 0
  fi
  echo "l1-miner: funding $1 ($2 x $3 BTC)"
  i=0
  while [ "$i" -lt "$2" ]; do
    wcli sendtoaddress "$1" "$3" >/dev/null
    i=$((i + 1))
  done
  wcli generatetoaddress 1 "$MINER_ADDR" >/dev/null
}
fund "$L1_ANCHOR_ADDRESS" 20 0.001
if [ -n "${L1_ANCHOR2_ADDRESS:-}" ]; then
  fund "$L1_ANCHOR2_ADDRESS" 10 0.001
  fund "$L1_ANCHOR3_ADDRESS" 10 0.001
fi
if [ -n "${L1_ANCHOR4_ADDRESS:-}" ]; then
  fund "$L1_ANCHOR4_ADDRESS" 10 0.001
fi
if [ -n "${L1_RECOVERY_ADDRESS:-}" ]; then
  fund "$L1_RECOVERY_ADDRESS" 1 0.01
fi

touch /tmp/l1-ready
echo "l1-miner: ready at height $(cli getblockcount); one block every ${L1_BLOCK_SECS}s"
while :; do
  sleep "$L1_BLOCK_SECS"
  wcli generatetoaddress 1 "$MINER_ADDR" >/dev/null
done
