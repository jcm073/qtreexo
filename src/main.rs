mod cli_anchor_signer;
mod cli_anchoring;
mod cli_checkpoints;

use blockchain::adapters::api_guard::{ApiGuard, ApiGuardConfig};
use blockchain::adapters::bft_driver::{BftDriverConfig, spawn_bft_driver};
use blockchain::adapters::bitcoin_taproot::{
    BitcoinNetwork, L1OutputMode, TaprootKeypair, derive_anchor_p2mr_output,
    derive_anchor_taproot_output, parse_bitcoin_address_script,
};
use blockchain::adapters::checkpoint_file::{add_checkpoint, load_checkpoints_file};
use blockchain::adapters::committee_file::{
    CommitteeEpochJson, CommitteeScheduleJson, CommitteeUpdateJson,
};
use blockchain::adapters::genesis_file::{genesis_to_json, load_genesis_file, parse_genesis_json};
use blockchain::adapters::grpc_api::{GrpcState, spawn_grpc_server};
use blockchain::adapters::keystore::EncryptedKeystore;
use blockchain::adapters::l1_settlement::{
    BitcoinEsploraSettlement, EsploraConfig, scan_authorized_anchors,
};
use blockchain::adapters::node_actor::{
    BalanceInfo, NodeConfig, NodeEvent, NodeMode, spawn_node_actor, spawn_zk_prover_worker,
};
use blockchain::adapters::observability::{
    LogFormat, TelemetryConfig, init_telemetry, spawn_metrics_server,
};
use blockchain::adapters::p2p_network::{
    DEFAULT_AUTONAT_PROBE_DELAY, DEFAULT_BOOTSTRAP_REDIAL_SECS, DEFAULT_DISCOVERY_INTERVAL,
    DEFAULT_MAX_CONNECTIONS_PER_PEER, DEFAULT_MAX_INBOUND_CONNECTIONS,
    DEFAULT_SYNC_RATE_LIMIT_PER_SEC, DEFAULT_TARGET_OUTBOUND_PEERS, KadMode, P2pConfig,
    load_or_generate_identity, multiaddr_transport_label, spawn_p2p,
};
use blockchain::adapters::peer_identity::{Libp2pPeerVerifier, sign_with_peer_identity};
use blockchain::adapters::plonky3_prover::Plonky3BlockProver;
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::adapters::vault_file::{VaultProposal, VaultUpdateJson, VaultsJson};
use blockchain::domain::anchor::{
    AnchorIndex, AnchorSource, AnchoringParams, AnchoringRules, DEFAULT_ANCHOR_MAX_GAP_BLOCKS,
    RecoveryParams, SignerPolicy, parse_checkpoint, verify_anchor_target,
};
use blockchain::domain::anchor_recovery::DEFAULT_MAX_REVOKE_L1_BLOCKS;
use blockchain::domain::crypto::{MlDsaPublicKey, MlDsaSecretSeed, PqKemSecretKey};
use blockchain::domain::genesis::Genesis;
use blockchain::domain::l1::PegOutBurnProof;
use blockchain::domain::model::{
    CommitteeConfig, CommitteeMember, DEFAULT_CHAIN_ID, MIN_PEGOUT_SATS, Transaction, TxOut,
};
use blockchain::domain::rotation::{
    CommitteeUpdate, DEFAULT_ACTIVATION_DELAY, MembershipDelta, PossessionProof, RotationParams,
    verify_update_authorization,
};
use blockchain::domain::vault::{
    DEFAULT_EMERGENCY_DELAY_L1_BLOCKS, DEFAULT_GRACE_L1_BLOCKS, MIN_VAULT_TIMELOCK_BLOCKS,
    VaultDescriptor, VaultKeyRole, VaultRotationParams, VaultUpdate, VaultUpdateKind, sign_bip340,
    verify_vault_update_authorization, x_only_public_key,
};
use blockchain::domain::wallet::build_signed_transfer;
use blockchain::ports::zk_prover::{DEFAULT_ZK_EPOCH_BLOCKS, MAX_ZK_EPOCH_BLOCKS};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliMode {
    Bridge,
    Validator,
}

impl From<CliMode> for NodeMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Bridge => NodeMode::Bridge,
            CliMode::Validator => NodeMode::Validator,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "qtreexo",
    version,
    author = "Qtreexo",
    about = "Qtreexo — High-Performance Post-Quantum UTXO Sovereign L2 (Hexagonal + Utreexo + BFT + ML-DSA-65 + ML-KEM-768)"
)]
struct Cli {
    /// L2 chain id (hex `0x…` or decimal). Scopes transactions, L1 anchors/Peg-Ins and every
    /// P2P topic/protocol name, so testnet and mainnet nodes never mix. All nodes of one
    /// network must use the same value. Default `0x42545051`; with `start --genesis` the
    /// genesis chain id is used and a conflicting value is an error.
    #[arg(long, global = true, env = "QTREEXO_CHAIN_ID", value_parser = parse_chain_id)]
    chain_id: Option<u32>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args)]
struct StartArgs {
    #[arg(short, long, default_value = "./pql2_db")]
    db_path: PathBuf,
    #[arg(long, value_enum, default_value_t = CliMode::Bridge)]
    mode: CliMode,
    /// Network genesis (`genesis.json`: chain id, Bitcoin network, committee with PeerIds,
    /// Peg-In vault). Required for validators and for any node that follows a real network;
    /// without it the node runs an open dev chain (no committee, no vault)
    #[arg(long, env = "QTREEXO_GENESIS")]
    genesis: Option<PathBuf>,
    /// Optional libp2p listen multiaddr (e.g. /ip4/0.0.0.0/tcp/9001 or /ip4/0.0.0.0/udp/9001/quic-v1)
    #[arg(long)]
    p2p_listen: Option<String>,
    /// Optional secondary QUIC-v1 listen multiaddr for dual-stack P2P (e.g. /ip4/0.0.0.0/udp/9001/quic-v1)
    #[arg(long)]
    p2p_quic_listen: Option<String>,
    /// Optional bootstrap peer multiaddr(s) to dial
    #[arg(long)]
    bootstrap_peer: Vec<String>,
    /// Optional path to persist libp2p Ed25519 identity keypair for a stable PeerId
    #[arg(long)]
    p2p_key: Option<PathBuf>,
    /// Optional HTTP/JSON RPC listen address (e.g. 127.0.0.1:8080)
    #[arg(long)]
    rpc_listen: Option<SocketAddr>,
    /// Optional high-performance gRPC listen address (e.g. 127.0.0.1:50051)
    #[arg(long)]
    grpc_listen: Option<SocketAddr>,
    /// Encrypted keystore (`wallet.key`) for BFT validator signing. Its ML-DSA public key
    /// must be a genesis committee member; the validator index is derived from it
    #[arg(long)]
    validator_wallet: Option<PathBuf>,
    /// Password to unlock `--validator-wallet` (also reads QTREEXO_VALIDATOR_PASSWORD)
    #[arg(long)]
    validator_password: Option<String>,
    /// Plaintext 32-byte ML-DSA-65 seed (hex, dev/testing only) for BFT validator signing
    #[arg(long)]
    validator_sk: Option<String>,
    /// Proposal delay (ms) when this validator is round proposer
    #[arg(long, default_value_t = 2000)]
    block_interval_ms: u64,
    /// Base BFT step timeout (ms) before view-change
    #[arg(long, default_value_t = 3000)]
    bft_timeout_ms: u64,
    /// As a stateless BFT proposer, extra time (ms, beyond `--block-interval-ms`) to wait for a
    /// candidate block (user transactions + matured L1 Peg-Ins) from a `--block-builder-peer`;
    /// the search starts with the round and is cut at 3/4 of the step timeout (0 = off)
    #[arg(long, default_value_t = 800)]
    block_builder_timeout_ms: u64,
    /// PeerId of a trusted block builder (Bridge) asked for candidate blocks; repeatable.
    /// Without one, stateless proposers only build coinbase-only blocks
    #[arg(long)]
    block_builder_peer: Vec<String>,
    /// Optional coinbase recipient PK hash (hex) when proposing blocks
    #[arg(long)]
    reward_to: Option<String>,
    /// Optional Bitcoin L1 Esplora HTTP API URL for real Peg-In observation & Taproot anchoring
    #[arg(long, env = "QTREEXO_ESPLORA_URL")]
    esplora_url: Option<String>,
    /// Bitcoin L1 network (`mainnet|testnet|testnet4|signet|regtest`). Default `signet`;
    /// with `--genesis` the genesis network is used and a conflicting value is an error
    #[arg(long, env = "QTREEXO_BTC_NETWORK")]
    btc_network: Option<String>,
    /// 32-byte hex secp256k1 anchor signer keys this Bridge holds (repeatable, or
    /// comma-separated in the environment variable). An anchor spends the m-of-n signer policy
    /// in force through its script path with `threshold` of them (R8); the node switches policy
    /// when a recovery transaction is mined (R7). Prefer the environment variable: command
    /// lines are visible to other local users
    #[arg(
        long,
        env = "QTREEXO_L1_ANCHOR_SK",
        hide_env_values = true,
        value_delimiter = ','
    )]
    l1_anchor_sk: Vec<String>,
    /// Anchor signer policy `<threshold>:<x-only>,<x-only>,...` installed by a recovery
    /// transaction (repeatable, or `;`-separated in the environment variable). The policies of
    /// the genesis and of the release amendments are known already; on Bitcoin a recovery
    /// shows only the policy's output key
    #[arg(long, env = "QTREEXO_L1_ANCHOR_POLICY", value_delimiter = ';')]
    l1_anchor_policy: Vec<String>,
    /// URL of a remote `qtreexo anchor-signer` (`http://` or `https://`; repeatable, or
    /// comma-separated in the environment variable). Every anchor asks all of them; the witness
    /// takes a random threshold of the valid signatures (R8b). In production the Bridge holds
    /// no anchor key and only coordinates
    #[arg(long, env = "QTREEXO_L1_ANCHOR_SIGNERS", value_delimiter = ',')]
    l1_anchor_signer: Vec<String>,
    /// Bearer token for the remote signers: one shared by all, or one per `--l1-anchor-signer`
    /// in the same order (comma-separated in the environment variable)
    #[arg(
        long,
        env = "QTREEXO_L1_ANCHOR_SIGNER_TOKENS",
        hide_env_values = true,
        value_delimiter = ','
    )]
    l1_anchor_signer_token: Vec<String>,
    /// How long an anchor signing round waits for the signers (ms)
    #[arg(
        long,
        env = "QTREEXO_L1_ANCHOR_SIGNER_TIMEOUT_MS",
        default_value_t = 10_000
    )]
    l1_anchor_signer_timeout_ms: u64,
    /// After the threshold-th valid signature, how long the round still waits for the other
    /// signers before drawing which ones sign (ms, D40)
    #[arg(
        long,
        env = "QTREEXO_L1_ANCHOR_SIGNER_GRACE_MS",
        default_value_t = 2_000
    )]
    l1_anchor_signer_grace_ms: u64,
    /// Automatically publish an L1 Taproot anchor every N committed L2 blocks (0 = disabled)
    #[arg(long, env = "QTREEXO_L1_ANCHOR_INTERVAL", default_value_t = 0)]
    l1_anchor_interval: u64,
    /// With `--zk-prover`, how long an auto-anchor at an epoch boundary waits for the epoch
    /// proof (so it can be promoted to `QTRZ`) before falling back to a plain `QTRX` anchor
    #[arg(long, env = "QTREEXO_L1_ANCHOR_ZK_WAIT_SECS", default_value_t = 120)]
    l1_anchor_zk_wait_secs: u64,
    /// On a network that enforces L1 anchors, how long a validator retries the initial
    /// Esplora anchor scan (Esplora may still be starting) before refusing to start
    #[arg(long, env = "QTREEXO_L1_STARTUP_TIMEOUT_SECS", default_value_t = 120)]
    l1_startup_timeout_secs: u64,
    /// Background Esplora L1 tip polling interval in seconds
    #[arg(long, env = "QTREEXO_L1_POLL_SECS", default_value_t = 15)]
    l1_poll_secs: u64,
    /// Bitcoin L1 anchor output locking mode (`p2tr` BIP-341 or `p2mr` BIP-360)
    #[arg(long, env = "QTREEXO_L1_OUTPUT_MODE", default_value = "p2tr")]
    l1_output_mode: String,
    /// Optional OpenTelemetry OTLP gRPC endpoint (e.g. http://127.0.0.1:4317; also reads OTEL_EXPORTER_OTLP_ENDPOINT)
    #[arg(long)]
    otlp_endpoint: Option<String>,
    /// OpenTelemetry service name resource attribute (also reads OTEL_SERVICE_NAME)
    #[arg(long)]
    otel_service_name: Option<String>,
    /// Structured console log format (`pretty` or `json`)
    #[arg(long, default_value = "pretty")]
    log_format: String,
    /// Optional dedicated internal HTTP listen address for Prometheus `/metrics` (e.g. 127.0.0.1:9090)
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
    /// Optional Bearer API token protecting REST & gRPC endpoints (also reads QTREEXO_API_TOKEN)
    #[arg(long)]
    api_token: Option<String>,
    /// Per-client API rate limit in requests/sec across REST & gRPC (0 = disabled)
    #[arg(long, default_value_t = 0)]
    api_rate_limit_rps: u32,
    /// Maximum burst capacity per client IP when `--api-rate-limit-rps` > 0
    #[arg(long, default_value_t = 200)]
    api_rate_limit_burst: u32,
    /// Enable opt-in W3C traceparent propagation across P2P TCP/QUIC wires (default: false)
    #[arg(long, default_value_t = false)]
    p2p_trace_propagation: bool,
    /// Enable background Plonky3 ZK-STARK proving for committed blocks (default: false)
    #[arg(long, env = "QTREEXO_ZK_PROVER", default_value_t = false)]
    zk_prover: bool,
    /// Number of blocks aggregated per automatic Plonky3 ZK-STARK epoch proof when `--zk-prover` is active (1..=64, 0 = disabled)
    #[arg(long, env = "QTREEXO_ZK_EPOCH_BLOCKS", default_value_t = DEFAULT_ZK_EPOCH_BLOCKS)]
    zk_epoch_blocks: u64,
    /// Enable mDNS LAN peer discovery (224.0.0.251:5353/UDP). Off by default: it only works
    /// inside one broadcast domain; WAN nodes connect via --bootstrap-peer.
    #[arg(long, env = "QTREEXO_MDNS", default_value_t = false)]
    mdns: bool,
    /// Only keep P2P connections with these PeerIds (repeatable). Validators with a genesis
    /// always allow the committee PeerIds, so list only extra peers such as the Bridge.
    /// Empty (and no genesis validator) = accept any peer
    #[arg(long)]
    p2p_allow_peer: Vec<String>,
    /// Extra PeerId allowed to request candidate blocks from this Bridge (repeatable). The
    /// genesis committee PeerIds are always allowed
    #[arg(long)]
    block_builder_client: Vec<String>,
    /// Maximum established inbound P2P connections (0 = unlimited)
    #[arg(long, default_value_t = DEFAULT_MAX_INBOUND_CONNECTIONS)]
    p2p_max_inbound: u32,
    /// Sustained unicast sync requests (GetBlocks/GetBlockTxs) served per peer per second;
    /// bursts up to twice this value (0 = unlimited)
    #[arg(long, default_value_t = DEFAULT_SYNC_RATE_LIMIT_PER_SEC)]
    p2p_sync_rate_limit: u32,
    /// Kademlia peer discovery: off | client | server | auto (server once an external address
    /// is confirmed). Default: auto for --mode bridge, off for validators (fixed committee list)
    #[arg(long, env = "QTREEXO_KAD")]
    kad: Option<KadMode>,
    /// Publicly reachable multiaddr of this node (repeatable), e.g. /ip4/203.0.113.7/tcp/9001.
    /// Advertised via identify and switches `--kad auto` to server mode
    #[arg(long)]
    p2p_external_addr: Vec<String>,
    /// Accept private/loopback peer addresses in Kademlia (LAN, Docker, local tests only)
    #[arg(long, env = "QTREEXO_P2P_ALLOW_PRIVATE_ADDRS", default_value_t = false)]
    p2p_allow_private_addrs: bool,
    /// Serve Circuit Relay v2 so NATed peers can reserve a /p2p-circuit address on this node
    /// (only on publicly reachable nodes; circuits are capped at 2 min / 128 KiB)
    #[arg(long, env = "QTREEXO_P2P_RELAY_SERVER", default_value_t = false)]
    p2p_relay_server: bool,
    /// Relay to reserve a /p2p-circuit address on when behind NAT (repeatable), e.g.
    /// /dns4/bridge.example/tcp/9001/p2p/<PeerId>. Peers then dial
    /// <relay>/p2p-circuit/p2p/<this PeerId> and DCUtR hole-punches a direct connection
    #[arg(long)]
    p2p_relay: Vec<String>,
    /// Trusted checkpoint `<height>:<block hash hex>` (repeatable). Like an L1 anchor, a block
    /// at that height must have that hash; checkpoints take precedence over anchors
    #[arg(long = "checkpoint")]
    checkpoints: Vec<String>,
    /// `checkpoints.json` distributed with a release (`genesis_hash` + `[{height, block_hash}]`)
    #[arg(long, env = "QTREEXO_CHECKPOINTS_FILE")]
    checkpoints_file: Option<PathBuf>,
    /// L1 anchor txid to quarantine (repeatable or comma-separated): known but not enforced.
    /// For a node that was offline while anchor keys were misused (PROTOCOL.md §4.5): take
    /// the txids from `GET /anchoring` (`quarantined`) of a trusted live node
    #[arg(
        long = "quarantine-anchor",
        env = "QTREEXO_QUARANTINE_ANCHORS",
        value_delimiter = ','
    )]
    quarantine_anchors: Vec<String>,
}

/// Txid as displayed (explorers, `GET /anchoring`) to the internal byte order.
fn parse_display_txid(display: &str, flag: &str) -> Result<[u8; 32], String> {
    let mut raw: [u8; 32] = hex::decode(display.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| format!("{flag}: {display:?} is not a 32-byte hex txid"))?;
    raw.reverse();
    Ok(raw)
}

fn parse_peer_ids(values: &[String], flag: &str) -> Result<Vec<libp2p::PeerId>, String> {
    values
        .iter()
        .map(|s| {
            s.parse::<libp2p::PeerId>()
                .map_err(|e| format!("invalid {flag} '{s}': {e}"))
        })
        .collect()
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum GenesisCommand {
    /// Write a `genesis.json` (validated) for a new network. The chain id comes from the
    /// global `--chain-id`
    Init {
        /// Bitcoin L1 network (`mainnet|testnet|testnet4|signet|regtest`)
        #[arg(long, default_value = "signet")]
        btc_network: String,
        /// Committee member as `<ML-DSA-65 public key hex>:<libp2p PeerId>` (repeatable, in
        /// committee order): 1 for a single-validator dev network, or 4..=32
        #[arg(long = "member", required = true)]
        members: Vec<String>,
        /// x-only key (hex) of the first Peg-In vault's cooperative path (with
        /// `--vault-recovery-key`; omit both for a network without Peg-Ins)
        #[arg(long, requires = "vault_recovery_key")]
        vault_internal_key: Option<String>,
        /// x-only key (hex) of the first vault's Forced Exit leaf
        #[arg(long, requires = "vault_internal_key")]
        vault_recovery_key: Option<String>,
        /// CSV timelock (Bitcoin blocks) of the vault's Forced Exit leaf (min 144)
        #[arg(long, default_value_t = MIN_VAULT_TIMELOCK_BLOCKS)]
        vault_timelock_blocks: u16,
        /// L1 blocks during which a replaced vault still accepts deposits (6..=4032)
        #[arg(long, default_value_t = DEFAULT_GRACE_L1_BLOCKS)]
        vault_grace_l1_blocks: u64,
        /// L1 blocks before a vault replaced on the emergency path accepts deposits
        #[arg(long, default_value_t = DEFAULT_EMERGENCY_DELAY_L1_BLOCKS)]
        vault_emergency_delay_l1_blocks: u64,
        /// Genesis timestamp (Unix seconds; default: now)
        #[arg(long)]
        timestamp: Option<u64>,
        /// Blocks between the inclusion of a committee update and its activation (min 16)
        #[arg(long, default_value_t = DEFAULT_ACTIVATION_DELAY)]
        activation_delay: u64,
        /// Optional network limit on member changes per committee update, applied on top of
        /// the safety floor (continuing members >= new quorum); omit for the floor only
        #[arg(long)]
        max_member_changes_per_update: Option<u32>,
        /// x-only key (hex) of an anchor signer (repeatable, 1..=5, in script order). Only
        /// anchors spending the m-of-n `multi_a` script of these keys order competing histories
        /// (R6, R8); none: anchors are not enforced
        #[arg(long = "anchor-key")]
        anchor_keys: Vec<String>,
        /// Signatures an anchor needs (default: 1 with a single --anchor-key, else required)
        #[arg(long)]
        anchor_threshold: Option<u8>,
        /// Warn when the newest anchored height lags the tip by more than this many blocks
        #[arg(long, default_value_t = DEFAULT_ANCHOR_MAX_GAP_BLOCKS)]
        anchor_max_gap_blocks: u64,
        /// x-only key (hex) of a cold recovery custodian (repeatable, 1..=5; required with
        /// --anchor-key): an m-of-n quorum of them replaces the anchor signers on Bitcoin (R7)
        #[arg(long = "recovery-key")]
        recovery_keys: Vec<String>,
        /// Recovery signatures required (default: 1 with a single key, else required)
        #[arg(long)]
        recovery_threshold: Option<u8>,
        /// How far back (Bitcoin blocks) a recovery may revoke anchors (144..=52560)
        #[arg(long, default_value_t = DEFAULT_MAX_REVOKE_L1_BLOCKS)]
        max_revoke_l1_blocks: u64,
        /// Output file (default: stdout)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Validate a `genesis.json` and print its genesis hash
    Hash {
        #[arg(long, env = "QTREEXO_GENESIS")]
        genesis: PathBuf,
    },
}

/// Where a node's REST API is reached (plain `http://`; run these on the node host).
#[derive(Args, Clone)]
struct RpcTarget {
    /// Node REST base URL
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    rpc_url: String,
    /// Bearer token of the node API (also reads QTREEXO_API_TOKEN)
    #[arg(long, env = "QTREEXO_API_TOKEN", hide_env_values = true)]
    api_token: Option<String>,
}

#[derive(Subcommand)]
enum CommitteeCommand {
    /// Print the committee schedule of a node (epochs in force, pending and past)
    Status {
        #[command(flatten)]
        rpc: RpcTarget,
    },
    /// Write a committee update proposal from the node's latest committee. Members keep their
    /// order; removals drop them, additions are appended
    Propose {
        #[command(flatten)]
        rpc: RpcTarget,
        /// Member to add, `<ML-DSA-65 public key hex>:<PeerId>` (repeatable)
        #[arg(long)]
        add: Vec<String>,
        /// PeerId of a member to remove (repeatable)
        #[arg(long)]
        remove: Vec<String>,
        /// Blocks from the current tip during which the update may be included
        #[arg(long, default_value_t = 1_000)]
        valid_for: u64,
        /// Output file (default: stdout)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Add this NEW member's possession proof (signed with its ML-DSA key and its libp2p key)
    Pop {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        /// Encrypted keystore of the new member
        #[arg(long)]
        wallet: PathBuf,
        /// Keystore password (also reads QTREEXO_VALIDATOR_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        /// libp2p identity file of the new member (`--p2p-key` of its node)
        #[arg(long)]
        p2p_key: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Approve the proposal with this validator's consensus key (member of the parent committee)
    Approve {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        #[arg(long)]
        wallet: PathBuf,
        /// Keystore password (also reads QTREEXO_VALIDATOR_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check a proposal offline and print a summary (changes, proofs, approvals)
    Show {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
    },
    /// Submit a fully approved proposal to a node (gossiped and included by block builders)
    Submit {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        #[command(flatten)]
        rpc: RpcTarget,
    },
}

#[derive(Subcommand)]
enum VaultCommand {
    /// Print the Peg-In vaults of a node (deposit address, windows, pending changes)
    Status {
        #[command(flatten)]
        rpc: RpcTarget,
    },
    /// Print the address to deposit to now; refuses when no vault accepts deposits or the
    /// current one closes within `--min-remaining-l1-blocks` (a deposit would arrive too late)
    DepositAddress {
        #[command(flatten)]
        rpc: RpcTarget,
        #[arg(long, default_value_t = 12)]
        min_remaining_l1_blocks: u64,
    },
    /// Write a vault update proposal from the node's vault state and committee
    Propose {
        #[command(flatten)]
        rpc: RpcTarget,
        /// Emergency path: no consent of the current vault key, delayed start
        #[arg(long)]
        emergency: bool,
        /// x-only key (hex) of the new vault's cooperative path
        #[arg(long)]
        internal_key: String,
        /// x-only key (hex) of the new vault's Forced Exit leaf
        #[arg(long)]
        recovery_key: String,
        /// CSV timelock (Bitcoin blocks) of the Forced Exit leaf (min 144)
        #[arg(long, default_value_t = MIN_VAULT_TIMELOCK_BLOCKS)]
        timelock_blocks: u16,
        /// L2 blocks from the current tip during which the update may be included
        #[arg(long, default_value_t = 1_000)]
        valid_for: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Add the possession proofs of the NEW vault keys (both secret keys, BIP-340)
    Pop {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        /// Secret key (hex) of the new internal key
        #[arg(long, env = "QTREEXO_VAULT_INTERNAL_SK", hide_env_values = true)]
        internal_sk: String,
        /// Secret key (hex) of the new recovery key
        #[arg(long, env = "QTREEXO_VAULT_RECOVERY_SK", hide_env_values = true)]
        recovery_sk: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Consent to the replacement with the CURRENT vault's internal key (normal path)
    SignCurrent {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        /// Secret key (hex) of the current vault's internal key
        #[arg(long, env = "QTREEXO_VAULT_CURRENT_SK", hide_env_values = true)]
        current_sk: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Approve the proposal with this validator's consensus key
    Approve {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        #[arg(long)]
        wallet: PathBuf,
        /// Keystore password (also reads QTREEXO_VALIDATOR_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check a proposal offline and print a summary
    Show {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
    },
    /// Submit a fully signed proposal to a block-building node (the Bridge)
    Submit {
        /// Proposal file (`-` = stdin)
        #[arg(long)]
        proposal: PathBuf,
        #[command(flatten)]
        rpc: RpcTarget,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Remote anchor signer (R8b): signs an anchor only when its own full node computes the same
    /// commitment and every rule of its policy holds (PROTOCOL.md §5.3)
    AnchorSigner(cli_anchor_signer::AnchorSignerArgs),
    /// L1 anchoring: status, signer policy addresses, recovery of the anchor signers on Bitcoin
    /// (R7, R8) and drills
    Anchoring {
        #[command(subcommand)]
        command: cli_anchoring::AnchoringCommand,
    },
    /// Release files: checkpoints confirmed by Bitcoin and a node, and amendments of the
    /// anchoring rules (R7b)
    Checkpoints {
        #[command(subcommand)]
        command: cli_checkpoints::CheckpointsCommand,
    },
    /// On-chain Peg-In vault rotation: propose, prove possession, consent, approve, submit
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// On-chain committee rotation: propose, prove possession, approve, submit
    Committee {
        #[command(subcommand)]
        command: CommitteeCommand,
    },
    /// Create or inspect the network genesis (`genesis.json`)
    Genesis {
        #[command(subcommand)]
        command: GenesisCommand,
    },
    /// Probe a node HTTP endpoint and exit 0 on a 2xx response (container healthchecks in
    /// shell-less images such as distroless, where `curl` is not available)
    Healthcheck {
        /// Plain-HTTP URL to probe
        #[arg(long, default_value = "http://127.0.0.1:8080/health")]
        url: String,
        /// Connect/read timeout in seconds
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// Print the libp2p PeerId of a `--p2p-key` file, generating the key (0600) if it is
    /// missing (lets operators pre-share a Bridge's PeerId for `--block-builder-peer`)
    P2pPeerId {
        /// Path of the Ed25519 identity file
        #[arg(long)]
        key: PathBuf,
    },
    /// Generate a secp256k1 Bitcoin L1 key (an anchor signer for `--l1-anchor-sk`, a vault or
    /// recovery key, or a Peg-Out destination) and print it as JSON with its BIP-341 key-path
    /// P2TR address. Anchors are funded at the signer policy address instead (`anchoring
    /// address`)
    L1Keygen {
        /// Bitcoin L1 network (`mainnet|testnet|testnet4|signet|regtest`)
        #[arg(long, default_value = "signet")]
        btc_network: String,
    },
    /// Generate a post-quantum ML-DSA-65 keypair (optionally encrypted to wallet.key with Argon2id)
    Keygen {
        /// Also generate an ML-KEM-768 key encapsulation pair
        #[arg(long, default_value_t = false)]
        kem: bool,
        /// Save encrypted keystore file (Argon2id + ChaCha20-Poly1305) instead of printing plaintext seed
        #[arg(long)]
        out: Option<PathBuf>,
        /// Password used to encrypt `--out` keystore file
        #[arg(long)]
        password: Option<String>,
    },
    /// Start the node in `--mode bridge` or `--mode validator` (100% stateless Utreexo Stump)
    Start(Box<StartArgs>),
    /// Query balance and UTXOs for an address (Bridge DB)
    Balance {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        #[arg(short, long)]
        address: String,
        /// Ask a running node's REST API (a Bridge) instead of opening a local database;
        /// shows coins already spent in its mempool and incoming payments
        #[arg(long)]
        rpc_url: Option<String>,
        /// Bearer token of the node API with `--rpc-url` (also reads QTREEXO_API_TOKEN)
        #[arg(long, env = "QTREEXO_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
    },
    /// Build, sign (ML-DSA-65), and optionally mine a payment transaction
    Send {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// Encrypted wallet keystore file (`wallet.key`)
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Password to unlock `--wallet` (also reads QTREEXO_WALLET_PASSWORD, then
        /// QTREEXO_VALIDATOR_PASSWORD)
        #[arg(long, env = "QTREEXO_WALLET_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        /// Plaintext 32-byte ML-DSA-65 seed (hex, dev/testing only; prefer `--wallet`)
        #[arg(long)]
        sk: Option<String>,
        /// Recipient 32-byte PK hash (hex)
        #[arg(long)]
        to: String,
        /// Amount in satoshis
        #[arg(long)]
        amount: u64,
        /// Fee in satoshis
        #[arg(long, default_value_t = 100)]
        fee: u64,
        /// Immediately mine a block including this transaction
        #[arg(long, default_value_t = false)]
        mine_now: bool,
        /// Optional validator wallet(s) or dev seed(s) to sign block votes
        #[arg(long)]
        voter_sk: Vec<String>,
        /// Optional coinbase recipient PK hash (hex) when mining
        #[arg(long)]
        reward_to: Option<String>,
        /// Build and sign locally, then submit to this node's REST API (a Bridge, which serves
        /// the UTXOs) instead of opening a local database
        #[arg(long, conflicts_with_all = ["mine_now", "voter_sk", "reward_to"])]
        rpc_url: Option<String>,
        /// Bearer token of the node API with `--rpc-url` (also reads QTREEXO_API_TOKEN)
        #[arg(long, env = "QTREEXO_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
    },
    /// Mine a valid block in Bridge mode (with optional BFT committee votes and coinbase payout)
    Mine {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// Optional 32-byte recipient PK hash (hex) to receive block subsidy + fees
        #[arg(short, long)]
        reward_to: Option<String>,
        /// Optional validator seed(s) (hex) signing block votes (indexed 0..k)
        #[arg(long)]
        voter_sk: Vec<String>,
        /// Optional encrypted validator keystore file (for single-dev local voting)
        #[arg(long)]
        voter_wallet: Option<PathBuf>,
        /// Password to unlock `--voter-wallet`
        #[arg(long)]
        voter_password: Option<String>,
    },
    /// Build, sign, and submit a Bitcoin L1 Peg-Out burn transaction (normal or Forced Exit)
    PegOut {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// Encrypted wallet keystore file (`wallet.key`)
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Password to unlock `--wallet` (also reads QTREEXO_WALLET_PASSWORD, then
        /// QTREEXO_VALIDATOR_PASSWORD)
        #[arg(long, env = "QTREEXO_WALLET_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        /// Plaintext 32-byte ML-DSA-65 seed (hex, dev/testing only; prefer `--wallet`)
        #[arg(long)]
        sk: Option<String>,
        /// Destination Bitcoin L1 address (`bc1...` / `tb1...` / `bcrt1...`)
        #[arg(long)]
        btc_address: String,
        /// Bitcoin L1 network (`mainnet|testnet|testnet4|signet|regtest`)
        #[arg(long, default_value = "signet")]
        btc_network: String,
        /// Peg-Out amount in satoshis (>= 546 dust floor)
        #[arg(long)]
        amount: u64,
        /// L2 transaction fee in satoshis
        #[arg(long, default_value_t = 100)]
        fee: u64,
        /// Flag this burn for script-path CSV Forced Exit (if federation stops cooperating)
        #[arg(long, default_value_t = false)]
        forced_exit: bool,
        /// Immediately mine a block including this Peg-Out burn transaction
        #[arg(long, default_value_t = false)]
        mine_now: bool,
        /// Optional validator dev seed(s) to sign block votes when `--mine-now` is set
        #[arg(long)]
        voter_sk: Vec<String>,
        /// Optional coinbase recipient PK hash (hex) when mining
        #[arg(long)]
        reward_to: Option<String>,
        /// Build and sign locally, then submit to this node's REST API (a Bridge, which serves
        /// the UTXOs) instead of opening a local database
        #[arg(long, conflicts_with_all = ["mine_now", "voter_sk", "reward_to"])]
        rpc_url: Option<String>,
        /// Bearer token of the node API with `--rpc-url` (also reads QTREEXO_API_TOKEN)
        #[arg(long, env = "QTREEXO_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
    },
    /// Export the cryptographic Peg-Out Burn Proof (Merkle inclusion + BFT committee quorum)
    PegOutProof {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// 32-byte hex L2 burn transaction ID
        #[arg(long)]
        txid: String,
        /// Output index within the L2 burn transaction
        #[arg(long, default_value_t = 0)]
        vout: u32,
        /// Start the epoch chain at this committee epoch (one the verifier already trusts).
        /// Default: the genesis committee.
        #[arg(long)]
        from_epoch: Option<u32>,
        /// Export without the L1 anchor link (inspection only; not acceptable for paying the
        /// Peg-Out on a network with anchor signers)
        #[arg(long)]
        allow_unanchored: bool,
    },
    /// Verify a Peg-Out Burn Proof (JSON from `peg-out-proof` or the REST API) against the
    /// genesis committee, following its committee epoch chain, and (R6b) its link to an
    /// authorized L1 anchor (`--esplora-url`) or a trusted checkpoint
    VerifyPegOutProof {
        /// Proof JSON file ("-" = stdin)
        #[arg(long)]
        proof: PathBuf,
        /// Network genesis.json (chain id, genesis committee, rotation parameters)
        #[arg(long, env = "QTREEXO_GENESIS")]
        genesis: PathBuf,
        /// Trust this committee epoch (JSON as listed by `GET /committee`) instead of the
        /// genesis committee; the proof's epoch chain must start there
        #[arg(long)]
        trusted_epoch: Option<PathBuf>,
        /// Full check: rebuild the authorized anchor index of the genesis `anchoring.signers`
        /// (with the recoveries on Bitcoin and the release amendments) from this Esplora and require the proof's linked block to be the winning anchor
        #[arg(long)]
        esplora_url: Option<String>,
        /// Trusted checkpoint `<height>:<block hash hex>` the link may reach instead (repeatable)
        #[arg(long = "checkpoint")]
        checkpoints: Vec<String>,
        /// `checkpoints.json` of a release (bound to the genesis hash)
        #[arg(long)]
        checkpoints_file: Option<PathBuf>,
        /// Accept a proof whose anchor link cannot be verified (inspection only)
        #[arg(long)]
        allow_unanchored: bool,
    },
    /// Build or broadcast a checkpoint anchor transaction onto Bitcoin L1 (BIP-341 P2TR or
    /// BIP-360 P2MR commitment). Without a genesis the key signs as the 1-of-1 signer policy
    /// `1:<x-only>`: fund `anchoring address --policy 1:<x-only>`
    AnchorL1 {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// Optional Esplora HTTP API URL (defaults to chosen `--btc-network` public Esplora)
        #[arg(long)]
        esplora_url: Option<String>,
        /// Bitcoin L1 network (`mainnet|testnet|testnet4|signet|regtest`)
        #[arg(long, default_value = "signet")]
        btc_network: String,
        /// 32-byte hex secp256k1 key signing the Bitcoin L1 anchor transaction (1-of-1 policy)
        #[arg(long)]
        l1_anchor_sk: Option<String>,
        /// Optional L2 block height to anchor (defaults to current chain tip)
        #[arg(long)]
        height: Option<u64>,
        /// Print deterministic Taproot/P2MR commitment & scripts without broadcasting onto Bitcoin L1
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Bitcoin L1 anchor output locking mode (`p2tr` BIP-341 or `p2mr` BIP-360)
        #[arg(long, default_value = "p2tr")]
        l1_output_mode: String,
    },
}

/// Minimal blocking HTTP/1.1 GET returning the response status code. Only plain `http://`
/// is supported: it targets the node's own loopback REST listener from inside its container.
fn probe_http_status(url: &str, timeout: Duration) -> Result<u16, Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};

    let rest = url
        .strip_prefix("http://")
        .ok_or("healthcheck URL must start with http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("healthcheck URL is missing a host".into());
    }
    let target = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let addr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("could not resolve {authority}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    // Single write so the request is not split across one syscall per format piece.
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: qtreexo-healthcheck\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;

    // Only the status line is needed (`HTTP/1.1 200 OK`).
    let mut buf = [0u8; 64];
    let mut len = 0;
    while len < buf.len() && !buf[..len].contains(&b'\n') {
        let n = stream.read(&mut buf[len..])?;
        if n == 0 {
            break;
        }
        len += n;
    }
    let line = String::from_utf8_lossy(&buf[..len]);
    let code = line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .filter(|_| line.starts_with("HTTP/"))
        .ok_or("malformed HTTP response")?;
    Ok(code)
}

/// Minimal blocking HTTP/1.1 request to a node's plain-`http://` REST API; returns
/// `(status, body)`. Responses are read until the server closes (`Connection: close`).
fn http_call(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    let rest = url
        .strip_prefix("http://")
        .ok_or("--rpc-url must start with http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let target = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let addr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("could not resolve {authority}"))?;
    let timeout = Duration::from_secs(15);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: qtreexo-cli\r\nConnection: close\r\n"
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    let body = body.unwrap_or("");
    if method != "GET" {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.take(8 * 1024 * 1024).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return Err("chunked HTTP responses are not supported".into());
    }
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or("malformed HTTP status line")?;
    Ok((code, resp_body.to_string()))
}

fn fetch_committee_schedule(
    rpc: &RpcTarget,
) -> Result<CommitteeScheduleJson, Box<dyn std::error::Error>> {
    let url = format!("{}/committee", rpc.rpc_url.trim_end_matches('/'));
    let (code, body) = http_call("GET", &url, rpc.api_token.as_deref(), None)?;
    if code != 200 {
        return Err(format!("GET {url}: HTTP {code}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

fn read_proposal(path: &PathBuf) -> Result<CommitteeUpdateJson, Box<dyn std::error::Error>> {
    let text = if path.as_os_str() == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
        s
    } else {
        std::fs::read_to_string(path)?
    };
    Ok(serde_json::from_str(&text)?)
}

fn write_proposal(
    json: &CommitteeUpdateJson,
    out: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = serde_json::to_string_pretty(json)?;
    match out {
        Some(p) if p.as_os_str() != "-" => std::fs::write(p, format!("{text}\n"))?,
        _ => println!("{text}"),
    }
    Ok(())
}

fn keystore_seed(
    wallet: &PathBuf,
    password: Option<String>,
) -> Result<MlDsaSecretSeed, Box<dyn std::error::Error>> {
    let password = password
        .or_else(|| {
            std::env::var("QTREEXO_VALIDATOR_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .ok_or("--password (or QTREEXO_VALIDATOR_PASSWORD) is required")?;
    Ok(EncryptedKeystore::load_from_file(wallet)?
        .open(&password)?
        .0)
}

fn run_committee_command(cmd: CommitteeCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        CommitteeCommand::Status { rpc } => {
            let schedule = fetch_committee_schedule(&rpc)?;
            println!("{}", serde_json::to_string_pretty(&schedule)?);
        }
        CommitteeCommand::Propose {
            rpc,
            add,
            remove,
            valid_for,
            out,
        } => {
            let schedule = fetch_committee_schedule(&rpc)?;
            if let Some(p) = schedule.pending_epoch {
                return Err(
                    format!("epoch {p} is still pending activation; propose after it").into(),
                );
            }
            let chain_id = u32::from_str_radix(schedule.chain_id.trim_start_matches("0x"), 16)?;
            let parent = schedule.latest()?.to_config(chain_id)?;
            let mut members = parent.epoch().members.clone();
            for peer in &remove {
                let peer_bytes = peer
                    .parse::<libp2p::PeerId>()
                    .map_err(|e| format!("--remove '{peer}': {e}"))?
                    .to_bytes();
                let before = members.len();
                members.retain(|m| m.p2p_peer_id != peer_bytes);
                if members.len() == before {
                    return Err(
                        format!("--remove {peer}: not a member of the latest committee").into(),
                    );
                }
            }
            for a in &add {
                members.push(parse_genesis_member(a)?);
            }
            let update = CommitteeUpdate {
                new_epoch: parent.epoch().epoch + 1,
                activation_height: 0,
                valid_until_height: schedule.tip_height.saturating_add(valid_for),
                members,
                possession_proofs: Vec::new(),
                approvals: Vec::new(),
            };
            let delta = MembershipDelta::between(parent.epoch(), &update.members);
            eprintln!(
                "proposal: epoch {} -> {}, {} members (+{} -{}), {} continuing, valid until height {}",
                parent.epoch().epoch,
                update.new_epoch,
                update.members.len(),
                delta.added,
                delta.removed,
                delta.remaining,
                update.valid_until_height
            );
            write_proposal(
                &CommitteeUpdateJson::new(chain_id, &parent, &update),
                out.as_ref(),
            )?;
        }
        CommitteeCommand::Pop {
            proposal,
            wallet,
            password,
            p2p_key,
            out,
        } => {
            let json = read_proposal(&proposal)?;
            let (chain_id, parent, mut update) = json.decode()?;
            let seed = keystore_seed(&wallet, password)?;
            let keypair = load_or_generate_identity(&p2p_key)?;
            let pk = seed.public_key();
            let peer_bytes = keypair.public().to_peer_id().to_bytes();
            let idx = update
                .members
                .iter()
                .position(|m| m.ml_dsa_pk == pk && m.p2p_peer_id == peer_bytes)
                .ok_or("this key pair (ML-DSA key + PeerId) is not a member of the proposal")?
                as u16;
            if !update.new_member_indices(parent.epoch()).contains(&idx) {
                return Err("only NEW members sign possession proofs".into());
            }
            let digest = CommitteeUpdate::possession_digest(
                chain_id,
                update.new_epoch,
                &update.members[idx as usize],
            );
            let (p2p_public_key, p2p_signature) = sign_with_peer_identity(&keypair, &digest)?;
            update.possession_proofs.retain(|p| p.member_index != idx);
            update.possession_proofs.push(PossessionProof {
                member_index: idx,
                ml_dsa_signature: seed.sign(&digest),
                p2p_public_key,
                p2p_signature,
            });
            update.possession_proofs.sort_by_key(|p| p.member_index);
            eprintln!("possession proof added for member {idx}");
            write_proposal(
                &CommitteeUpdateJson::new(chain_id, &parent, &update),
                out.as_ref(),
            )?;
        }
        CommitteeCommand::Approve {
            proposal,
            wallet,
            password,
            out,
        } => {
            let json = read_proposal(&proposal)?;
            let (chain_id, parent, mut update) = json.decode()?;
            let seed = keystore_seed(&wallet, password)?;
            let idx = update.approve(chain_id, &parent, &seed)?;
            eprintln!(
                "approved as validator {idx} ({}/{} approvals)",
                update.approvals.len(),
                parent.quorum_threshold
            );
            write_proposal(
                &CommitteeUpdateJson::new(chain_id, &parent, &update),
                out.as_ref(),
            )?;
        }
        CommitteeCommand::Show { proposal } => {
            let json = read_proposal(&proposal)?;
            let (chain_id, parent, update) = json.decode()?;
            let delta = MembershipDelta::between(parent.epoch(), &update.members);
            println!("chain id:        {chain_id:#010x}");
            println!(
                "parent:          epoch {} ({} members, quorum {}), hash {}",
                parent.epoch().epoch,
                parent.members.len(),
                parent.quorum_threshold,
                hex::encode(parent.committee_hash)
            );
            println!(
                "new committee:   epoch {}, {} members, valid until height {}",
                update.new_epoch,
                update.members.len(),
                update.valid_until_height
            );
            println!(
                "changes:         +{} -{} (peer id moves {}), {} continuing",
                delta.added, delta.removed, delta.peer_id_changes, delta.remaining
            );
            println!(
                "possession:      {}/{} new members",
                update.possession_proofs.len(),
                update.new_member_indices(parent.epoch()).len()
            );
            println!(
                "approvals:       {}/{}",
                update.approvals.len(),
                parent.quorum_threshold
            );
            // The network change limit lives in the genesis; offline only the floor is checked.
            match verify_update_authorization(
                &update,
                &parent,
                &RotationParams::default(),
                chain_id,
                &Libp2pPeerVerifier,
            ) {
                Ok(()) => println!("status:          ready to submit"),
                Err(e) => println!("status:          not ready: {e}"),
            }
        }
        CommitteeCommand::Submit { proposal, rpc } => {
            let json = read_proposal(&proposal)?;
            let url = format!("{}/committee/updates", rpc.rpc_url.trim_end_matches('/'));
            let (code, body) = http_call(
                "POST",
                &url,
                rpc.api_token.as_deref(),
                Some(&serde_json::to_string(&json)?),
            )?;
            if code != 200 {
                return Err(format!("POST {url}: HTTP {code}: {body}").into());
            }
            println!("{body}");
        }
    }
    Ok(())
}

fn fetch_vaults(rpc: &RpcTarget) -> Result<VaultsJson, Box<dyn std::error::Error>> {
    let url = format!("{}/vaults", rpc.rpc_url.trim_end_matches('/'));
    let (code, body) = http_call("GET", &url, rpc.api_token.as_deref(), None)?;
    if code != 200 {
        return Err(format!("GET {url}: HTTP {code}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

fn read_text(path: &PathBuf) -> Result<String, Box<dyn std::error::Error>> {
    Ok(if path.as_os_str() == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
        s
    } else {
        std::fs::read_to_string(path)?
    })
}

fn read_vault_proposal(path: &PathBuf) -> Result<VaultProposal, Box<dyn std::error::Error>> {
    let json: VaultUpdateJson = serde_json::from_str(&read_text(path)?)?;
    Ok(json.decode()?)
}

fn write_vault_proposal(
    p: &VaultProposal,
    out: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = serde_json::to_string_pretty(&VaultUpdateJson::encode(p)?)?;
    match out {
        Some(path) if path.as_os_str() != "-" => std::fs::write(path, format!("{text}\n"))?,
        _ => println!("{text}"),
    }
    Ok(())
}

fn secret32(hex_str: &str, label: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    parse_hash32(hex_str.trim(), label)
}

fn run_vault_command(cmd: VaultCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        VaultCommand::Status { rpc } => {
            println!("{}", serde_json::to_string_pretty(&fetch_vaults(&rpc)?)?);
        }
        VaultCommand::DepositAddress {
            rpc,
            min_remaining_l1_blocks,
        } => {
            let v = fetch_vaults(&rpc)?;
            let addr = v.deposit_address.as_ref().ok_or(
                "no vault accepts deposits now (none registered, or an emergency replacement \
                 is still waiting for its start); do not deposit",
            )?;
            if let Some(end) = v.deposit_end_l1 {
                let remaining = end.saturating_sub(v.l1_anchor_height.saturating_add(1));
                if remaining < min_remaining_l1_blocks {
                    return Err(format!(
                        "vault {addr} stops accepting deposits at L1 height {end} \
                         ({remaining} blocks left, below {min_remaining_l1_blocks}); \
                         wait for the new vault"
                    )
                    .into());
                }
            }
            println!("{addr}");
        }
        VaultCommand::Propose {
            rpc,
            emergency,
            internal_key,
            recovery_key,
            timelock_blocks,
            valid_for,
            out,
        } => {
            let vaults = fetch_vaults(&rpc)?;
            let schedule = fetch_committee_schedule(&rpc)?;
            let chain_id = u32::from_str_radix(vaults.chain_id.trim_start_matches("0x"), 16)?;
            let committee = schedule
                .epochs
                .iter()
                .find(|e| e.epoch == schedule.current_epoch)
                .ok_or("node reports no committee in force")?
                .to_config(chain_id)?;
            if hex::encode(committee.committee_hash) != vaults.approving_committee_hash {
                return Err("node committee changed between queries; retry".into());
            }
            let btc_network = BitcoinNetwork::from_str(&vaults.btc_network)?;
            let current_vault = vaults
                .current_vault()
                .map(|v| v.to_descriptor(btc_network))
                .transpose()?;
            let update = VaultUpdate {
                kind: if emergency {
                    VaultUpdateKind::Emergency
                } else {
                    VaultUpdateKind::Normal
                },
                new_vault: VaultDescriptor {
                    internal_key: parse_hash32(&internal_key, "--internal-key")?,
                    recovery_key: parse_hash32(&recovery_key, "--recovery-key")?,
                    timelock_blocks,
                },
                valid_until_height: vaults.tip_height.saturating_add(valid_for),
                approvals: Vec::new(),
                current_vault_sig: None,
                new_internal_pop: Vec::new(),
                new_recovery_pop: Vec::new(),
            };
            update.new_vault.validate()?;
            let p = VaultProposal {
                chain_id,
                btc_network,
                committee,
                vault_state_hash: parse_hash32(&vaults.vault_state_hash, "vault_state_hash")?,
                current_vault,
                update,
            };
            eprintln!(
                "proposal: {} replacement, new vault {}, valid until height {}{}",
                if emergency { "EMERGENCY" } else { "normal" },
                blockchain::adapters::bitcoin_taproot::vault_address(
                    &p.update.new_vault,
                    btc_network
                )?,
                p.update.valid_until_height,
                if vaults.busy {
                    " (a vault change is still pending/draining: it will wait)"
                } else {
                    ""
                }
            );
            write_vault_proposal(&p, out.as_ref())?;
        }
        VaultCommand::Pop {
            proposal,
            internal_sk,
            recovery_sk,
            out,
        } => {
            let mut p = read_vault_proposal(&proposal)?;
            let internal_sk = secret32(&internal_sk, "--internal-sk")?;
            let recovery_sk = secret32(&recovery_sk, "--recovery-sk")?;
            if x_only_public_key(&internal_sk)? != p.update.new_vault.internal_key
                || x_only_public_key(&recovery_sk)? != p.update.new_vault.recovery_key
            {
                return Err("these secret keys do not match the proposed vault keys".into());
            }
            let d = |role| VaultUpdate::possession_digest(p.chain_id, &p.update.new_vault, role);
            p.update.new_internal_pop = sign_bip340(&internal_sk, &d(VaultKeyRole::Internal))?;
            p.update.new_recovery_pop = sign_bip340(&recovery_sk, &d(VaultKeyRole::Recovery))?;
            eprintln!("possession proofs added for both new vault keys");
            write_vault_proposal(&p, out.as_ref())?;
        }
        VaultCommand::SignCurrent {
            proposal,
            current_sk,
            out,
        } => {
            let mut p = read_vault_proposal(&proposal)?;
            if p.update.kind == VaultUpdateKind::Emergency {
                return Err("the emergency path carries no current vault signature".into());
            }
            let current = p
                .current_vault
                .ok_or("the network has no vault yet: nothing to consent")?;
            let sk = secret32(&current_sk, "--current-sk")?;
            if x_only_public_key(&sk)? != current.internal_key {
                return Err("this key is not the current vault's internal key".into());
            }
            let digest = p
                .update
                .consent_digest(p.chain_id, &current, &p.vault_state_hash);
            p.update.current_vault_sig = Some(sign_bip340(&sk, &digest)?);
            eprintln!("consent of the current vault key added");
            write_vault_proposal(&p, out.as_ref())?;
        }
        VaultCommand::Approve {
            proposal,
            wallet,
            password,
            out,
        } => {
            let mut p = read_vault_proposal(&proposal)?;
            let seed = keystore_seed(&wallet, password)?;
            let idx = p
                .update
                .approve(p.chain_id, &p.committee, &p.vault_state_hash, &seed)?;
            eprintln!(
                "approved as validator {idx} ({}/{} approvals)",
                p.update.approvals.len(),
                p.committee.quorum_threshold
            );
            write_vault_proposal(&p, out.as_ref())?;
        }
        VaultCommand::Show { proposal } => {
            let p = read_vault_proposal(&proposal)?;
            let addr = |d: &VaultDescriptor| {
                blockchain::adapters::bitcoin_taproot::vault_address(d, p.btc_network)
                    .map_err(|e| e.to_string())
            };
            println!("chain id:        {:#010x}", p.chain_id);
            println!("path:            {:?}", p.update.kind);
            match &p.current_vault {
                Some(c) => println!("current vault:   {}", addr(c)?),
                None => println!("current vault:   none (first vault)"),
            }
            println!(
                "new vault:       {} (Forced Exit after {} L1 blocks)",
                addr(&p.update.new_vault)?,
                p.update.new_vault.timelock_blocks
            );
            println!("valid until:     height {}", p.update.valid_until_height);
            println!(
                "approvals:       {}/{}",
                p.update.approvals.len(),
                p.committee.quorum_threshold
            );
            println!(
                "current consent: {}",
                if p.update.current_vault_sig.is_some() {
                    "yes"
                } else {
                    "no"
                }
            );
            println!(
                "possession:      {}",
                if !p.update.new_internal_pop.is_empty() && !p.update.new_recovery_pop.is_empty() {
                    "both keys"
                } else {
                    "missing"
                }
            );
            let result = match p.current_vault {
                // Replacement: every signature against the stated vault state (the node
                // re-checks that state at submission).
                Some(_) => verify_offline(&p),
                None => {
                    let none = blockchain::domain::vault::VaultSchedule::default();
                    if none.state_hash(p.chain_id) != p.vault_state_hash {
                        Err("vault_state_hash does not match a network without a vault".into())
                    } else {
                        verify_vault_update_authorization(
                            &p.update,
                            &none,
                            &p.committee,
                            p.chain_id,
                        )
                        .map_err(|e| e.to_string())
                    }
                }
            };
            match result {
                Ok(()) => println!("status:          ready to submit"),
                Err(e) => println!("status:          not ready: {e}"),
            }
        }
        VaultCommand::Submit { proposal, rpc } => {
            let json: VaultUpdateJson = serde_json::from_str(&read_text(&proposal)?)?;
            let url = format!("{}/vaults/updates", rpc.rpc_url.trim_end_matches('/'));
            let (code, body) = http_call(
                "POST",
                &url,
                rpc.api_token.as_deref(),
                Some(&serde_json::to_string(&json)?),
            )?;
            if code != 200 {
                return Err(format!("POST {url}: HTTP {code}: {body}").into());
            }
            println!("{body}");
        }
    }
    Ok(())
}

/// Offline check of a proposal replacing an existing vault: every signature against the
/// stated vault state (the node re-checks that state at submission).
fn verify_offline(p: &VaultProposal) -> Result<(), String> {
    use blockchain::domain::vault::verify_bip340;
    let u = &p.update;
    u.new_vault.validate().map_err(|e| e.to_string())?;
    let current = p.current_vault.ok_or("no current vault")?;
    match u.kind {
        VaultUpdateKind::Normal => {
            let sig = u
                .current_vault_sig
                .as_deref()
                .ok_or("missing consent of the current vault key")?;
            let digest = u.consent_digest(p.chain_id, &current, &p.vault_state_hash);
            if !verify_bip340(&current.internal_key, &digest, sig) {
                return Err("invalid consent signature".into());
            }
        }
        VaultUpdateKind::Emergency => {
            if u.current_vault_sig.is_some() {
                return Err("the emergency path carries no current vault signature".into());
            }
        }
    }
    for (role, key, pop) in [
        (
            VaultKeyRole::Internal,
            &u.new_vault.internal_key,
            &u.new_internal_pop,
        ),
        (
            VaultKeyRole::Recovery,
            &u.new_vault.recovery_key,
            &u.new_recovery_pop,
        ),
    ] {
        let digest = VaultUpdate::possession_digest(p.chain_id, &u.new_vault, role);
        if !verify_bip340(key, &digest, pop) {
            return Err(format!("missing or invalid possession proof ({role:?})"));
        }
    }
    if u.approvals.len() != p.committee.quorum_threshold {
        return Err(format!(
            "{}/{} approvals",
            u.approvals.len(),
            p.committee.quorum_threshold
        ));
    }
    let digest = u.approval_digest(p.chain_id, &p.committee.committee_hash, &p.vault_state_hash);
    for a in &u.approvals {
        let pk = p
            .committee
            .members
            .get(a.validator_index as usize)
            .ok_or("approval index out of range")?;
        pk.verify(&digest, &a.signature)
            .map_err(|_| format!("invalid approval of validator {}", a.validator_index))?;
    }
    Ok(())
}

/// Parses a chain id given as `0x`-prefixed hex (underscores allowed) or decimal.
fn parse_chain_id(s: &str) -> Result<u32, String> {
    let t = s.trim().replace('_', "");
    let parsed = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex_digits) => u32::from_str_radix(hex_digits, 16),
        None => t.parse::<u32>(),
    };
    parsed.map_err(|e| format!("invalid chain id '{s}': {e}"))
}

fn parse_hash32(hex_str: &str, label: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_str)?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be a 32-byte hex string").into())
}

fn load_ml_dsa_seed(
    wallet: Option<PathBuf>,
    password: Option<String>,
    sk: Option<String>,
) -> Result<Option<MlDsaSecretSeed>, Box<dyn std::error::Error>> {
    if let Some(wallet_path) = wallet {
        let pwd = password.ok_or("password is required to unlock wallet keystore")?;
        let ks = EncryptedKeystore::load_from_file(wallet_path)?;
        Ok(Some(ks.open(&pwd)?.0))
    } else if let Some(sk_hex) = sk {
        Ok(Some(MlDsaSecretSeed::from_bytes(&hex::decode(sk_hex)?)?))
    } else {
        Ok(None)
    }
}

/// `--password` (or QTREEXO_WALLET_PASSWORD via clap), falling back to
/// QTREEXO_VALIDATOR_PASSWORD so a validator host can spend its rewards without retyping it.
fn wallet_password(password: Option<String>) -> Option<String> {
    password.or_else(|| {
        std::env::var("QTREEXO_VALIDATOR_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty())
    })
}

/// Remote spend: the node's chain id (`GET /committee`) and UTXOs
/// (`GET /address/{pk_hash}/balance`), local coin selection and ML-DSA signing, then
/// `POST /tx`. The seed never leaves this process. The sighash commits to each spent value,
/// so a node that misreports UTXOs can only make the transaction invalid.
fn remote_transfer(
    rpc: &RpcTarget,
    chain_id_arg: Option<u32>,
    seed: &MlDsaSecretSeed,
    outputs: Vec<TxOut>,
    fee: u64,
) -> Result<Transaction, Box<dyn std::error::Error + Send + Sync>> {
    let err = |e: Box<dyn std::error::Error>| -> Box<dyn std::error::Error + Send + Sync> {
        e.to_string().into()
    };
    let base = rpc.rpc_url.trim_end_matches('/');
    let schedule = fetch_committee_schedule(rpc).map_err(err)?;
    let node_chain = u32::from_str_radix(schedule.chain_id.trim_start_matches("0x"), 16)?;
    if let Some(c) = chain_id_arg.filter(|c| *c != node_chain) {
        return Err(format!(
            "--chain-id {c:#010x} does not match the node's chain id {node_chain:#010x}"
        )
        .into());
    }
    let pk_hash = hex::encode(seed.public_key().to_pubkey_hash());
    let info = fetch_balance(rpc, &pk_hash).map_err(err)?;
    let tx = build_signed_transfer(node_chain, seed, info.spendable_utxos(), outputs, fee)
        .map_err(|e| {
            let locked = info.confirmed - info.spendable;
            let mut msg = format!(
                "{e} (address {pk_hash}: {} sats spendable now",
                info.spendable
            );
            if locked > 0 || info.pending_incoming > 0 {
                msg.push_str(&format!(
                    ", {locked} sats locked by mempool transactions and {} sats incoming; \
                     both become spendable after the next block",
                    info.pending_incoming
                ));
            }
            msg.push_str("; --rpc-url must be a Bridge, which serves UTXOs)");
            msg
        })?;
    let req = serde_json::json!({ "tx_hex": hex::encode(tx.serialize()?) }).to_string();
    let url = format!("{base}/tx");
    let (code, body) =
        http_call("POST", &url, rpc.api_token.as_deref(), Some(&req)).map_err(err)?;
    if code != 200 {
        return Err(format!("POST {url}: HTTP {code}: {body}").into());
    }
    let accepted: serde_json::Value = serde_json::from_str(&body)?;
    if accepted["txid"].as_str() != Some(hex::encode(tx.txid()?).as_str()) {
        return Err(format!("node acknowledged an unexpected txid: {body}").into());
    }
    Ok(tx)
}

/// `GET /address/{pk_hash}/balance` of a node (a Bridge: validators keep no UTXO index).
fn fetch_balance(
    rpc: &RpcTarget,
    pk_hash_hex: &str,
) -> Result<BalanceInfo, Box<dyn std::error::Error>> {
    let url = format!(
        "{}/address/{pk_hash_hex}/balance",
        rpc.rpc_url.trim_end_matches('/')
    );
    let (code, body) = http_call("GET", &url, rpc.api_token.as_deref(), None)?;
    if code != 200 {
        return Err(format!("GET {url}: HTTP {code}: {body}").into());
    }
    Ok(serde_json::from_str(&body)?)
}

fn print_balance(info: &BalanceInfo) {
    println!("Address:          {}", info.address);
    println!(
        "Confirmed:        {} sats ({} UTXOs)",
        info.confirmed,
        info.utxos.len()
    );
    println!("Spendable now:    {} sats", info.spendable);
    println!("Pending incoming: {} sats", info.pending_incoming);
    for u in &info.utxos {
        println!(
            "  - {}:{} => {} sats (height {}){}",
            hex::encode(u.outpoint.txid),
            u.outpoint.vout,
            u.entry.value,
            u.entry.height,
            if u.spent_in_mempool {
                " [spent in mempool]"
            } else {
                ""
            }
        );
    }
}

/// Ad-hoc committee for the local dev tools (`send`/`mine`/`peg-out --voter-sk`).
fn build_committee_from_pks(
    pks: &[MlDsaPublicKey],
    chain_id: u32,
) -> Result<Option<CommitteeConfig>, Box<dyn std::error::Error>> {
    let committee = match pks.len() {
        0 => return Ok(None),
        1 => CommitteeConfig::single_dev(pks[0].clone()),
        _ => CommitteeConfig::bft(pks.to_vec())?,
    };
    Ok(Some(committee.with_chain_id(chain_id)))
}

/// R6b: checks a Peg-Out proof's anchor link against the authorized anchors read from
/// Esplora and/or trusted checkpoints. Returns a one-line description of what was verified.
async fn verify_proof_anchor(
    proof: &PegOutBurnProof,
    genesis: &Genesis,
    esplora_url: Option<&str>,
    checkpoints: &[String],
    checkpoints_file: Option<&std::path::Path>,
    allow_unanchored: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut trusted = std::collections::BTreeMap::new();
    let mut rules = AnchoringRules::from(genesis.anchoring.clone());
    if let Some(path) = checkpoints_file {
        let release = load_checkpoints_file(path, &genesis.genesis_hash()?)?;
        for entry in release.checkpoints {
            add_checkpoint(&mut trusted, entry)?;
        }
        // Release amendments of the anchoring rules apply to the verifier too (R7b).
        rules.amendments = release.amendments;
        rules.key_epochs()?;
    }
    for c in checkpoints {
        add_checkpoint(&mut trusted, parse_checkpoint(c)?)?;
    }
    let has_trust = esplora_url.is_some() || !trusted.is_empty();
    let refuse = |what: &str| -> Result<String, Box<dyn std::error::Error>> {
        if genesis.anchoring.enforced() && !allow_unanchored {
            Err(format!(
                "INVALID peg-out proof: {what}; this network enforces L1 anchors \
                 (--allow-unanchored accepts it for inspection only)"
            )
            .into())
        } else {
            Ok(format!("NOT anchored ({what}): inspection only"))
        }
    };
    let target = proof
        .anchor_target()
        .map_err(|e| format!("INVALID peg-out proof: {e}"))?;
    let Some((height, block_hash)) = target else {
        return refuse("the proof carries no anchor link");
    };
    if !has_trust {
        return refuse("no --esplora-url or --checkpoint to verify its anchor link");
    }
    let mut index = AnchorIndex::new(trusted.clone());
    if let Some(url) = esplora_url {
        if !genesis.anchoring.enforced() {
            return Err("--esplora-url: the genesis has no anchoring.signers".into());
        }
        let network = BitcoinNetwork::from_str(&genesis.btc_network)?;
        let (url, chain, scan_rules) = (url.to_string(), genesis.chain_id, rules.clone());
        let history = tokio::task::spawn_blocking(move || {
            scan_authorized_anchors(&url, network, chain, &scan_rules)
        })
        .await??;
        // The key epochs come from the recovery chain read on Bitcoin (R7) and the release
        // amendments (R7b).
        let epochs = rules.key_epochs()?.with_recoveries(&history.recoveries);
        index = AnchorIndex::with_epochs(trusted, epochs);
        for r in history.anchors {
            index.insert(r);
        }
    }
    let source = verify_anchor_target(&index, height, &block_hash)
        .map_err(|e| format!("INVALID peg-out proof: {e}"))?;
    Ok(match source {
        AnchorSource::Checkpoint => format!("linked to trusted checkpoint at L2 {height}"),
        AnchorSource::L1 { l1_height, l1_txid } => {
            if let Some(link) = &proof.anchor_link
                && link.l1_txid != l1_txid
            {
                eprintln!(
                    "note: the proof names another anchor tx; the winning anchor at L2 {height} \
                     commits to the same block"
                );
            }
            let mut display = l1_txid;
            display.reverse();
            format!(
                "anchored at L2 {height} by L1 tx {} (L1 height {l1_height}, verified via Esplora)",
                hex::encode(display)
            )
        }
    })
}

/// Parses a `genesis init --member` value: `<ML-DSA-65 pk hex>:<PeerId>`.
fn parse_genesis_member(s: &str) -> Result<CommitteeMember, Box<dyn std::error::Error>> {
    let (pk_hex, peer) = s
        .split_once(':')
        .ok_or_else(|| format!("--member must be <ml-dsa-pk-hex>:<peer-id>, got '{s:.32}…'"))?;
    let ml_dsa_pk = MlDsaPublicKey::from_bytes(&hex::decode(pk_hex.trim())?)?;
    let peer_id = peer
        .trim()
        .parse::<libp2p::PeerId>()
        .map_err(|e| format!("--member PeerId '{peer}': {e}"))?;
    Ok(CommitteeMember {
        ml_dsa_pk,
        p2p_peer_id: peer_id.to_bytes(),
    })
}

type ParsedVoters = (Vec<(u16, MlDsaSecretSeed)>, Vec<MlDsaPublicKey>);

fn parse_voters(voter_sk: &[String]) -> Result<ParsedVoters, Box<dyn std::error::Error>> {
    let mut voters = Vec::with_capacity(voter_sk.len());
    let mut voter_pks = Vec::with_capacity(voter_sk.len());
    for (i, hex_sk) in voter_sk.iter().enumerate() {
        let s = MlDsaSecretSeed::from_bytes(&hex::decode(hex_sk)?)?;
        voter_pks.push(s.public_key());
        voters.push((i as u16, s));
    }
    Ok((voters, voter_pks))
}

/// Remote anchor signers (`--l1-anchor-signer`) and the round timing.
#[derive(Default)]
struct RemoteSigners {
    urls: Vec<String>,
    tokens: Vec<String>,
    timing: blockchain::adapters::anchor_signer::RoundTiming,
}

impl RemoteSigners {
    fn build(
        &self,
    ) -> Result<
        Vec<Arc<dyn blockchain::adapters::anchor_signer::AnchorSigner>>,
        Box<dyn std::error::Error>,
    > {
        let tokens: Vec<&String> = self.tokens.iter().filter(|t| !t.is_empty()).collect();
        if tokens.len() > 1 && tokens.len() != self.urls.len() {
            return Err(format!(
                "--l1-anchor-signer-token: {} tokens for {} signers (one shared token, or one \
                 per signer in order)",
                tokens.len(),
                self.urls.len()
            )
            .into());
        }
        self.urls
            .iter()
            .enumerate()
            .map(|(i, url)| {
                let token = match tokens.len() {
                    0 => None,
                    1 => Some(tokens[0].clone()),
                    _ => Some(tokens[i].clone()),
                };
                let signer = blockchain::adapters::anchor_signer::RemoteSigner::new(url, token)
                    .map_err(|e| format!("--l1-anchor-signer: {e}"))?;
                Ok(Arc::new(signer)
                    as Arc<
                        dyn blockchain::adapters::anchor_signer::AnchorSigner,
                    >)
            })
            .collect()
    }
}

fn build_esplora_settlement(
    esplora_url: Option<String>,
    btc_network: &str,
    l1_output_mode: &str,
    anchor_sk_hex: &[String],
    anchor_policies: Vec<SignerPolicy>,
    remote: &RemoteSigners,
    chain_id: u32,
) -> Result<Arc<BitcoinEsploraSettlement>, Box<dyn std::error::Error>> {
    let network = BitcoinNetwork::from_str(btc_network)?;
    let output_mode = L1OutputMode::from_str(l1_output_mode)?;
    let url = esplora_url.unwrap_or_else(|| network.default_esplora_url().to_string());
    let mut cfg = EsploraConfig::new(url, network, chain_id);
    cfg.output_mode = output_mode;
    cfg.anchor_keypairs = anchor_sk_hex
        .iter()
        .map(|k| TaprootKeypair::from_hex(k))
        .collect::<Result<Vec<_>, _>>()?;
    cfg.anchor_policies = anchor_policies;
    cfg.remote_signers = remote.build()?;
    cfg.signer_timing = remote.timing;
    let settlement = Arc::new(BitcoinEsploraSettlement::new(cfg)?);
    Ok(settlement)
}

/// When `height` closes a ZK epoch of `epoch_len` blocks, waits (up to `max_wait`) until the
/// background prover has persisted that epoch proof, so the L1 anchor can embed it (`QTRZ`).
/// Returns immediately for non-boundary heights or when ZK proving is disabled (`epoch_len == 0`).
async fn wait_for_epoch_proof(
    handle: &blockchain::adapters::node_actor::NodeHandle,
    height: u64,
    epoch_len: u64,
    max_wait: Duration,
) {
    if epoch_len == 0 || height < epoch_len || !height.is_multiple_of(epoch_len) {
        return;
    }
    let start = height - epoch_len + 1;
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        if let Ok(Some(_)) = handle.get_zk_epoch_proof(start, height).await {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                start_height = start,
                end_height = height,
                waited_secs = max_wait.as_secs(),
                "epoch proof not ready; anchoring without ZK extension (QTRX)"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Resolves on Ctrl+C (SIGINT) or, on Unix, SIGTERM — the signal sent by `docker stop`
/// and `systemctl stop` — so supervised nodes also take the graceful shutdown path.
pub(crate) async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res?,
            _ = sigterm.recv() => tracing::info!("SIGTERM received"),
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let chain_id_arg = cli.chain_id;
    let chain_id = chain_id_arg.unwrap_or(DEFAULT_CHAIN_ID);

    match cli.command {
        Commands::AnchorSigner(args) => {
            cli_anchor_signer::run_anchor_signer(args, chain_id).await?;
        }
        Commands::Anchoring { command } => {
            tokio::task::spawn_blocking(move || {
                cli_anchoring::run_anchoring_command(command, chain_id).map_err(|e| e.to_string())
            })
            .await??;
        }
        Commands::Checkpoints { command } => {
            tokio::task::spawn_blocking(move || {
                cli_checkpoints::run_checkpoints_command(command).map_err(|e| e.to_string())
            })
            .await??;
        }
        Commands::Committee { command } => {
            tokio::task::spawn_blocking(move || {
                run_committee_command(command).map_err(|e| e.to_string())
            })
            .await??;
        }
        Commands::Vault { command } => {
            tokio::task::spawn_blocking(move || {
                run_vault_command(command).map_err(|e| e.to_string())
            })
            .await??;
        }
        Commands::Genesis { command } => match command {
            GenesisCommand::Init {
                btc_network,
                members,
                vault_internal_key,
                vault_recovery_key,
                vault_timelock_blocks,
                vault_grace_l1_blocks,
                vault_emergency_delay_l1_blocks,
                timestamp,
                activation_delay,
                max_member_changes_per_update,
                anchor_keys,
                anchor_threshold,
                anchor_max_gap_blocks,
                recovery_keys,
                recovery_threshold,
                max_revoke_l1_blocks,
                out,
            } => {
                let signers = if anchor_keys.is_empty() {
                    if anchor_threshold.is_some() {
                        return Err("--anchor-threshold needs --anchor-key".into());
                    }
                    None
                } else {
                    let threshold = match (anchor_threshold, anchor_keys.len()) {
                        (Some(t), _) => t,
                        (None, 1) => 1,
                        (None, _) => {
                            return Err("--anchor-threshold is required with several \
                                        --anchor-key"
                                .into());
                        }
                    };
                    Some(SignerPolicy::new(
                        anchor_keys
                            .iter()
                            .map(|k| parse_hash32(k, "--anchor-key"))
                            .collect::<Result<Vec<_>, _>>()?,
                        threshold,
                    ))
                };
                let recovery = if recovery_keys.is_empty() {
                    None
                } else {
                    let threshold = match (recovery_threshold, recovery_keys.len()) {
                        (Some(t), _) => t,
                        (None, 1) => 1,
                        (None, _) => {
                            return Err("--recovery-threshold is required with several \
                                        --recovery-key"
                                .into());
                        }
                    };
                    Some(RecoveryParams {
                        keys: recovery_keys
                            .iter()
                            .map(|k| parse_hash32(k, "--recovery-key"))
                            .collect::<Result<Vec<_>, _>>()?,
                        threshold,
                        max_revoke_l1_blocks,
                    })
                };
                let committee = members
                    .iter()
                    .map(|m| parse_genesis_member(m))
                    .collect::<Result<Vec<_>, _>>()?;
                let timestamp = match timestamp {
                    Some(t) => t,
                    None => std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_secs(),
                };
                let genesis = Genesis {
                    chain_id,
                    btc_network,
                    timestamp,
                    committee,
                    vaults: match (vault_internal_key, vault_recovery_key) {
                        (Some(i), Some(r)) => vec![VaultDescriptor {
                            internal_key: parse_hash32(&i, "--vault-internal-key")?,
                            recovery_key: parse_hash32(&r, "--vault-recovery-key")?,
                            timelock_blocks: vault_timelock_blocks,
                        }],
                        _ => Vec::new(),
                    },
                    vault_rotation: VaultRotationParams {
                        grace_l1_blocks: vault_grace_l1_blocks,
                        emergency_delay_l1_blocks: vault_emergency_delay_l1_blocks,
                    },
                    rotation: RotationParams {
                        activation_delay,
                        max_member_changes_per_update,
                    },
                    anchoring: AnchoringParams {
                        signers,
                        max_gap_blocks: anchor_max_gap_blocks,
                        recovery,
                    },
                };
                let n = genesis.committee.len();
                if n > 1 && (n < 4 || !(n - 1).is_multiple_of(3)) {
                    let f = n.saturating_sub(1) / 3;
                    eprintln!(
                        "warning: a committee of {n} tolerates f = {f} faults, like one of {} \
                         members; efficient sizes are 3f+1 (4, 7, 10, 13, ...)",
                        3 * f + 1
                    );
                }
                let json = genesis_to_json(&genesis)?;
                // Round-trip through the loader so `init` never writes a file `start` rejects.
                let reparsed = parse_genesis_json(&json)?;
                let genesis_hash = reparsed.genesis_hash()?;
                match out {
                    Some(path) => {
                        std::fs::write(&path, format!("{json}\n"))?;
                        eprintln!(
                            "genesis written to {} (hash {})",
                            path.display(),
                            hex::encode(genesis_hash)
                        );
                    }
                    None => println!("{json}"),
                }
            }
            GenesisCommand::Hash { genesis } => {
                let g = load_genesis_file(&genesis)?;
                println!("{}", hex::encode(g.genesis_hash()?));
            }
        },
        Commands::Healthcheck { url, timeout_secs } => {
            let status = probe_http_status(&url, Duration::from_secs(timeout_secs.max(1)))
                .map_err(|e| format!("healthcheck {url}: {e}"))?;
            if !(200..300).contains(&status) {
                return Err(format!("healthcheck {url}: HTTP {status}").into());
            }
            println!("healthy: {url} HTTP {status}");
        }
        Commands::P2pPeerId { key } => {
            let keypair = load_or_generate_identity(&key)?;
            println!("{}", keypair.public().to_peer_id());
        }
        Commands::L1Keygen { btc_network } => {
            let network = BitcoinNetwork::from_str(&btc_network)?;
            let kp = TaprootKeypair::generate()?;
            let out = serde_json::json!({
                "network": btc_network,
                "secret_key_hex": kp.secret_hex().as_str(),
                "x_only_pubkey_hex": kp.x_only_public_key()?.to_string(),
                "p2tr_address": kp.p2tr_address(network)?.to_string(),
            });
            println!("{out}");
        }
        Commands::Keygen { kem, out, password } => {
            let (dsa_seed, dsa_pk) = MlDsaSecretSeed::generate()?;
            let kem_pair = if kem {
                Some(PqKemSecretKey::generate()?)
            } else {
                None
            };

            println!(
                "ML-DSA-65 Public Key (hex): {}",
                hex::encode(dsa_pk.as_bytes())
            );
            println!(
                "Recipient PK Hash (hex): {}",
                hex::encode(dsa_pk.to_pubkey_hash())
            );
            if let Some((_, ref ek)) = kem_pair {
                println!("ML-KEM-768 Public Key (hex): {}", hex::encode(&ek.0));
            }

            if let Some(path) = out {
                let pwd = password.ok_or("--password is required when using --out")?;
                let ks =
                    EncryptedKeystore::seal(&dsa_seed, kem_pair.as_ref().map(|(dk, _)| dk), &pwd)?;
                ks.save_to_file(&path)?;
                println!(
                    "Encrypted keystore saved to {} (Argon2id 64MiB + ChaCha20-Poly1305).",
                    path.display()
                );
            } else {
                println!(
                    "ML-DSA-65 Secret Seed (hex): {}",
                    hex::encode(dsa_seed.as_bytes())
                );
                if let Some((ref dk, _)) = kem_pair {
                    println!(
                        "ML-KEM-768 Secret Seed (hex): {}",
                        hex::encode(dk.as_bytes())
                    );
                }
            }
        }
        Commands::Start(args) => {
            let StartArgs {
                db_path,
                mode,
                genesis,
                p2p_listen,
                p2p_quic_listen,
                bootstrap_peer,
                p2p_key,
                rpc_listen,
                grpc_listen,
                validator_wallet,
                validator_password,
                validator_sk,
                block_interval_ms,
                bft_timeout_ms,
                block_builder_timeout_ms,
                block_builder_peer,
                reward_to,
                esplora_url,
                btc_network,
                l1_anchor_sk,
                l1_anchor_policy,
                l1_anchor_signer,
                l1_anchor_signer_token,
                l1_anchor_signer_timeout_ms,
                l1_anchor_signer_grace_ms,
                l1_anchor_interval,
                l1_anchor_zk_wait_secs,
                l1_poll_secs,
                l1_startup_timeout_secs,
                l1_output_mode,
                otlp_endpoint,
                otel_service_name,
                log_format,
                metrics_listen,
                api_token,
                api_rate_limit_rps,
                api_rate_limit_burst,
                p2p_trace_propagation,
                zk_prover,
                zk_epoch_blocks,
                mdns,
                p2p_allow_peer,
                block_builder_client,
                p2p_max_inbound,
                p2p_sync_rate_limit,
                kad,
                p2p_external_addr,
                p2p_allow_private_addrs,
                p2p_relay_server,
                p2p_relay,
                checkpoints,
                checkpoints_file,
                quarantine_anchors,
            } = *args;
            if zk_epoch_blocks > MAX_ZK_EPOCH_BLOCKS as u64 {
                return Err(format!(
                    "--zk-epoch-blocks ({zk_epoch_blocks}) cannot exceed {MAX_ZK_EPOCH_BLOCKS}"
                )
                .into());
            }
            let genesis = match genesis {
                Some(path) => Some(load_genesis_file(&path)?),
                None => None,
            };
            let genesis_hash = match &genesis {
                Some(g) => Some(g.genesis_hash()?),
                None => None,
            };
            let (chain_id, btc_network) = match &genesis {
                Some(g) => {
                    if let Some(c) = chain_id_arg.filter(|c| *c != g.chain_id) {
                        return Err(format!(
                            "--chain-id {c:#010x} conflicts with the genesis chain id {:#010x}",
                            g.chain_id
                        )
                        .into());
                    }
                    if let Some(n) = btc_network.as_ref().filter(|n| **n != g.btc_network) {
                        return Err(format!(
                            "--btc-network {n} conflicts with the genesis network {}",
                            g.btc_network
                        )
                        .into());
                    }
                    (g.chain_id, g.btc_network.clone())
                }
                None => (
                    chain_id,
                    btc_network.unwrap_or_else(|| "signet".to_string()),
                ),
            };
            let resolved_log_format = LogFormat::from_str(&log_format)?;
            let resolved_otlp_endpoint = otlp_endpoint.or_else(|| {
                std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .ok()
                    .filter(|s| !s.is_empty())
            });
            let resolved_service_name = otel_service_name
                .or_else(|| {
                    std::env::var("OTEL_SERVICE_NAME")
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "qtreexo-node".to_string());
            let resolved_api_token = api_token.or_else(|| {
                std::env::var("QTREEXO_API_TOKEN")
                    .ok()
                    .filter(|s| !s.is_empty())
            });

            let node_mode = NodeMode::from(mode);
            let mode_str = match node_mode {
                NodeMode::Bridge => "bridge",
                NodeMode::Validator => "validator",
            };
            let mut telemetry_cfg = TelemetryConfig::default_with_mode(mode_str, chain_id);
            telemetry_cfg.service_name = resolved_service_name;
            telemetry_cfg.log_format = resolved_log_format;
            telemetry_cfg.otlp_endpoint = resolved_otlp_endpoint.clone();
            telemetry_cfg.enable_prometheus = metrics_listen.is_some() || rpc_listen.is_some();
            let telemetry = init_telemetry(telemetry_cfg)?;

            if let Some(ref ep) = resolved_otlp_endpoint {
                tracing::info!(endpoint = %ep, "OpenTelemetry OTLP/gRPC (Zstd) exporter enabled");
            }

            let api_guard = ApiGuard::from_config(&ApiGuardConfig {
                bearer_token: resolved_api_token,
                rate_limit_rps: api_rate_limit_rps,
                rate_limit_burst: api_rate_limit_burst,
            });
            if api_guard.is_some() {
                tracing::info!(
                    rate_limit_rps = api_rate_limit_rps,
                    rate_limit_burst = api_rate_limit_burst,
                    "REST & gRPC edge ApiGuard active"
                );
            }

            if let Some(g) = &genesis_hash {
                tracing::info!(genesis_hash = %hex::encode(g), chain_id = format!("{chain_id:#010x}"), "Genesis loaded");
            }
            let mut cfg = match node_mode {
                NodeMode::Bridge => NodeConfig::bridge(db_path).with_chain_id(chain_id),
                NodeMode::Validator => NodeConfig::validator(db_path).with_chain_id(chain_id),
            };
            if zk_prover {
                cfg.zk_prover = Some(Arc::new(Plonky3BlockProver::new()));
            }
            cfg.zk_epoch_blocks = zk_epoch_blocks;
            cfg.metrics = telemetry.metrics.clone();
            let committee_cfg = match &genesis {
                Some(g) => Some(g.committee_config()?),
                None => None,
            };
            cfg.committee = committee_cfg.clone();
            cfg.genesis_hash = genesis_hash;
            if let Some(g) = &genesis {
                cfg.rotation = g.rotation;
                cfg.vault = g.vault();
                cfg.vault_rotation = g.vault_rotation;
                cfg.anchoring = g.anchoring.clone().into();
            }
            let mut trusted_checkpoints = std::collections::BTreeMap::new();
            if let Some(path) = &checkpoints_file {
                let g = genesis_hash.ok_or("--checkpoints-file requires --genesis")?;
                let release = load_checkpoints_file(path, &g)?;
                for entry in release.checkpoints {
                    add_checkpoint(&mut trusted_checkpoints, entry)?;
                }
                if !release.amendments.is_empty() {
                    cfg.anchoring.amendments = release.amendments;
                    let epochs = cfg.anchoring.key_epochs()?;
                    tracing::warn!(
                        amendments = ?epochs
                            .amendments()
                            .iter()
                            .map(|a| hex::encode(a.hash))
                            .collect::<Vec<_>>(),
                        "Release amendments of the anchoring rules loaded (R7b)"
                    );
                }
            }
            for c in &checkpoints {
                add_checkpoint(&mut trusted_checkpoints, parse_checkpoint(c)?)?;
            }
            if !trusted_checkpoints.is_empty() {
                tracing::info!(
                    count = trusted_checkpoints.len(),
                    "Trusted checkpoints loaded"
                );
            }
            cfg.checkpoints = trusted_checkpoints.clone();
            cfg.operator_quarantine = quarantine_anchors
                .iter()
                .map(|t| parse_display_txid(t, "--quarantine-anchor"))
                .collect::<Result<_, _>>()?;
            let anchoring_enforced = cfg.anchoring.enforced();
            cfg.btc_network = BitcoinNetwork::from_str(&btc_network)?;
            let committee_horizon = genesis
                .as_ref()
                .map_or(DEFAULT_ACTIVATION_DELAY, |g| g.rotation.activation_delay);
            let has_genesis_vault = genesis.as_ref().is_some_and(|g| g.vault().is_some());

            // A validator key makes this node a BFT voter. Its index is its position in the
            // committee of each height, so it votes exactly while its key is a member (a key
            // added by a committee update starts voting at the activation height).
            let validator_password = validator_password.or_else(|| {
                std::env::var("QTREEXO_VALIDATOR_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty())
            });
            let validator_seed =
                load_ml_dsa_seed(validator_wallet, validator_password, validator_sk)?;
            if validator_seed.is_some() && committee_cfg.is_none() {
                return Err(
                    "a validator key requires --genesis (the committee it belongs to)".into(),
                );
            }

            let mut l1_poller_shutdown = None;
            let mut l1_anchor_task = None;
            let esplora_enabled = esplora_url.is_some()
                || has_genesis_vault
                || !l1_anchor_sk.is_empty()
                || !l1_anchor_signer.is_empty()
                || anchoring_enforced;
            if esplora_enabled {
                let anchor_policies = l1_anchor_policy
                    .iter()
                    .map(|p| p.parse::<SignerPolicy>())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("--l1-anchor-policy: {e}"))?;
                let settlement = build_esplora_settlement(
                    esplora_url.clone(),
                    &btc_network,
                    &l1_output_mode,
                    &l1_anchor_sk,
                    anchor_policies,
                    &RemoteSigners {
                        urls: l1_anchor_signer.clone(),
                        tokens: l1_anchor_signer_token.clone(),
                        timing: blockchain::adapters::anchor_signer::RoundTiming {
                            timeout: Duration::from_millis(l1_anchor_signer_timeout_ms.max(1)),
                            grace: Duration::from_millis(l1_anchor_signer_grace_ms),
                        },
                    },
                    chain_id,
                )?;
                for url in &l1_anchor_signer {
                    tracing::info!(signer = %url, "remote anchor signer");
                }
                let settlement_init = settlement.clone();
                match tokio::task::spawn_blocking(move || settlement_init.refresh_tip_height())
                    .await?
                {
                    Ok(tip) => tracing::info!(tip_height = tip, "Connected to Bitcoin L1 Esplora"),
                    Err(e) => tracing::warn!(error = %e, "Initial Esplora tip refresh failed"),
                }
                if anchoring_enforced {
                    // Load the anchor index before syncing a single block (R6).
                    blockchain::ports::settlement::L1Settlement::set_anchoring(
                        settlement.as_ref(),
                        &cfg.anchoring,
                    );
                    // Validators retry with backoff (Esplora may still be starting); other
                    // nodes try once and let the background poller catch up.
                    let deadline = std::time::Instant::now()
                        + Duration::from_secs(if validator_seed.is_some() {
                            l1_startup_timeout_secs
                        } else {
                            0
                        });
                    let mut backoff = Duration::from_secs(1);
                    let scan = loop {
                        let s = settlement.clone();
                        let res = tokio::task::spawn_blocking(move || s.refresh_anchors()).await?;
                        match res {
                            Err(e) if std::time::Instant::now() + backoff < deadline => {
                                tracing::warn!(
                                    error = %e,
                                    retry_in_secs = backoff.as_secs(),
                                    "L1 anchor scan failed; retrying"
                                );
                                tokio::time::sleep(backoff).await;
                                backoff = (backoff * 2).min(Duration::from_secs(10));
                            }
                            other => break other,
                        }
                    };
                    match scan {
                        Ok(n) => tracing::info!(anchors = n, "L1 anchor index loaded"),
                        Err(e) if validator_seed.is_some() && trusted_checkpoints.is_empty() => {
                            return Err(format!(
                                "this network enforces L1 anchors and the Esplora scan failed \
                                 ({e}); a validator does not start without Bitcoin access or a \
                                 trusted --checkpoint/--checkpoints-file"
                            )
                            .into());
                        }
                        Err(e) => tracing::warn!(
                            error = %e,
                            "L1 anchor scan failed: syncing WITHOUT protection against \
                             long-range attacks beyond the trusted checkpoints"
                        ),
                    }
                    let held: Vec<[u8; 32]> = l1_anchor_sk
                        .iter()
                        .map(|sk| {
                            Ok::<_, Box<dyn std::error::Error>>(
                                TaprootKeypair::from_hex(sk)?
                                    .x_only_public_key()?
                                    .serialize(),
                            )
                        })
                        .collect::<Result<_, _>>()?;
                    for sk in &held {
                        tracing::info!(
                            anchor_key = %hex::encode(sk),
                            "anchor signer key loaded"
                        );
                    }
                    let network = BitcoinNetwork::from_str(&btc_network)?;
                    for (source, policy) in cfg
                        .anchoring
                        .known_policies()
                        .into_iter()
                        .map(|p| ("anchoring rules", p))
                        .chain(l1_anchor_policy.iter().filter_map(|p| {
                            p.parse::<SignerPolicy>()
                                .ok()
                                .map(|p| ("--l1-anchor-policy", p))
                        }))
                    {
                        let held_here = policy.keys.iter().filter(|k| held.contains(k)).count();
                        if held_here == 0 {
                            continue;
                        }
                        let address = policy
                            .script_pubkey()
                            .ok()
                            .and_then(|s| {
                                bitcoin::Address::from_script(&s, network.to_bitcoin_network()).ok()
                            })
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                        tracing::info!(
                            source,
                            policy = %format!("{} of {}", policy.threshold, policy.keys.len()),
                            held = held_here,
                            %address,
                            "anchor signer policy (anchors while its script is in force and \
                             this Bridge holds a threshold of its keys)"
                        );
                    }
                }
                l1_poller_shutdown =
                    Some(settlement.spawn_poller(Duration::from_secs(l1_poll_secs.max(1))));
                cfg.l1_settlement = settlement;
            }

            let handle = spawn_node_actor(cfg)?;
            let zk_worker = if zk_prover {
                tracing::info!("Background Plonky3 ZK-STARK prover worker active");
                Some(spawn_zk_prover_worker(handle.clone()))
            } else {
                None
            };
            let status = handle.status().await?;
            // The chain's committee history (genesis epoch + rotations stored in the database).
            let committee_schedule = match committee_cfg {
                Some(_) => Some(handle.committee_schedule().await?),
                None => None,
            };
            tracing::info!(
                mode = ?status.mode,
                height = status.height,
                tip_hash = %status.tip_hash,
                l1_anchor_height = status.l1_anchor_height,
                utxo_count = status.utxo_count,
                committee_size = status.committee_size,
                committee_quorum = status.committee_quorum,
                "Node initialized"
            );

            if esplora_enabled && l1_anchor_interval > 0 {
                let mut events_rx = handle.subscribe_events();
                let anchor_handle = handle.clone();
                let zk_epoch_len = if zk_prover { zk_epoch_blocks } else { 0 };
                let zk_wait = Duration::from_secs(l1_anchor_zk_wait_secs);
                let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    break;
                                }
                            }
                            ev = events_rx.recv() => {
                                match ev {
                                    Ok(NodeEvent::BlockCommitted { height, .. })
                                        if height > 0 && height.is_multiple_of(l1_anchor_interval) =>
                                    {
                                        // The ZK worker starts proving the epoch on this same event;
                                        // anchoring right away would always miss the proof (QTRX).
                                        wait_for_epoch_proof(&anchor_handle, height, zk_epoch_len, zk_wait)
                                            .await;
                                        match anchor_handle.publish_l1_anchor(Some(height)).await {
                                            Ok(rec) => tracing::info!(
                                                l2_height = height,
                                                bitcoin_txid = %rec.bitcoin_txid_display,
                                                "Anchored L2 block onto Bitcoin L1"
                                            ),
                                            Err(e) => tracing::warn!(
                                                l2_height = height,
                                                error = %e,
                                                "Auto L1 anchor failed"
                                            ),
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
                l1_anchor_task = Some(stop_tx);
            }

            let kem_pair = Arc::new(PqKemSecretKey::generate()?);

            let mut p2p_handle = None;
            let p2p_addrs = match (p2p_listen, p2p_quic_listen) {
                (Some(primary), Some(quic)) => Some((primary.parse()?, Some(quic.parse()?))),
                (Some(primary), None) => Some((primary.parse()?, None)),
                (None, Some(quic)) => {
                    // Reuse `quic` as primary while still enforcing `/quic-v1` validation in `spawn_p2p`.
                    Some((quic.parse()?, Some(quic.parse()?)))
                }
                (None, None) => None,
            };
            if let Some((listen_addr, quic_listen_addr)) = p2p_addrs {
                let require_tcp = multiaddr_transport_label(&listen_addr) == "tcp";
                let require_quic =
                    multiaddr_transport_label(&listen_addr) == "quic" || quic_listen_addr.is_some();
                let bootstrap_peers = bootstrap_peer
                    .iter()
                    .map(|s| s.parse())
                    .collect::<Result<Vec<_>, _>>()?;
                if p2p_trace_propagation {
                    tracing::info!("P2P TCP/QUIC traceparent propagation enabled (opt-in)");
                }
                let kad_mode = kad.unwrap_or(match node_mode {
                    NodeMode::Bridge => KadMode::Auto,
                    NodeMode::Validator => KadMode::Off,
                });
                let external_addrs = p2p_external_addr
                    .iter()
                    .map(|s| s.parse::<libp2p::Multiaddr>())
                    .collect::<Result<Vec<_>, _>>()?;
                if kad_mode != KadMode::Off {
                    tracing::info!(?kad_mode, "Kademlia peer discovery enabled");
                }
                let relay_addrs = p2p_relay
                    .iter()
                    .map(|s| s.parse::<libp2p::Multiaddr>())
                    .collect::<Result<Vec<_>, _>>()?;
                if let Some(bad) = relay_addrs
                    .iter()
                    .find(|a| !matches!(a.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(_))))
                {
                    return Err(
                        format!("--p2p-relay {bad} must end with /p2p/<relay PeerId>").into(),
                    );
                }
                if p2p_relay_server {
                    if external_addrs.is_empty() && kad_mode == KadMode::Off {
                        tracing::warn!(
                            "--p2p-relay-server stays inactive until an external address is confirmed: \
                             set --p2p-external-addr or enable --kad (AutoNAT)"
                        );
                    } else {
                        tracing::info!("Circuit Relay v2 server enabled");
                    }
                }
                // Committee PeerIds follow the chain (P2P derives them from the schedule); the
                // flags only add extra peers such as the Bridge.
                let allowed_peers = parse_peer_ids(&p2p_allow_peer, "--p2p-allow-peer")?;
                let block_builder_clients =
                    parse_peer_ids(&block_builder_client, "--block-builder-client")?;
                if matches!(node_mode, NodeMode::Bridge)
                    && block_builder_clients.is_empty()
                    && committee_schedule.is_none()
                {
                    tracing::warn!(
                        "no --block-builder-client: this Bridge will not build candidate blocks \
                         for stateless proposers"
                    );
                }
                let mut p2p = spawn_p2p(
                    P2pConfig {
                        listen_addr,
                        quic_listen_addr,
                        bootstrap_peers,
                        kem_secret: Some(Arc::new(kem_pair.0.clone())),
                        identity_path: p2p_key,
                        trace_propagation: p2p_trace_propagation,
                        metrics: telemetry.metrics.clone(),
                        bootstrap_redial_secs: DEFAULT_BOOTSTRAP_REDIAL_SECS,
                        chain_id,
                        enable_mdns: mdns,
                        allowed_peers,
                        block_builder_clients,
                        max_inbound_connections: p2p_max_inbound,
                        max_connections_per_peer: DEFAULT_MAX_CONNECTIONS_PER_PEER,
                        sync_rate_limit_per_sec: p2p_sync_rate_limit,
                        kad_mode,
                        external_addrs,
                        allow_private_addrs: p2p_allow_private_addrs,
                        target_outbound_peers: DEFAULT_TARGET_OUTBOUND_PEERS,
                        discovery_interval: DEFAULT_DISCOVERY_INTERVAL,
                        autonat_probe_delay: DEFAULT_AUTONAT_PROBE_DELAY,
                        bft_committee: committee_schedule.clone(),
                        committee_horizon,
                        committee_allowlist: validator_seed.is_some(),
                        relay_server: p2p_relay_server,
                        relay_addrs,
                        genesis_hash,
                    },
                    handle.clone(),
                )?;
                let bound_addrs = tokio::time::timeout(
                    Duration::from_secs(3),
                    p2p.wait_for_transports(require_tcp, require_quic),
                )
                .await
                .unwrap_or_else(|_| p2p.listen_addrs());
                for bound in bound_addrs {
                    tracing::info!(
                        %bound,
                        transport = multiaddr_transport_label(&bound),
                        peer_id = %p2p.peer_id,
                        "P2P listening"
                    );
                }
                p2p_handle = Some(p2p);
            }

            let mut bft_handle = None;
            if let Some(seed) = validator_seed {
                let p2p = p2p_handle
                    .as_ref()
                    .ok_or("--p2p-listen or --p2p-quic-listen is required for a validator")?;
                let schedule = committee_schedule.ok_or("a validator requires --genesis")?;
                let current = schedule.at(status.height.saturating_add(1)).clone();
                let val_idx = current.epoch().index_of(&seed.public_key());
                if val_idx.is_none() {
                    tracing::warn!(
                        "validator key is not a member of the committee in force: running as an \
                         observer until a committee update activates it"
                    );
                }
                let mut bft_cfg =
                    BftDriverConfig::new(chain_id, current, Some((val_idx.unwrap_or(0), seed)));
                bft_cfg.propose_interval_ms = block_interval_ms;
                bft_cfg.base_timeout_ms = bft_timeout_ms;
                bft_cfg.block_builder_timeout_ms = block_builder_timeout_ms;
                bft_cfg.block_builders = block_builder_peer
                    .iter()
                    .map(|s| {
                        s.parse::<libp2p::PeerId>()
                            .map_err(|e| format!("invalid --block-builder-peer '{s}': {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                bft_cfg.reward_to = match reward_to {
                    Some(r) => Some(parse_hash32(&r, "reward_to")?),
                    None => None,
                };
                bft_handle = Some(spawn_bft_driver(bft_cfg, handle.clone(), p2p.clone()).await?);
                tracing::info!(
                    validator_index = ?val_idx,
                    block_interval_ms,
                    bft_timeout_ms,
                    "Live BFT driver active"
                );
            }

            let mut rpc_handle = None;
            if let Some(rpc_addr) = rpc_listen {
                tracing::info!(kem_pubkey = %hex::encode(&kem_pair.1.0), "ML-KEM-768 RPC keypair ready");
                let rpc = spawn_rpc_server(
                    rpc_addr,
                    RpcState {
                        handle: handle.clone(),
                        kem_keypair: Some(kem_pair.clone()),
                        api_guard: api_guard.clone(),
                        metrics: telemetry.metrics.clone(),
                        prometheus_registry: telemetry.prometheus_registry.clone(),
                    },
                )
                .await?;
                tracing::info!(addr = %rpc.local_addr, "HTTP/JSON RPC listening");
                rpc_handle = Some(rpc);
            }

            let mut grpc_handle = None;
            if let Some(grpc_addr) = grpc_listen {
                if rpc_handle.is_none() {
                    tracing::info!(kem_pubkey = %hex::encode(&kem_pair.1.0), "ML-KEM-768 gRPC keypair ready");
                }
                let grpc = spawn_grpc_server(
                    grpc_addr,
                    GrpcState {
                        handle: handle.clone(),
                        kem_keypair: Some(kem_pair.clone()),
                        api_guard: api_guard.clone(),
                        metrics: telemetry.metrics.clone(),
                    },
                )
                .await?;
                tracing::info!(
                    addr = %grpc.local_addr,
                    "gRPC listening (zstd, health, reflection v1/v1alpha)"
                );
                grpc_handle = Some(grpc);
            }

            let mut metrics_handle = None;
            if let Some(metrics_addr) = metrics_listen
                && let Some(ref registry) = telemetry.prometheus_registry
            {
                let metrics_srv = spawn_metrics_server(metrics_addr, registry.clone()).await?;
                tracing::info!(
                    addr = %metrics_srv.local_addr,
                    "Prometheus metrics listening on /metrics"
                );
                metrics_handle = Some(metrics_srv);
            }

            if p2p_handle.is_some()
                || rpc_handle.is_some()
                || grpc_handle.is_some()
                || metrics_handle.is_some()
                || zk_worker.is_some()
            {
                tracing::info!(
                    "Node running. Press Ctrl+C (or send SIGTERM) to shut down gracefully."
                );
                wait_for_shutdown_signal().await?;
                if let Some(worker) = zk_worker {
                    worker.shutdown();
                }
                if let Some(stop_tx) = l1_anchor_task {
                    let _ = stop_tx.send(true);
                }
                if let Some(poller_tx) = l1_poller_shutdown {
                    let _ = poller_tx.send(true);
                }
                if let Some(bft) = bft_handle {
                    bft.shutdown();
                }
                if let Some(m_srv) = metrics_handle {
                    m_srv.shutdown();
                }
                if let Some(grpc) = grpc_handle {
                    grpc.shutdown();
                }
                if let Some(rpc) = rpc_handle {
                    rpc.shutdown();
                }
                if let Some(p2p) = p2p_handle {
                    p2p.shutdown();
                }
            }
            handle.shutdown().await;
            telemetry.shutdown();
        }
        Commands::Balance {
            db_path,
            address,
            rpc_url,
            api_token,
        } => {
            let pk_hash = parse_hash32(&address, "address")?;
            if let Some(rpc_url) = rpc_url {
                let rpc = RpcTarget { rpc_url, api_token };
                let pk_hex = hex::encode(pk_hash);
                let info = tokio::task::spawn_blocking(move || {
                    fetch_balance(&rpc, &pk_hex).map_err(|e| e.to_string())
                })
                .await??;
                print_balance(&info);
                return Ok(());
            }
            let handle = spawn_node_actor(NodeConfig::bridge(db_path).with_chain_id(chain_id))?;
            let info = handle.get_balance(pk_hash).await?;
            print_balance(&info);
            handle.shutdown().await;
        }
        Commands::Send {
            db_path,
            wallet,
            password,
            sk,
            to,
            amount,
            fee,
            mine_now,
            voter_sk,
            reward_to,
            rpc_url,
            api_token,
        } => {
            let sender_seed = load_ml_dsa_seed(wallet, wallet_password(password), sk)?
                .ok_or("provide either --wallet <file> --password <pwd> or --sk <hex>")?;

            let recipient = parse_hash32(&to, "to")?;
            if let Some(rpc_url) = rpc_url {
                if amount == 0 {
                    return Err("--amount must be greater than 0".into());
                }
                let rpc = RpcTarget { rpc_url, api_token };
                let outputs = vec![TxOut::standard(amount, recipient)];
                let tx = tokio::task::spawn_blocking(move || {
                    remote_transfer(&rpc, chain_id_arg, &sender_seed, outputs, fee)
                })
                .await?
                .map_err(|e| e.to_string())?;
                println!("Signed & submitted tx: {}", hex::encode(tx.txid()?));
                return Ok(());
            }
            let (voters, voter_pks) = parse_voters(&voter_sk)?;

            let mut cfg = NodeConfig::bridge(db_path).with_chain_id(chain_id);
            if !voter_pks.is_empty() {
                cfg.committee = build_committee_from_pks(&voter_pks, chain_id)?;
            }

            let handle = spawn_node_actor(cfg)?;
            let tx = handle
                .build_and_submit_payment(sender_seed, recipient, amount, fee)
                .await?;
            println!("Signed & submitted tx: {}", hex::encode(tx.txid()?));

            if mine_now {
                let reward = match reward_to {
                    Some(r) => Some(parse_hash32(&r, "reward_to")?),
                    None => None,
                };
                let pkg = handle
                    .produce_block(reward, vec![], voters, [0u8; 32], 1000)
                    .await?;
                println!(
                    "Mined block {}! Hash: {}",
                    pkg.block.header.height,
                    hex::encode(pkg.block.hash())
                );
            }
            handle.shutdown().await;
        }
        Commands::Mine {
            db_path,
            reward_to,
            voter_sk,
            voter_wallet,
            voter_password,
        } => {
            let mut voters = Vec::new();
            let mut voter_pks = Vec::new();
            if let Some(wallet_path) = voter_wallet {
                let pwd = voter_password.ok_or("--voter-password required for --voter-wallet")?;
                let seed = EncryptedKeystore::load_from_file(wallet_path)?
                    .open(&pwd)?
                    .0;
                voter_pks.push(seed.public_key());
                voters.push((0u16, seed));
            }
            for (i, hex_sk) in voter_sk.iter().enumerate() {
                let seed = MlDsaSecretSeed::from_bytes(&hex::decode(hex_sk)?)?;
                voter_pks.push(seed.public_key());
                voters.push((i as u16, seed));
            }

            let mut cfg = NodeConfig::bridge(db_path).with_chain_id(chain_id);
            if !voter_pks.is_empty() {
                cfg.committee = build_committee_from_pks(&voter_pks, chain_id)?;
            }

            let reward = match reward_to {
                Some(r) => Some(parse_hash32(&r, "reward_to")?),
                None => None,
            };

            let handle = spawn_node_actor(cfg)?;
            let pkg = handle
                .produce_block(reward, vec![], voters, [0u8; 32], 1000)
                .await?;
            println!(
                "Successfully mined and applied block {}! Hash: {}",
                pkg.block.header.height,
                hex::encode(pkg.block.hash())
            );
            handle.shutdown().await;
        }
        Commands::PegOut {
            db_path,
            wallet,
            password,
            sk,
            btc_address,
            btc_network,
            amount,
            fee,
            forced_exit,
            mine_now,
            voter_sk,
            reward_to,
            rpc_url,
            api_token,
        } => {
            let network = BitcoinNetwork::from_str(&btc_network)?;
            let l1_script_pubkey = parse_bitcoin_address_script(&btc_address, network)?;
            let sender_seed = load_ml_dsa_seed(wallet, wallet_password(password), sk)?
                .ok_or("provide either --wallet <file> --password <pwd> or --sk <hex>")?;
            if let Some(rpc_url) = rpc_url {
                if amount < MIN_PEGOUT_SATS {
                    return Err(format!(
                        "peg-out amount {amount} sats is below dust minimum {MIN_PEGOUT_SATS} sats"
                    )
                    .into());
                }
                let rpc = RpcTarget { rpc_url, api_token };
                let outputs = vec![TxOut::pegout(amount, l1_script_pubkey, forced_exit)];
                let tx = tokio::task::spawn_blocking(move || {
                    remote_transfer(&rpc, chain_id_arg, &sender_seed, outputs, fee)
                })
                .await?
                .map_err(|e| e.to_string())?;
                println!(
                    "Signed & submitted Peg-Out burn tx (forced_exit={}): {}",
                    forced_exit,
                    hex::encode(tx.txid()?)
                );
                return Ok(());
            }
            let (voters, voter_pks) = parse_voters(&voter_sk)?;

            let mut cfg = NodeConfig::bridge(db_path).with_chain_id(chain_id);
            if !voter_pks.is_empty() {
                cfg.committee = build_committee_from_pks(&voter_pks, chain_id)?;
            }

            let handle = spawn_node_actor(cfg)?;
            let tx = handle
                .build_and_submit_pegout(sender_seed, l1_script_pubkey, amount, fee, forced_exit)
                .await?;
            println!(
                "Signed & submitted Peg-Out burn tx (forced_exit={}): {}",
                forced_exit,
                hex::encode(tx.txid()?)
            );

            if mine_now {
                let reward = match reward_to {
                    Some(r) => Some(parse_hash32(&r, "reward_to")?),
                    None => None,
                };
                let pkg = handle
                    .produce_block(reward, vec![], voters, [0u8; 32], 1000)
                    .await?;
                println!(
                    "Mined block {}! Hash: {}",
                    pkg.block.header.height,
                    hex::encode(pkg.block.hash())
                );
            }
            handle.shutdown().await;
        }
        Commands::PegOutProof {
            db_path,
            txid,
            vout,
            from_epoch,
            allow_unanchored,
        } => {
            let txid_hash = parse_hash32(&txid, "txid")?;
            let handle = spawn_node_actor(NodeConfig::validator(db_path).with_chain_id(chain_id))?;
            match handle
                .get_pegout_proof(txid_hash, vout, from_epoch, allow_unanchored)
                .await?
            {
                Some(proof) => {
                    println!("{}", serde_json::to_string_pretty(&proof)?);
                }
                None => {
                    handle.shutdown().await;
                    return Err(format!("Peg-Out receipt {txid}:{vout} not found").into());
                }
            }
            handle.shutdown().await;
        }
        Commands::VerifyPegOutProof {
            proof,
            genesis,
            trusted_epoch,
            esplora_url,
            checkpoints,
            checkpoints_file,
            allow_unanchored,
        } => {
            let text = if proof.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                s
            } else {
                std::fs::read_to_string(&proof)?
            };
            let proof: PegOutBurnProof = serde_json::from_str(&text)?;
            let genesis = load_genesis_file(&genesis)?;
            let trusted = match trusted_epoch {
                Some(path) => {
                    let json: CommitteeEpochJson =
                        serde_json::from_str(&std::fs::read_to_string(path)?)?;
                    json.to_config(genesis.chain_id)?
                }
                None => genesis.committee_config()?,
            };
            proof
                .verify(
                    &trusted,
                    &genesis.rotation,
                    genesis.chain_id,
                    &Libp2pPeerVerifier,
                )
                .map_err(|e| format!("INVALID peg-out proof: {e}"))?;
            let anchor = verify_proof_anchor(
                &proof,
                &genesis,
                esplora_url.as_deref(),
                &checkpoints,
                checkpoints_file.as_deref(),
                allow_unanchored,
            )
            .await?;
            println!(
                "valid: burn of {} sats ({}:{}) at L2 height {}, signed by committee epoch {}, \
                 chain from trusted epoch {} ({} step(s)); {anchor}",
                proof.receipt.amount_sats,
                hex::encode(proof.receipt.l2_txid),
                proof.receipt.l2_vout,
                proof.receipt.l2_block_height,
                proof.committee.epoch,
                trusted.epoch().epoch,
                proof.epoch_chain.len()
            );
        }
        Commands::AnchorL1 {
            db_path,
            esplora_url,
            btc_network,
            l1_anchor_sk,
            height,
            dry_run,
            l1_output_mode,
        } => {
            let mode = L1OutputMode::from_str(&l1_output_mode)?;
            if dry_run {
                let handle =
                    spawn_node_actor(NodeConfig::validator(db_path).with_chain_id(chain_id))?;
                let commitment = handle.build_anchor_commitment(height).await?;
                println!("Dry-Run L2 Anchor Commitment ({:?}):", mode);
                println!("{}", serde_json::to_string_pretty(&commitment)?);
                println!(
                    "OP_RETURN v2 payload (80 B): {}",
                    hex::encode(commitment.op_return_payload())
                );
                match mode {
                    L1OutputMode::Bip360P2mr => {
                        let (spk, merkle_root) = derive_anchor_p2mr_output(&commitment)?;
                        println!("BIP-360 P2MR Merkle Root: {}", merkle_root);
                        println!(
                            "BIP-360 P2MR OP_2 scriptPubKey: {}",
                            hex::encode(spk.as_bytes())
                        );
                    }
                    L1OutputMode::TaprootP2tr => {
                        let (spk, _) = derive_anchor_taproot_output(&commitment)?;
                        println!("Taproot P2TR scriptPubKey: {}", hex::encode(spk.as_bytes()));
                    }
                }
                handle.shutdown().await;
            } else {
                let sk_hex =
                    l1_anchor_sk.ok_or("--l1-anchor-sk is required unless --dry-run is set")?;
                let settlement = build_esplora_settlement(
                    esplora_url,
                    &btc_network,
                    &l1_output_mode,
                    &[sk_hex],
                    Vec::new(),
                    &RemoteSigners::default(),
                    chain_id,
                )?;
                let mut cfg = NodeConfig::validator(db_path).with_chain_id(chain_id);
                cfg.l1_settlement = settlement;
                let handle = spawn_node_actor(cfg)?;
                let record = handle.publish_l1_anchor(height).await?;
                println!("{}", serde_json::to_string_pretty(&record)?);
                handle.shutdown().await;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_chain_id, parse_display_txid};
    use blockchain::domain::model::DEFAULT_CHAIN_ID;

    /// `--quarantine-anchor` takes the txid as `GET /anchoring` and explorers display it
    /// (reversed byte order).
    #[test]
    fn quarantine_txids_are_parsed_from_display_order() {
        let mut internal = [0u8; 32];
        internal[0] = 0x01;
        internal[31] = 0xff;
        let display = format!("ff{}01", "00".repeat(30));
        assert_eq!(parse_display_txid(&display, "--x"), Ok(internal));
        assert_eq!(
            parse_display_txid(&format!(" {display} "), "--x"),
            Ok(internal)
        );
        for bad in ["zz", "00", &"00".repeat(33)] {
            let err = parse_display_txid(bad, "--quarantine-anchor").unwrap_err();
            assert!(err.starts_with("--quarantine-anchor:"), "{err}");
        }
    }

    #[test]
    fn chain_id_parses_hex_and_decimal_and_default_matches_constant() {
        assert_eq!(parse_chain_id("0x42545051"), Ok(DEFAULT_CHAIN_ID));
        assert_eq!(parse_chain_id("0x4254_5051"), Ok(DEFAULT_CHAIN_ID));
        assert_eq!(parse_chain_id("1112821841"), Ok(DEFAULT_CHAIN_ID));
        assert_eq!(parse_chain_id("0X51545354"), Ok(0x5154_5354));
        assert!(parse_chain_id("0x1_0000_0000").is_err());
        assert!(parse_chain_id("qtst").is_err());
        assert!(parse_chain_id("").is_err());
    }
}
