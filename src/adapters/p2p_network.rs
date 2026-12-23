use crate::adapters::mempool::MempoolError;
use crate::adapters::node_actor::{
    CompactBlockOutcome, NodeError, NodeEvent, NodeHandle, NodeMode,
};
use crate::adapters::observability::{QtreexoMetrics, WireTraceContext};
use crate::adapters::pq_tls::PqTlsConfig;
use crate::domain::bft::BftMessage;
use crate::domain::crypto::{Hash256, PqKem, PqKemSecretKey, PqSealedEnvelope, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{
    BlockPackage, CommitteeConfig, CompactBlock, DEFAULT_CHAIN_ID, MAX_TXS_PER_BLOCK, Transaction,
};
use crate::domain::rotation::{
    CommitteeSchedule, CommitteeUpdate, CommitteeView, DEFAULT_ACTIVATION_DELAY,
};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, allow_block_list, autonat,
    connection_limits, dcutr,
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt},
    gossipsub, identify, identity, kad, mdns,
    multiaddr::Protocol,
    relay,
    request_response::{self, OutboundRequestId, ProtocolSupport},
    swarm::{ConnectionId, DialError, ListenError, SwarmEvent, behaviour::toggle::Toggle},
    tcp, yamux,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Logical gossipsub topic names. On the wire every topic is scoped by chain id through
/// [`scoped_topic`] (`qtreexo/<chain_id_hex>/tx/v1`), so nodes of different networks
/// (testnet vs mainnet) never exchange gossip even when they share a peer.
pub const TOPIC_TX: &str = "tx/v1";
pub const TOPIC_BLOCKS: &str = "blocks/v1";
pub const TOPIC_BFT: &str = "bft/v1";

/// Wire gossipsub topic for a logical topic (`TOPIC_*`) on `chain_id`.
pub fn scoped_topic(chain_id: u32, logical: &str) -> String {
    format!("qtreexo/{chain_id:08x}/{logical}")
}

/// Unicast sync protocol name scoped by chain id: `/qtreexo/<chain_id_hex>/sync/1.0.0`.
/// A peer of another network does not negotiate it, so sync and block-builder requests
/// never cross networks.
pub fn sync_protocol(chain_id: u32) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/qtreexo/{chain_id:08x}/sync/1.0.0"))
        .expect("protocol name starts with '/'")
}

/// `identify` `protocol_version` advertised by this network. libp2p fixes the identify
/// protocol name itself (`/ipfs/id/1.0.0`), so the chain id travels in this field instead;
/// peers announcing anything else are disconnected right after the identify exchange. With a
/// genesis, its first 8 bytes are appended, so nodes sharing a chain id but started from
/// another genesis (different committee or vault) are dropped too.
pub fn identify_protocol_version(chain_id: u32, genesis_hash: Option<&Hash256>) -> String {
    match genesis_hash {
        Some(g) => format!("qtreexo/{chain_id:08x}/{}/1.0.0", hex::encode(&g[..8])),
        None => format!("qtreexo/{chain_id:08x}/1.0.0"),
    }
}

/// Kademlia protocol name scoped by chain id: `/qtreexo/<chain_id_hex>/kad/1.0.0`. Nodes of
/// another network never negotiate it, so they never enter the routing table.
pub fn kad_protocol(chain_id: u32) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/qtreexo/{chain_id:08x}/kad/1.0.0"))
        .expect("protocol name starts with '/'")
}

/// Kademlia participation of a node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KadMode {
    /// No DHT at all (BFT validators: fixed committee list, not exposed to the public DHT).
    #[default]
    Off,
    /// Queries the DHT to discover peers but never answers nor advertises itself.
    Client,
    /// Answers DHT queries and is advertised to others (reachable Bridge / full nodes).
    Server,
    /// Client until the node has a confirmed external address (`--p2p-external-addr`), then server.
    Auto,
}

impl std::str::FromStr for KadMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "client" => Ok(Self::Client),
            "server" => Ok(Self::Server),
            "auto" => Ok(Self::Auto),
            other => Err(format!(
                "invalid kad mode '{other}' (off|client|server|auto)"
            )),
        }
    }
}

/// Default number of outbound peers a Kademlia-enabled node dials up to.
pub const DEFAULT_TARGET_OUTBOUND_PEERS: usize = 8;
/// Default interval at which a Kademlia-enabled node tops up its outbound peers.
pub const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(10);
/// Interval of Kademlia's own periodic `bootstrap()` (random walk refreshing the table).
const KAD_BOOTSTRAP_INTERVAL: Duration = Duration::from_secs(300);

/// Whether `addr` may be stored in the routing table / dialed. In WAN mode only globally
/// routable IPs (or DNS names) are accepted, so peers cannot poison the table with private,
/// loopback or link-local addresses; `allow_private` (LAN, tests, Docker) accepts them too.
pub fn is_acceptable_peer_addr(addr: &Multiaddr, allow_private: bool) -> bool {
    match addr.iter().next() {
        Some(Protocol::Ip4(ip)) => {
            !ip.is_unspecified()
                && !ip.is_broadcast()
                && (allow_private
                    || !(ip.is_private()
                        || ip.is_loopback()
                        || ip.is_link_local()
                        || ip.is_documentation()
                        || ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64))
        }
        Some(Protocol::Ip6(ip)) => {
            let seg0 = ip.segments()[0];
            !ip.is_unspecified()
                && (allow_private
                    || !(ip.is_loopback()
                        || (seg0 & 0xfe00) == 0xfc00
                        || (seg0 & 0xffc0) == 0xfe80))
        }
        Some(Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_)) => {
            true
        }
        _ => false,
    }
}

/// IPv4 /16 prefix of a dialed address, used to spread outbound peers across networks.
fn ipv4_slash16(addr: &Multiaddr) -> Option<[u8; 2]> {
    match addr.iter().next() {
        Some(Protocol::Ip4(ip)) => Some([ip.octets()[0], ip.octets()[1]]),
        _ => None,
    }
}

/// Default delay before the first AutoNAT reachability probe (and base of its retry period).
pub const DEFAULT_AUTONAT_PROBE_DELAY: Duration = Duration::from_secs(15);
/// First back-off after a bootstrap turns out to belong to another network; doubles on every
/// further mismatch up to `MAX_FOREIGN_BOOTSTRAP_BACKOFF`.
const FOREIGN_BOOTSTRAP_BACKOFF: Duration = Duration::from_secs(60);
const MAX_FOREIGN_BOOTSTRAP_BACKOFF: Duration = Duration::from_secs(3600);

/// Metric label for a connection refused by our own policy (limits / allowlist).
fn denied_reason(cause: &libp2p::swarm::ConnectionDenied) -> &'static str {
    if cause
        .downcast_ref::<connection_limits::Exceeded>()
        .is_some()
    {
        "denied_limit"
    } else if cause
        .downcast_ref::<allow_block_list::NotAllowed>()
        .is_some()
    {
        "denied_not_allowed"
    } else {
        "denied_other"
    }
}

/// Default cap on established inbound connections.
pub const DEFAULT_MAX_INBOUND_CONNECTIONS: u32 = 32;
/// Default cap on established connections per peer: one per direction plus one AutoNAT
/// dial-back each way (a dial-back must open a fresh connection to prove reachability; with
/// only 2 the second node's probe is refused and it wrongly concludes it is behind NAT).
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: u32 = 4;
/// Cap on inbound connections still in the handshake.
const MAX_PENDING_INBOUND_CONNECTIONS: u32 = 16;
/// Default sustained rate of `GetBlocks`/`GetBlockTxs` requests served per peer; the bucket
/// holds twice this many tokens for bursts (e.g. a validator catching up after a restart).
pub const DEFAULT_SYNC_RATE_LIMIT_PER_SEC: u32 = 20;

pub const P2P_SEALED_AAD: &[u8] = b"blockchain/p2p/sealed/v1";

/// Gossipsub P4 (invalid message deliveries) weight per topic. The penalty is the square of
/// the decaying counter, so 1-2 rejected messages are tolerated (-10, -40) and the 3rd
/// (-90) pushes the peer below the graylist threshold (-80): its RPCs are then ignored.
const INVALID_MESSAGE_DELIVERIES_WEIGHT: f64 = -10.0;
/// Per-second decay of the invalid-delivery counter: half-life of about one minute.
const INVALID_MESSAGE_DELIVERIES_DECAY: f64 = 0.9885;

/// Logical gossipsub topic a message arrived on; each topic only carries certain kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GossipTopic {
    Tx,
    Blocks,
    Bft,
}

impl GossipTopic {
    /// Whether `msg` (already unwrapped from `Traced`) may be published on this topic.
    /// `Sealed` envelopes are checked again after decryption against their inner message.
    fn carries(self, msg: &WireMessage) -> bool {
        matches!(
            (self, msg),
            (_, WireMessage::Sealed(_))
                | (GossipTopic::Tx, WireMessage::NewTransaction(_))
                | (
                    GossipTopic::Blocks,
                    WireMessage::CompactBlock(_) | WireMessage::FullBlock(_)
                )
                | (
                    GossipTopic::Bft,
                    WireMessage::Bft(_) | WireMessage::CommitteeUpdate(_)
                )
        )
    }
}

/// Per-topic gossipsub score: P4 punishes peers whose messages we reject; P1/P2 give a small,
/// capped credit for mesh time and first deliveries. P3 (mesh delivery deficit) stays off: on
/// a low-traffic network (sparse transactions, ~1 block/s) honest peers would miss any rate
/// threshold and be pruned.
fn topic_score_params() -> gossipsub::TopicScoreParams {
    gossipsub::TopicScoreParams {
        topic_weight: 1.0,
        time_in_mesh_weight: 0.0027,
        time_in_mesh_quantum: Duration::from_secs(1),
        time_in_mesh_cap: 3600.0,
        first_message_deliveries_weight: 0.5,
        first_message_deliveries_decay: 0.9,
        first_message_deliveries_cap: 20.0,
        mesh_message_deliveries_weight: 0.0,
        mesh_failure_penalty_weight: 0.0,
        invalid_message_deliveries_weight: INVALID_MESSAGE_DELIVERIES_WEIGHT,
        invalid_message_deliveries_decay: INVALID_MESSAGE_DELIVERIES_DECAY,
        ..Default::default()
    }
}

/// Whether a validation error is the sender's fault regardless of our local state (malformed
/// or badly signed data, wrong chain), as opposed to errors that depend on what this node
/// already has (unknown UTXO, stale or future height, duplicate, full mempool), which are
/// ignored without penalty since an honest peer can trigger them in a race.
fn is_peer_fault(err: &NodeError) -> bool {
    match err {
        NodeError::Domain(e) | NodeError::Mempool(MempoolError::Domain(e)) => {
            domain_error_is_peer_fault(e)
        }
        NodeError::Mempool(MempoolError::Serialization(_)) => true,
        _ => false,
    }
}

fn domain_error_is_peer_fault(err: &DomainError) -> bool {
    matches!(
        err,
        DomainError::InvalidPublicKeyLength { .. }
            | DomainError::MalformedPublicKey
            | DomainError::InvalidSignatureLength { .. }
            | DomainError::MalformedSignature
            | DomainError::UnsupportedVersion(_)
            | DomainError::InvalidChainId { .. }
            | DomainError::AnchorConflict { .. }
            | DomainError::TooManyTransactionsInBlock { .. }
            | DomainError::TooManyInputsInTx { .. }
            | DomainError::TooManyOutputsInTx { .. }
            | DomainError::TooManyInputsInBlock { .. }
            | DomainError::TooManySignaturesInBlock { .. }
            | DomainError::EmptyInputs { .. }
            | DomainError::EmptyOutputs { .. }
            | DomainError::WitnessCountMismatch { .. }
            | DomainError::ZeroAmountNotAllowed { .. }
            | DomainError::InputIndexOutOfBounds { .. }
            | DomainError::PublicKeyHashMismatch { .. }
            | DomainError::SignatureVerificationFailed { .. }
            | DomainError::InvalidValidatorIndex { .. }
            | DomainError::DuplicateValidatorVote { .. }
            | DomainError::ExcessCommitteeVotes { .. }
            | DomainError::InvalidValidatorSignature { .. }
            | DomainError::MerkleRootMismatch { .. }
            | DomainError::SerializationError { .. }
            | DomainError::InvalidPossessionProof(_)
            | DomainError::CommitteeUpdateHashMismatch
    )
}

/// PeerIds of the committee in force at `tip + 1` and of any pending committee.
pub fn committee_peer_ids(schedule: &CommitteeSchedule, tip_height: u64) -> HashSet<PeerId> {
    schedule
        .current_and_pending(tip_height.saturating_add(1))
        .flat_map(|c| c.epoch().members.iter())
        .filter_map(|m| PeerId::from_bytes(&m.p2p_peer_id).ok())
        .collect()
}

/// Re-derives the committee-dependent peer sets after a tip or schedule change: the allowlist
/// (validators), the block-builder clients and the trusted (explicit) peers. Members that left
/// lose access and are disconnected; new and pending members are admitted without a restart.
#[allow(clippy::too_many_arguments)]
fn refresh_committee_peers(
    swarm: &mut Swarm<BlockchainBehaviour>,
    view: &CommitteeView,
    committee_peers: &mut HashSet<PeerId>,
    manual_allowed: &HashSet<PeerId>,
    manual_builders: &HashSet<PeerId>,
    committee_allowlist: bool,
    builder_clients: &mut HashSet<PeerId>,
    trusted_peers: &mut HashSet<PeerId>,
) {
    let next = committee_peer_ids(&view.schedule, view.tip_height);
    if next == *committee_peers {
        return;
    }
    let local = *swarm.local_peer_id();
    if committee_allowlist && let Some(list) = swarm.behaviour_mut().allowlist.as_mut() {
        for peer in next.difference(committee_peers) {
            list.allow_peer(*peer);
        }
        for peer in committee_peers.difference(&next) {
            if !manual_allowed.contains(peer) && *peer != local {
                // Also closes any open connection to the departed member.
                list.disallow_peer(*peer);
            }
        }
    }
    for peer in committee_peers.difference(&next) {
        if !manual_allowed.contains(peer) && !manual_builders.contains(peer) {
            trusted_peers.remove(peer);
        }
    }
    trusted_peers.extend(next.iter().copied());
    *builder_clients = manual_builders.union(&next).copied().collect();
    tracing::info!(
        added = next.difference(committee_peers).count(),
        removed = committee_peers.difference(&next).count(),
        "committee peer set updated"
    );
    *committee_peers = next;
}

/// Height of a gossiped BFT message (the committee that must have signed it depends on it).
fn bft_message_height(msg: &BftMessage) -> u64 {
    match msg {
        BftMessage::Proposal(p) => p.height,
        BftMessage::Vote(v) => v.height,
        BftMessage::Equivocation(e) => e.height,
    }
}

/// Committee check of a gossiped BFT message: proposer rotation and signature for proposals,
/// signer index and signature for votes, both votes for equivocation evidence. Any failure is
/// the sender's fault (the message is self-contained); an empty committee is ours.
fn bft_validation_outcome(
    msg: &BftMessage,
    committee: &CommitteeConfig,
    chain_id: u32,
) -> gossipsub::MessageAcceptance {
    if committee.members.is_empty() {
        return gossipsub::MessageAcceptance::Ignore;
    }
    let verified = match msg {
        BftMessage::Proposal(p) => p.verify(committee, chain_id),
        BftMessage::Vote(v) => v.verify(committee, chain_id),
        BftMessage::Equivocation(e) => e.verify(committee, chain_id),
    };
    match verified {
        Ok(()) => gossipsub::MessageAcceptance::Accept,
        Err(_) => gossipsub::MessageAcceptance::Reject,
    }
}

fn validation_outcome<T>(result: &Result<T, NodeError>) -> gossipsub::MessageAcceptance {
    match result {
        Ok(_) => gossipsub::MessageAcceptance::Accept,
        Err(e) if is_peer_fault(e) => gossipsub::MessageAcceptance::Reject,
        Err(_) => gossipsub::MessageAcceptance::Ignore,
    }
}

/// Hard upper bound on decompressed wire payload size (4 MiB) to mitigate zstd zip-bombs.
pub const MAX_WIRE_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;
pub const ZSTD_COMPRESSION_LEVEL: i32 = 3;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("payload exceeds maximum wire limit ({max} bytes)")]
    PayloadTooLarge { max: usize },
    #[error("serialization error: {0}")]
    Serialization(#[from] postcard::Error),
    #[error("zstd compression/decompression error: {0}")]
    Compression(#[from] std::io::Error),
    #[error("libp2p transport/config error: {0}")]
    Libp2p(String),
    #[error("p2p control channel closed")]
    ChannelClosed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WireMessage {
    NewTransaction(Transaction),
    /// Compact Block Relay: sends 8-byte short txids instead of repeating 5.2 KB/input ML-DSA witnesses.
    CompactBlock(CompactBlock),
    FullBlock(BlockPackage),
    /// Distributed BFT consensus messages (`Propose`, `Prevote`, `Precommit`, `Equivocation`).
    Bft(Box<BftMessage>),
    /// Fully approved committee update for the block builders' pools (on the BFT topic).
    CommitteeUpdate(Box<CommitteeUpdate>),
    /// Post-quantum encrypted application-layer envelope (ML-KEM-768 + ChaCha20-Poly1305)
    /// containing a `postcard`-serialized inner `WireMessage`.
    Sealed(PqSealedEnvelope),
    /// Optional 25-byte W3C trace context wrapper (emitted only when `--p2p-trace-propagation` is enabled).
    /// Stores the encoded inner message as opaque bytes (`payload`) to avoid recursive deserialization DoS.
    Traced {
        ctx: WireTraceContext,
        payload: Vec<u8>,
    },
}

/// Unicast `libp2p::request_response` sync protocol requests.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SyncRequest {
    GetBlocks {
        from_height: u64,
        max_blocks: u32,
    },
    GetBlockTxs {
        block_hash: Hash256,
        missing_indices: Vec<u32>,
    },
    /// Optional 25-byte W3C trace context wrapper for `/qtreexo/<chain_id>/sync/1.0.0` (opaque non-recursive payload).
    Traced {
        ctx: WireTraceContext,
        payload: Vec<u8>,
    },
    /// Asks a block builder (a Bridge: full UTXO set, mempool and L1 Peg-In observer) for a
    /// candidate block on top of `parent_hash`, so a stateless BFT proposer can include user
    /// transactions and matured Peg-Ins. Non-builders, or a builder on a different tip, answer
    /// `SyncResponse::Candidate(None)`. The proposer fully re-validates whatever it receives.
    BuildCandidate {
        parent_hash: Hash256,
        reward_to: Option<Hash256>,
        anchor_txid: Hash256,
        max_txs: u32,
    },
}

fn wire_message_kind(msg: &WireMessage) -> &'static str {
    match msg {
        WireMessage::NewTransaction(_) => "tx",
        WireMessage::CompactBlock(_) => "compact_block",
        WireMessage::FullBlock(_) => "full_block",
        WireMessage::Bft(_) => "bft",
        WireMessage::CommitteeUpdate(_) => "committee_update",
        WireMessage::Sealed(_) => "sealed",
        WireMessage::Traced { .. } => "traced",
    }
}

fn sync_request_kind(req: &SyncRequest) -> &'static str {
    match req {
        SyncRequest::GetBlocks { .. } => "get_blocks",
        SyncRequest::GetBlockTxs { .. } => "get_block_txs",
        SyncRequest::Traced { .. } => "traced",
        SyncRequest::BuildCandidate { .. } => "build_candidate",
    }
}

fn sync_response_kind(resp: &SyncResponse) -> &'static str {
    match resp {
        SyncResponse::Blocks(_) => "blocks_resp",
        SyncResponse::BlockTxs { .. } => "block_txs_resp",
        SyncResponse::Candidate(_) => "candidate_resp",
    }
}

/// Unicast `libp2p::request_response` sync protocol responses.
#[derive(Clone, Debug, Serialize, Deserialize)]
// Wire message decoded once per response; the size gap is a handful of header bytes.
#[allow(clippy::large_enum_variant)]
pub enum SyncResponse {
    Blocks(Vec<BlockPackage>),
    BlockTxs {
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
    },
    /// Answer to `SyncRequest::BuildCandidate`.
    Candidate(Option<BlockPackage>),
}

fn encode_zstd_with_stats<T: Serialize>(value: &T) -> Result<(Vec<u8>, usize), NetworkError> {
    let raw = postcard::to_allocvec(value)?;
    let raw_len = raw.len();
    if raw_len > MAX_WIRE_DECOMPRESSED_BYTES {
        return Err(NetworkError::PayloadTooLarge {
            max: MAX_WIRE_DECOMPRESSED_BYTES,
        });
    }
    let compressed = zstd::bulk::compress(&raw, ZSTD_COMPRESSION_LEVEL)?;
    Ok((compressed, raw_len))
}

fn encode_zstd_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, NetworkError> {
    Ok(encode_zstd_with_stats(value)?.0)
}

fn decode_zstd_with_stats<T: for<'de> Deserialize<'de>>(
    compressed: &[u8],
) -> Result<(T, usize), NetworkError> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))?;
    let mut limited = decoder.take((MAX_WIRE_DECOMPRESSED_BYTES as u64) + 1);
    let mut decompressed = Vec::new();
    limited.read_to_end(&mut decompressed)?;
    let raw_len = decompressed.len();
    if raw_len > MAX_WIRE_DECOMPRESSED_BYTES {
        return Err(NetworkError::PayloadTooLarge {
            max: MAX_WIRE_DECOMPRESSED_BYTES,
        });
    }
    Ok((postcard::from_bytes(&decompressed)?, raw_len))
}

fn decode_zstd_bytes<T: for<'de> Deserialize<'de>>(compressed: &[u8]) -> Result<T, NetworkError> {
    Ok(decode_zstd_with_stats(compressed)?.0)
}

/// Serializes `msg` with `postcard` and compresses it using `zstd`.
pub fn encode_wire_message(msg: &WireMessage) -> Result<Vec<u8>, NetworkError> {
    encode_zstd_bytes(msg)
}

/// Decompresses a `zstd` payload using streaming cap (anti-zip-bomb, zero 4 MiB pre-alloc)
/// and deserializes a `WireMessage`.
pub fn decode_wire_message(compressed: &[u8]) -> Result<WireMessage, NetworkError> {
    decode_zstd_bytes(compressed)
}

/// Framed `zstd + postcard` codec for unicast `libp2p::request_response` sync streams.
#[derive(Clone)]
pub struct SyncCodec {
    metrics: Arc<QtreexoMetrics>,
}

impl SyncCodec {
    pub fn new(metrics: Arc<QtreexoMetrics>) -> Self {
        Self { metrics }
    }
}

impl Default for SyncCodec {
    fn default() -> Self {
        Self {
            metrics: Arc::new(QtreexoMetrics::from_global()),
        }
    }
}

async fn write_framed<T: Serialize, W: AsyncWrite + Unpin + Send>(
    io: &mut W,
    val: &T,
    metrics: &QtreexoMetrics,
) -> io::Result<()> {
    let (compressed, raw_len) =
        encode_zstd_with_stats(val).map_err(|e| io::Error::other(e.to_string()))?;
    let comp_len = compressed.len();
    let len = u32::try_from(comp_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame exceeds u32 length"))?;
    io.write_all(&len.to_le_bytes()).await?;
    io.write_all(&compressed).await?;
    io.flush().await?;
    metrics.record_p2p_wire_bytes("out", "sync_unicast", comp_len as u64, raw_len as u64);
    Ok(())
}

async fn read_framed<T: for<'de> Deserialize<'de>, R: AsyncRead + Unpin + Send>(
    io: &mut R,
    metrics: &QtreexoMetrics,
) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_WIRE_DECOMPRESSED_BYTES + 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed frame exceeds maximum allowed size",
        ));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    let (decoded, raw_len) = decode_zstd_with_stats(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    metrics.record_p2p_wire_bytes("in", "sync_unicast", len as u64, raw_len as u64);
    Ok(decoded)
}

impl request_response::Codec for SyncCodec {
    type Protocol = StreamProtocol;
    type Request = SyncRequest;
    type Response = SyncResponse;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<SyncRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed(io, &self.metrics).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<SyncResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed(io, &self.metrics).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        req: SyncRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed(io, &req, &self.metrics).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        res: SyncResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed(io, &res, &self.metrics).await
    }
}

mod behaviour {
    #![allow(unreachable_code)]
    use super::SyncCodec;
    use libp2p::{
        allow_block_list, autonat, connection_limits, dcutr, gossipsub, identify, kad, mdns, relay,
        request_response,
        swarm::{NetworkBehaviour, behaviour::toggle::Toggle},
    };

    #[derive(NetworkBehaviour)]
    pub struct BlockchainBehaviour {
        /// Inbound / pending / per-peer connection caps.
        pub limits: connection_limits::Behaviour,
        /// Optional PeerId allowlist (`--p2p-allow-peer`): when set, every other peer is denied.
        pub allowlist: Toggle<allow_block_list::Behaviour<allow_block_list::AllowedPeers>>,
        /// Chain-scoped `protocol_version` exchange; foreign-network peers are dropped.
        pub identify: identify::Behaviour,
        /// Chain-scoped Kademlia DHT used only for peer discovery (`KadMode`).
        pub kad: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
        /// Reachability probes (enabled with kad): a successful dial-back confirms the external
        /// address, which is what moves `KadMode::Auto` to server.
        pub autonat: Toggle<autonat::Behaviour>,
        /// Circuit Relay v2 server (`--p2p-relay-server`): lets NATed peers reserve a
        /// `/p2p-circuit` address here. Circuits are short and byte-capped (hole-punch
        /// coordination, not bulk traffic).
        pub relay_server: Toggle<relay::Behaviour>,
        /// Circuit Relay v2 client: listens through `--p2p-relay` relays and dials
        /// `/p2p-circuit` addresses.
        pub relay_client: relay::client::Behaviour,
        /// Direct Connection Upgrade through Relay: hole-punches a relayed connection into a
        /// direct one.
        pub dcutr: dcutr::Behaviour,
        pub gossipsub: gossipsub::Behaviour,
        /// LAN-only multicast discovery; disabled unless `P2pConfig::enable_mdns` (`--mdns`).
        pub mdns: Toggle<mdns::tokio::Behaviour>,
        pub sync: request_response::Behaviour<SyncCodec>,
    }
}

pub use behaviour::{BlockchainBehaviour, BlockchainBehaviourEvent};

/// Loads a persisted Ed25519 libp2p identity from `path`, or generates and stores one cleanly.
pub fn load_or_generate_identity(path: &Path) -> Result<identity::Keypair, NetworkError> {
    if path.exists() {
        let bytes = std::fs::read(path)?;
        return identity::Keypair::from_protobuf_encoding(&bytes)
            .map_err(|e| NetworkError::Libp2p(format!("invalid persisted p2p keypair: {e}")));
    }

    let keypair = identity::Keypair::generate_ed25519();
    let encoded = keypair
        .to_protobuf_encoding()
        .map_err(|e| NetworkError::Libp2p(format!("failed to encode p2p keypair: {e}")))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, encoded)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(keypair)
}

/// Classifies a multiaddr into `"quic"` (`/quic-v1` or `/quic`) or `"tcp"` transport labels.
pub fn multiaddr_transport_label(addr: &Multiaddr) -> &'static str {
    if addr.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
        "relay"
    } else if addr
        .iter()
        .any(|p| matches!(p, Protocol::QuicV1 | Protocol::Quic))
    {
        "quic"
    } else {
        "tcp"
    }
}

fn is_quic_v1_addr(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| matches!(p, Protocol::QuicV1))
}

fn record_transport_gauges(
    active_connections: &HashMap<ConnectionId, &'static str>,
    metrics: &QtreexoMetrics,
) {
    let mut tcp = 0u64;
    let mut quic = 0u64;
    for transport in active_connections.values() {
        match *transport {
            "quic" => quic += 1,
            _ => tcp += 1,
        }
    }
    metrics.set_p2p_transport_connections(tcp, quic);
}

#[derive(Clone)]
pub struct P2pConfig {
    pub listen_addr: Multiaddr,
    /// Optional `/udp/<port>/quic-v1` multiaddr for dual-stack QUIC-v1 listening alongside `listen_addr`.
    pub quic_listen_addr: Option<Multiaddr>,
    pub bootstrap_peers: Vec<Multiaddr>,
    /// Optional ML-KEM-768 decapsulation key allowing this peer to open `WireMessage::Sealed`.
    pub kem_secret: Option<Arc<PqKemSecretKey>>,
    /// Optional path to persist the libp2p Ed25519 identity keypair for a stable `PeerId`.
    pub identity_path: Option<PathBuf>,
    /// Opt-in W3C trace context propagation over P2P TCP/QUIC wires (`default = false` anti-trace-flooding).
    pub trace_propagation: bool,
    pub metrics: Arc<QtreexoMetrics>,
    /// Re-dial `bootstrap_peers` without an active outbound connection every N seconds while
    /// this node has fewer connected peers than bootstrap entries (`0` = dial once at startup).
    /// Lets nodes started before their peers, or peers that restart, rejoin without mDNS.
    pub bootstrap_redial_secs: u64,
    /// L2 chain id scoping every gossipsub topic and the sync protocol name.
    pub chain_id: u32,
    /// Opt-in mDNS (`224.0.0.251:5353/UDP`) LAN discovery. Off by default: it only works
    /// inside one broadcast domain and auto-dials every libp2p node it hears there.
    pub enable_mdns: bool,
    /// When non-empty, only these PeerIds may be connected (both directions). Meant for BFT
    /// validators, which should only talk to the committee and the Bridge.
    pub allowed_peers: Vec<PeerId>,
    /// PeerIds allowed to request `SyncRequest::BuildCandidate` from this node (the committee).
    /// Empty = this node builds candidates for nobody.
    pub block_builder_clients: Vec<PeerId>,
    /// Maximum established inbound connections (`0` = unlimited).
    pub max_inbound_connections: u32,
    /// Maximum established connections per peer (`0` = unlimited).
    pub max_connections_per_peer: u32,
    /// Sustained `GetBlocks`/`GetBlockTxs` requests served per peer per second
    /// (`0` = unlimited); excess requests get an empty answer.
    pub sync_rate_limit_per_sec: u32,
    /// Kademlia peer discovery mode (`Off` by default).
    pub kad_mode: KadMode,
    /// Publicly reachable addresses of this node (`--p2p-external-addr`); confirmed external
    /// addresses switch `KadMode::Auto` to server and are what peers learn via identify.
    pub external_addrs: Vec<Multiaddr>,
    /// Accept private / loopback / link-local peer addresses in the routing table and the IP
    /// colocation score (LAN, Docker and tests). Off for WAN nodes.
    pub allow_private_addrs: bool,
    /// Outbound peers a Kademlia-enabled node dials up to.
    pub target_outbound_peers: usize,
    /// How often a Kademlia-enabled node tops up its outbound peers from the routing table.
    pub discovery_interval: Duration,
    /// Delay before the first AutoNAT probe; retries run every 6x this value.
    pub autonat_probe_delay: Duration,
    /// BFT committee schedule (from `--genesis` and the chain's committee updates). When set, gossiped proposals, votes and equivocation
    /// evidence are signature-checked before relay, and forgeries penalise the sender (P4).
    /// Without it BFT messages are relayed as soon as they decode.
    pub bft_committee: Option<CommitteeSchedule>,
    /// Heights beyond `tip + committee_horizon` cannot be judged yet (an update included later
    /// could change their committee): their BFT messages are ignored, never penalised.
    /// Equals the network's `activation_delay`.
    pub committee_horizon: u64,
    /// Validators: the allowlist follows the committee (current + pending members' PeerIds
    /// plus `allowed_peers`). Builder clients always include the committee.
    pub committee_allowlist: bool,
    /// Serve Circuit Relay v2 (`--p2p-relay-server`) on a publicly reachable node.
    pub relay_server: bool,
    /// Relays (`/…/p2p/<relay PeerId>`) this node reserves a `/p2p-circuit` address on
    /// (`--p2p-relay`), so peers behind another NAT can reach it and DCUtR can hole-punch.
    pub relay_addrs: Vec<Multiaddr>,
    /// Network genesis hash (`--genesis`), advertised in identify `protocol_version`.
    pub genesis_hash: Option<Hash256>,
}

/// Default interval between bootstrap re-dial attempts.
pub const DEFAULT_BOOTSTRAP_REDIAL_SECS: u64 = 15;

/// Strips a trailing `/p2p/<peer-id>` so a dialed address and its bootstrap entry compare equal.
fn without_p2p_suffix(addr: &Multiaddr) -> Multiaddr {
    let mut a = addr.clone();
    if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
        a.pop();
    }
    a
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            listen_addr: Multiaddr::from(std::net::Ipv4Addr::UNSPECIFIED).with(Protocol::Tcp(0)),
            quic_listen_addr: None,
            bootstrap_peers: Vec::new(),
            kem_secret: None,
            identity_path: None,
            trace_propagation: false,
            metrics: Arc::new(QtreexoMetrics::from_global()),
            bootstrap_redial_secs: DEFAULT_BOOTSTRAP_REDIAL_SECS,
            chain_id: DEFAULT_CHAIN_ID,
            enable_mdns: false,
            allowed_peers: Vec::new(),
            block_builder_clients: Vec::new(),
            max_inbound_connections: DEFAULT_MAX_INBOUND_CONNECTIONS,
            max_connections_per_peer: DEFAULT_MAX_CONNECTIONS_PER_PEER,
            sync_rate_limit_per_sec: DEFAULT_SYNC_RATE_LIMIT_PER_SEC,
            kad_mode: KadMode::Off,
            external_addrs: Vec::new(),
            allow_private_addrs: false,
            target_outbound_peers: DEFAULT_TARGET_OUTBOUND_PEERS,
            discovery_interval: DEFAULT_DISCOVERY_INTERVAL,
            autonat_probe_delay: DEFAULT_AUTONAT_PROBE_DELAY,
            bft_committee: None,
            committee_horizon: DEFAULT_ACTIVATION_DELAY,
            committee_allowlist: false,
            relay_server: false,
            relay_addrs: Vec::new(),
            genesis_hash: None,
        }
    }
}

enum P2pControl {
    Dial(Multiaddr),
    KadPeers(oneshot::Sender<Vec<PeerId>>),
    KadServerMode(oneshot::Sender<Option<bool>>),
    GossipPeerScore(PeerId, oneshot::Sender<Option<f64>>),
    RequestSync {
        from_height: u64,
        max_blocks: u32,
        trace_ctx: Option<WireTraceContext>,
        span: tracing::Span,
    },
    PublishRaw {
        topic: String,
        kind: &'static str,
        compressed: Vec<u8>,
        raw_len: usize,
    },
    RequestCandidates {
        builders: Vec<PeerId>,
        parent_hash: Hash256,
        reward_to: Option<Hash256>,
        anchor_txid: Hash256,
        max_txs: u32,
        reply: mpsc::Sender<BlockPackage>,
        span: tracing::Span,
    },
}

/// How long a Bridge holds a `BuildCandidate` request waiting to apply the requested parent.
const CANDIDATE_PARENT_WAIT: Duration = Duration::from_secs(1);

/// Maximum candidate packages collected per `request_block_candidates` call.
const MAX_CANDIDATES_PER_REQUEST: usize = 8;

/// Inbound `BuildCandidate` requests are served off the swarm loop (building a block may wait
/// on Bitcoin L1 Esplora I/O); at most one build runs at a time, extra requests get `None`.
struct CandidateServer {
    responses_tx: mpsc::Sender<(
        request_response::ResponseChannel<SyncResponse>,
        SyncResponse,
    )>,
    in_flight: Arc<AtomicBool>,
    /// Peers allowed to request candidates (the committee); everyone else gets `None`.
    clients: HashSet<PeerId>,
}

/// Per-peer token bucket for inbound unicast sync requests.
struct SyncRateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: HashMap<PeerId, (f64, Instant)>,
}

impl SyncRateLimiter {
    fn new(rate_per_sec: u32) -> Option<Self> {
        (rate_per_sec > 0).then(|| Self {
            rate_per_sec: f64::from(rate_per_sec),
            burst: f64::from(rate_per_sec) * 2.0,
            buckets: HashMap::new(),
        })
    }

    /// Takes one token for `peer`; `false` when the peer is over its rate.
    fn allow(&mut self, peer: PeerId, now: Instant) -> bool {
        let (tokens, last) = self.buckets.entry(peer).or_insert((self.burst, now));
        let refill = now.saturating_duration_since(*last).as_secs_f64() * self.rate_per_sec;
        *tokens = (*tokens + refill).min(self.burst);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn forget(&mut self, peer: &PeerId) {
        self.buckets.remove(peer);
    }
}

type BftBroadcastPayload = (BftMessage, Option<WireTraceContext>);

#[derive(Clone)]
pub struct P2pHandle {
    pub peer_id: PeerId,
    ctrl_tx: mpsc::Sender<P2pControl>,
    listen_addrs_rx: watch::Receiver<Vec<Multiaddr>>,
    peer_count_rx: watch::Receiver<usize>,
    bft_tx: broadcast::Sender<BftBroadcastPayload>,
    shutdown_tx: watch::Sender<bool>,
    trace_propagation: bool,
    chain_id: u32,
}

impl P2pHandle {
    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs_rx.borrow().clone()
    }

    /// PeerIds currently in the Kademlia routing table (empty when kad is off).
    pub async fn kad_routing_table(&self) -> Vec<PeerId> {
        let (tx, rx) = oneshot::channel();
        if self.ctrl_tx.send(P2pControl::KadPeers(tx)).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// `Some(true)` when Kademlia runs in server mode (answers queries, advertised to others),
    /// `Some(false)` in client mode, `None` when kad is off. With `KadMode::Auto` this flips
    /// to server once AutoNAT (or `--p2p-external-addr`) confirms an external address.
    pub async fn kad_server_mode(&self) -> Option<bool> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(P2pControl::KadServerMode(tx))
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Current gossipsub score of `peer` (negative after rejected messages; below -80 the
    /// peer is graylisted), or `None` if the peer is unknown to gossipsub.
    pub async fn gossip_peer_score(&self, peer: PeerId) -> Option<f64> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(P2pControl::GossipPeerScore(peer, tx))
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// L2 chain id this handle scopes its topics and sync protocol with.
    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    pub fn connected_peer_count(&self) -> usize {
        *self.peer_count_rx.borrow()
    }

    pub async fn wait_for_peers(&mut self, min_peers: usize) -> bool {
        loop {
            if *self.peer_count_rx.borrow() >= min_peers {
                return true;
            }
            if self.peer_count_rx.changed().await.is_err() {
                return false;
            }
        }
    }

    pub async fn wait_for_listen_addr(&mut self) -> Option<Multiaddr> {
        loop {
            if let Some(addr) = self.listen_addrs_rx.borrow().first().cloned() {
                return Some(addr);
            }
            if self.listen_addrs_rx.changed().await.is_err() {
                return None;
            }
        }
    }

    pub async fn wait_for_listen_addrs(&mut self, min_addrs: usize) -> Vec<Multiaddr> {
        loop {
            {
                let addrs = self.listen_addrs_rx.borrow();
                if addrs.len() >= min_addrs {
                    return addrs.clone();
                }
            }
            if self.listen_addrs_rx.changed().await.is_err() {
                return self.listen_addrs_rx.borrow().clone();
            }
        }
    }

    pub async fn wait_for_transports(
        &mut self,
        require_tcp: bool,
        require_quic: bool,
    ) -> Vec<Multiaddr> {
        loop {
            {
                let addrs = self.listen_addrs_rx.borrow();
                let has_tcp =
                    !require_tcp || addrs.iter().any(|a| multiaddr_transport_label(a) == "tcp");
                let has_quic =
                    !require_quic || addrs.iter().any(|a| multiaddr_transport_label(a) == "quic");
                if has_tcp && has_quic {
                    return addrs.clone();
                }
            }
            if self.listen_addrs_rx.changed().await.is_err() {
                return self.listen_addrs_rx.borrow().clone();
            }
        }
    }

    pub async fn dial(&self, addr: Multiaddr) -> Result<(), NetworkError> {
        self.ctrl_tx
            .send(P2pControl::Dial(addr))
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    pub async fn request_sync(
        &self,
        from_height: u64,
        max_blocks: u32,
    ) -> Result<(), NetworkError> {
        let trace_ctx = if self.trace_propagation {
            WireTraceContext::from_current_span()
        } else {
            None
        };
        self.ctrl_tx
            .send(P2pControl::RequestSync {
                from_height,
                max_blocks,
                trace_ctx,
                span: tracing::Span::current(),
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Asks the connected, explicitly trusted `builders` for a candidate block on top of
    /// `parent_hash` (`SyncRequest::BuildCandidate`) and returns the packages offered before
    /// `timeout` (early once every builder has answered). Only these peers are ever asked, so
    /// an arbitrary peer cannot feed this proposer blocks; offers are still validated by the
    /// caller before use.
    pub async fn request_block_candidates(
        &self,
        builders: &[PeerId],
        parent_hash: Hash256,
        reward_to: Option<Hash256>,
        anchor_txid: Hash256,
        max_txs: u32,
        timeout: Duration,
    ) -> Vec<BlockPackage> {
        let (reply, mut rx) = mpsc::channel(MAX_CANDIDATES_PER_REQUEST);
        if self
            .ctrl_tx
            .send(P2pControl::RequestCandidates {
                builders: builders.to_vec(),
                parent_hash,
                reward_to,
                anchor_txid,
                max_txs,
                reply,
                span: tracing::Span::current(),
            })
            .await
            .is_err()
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while out.len() < MAX_CANDIDATES_PER_REQUEST {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(pkg)) => out.push(pkg),
                // All peers answered (senders dropped) or the deadline passed.
                Ok(None) | Err(_) => break,
            }
        }
        out
    }

    pub async fn publish_message(
        &self,
        topic: &str,
        msg: &WireMessage,
    ) -> Result<(), NetworkError> {
        let kind = wire_message_kind(msg);
        let (compressed, raw_len) = if self.trace_propagation
            && !matches!(msg, WireMessage::Traced { .. })
            && let Some(ctx) = WireTraceContext::from_current_span()
            && let Some(payload) = encode_traced_payload(msg)
        {
            encode_zstd_with_stats(&WireMessage::Traced { ctx, payload })?
        } else {
            encode_zstd_with_stats(msg)?
        };
        self.ctrl_tx
            .send(P2pControl::PublishRaw {
                topic: scoped_topic(self.chain_id, topic),
                kind,
                compressed,
                raw_len,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    pub fn subscribe_bft(&self) -> broadcast::Receiver<BftBroadcastPayload> {
        self.bft_tx.subscribe()
    }

    pub async fn publish_bft(&self, msg: &BftMessage) -> Result<(), NetworkError> {
        self.publish_message(TOPIC_BFT, &WireMessage::Bft(Box::new(msg.clone())))
            .await
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub fn build_swarm() -> Result<Swarm<BlockchainBehaviour>, NetworkError> {
    build_swarm_with_identity(None)
}

pub fn build_swarm_with_identity(
    keypair: Option<identity::Keypair>,
) -> Result<Swarm<BlockchainBehaviour>, NetworkError> {
    build_swarm_with_metrics(
        keypair,
        Arc::new(QtreexoMetrics::from_global()),
        &P2pConfig::default(),
    )
}

fn limit(v: u32) -> Option<u32> {
    (v > 0).then_some(v)
}

fn build_swarm_with_metrics(
    keypair: Option<identity::Keypair>,
    metrics: Arc<QtreexoMetrics>,
    config: &P2pConfig,
) -> Result<Swarm<BlockchainBehaviour>, NetworkError> {
    crate::adapters::pq_tls::check_no_tls_key_log(std::env::var_os(
        crate::adapters::pq_tls::TLS_KEY_LOG_ENV,
    ))
    .map_err(NetworkError::Libp2p)?;
    let chain_id = config.chain_id;
    let enable_mdns = config.enable_mdns;
    let tcp_tls_metrics = metrics.clone();
    let relay_tls_metrics = metrics.clone();
    let builder = match keypair {
        Some(kp) => SwarmBuilder::with_existing_identity(kp),
        None => SwarmBuilder::with_new_identity(),
    };

    let swarm = builder
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            // TLS 1.3 only, hybrid X25519MLKEM768 required (PROTOCOL.md §10): no Noise, so
            // there is no classical protocol to downgrade to.
            move |key: &identity::Keypair| PqTlsConfig::new(key, tcp_tls_metrics, "tcp"),
            yamux::Config::default,
        )
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?
        .with_quic_config(|mut cfg| {
            cfg.keep_alive_interval = Duration::from_secs(5);
            cfg.max_idle_timeout = 30_000;
            cfg
        })
        // `/dns4`, `/dns6` and `/dnsaddr` bootstraps (DNS seeds: TXT `dnsaddr=` records let
        // operators rotate bootstrap nodes without touching node configs).
        .with_dns()
        .map_err(|e| NetworkError::Libp2p(format!("DNS resolver config: {e}")))?
        .with_relay_client(
            move |key: &identity::Keypair| PqTlsConfig::new(key, relay_tls_metrics, "relay"),
            yamux::Config::default,
        )
        .map_err(|e| NetworkError::Libp2p(format!("relay client transport: {e}")))?
        .with_behaviour(|key, relay_client| {
            let message_id_fn = |message: &gossipsub::Message| {
                let h = hash::raw(&message.data);
                gossipsub::MessageId::from(h.to_vec())
            };

            let gossipsub_config = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_millis(200))
                .validation_mode(gossipsub::ValidationMode::Strict)
                // Messages are forwarded only after `handle_wire_message` validates them and
                // reports Accept / Ignore / Reject (Reject feeds the P4 topic score).
                .validate_messages()
                .max_transmit_size(MAX_WIRE_DECOMPRESSED_BYTES)
                .message_id_fn(message_id_fn)
                .build()
                .map_err(std::io::Error::other)?;

            let mut gossipsub = gossipsub::Behaviour::new(
                gossipsub::MessageAuthenticity::Signed(key.clone()),
                gossipsub_config,
            )
            .map_err(std::io::Error::other)?;
            // Peer scoring: penalises many peers behind one IP (cheap Sybil) and broken gossip
            // promises. Explicit (trusted) peers bypass it. Loopback is whitelisted when private
            // addresses are allowed, since every in-process / single-host node shares it.
            let mut score_params = gossipsub::PeerScoreParams::default();
            for logical in [TOPIC_TX, TOPIC_BLOCKS, TOPIC_BFT] {
                score_params.topics.insert(
                    gossipsub::IdentTopic::new(scoped_topic(chain_id, logical)).hash(),
                    topic_score_params(),
                );
            }
            if config.allow_private_addrs {
                score_params
                    .ip_colocation_factor_whitelist
                    .extend([std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST)]);
                score_params
                    .ip_colocation_factor_whitelist
                    .extend([std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST)]);
            }
            gossipsub
                .with_peer_score(score_params, gossipsub::PeerScoreThresholds::default())
                .map_err(std::io::Error::other)?;

            let mdns = Toggle::from(
                enable_mdns
                    .then(|| {
                        mdns::tokio::Behaviour::new(
                            mdns::Config::default(),
                            key.public().to_peer_id(),
                        )
                    })
                    .transpose()?,
            );

            let sync = request_response::Behaviour::with_codec(
                SyncCodec::new(metrics.clone()),
                [(sync_protocol(chain_id), ProtocolSupport::Full)],
                request_response::Config::default(),
            );

            let limits = connection_limits::Behaviour::new(
                connection_limits::ConnectionLimits::default()
                    .with_max_pending_incoming(Some(MAX_PENDING_INBOUND_CONNECTIONS))
                    .with_max_established_incoming(limit(config.max_inbound_connections))
                    .with_max_established_per_peer(limit(config.max_connections_per_peer)),
            );

            let allowlist = Toggle::from(
                (!config.allowed_peers.is_empty() || config.committee_allowlist).then(|| {
                    let mut list =
                        allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
                    for peer in &config.allowed_peers {
                        list.allow_peer(*peer);
                    }
                    if config.committee_allowlist
                        && let Some(schedule) = &config.bft_committee
                    {
                        for peer in committee_peer_ids(schedule, 0) {
                            list.allow_peer(peer);
                        }
                    }
                    list
                }),
            );

            let kad = Toggle::from((config.kad_mode != KadMode::Off).then(|| {
                let local = key.public().to_peer_id();
                let mut cfg = kad::Config::new(kad_protocol(chain_id));
                cfg.set_periodic_bootstrap_interval(Some(KAD_BOOTSTRAP_INTERVAL));
                // Discovery only: never store records other peers push to us.
                cfg.set_record_filtering(kad::StoreInserts::FilterBoth);
                let mut behaviour =
                    kad::Behaviour::with_config(local, kad::store::MemoryStore::new(local), cfg);
                behaviour.set_mode(match config.kad_mode {
                    KadMode::Client => Some(kad::Mode::Client),
                    KadMode::Server => Some(kad::Mode::Server),
                    KadMode::Auto | KadMode::Off => None,
                });
                behaviour
            }));

            let autonat = Toggle::from((config.kad_mode != KadMode::Off).then(|| {
                let delay = config.autonat_probe_delay;
                autonat::Behaviour::new(
                    key.public().to_peer_id(),
                    autonat::Config {
                        boot_delay: delay,
                        retry_interval: delay * 6,
                        // LAN/Docker/tests probe private addresses too.
                        only_global_ips: !config.allow_private_addrs,
                        ..autonat::Config::default()
                    },
                )
            }));

            let identify = identify::Behaviour::new(
                identify::Config::new(
                    identify_protocol_version(chain_id, config.genesis_hash.as_ref()),
                    key.public(),
                )
                .with_agent_version(format!("qtreexo/{}", env!("CARGO_PKG_VERSION"))),
            );

            let local_peer = key.public().to_peer_id();
            let relay_server = Toggle::from(
                config
                    .relay_server
                    .then(|| relay::Behaviour::new(local_peer, relay::Config::default())),
            );
            let dcutr = dcutr::Behaviour::new(local_peer);

            Ok(BlockchainBehaviour {
                limits,
                allowlist,
                identify,
                kad,
                autonat,
                relay_server,
                relay_client,
                dcutr,
                gossipsub,
                mdns,
                sync,
            })
        })
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?
        .build();

    Ok(swarm)
}

pub fn spawn_p2p(config: P2pConfig, node_handle: NodeHandle) -> Result<P2pHandle, NetworkError> {
    let keypair = match config.identity_path {
        Some(ref path) => Some(load_or_generate_identity(path)?),
        None => None,
    };
    let metrics = config.metrics.clone();
    let chain_id = config.chain_id;
    let mut swarm = build_swarm_with_metrics(keypair, metrics.clone(), &config)?;
    let peer_id = *swarm.local_peer_id();
    if config.enable_mdns {
        tracing::info!("mDNS LAN discovery enabled (opt-in, 5353/UDP)");
    }

    let tx_topic = gossipsub::IdentTopic::new(scoped_topic(chain_id, TOPIC_TX));
    let block_topic = gossipsub::IdentTopic::new(scoped_topic(chain_id, TOPIC_BLOCKS));
    let bft_topic = gossipsub::IdentTopic::new(scoped_topic(chain_id, TOPIC_BFT));

    for topic in [&tx_topic, &block_topic, &bft_topic] {
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(topic)
            .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;
    }

    if let Some(ref quic_addr) = config.quic_listen_addr
        && !is_quic_v1_addr(quic_addr)
    {
        return Err(NetworkError::Libp2p(
            "quic_listen_addr must include /quic-v1 protocol (e.g. /ip4/0.0.0.0/udp/9001/quic-v1)"
                .to_string(),
        ));
    }

    swarm
        .listen_on(config.listen_addr.clone())
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;

    if let Some(quic_addr) = config.quic_listen_addr
        && quic_addr != config.listen_addr
    {
        swarm
            .listen_on(quic_addr)
            .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;
    }

    let bootstrap_peers: Vec<Multiaddr> = config
        .bootstrap_peers
        .iter()
        .map(without_p2p_suffix)
        .collect();
    // Peers that stay gossipsub *explicit peers* (always forwarded to, outside the mesh): pinned
    // bootstrap PeerIds, the allowlist and the block-builder clients (the committee). Any other
    // peer goes through the regular mesh, so a crowd of unknown peers cannot make this node
    // flood every message to all of them.
    let mut trusted_peers: HashSet<PeerId> = config
        .bootstrap_peers
        .iter()
        .filter_map(|a| match a.iter().last() {
            Some(Protocol::P2p(peer)) => Some(peer),
            _ => None,
        })
        .collect();
    trusted_peers.extend(config.allowed_peers.iter().copied());
    trusted_peers.extend(config.block_builder_clients.iter().copied());
    // Manually configured peers stay; the committee's PeerIds follow the chain.
    let manual_allowed: HashSet<PeerId> = config.allowed_peers.iter().copied().collect();
    let manual_builders: HashSet<PeerId> = config.block_builder_clients.iter().copied().collect();
    let committee_allowlist = config.committee_allowlist;
    let mut committee_view = config.bft_committee.clone().map(|schedule| CommitteeView {
        schedule,
        tip_height: 0,
        horizon: config.committee_horizon,
    });
    let mut committee_peers: HashSet<PeerId> = committee_view
        .as_ref()
        .map(|v| committee_peer_ids(&v.schedule, 0))
        .unwrap_or_default();
    trusted_peers.extend(committee_peers.iter().copied());
    let builder_clients: HashSet<PeerId> =
        manual_builders.union(&committee_peers).copied().collect();
    let local_sync_protocol = sync_protocol(chain_id);
    let local_identify_version = identify_protocol_version(chain_id, config.genesis_hash.as_ref());
    let mut sync_limiter = SyncRateLimiter::new(config.sync_rate_limit_per_sec);
    // PeerId pinned by each bootstrap entry (same order as `bootstrap_peers`), so a bootstrap
    // dialed by DNS name is recognised as connected even though the connection reports the
    // resolved IP.
    let bootstrap_ids: Vec<Option<PeerId>> = config
        .bootstrap_peers
        .iter()
        .map(|a| match a.iter().last() {
            Some(Protocol::P2p(peer)) => Some(peer),
            _ => None,
        })
        .collect();
    // Bootstrap entries that answered as another network: (retry not before, current back-off).
    let mut foreign_backoff: HashMap<Multiaddr, (Instant, Duration)> = HashMap::new();
    let kad_enabled = config.kad_mode != KadMode::Off;
    let local_kad_protocol = kad_protocol(chain_id);
    let allow_private_addrs = config.allow_private_addrs;
    let target_outbound_peers = config.target_outbound_peers;
    for addr in &config.external_addrs {
        swarm.add_external_address(addr.clone());
    }
    if let Some(kad) = swarm.behaviour_mut().kad.as_mut() {
        let mut seeded = false;
        for addr in &config.bootstrap_peers {
            if let Some(Protocol::P2p(peer)) = addr.iter().last() {
                kad.add_address(&peer, without_p2p_suffix(addr));
                seeded = true;
            }
        }
        if seeded {
            let _ = kad.bootstrap();
        }
    }
    let discovery_interval = config.discovery_interval.max(Duration::from_millis(100));
    let mut discovery = kad_enabled.then(|| {
        let mut iv = tokio::time::interval_at(
            tokio::time::Instant::now() + discovery_interval,
            discovery_interval,
        );
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv
    });
    for peer_addr in config.bootstrap_peers {
        let _ = swarm.dial(peer_addr);
    }
    let mut bootstrap_redial = (config.bootstrap_redial_secs > 0 && !bootstrap_peers.is_empty())
        .then(|| {
            let period = Duration::from_secs(config.bootstrap_redial_secs);
            let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            iv
        });

    // `/p2p-circuit` listeners through `--p2p-relay` relays; a closed listener (relay down or
    // reservation lost) is re-opened on the next tick.
    let relay_circuits: Vec<Multiaddr> = config
        .relay_addrs
        .iter()
        .map(|a| a.clone().with(Protocol::P2pCircuit))
        .collect();
    let mut relay_listeners: Vec<Option<libp2p::core::transport::ListenerId>> =
        vec![None; relay_circuits.len()];
    let relay_retry_secs = config.bootstrap_redial_secs.max(1);
    let mut relay_relisten = (!relay_circuits.is_empty()).then(|| {
        let period = Duration::from_secs(relay_retry_secs);
        let mut iv = tokio::time::interval(period);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv
    });

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<P2pControl>(128);
    let (listen_addrs_tx, listen_addrs_rx) = watch::channel::<Vec<Multiaddr>>(Vec::new());
    let (peer_count_tx, peer_count_rx) = watch::channel::<usize>(0);
    let (bft_tx, _) = broadcast::channel::<BftBroadcastPayload>(512);
    let (shutdown_tx, mut shutdown_rx) = watch::channel::<bool>(false);

    let kem_secret = config.kem_secret;
    let trace_propagation = config.trace_propagation;
    let bft_tx_loop = bft_tx.clone();
    let mut node_events = node_handle.subscribe_events();

    tokio::spawn(async move {
        let mut known_addrs: Vec<Multiaddr> = Vec::new();
        let mut connected_peers: HashSet<PeerId> = HashSet::new();
        let mut active_connections: HashMap<ConnectionId, &'static str> = HashMap::new();
        // Outbound connections by dialed address (sans `/p2p`), to know which bootstrap
        // entries are currently reachable.
        let mut outbound_addrs: HashMap<ConnectionId, Multiaddr> = HashMap::new();
        // Outbound connections by remote peer, for the Kademlia outbound target.
        let mut outbound_peers: HashMap<ConnectionId, PeerId> = HashMap::new();
        let mut pending_sync: HashMap<OutboundRequestId, (Instant, &'static str, tracing::Span)> =
            HashMap::new();
        // Outstanding `BuildCandidate` requests -> the caller's collector channel.
        let mut pending_candidates: HashMap<OutboundRequestId, mpsc::Sender<BlockPackage>> =
            HashMap::new();
        // Peers blacklisted for serving a block an L1 anchor contradicted (forgiven when a
        // recovery transaction revises the anchors, R7).
        let mut anchor_banned: HashSet<PeerId> = HashSet::new();
        let (candidate_resp_tx, mut candidate_resp_rx) = mpsc::channel(16);
        let mut candidate_server = CandidateServer {
            responses_tx: candidate_resp_tx,
            in_flight: Arc::new(AtomicBool::new(false)),
            clients: builder_clients,
        };
        metrics.set_p2p_transport_connections(0, 0);
        // The committee depends on the local tip (pending epochs, horizon): start from it.
        if let Some(view) = committee_view.as_mut()
            && let Ok(status) = node_handle.status().await
        {
            view.tip_height = status.height;
            refresh_committee_peers(
                &mut swarm,
                view,
                &mut committee_peers,
                &manual_allowed,
                &manual_builders,
                committee_allowlist,
                &mut candidate_server.clients,
                &mut trusted_peers,
            );
        }
        if kad_enabled {
            metrics.set_p2p_kad_routing_table_peers(0);
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = async {
                    match bootstrap_redial.as_mut() {
                        Some(iv) => {
                            iv.tick().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // With kad the peer count says nothing about the bootstraps, which stay
                    // outbound trust anchors: re-dial any of them without an outbound link.
                    if kad_enabled || connected_peers.len() < bootstrap_peers.len() {
                        let now = Instant::now();
                        for (addr, pinned) in bootstrap_peers.iter().zip(&bootstrap_ids) {
                            let linked = outbound_addrs.values().any(|a| a == addr)
                                || pinned.is_some_and(|p| outbound_peers.values().any(|o| *o == p));
                            let backing_off = foreign_backoff
                                .get(addr)
                                .is_some_and(|(until, _)| now < *until);
                            if !linked && !backing_off {
                                tracing::debug!(%addr, "Re-dialing bootstrap peer");
                                let _ = swarm.dial(addr.clone());
                            }
                        }
                    }
                }
                _ = async {
                    match relay_relisten.as_mut() {
                        Some(iv) => {
                            iv.tick().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    for (circuit, slot) in relay_circuits.iter().zip(relay_listeners.iter_mut()) {
                        if slot.is_none() {
                            match swarm.listen_on(circuit.clone()) {
                                Ok(id) => *slot = Some(id),
                                Err(e) => tracing::warn!(%circuit, error = %e, "relay listen failed"),
                            }
                        }
                    }
                }
                _ = async {
                    match discovery.as_mut() {
                        Some(iv) => {
                            iv.tick().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    top_up_outbound_peers(
                        &mut swarm,
                        &connected_peers,
                        &outbound_peers,
                        &outbound_addrs,
                        target_outbound_peers,
                        allow_private_addrs,
                        &metrics,
                    );
                }
                Some((channel, response)) = candidate_resp_rx.recv() => {
                    let resp_kind = sync_response_kind(&response);
                    if swarm
                        .behaviour_mut()
                        .sync
                        .send_response(channel, response)
                        .is_ok()
                    {
                        metrics.record_p2p_message("out", "sync_unicast", resp_kind);
                    }
                }
                Some(ctrl) = ctrl_rx.recv() => {
                    match ctrl {
                        P2pControl::RequestCandidates {
                            builders,
                            parent_hash,
                            reward_to,
                            anchor_txid,
                            max_txs,
                            reply,
                            span,
                        } => {
                            if pending_candidates.len() >= 128 {
                                pending_candidates.retain(|id, _| pending_sync.contains_key(id));
                            }
                            let trace_ctx = if trace_propagation {
                                span.in_scope(WireTraceContext::from_current_span)
                            } else {
                                None
                            };
                            for peer in builders.iter().filter(|p| connected_peers.contains(p)) {
                                let req = SyncRequest::BuildCandidate {
                                    parent_hash,
                                    reward_to,
                                    anchor_txid,
                                    max_txs,
                                };
                                let req_id = dispatch_sync_request(
                                    &mut swarm,
                                    peer,
                                    req,
                                    trace_propagation,
                                    trace_ctx,
                                    span.clone(),
                                    &mut pending_sync,
                                    &metrics,
                                );
                                pending_candidates.insert(req_id, reply.clone());
                            }
                            // `reply` drops here: the caller's channel closes once every
                            // per-peer clone is resolved (answer, failure or timeout).
                        }
                        P2pControl::Dial(addr) => {
                            let _ = swarm.dial(addr);
                        }
                        P2pControl::KadPeers(reply) => {
                            let _ = reply.send(kad_table_peers(&mut swarm));
                        }
                        P2pControl::KadServerMode(reply) => {
                            let mode = swarm
                                .behaviour()
                                .kad
                                .as_ref()
                                .map(|k| k.mode() == kad::Mode::Server);
                            let _ = reply.send(mode);
                        }
                        P2pControl::GossipPeerScore(peer, reply) => {
                            let _ = reply.send(swarm.behaviour().gossipsub.peer_score(&peer));
                        }
                        P2pControl::RequestSync {
                            from_height,
                            max_blocks,
                            trace_ctx,
                            span,
                        } => {
                            if let Some(peer) = connected_peers.iter().next().copied() {
                                let req = SyncRequest::GetBlocks {
                                    from_height,
                                    max_blocks,
                                };
                                dispatch_sync_request(
                                    &mut swarm,
                                    &peer,
                                    req,
                                    trace_propagation,
                                    trace_ctx,
                                    span,
                                    &mut pending_sync,
                                    &metrics,
                                );
                            } else {
                                tracing::debug!(
                                    from_height,
                                    "sync request dropped: no connected peers"
                                );
                            }
                        }
                        P2pControl::PublishRaw {
                            topic,
                            kind,
                            compressed,
                            raw_len,
                        } => {
                            let comp_len = compressed.len() as u64;
                            let ident = gossipsub::IdentTopic::new(topic);
                            if swarm.behaviour_mut().gossipsub.publish(ident, compressed).is_ok() {
                                metrics.record_p2p_message("out", "gossipsub", kind);
                                metrics.record_p2p_wire_bytes(
                                    "out",
                                    "gossipsub",
                                    comp_len,
                                    raw_len as u64,
                                );
                            }
                        }
                    }
                }
                Ok(event) = node_events.recv() => {
                    match event {
                        NodeEvent::NewTransaction(tx, trace_ctx) => {
                            let wire_msg = wrap_traced_wire_if_enabled(
                                WireMessage::NewTransaction(tx),
                                trace_propagation,
                                trace_ctx,
                            );
                            if let Ok((compressed, raw_len)) = encode_zstd_with_stats(&wire_msg) {
                                let comp_len = compressed.len() as u64;
                                if swarm
                                    .behaviour_mut()
                                    .gossipsub
                                    .publish(tx_topic.clone(), compressed)
                                    .is_ok()
                                {
                                    metrics.record_p2p_message("out", "gossipsub", "tx");
                                    metrics.record_p2p_wire_bytes(
                                        "out",
                                        "gossipsub",
                                        comp_len,
                                        raw_len as u64,
                                    );
                                }
                            }
                        }
                        NodeEvent::NewBlockPackage(pkg, trace_ctx) => {
                            // Propagate as CompactBlock for >90% PQC witness bandwidth savings!
                            if let Ok(compact) = CompactBlock::from_package(&pkg) {
                                let wire_msg = wrap_traced_wire_if_enabled(
                                    WireMessage::CompactBlock(compact),
                                    trace_propagation,
                                    trace_ctx,
                                );
                                if let Ok((compressed, raw_len)) = encode_zstd_with_stats(&wire_msg)
                                {
                                    let comp_len = compressed.len() as u64;
                                    if swarm
                                        .behaviour_mut()
                                        .gossipsub
                                        .publish(block_topic.clone(), compressed)
                                        .is_ok()
                                    {
                                        metrics.record_p2p_message(
                                            "out",
                                            "gossipsub",
                                            "compact_block",
                                        );
                                        metrics.record_p2p_wire_bytes(
                                            "out",
                                            "gossipsub",
                                            comp_len,
                                            raw_len as u64,
                                        );
                                    }
                                }
                            }
                        }
                        NodeEvent::BlockCommitted { height, .. } => {
                            if let Some(view) = committee_view.as_mut() {
                                view.tip_height = height;
                                refresh_committee_peers(
                                    &mut swarm,
                                    view,
                                    &mut committee_peers,
                                    &manual_allowed,
                                    &manual_builders,
                                    committee_allowlist,
                                    &mut candidate_server.clients,
                                    &mut trusted_peers,
                                );
                            }
                        }
                        NodeEvent::CommitteeChanged(schedule) => {
                            if let Some(view) = committee_view.as_mut() {
                                view.schedule = schedule;
                                tracing::info!(
                                    epochs = view.schedule.epochs().len(),
                                    latest_epoch = view.schedule.latest().epoch().epoch,
                                    "P2P following the new committee schedule"
                                );
                                refresh_committee_peers(
                                    &mut swarm,
                                    view,
                                    &mut committee_peers,
                                    &manual_allowed,
                                    &manual_builders,
                                    committee_allowlist,
                                    &mut candidate_server.clients,
                                    &mut trusted_peers,
                                );
                            }
                        }
                        NodeEvent::AnchorsRevised => {
                            // The anchors these peers contradicted may be revoked now.
                            let forgiven = anchor_banned.len();
                            for peer in anchor_banned.drain() {
                                swarm.behaviour_mut().gossipsub.remove_blacklisted_peer(&peer);
                            }
                            tracing::info!(forgiven, "anchors revised: resuming sync");
                            if let Some(peer) = connected_peers.iter().next().copied()
                                && let Ok(status) = node_handle.status().await
                            {
                                dispatch_sync_request(
                                    &mut swarm,
                                    &peer,
                                    SyncRequest::GetBlocks {
                                        from_height: status.height + 1,
                                        max_blocks: 64,
                                    },
                                    trace_propagation,
                                    None,
                                    tracing::Span::current(),
                                    &mut pending_sync,
                                    &metrics,
                                );
                            }
                        }
                        NodeEvent::CommitteeUpdateSubmitted(update) => {
                            let wire_msg = WireMessage::CommitteeUpdate(update);
                            if let Ok((compressed, _)) = encode_zstd_with_stats(&wire_msg)
                                && swarm
                                    .behaviour_mut()
                                    .gossipsub
                                    .publish(bft_topic.clone(), compressed)
                                    .is_ok()
                            {
                                metrics.record_p2p_message("out", "gossipsub", "committee_update");
                            }
                        }
                    }
                }
                swarm_event = swarm.select_next_some() => {
                    match swarm_event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            if !known_addrs.contains(&address) {
                                known_addrs.push(address);
                                let _ = listen_addrs_tx.send(known_addrs.clone());
                            }
                        }
                        SwarmEvent::ConnectionEstablished {
                            peer_id: remote_peer,
                            connection_id,
                            endpoint,
                            ..
                        } => {
                            let transport = multiaddr_transport_label(endpoint.get_remote_address());
                            active_connections.insert(connection_id, transport);
                            if endpoint.is_dialer() {
                                outbound_addrs.insert(
                                    connection_id,
                                    without_p2p_suffix(endpoint.get_remote_address()),
                                );
                                outbound_peers.insert(connection_id, remote_peer);
                            }
                            record_transport_gauges(&active_connections, &metrics);
                            connected_peers.insert(remote_peer);
                            let dialed_bootstrap = endpoint.is_dialer()
                                && bootstrap_peers
                                    .contains(&without_p2p_suffix(endpoint.get_remote_address()));
                            if dialed_bootstrap || trusted_peers.contains(&remote_peer) {
                                swarm.behaviour_mut().gossipsub.add_explicit_peer(&remote_peer);
                            }
                            let count = connected_peers.len();
                            let _ = peer_count_tx.send(count);
                            metrics.set_p2p_peers(count as u64);
                            tracing::info!(
                                %remote_peer,
                                transport,
                                peers = count,
                                "P2P peer connected"
                            );
                        }
                        SwarmEvent::ConnectionClosed {
                            peer_id: remote_peer,
                            connection_id,
                            num_established,
                            ..
                        } => {
                            let transport =
                                active_connections.remove(&connection_id).unwrap_or("unknown");
                            outbound_addrs.remove(&connection_id);
                            outbound_peers.remove(&connection_id);
                            record_transport_gauges(&active_connections, &metrics);
                            if num_established == 0 {
                                connected_peers.remove(&remote_peer);
                                if let Some(limiter) = sync_limiter.as_mut() {
                                    limiter.forget(&remote_peer);
                                }
                                swarm.behaviour_mut().gossipsub.remove_explicit_peer(&remote_peer);
                                let count = connected_peers.len();
                                let _ = peer_count_tx.send(count);
                                metrics.set_p2p_peers(count as u64);
                                tracing::info!(
                                    %remote_peer,
                                    transport,
                                    peers = count,
                                    "P2P peer disconnected"
                                );
                            } else {
                                tracing::debug!(
                                    %remote_peer,
                                    transport,
                                    remaining = num_established,
                                    "P2P transport connection closed"
                                );
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Identify(identify::Event::Received {
                            peer_id,
                            info,
                            ..
                        })) => {
                            if info.protocol_version != local_identify_version
                                || !info.protocols.contains(&local_sync_protocol)
                            {
                                metrics.record_p2p_message("in", "identify", "chain_mismatch");
                                tracing::info!(
                                    %peer_id,
                                    remote_version = %info.protocol_version,
                                    local_version = %local_identify_version,
                                    "disconnecting peer from another network"
                                );
                                // Back off from every bootstrap entry that led to this peer, so
                                // a misconfigured seed is not re-dialed every period forever.
                                let mut via: Vec<Multiaddr> = outbound_peers
                                    .iter()
                                    .filter(|(_, p)| **p == peer_id)
                                    .filter_map(|(c, _)| outbound_addrs.get(c).cloned())
                                    .collect();
                                via.extend(
                                    bootstrap_peers
                                        .iter()
                                        .zip(&bootstrap_ids)
                                        .filter(|(_, p)| **p == Some(peer_id))
                                        .map(|(a, _)| a.clone()),
                                );
                                for addr in via.into_iter().filter(|a| bootstrap_peers.contains(a)) {
                                    let next = foreign_backoff
                                        .get(&addr)
                                        .map(|(_, d)| (*d * 2).min(MAX_FOREIGN_BOOTSTRAP_BACKOFF))
                                        .unwrap_or(FOREIGN_BOOTSTRAP_BACKOFF);
                                    tracing::warn!(
                                        %addr,
                                        backoff_secs = next.as_secs(),
                                        "bootstrap peer belongs to another network; backing off"
                                    );
                                    foreign_backoff.insert(addr, (Instant::now() + next, next));
                                }
                                let _ = swarm.disconnect_peer_id(peer_id);
                            } else {
                                metrics.record_p2p_message("in", "identify", "received");
                                // Only DHT servers of this network go into the routing table, and
                                // only with addresses they listen on that pass the WAN filter.
                                if info.protocols.contains(&local_kad_protocol)
                                    && let Some(kad) = swarm.behaviour_mut().kad.as_mut()
                                {
                                    for addr in info.listen_addrs {
                                        if is_acceptable_peer_addr(&addr, allow_private_addrs) {
                                            kad.add_address(&peer_id, addr);
                                        }
                                    }
                                }
                            }
                        }
                        SwarmEvent::IncomingConnectionError {
                            error: ListenError::Denied { cause },
                            ..
                        } => {
                            metrics.record_p2p_message("in", "p2p", denied_reason(&cause));
                        }
                        SwarmEvent::OutgoingConnectionError {
                            error: DialError::Denied { cause },
                            ..
                        } => {
                            metrics.record_p2p_message("out", "p2p", denied_reason(&cause));
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Autonat(
                            autonat::Event::StatusChanged { old, new },
                        )) => {
                            metrics.record_p2p_message("in", "autonat", match new {
                                autonat::NatStatus::Public(_) => "public",
                                autonat::NatStatus::Private => "private",
                                autonat::NatStatus::Unknown => "unknown",
                            });
                            tracing::info!(?old, ?new, "AutoNAT reachability changed");
                        }
                        SwarmEvent::ExternalAddrConfirmed { address } => {
                            tracing::info!(%address, "external address confirmed");
                        }
                        SwarmEvent::ListenerClosed { listener_id, reason, .. } => {
                            if let Some(slot) = relay_listeners.iter_mut().find(|s| **s == Some(listener_id)) {
                                *slot = None;
                                metrics.record_p2p_message("out", "relay", "listener_closed");
                                tracing::warn!(?reason, "relay circuit listener closed; will retry");
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::RelayServer(event)) => {
                            let kind = match event {
                                relay::Event::ReservationReqAccepted { .. } => "reservation_accepted",
                                relay::Event::ReservationReqDenied { .. } => "reservation_denied",
                                relay::Event::ReservationTimedOut { .. } => "reservation_timed_out",
                                relay::Event::CircuitReqAccepted { .. } => "circuit_accepted",
                                relay::Event::CircuitReqDenied { .. } => "circuit_denied",
                                relay::Event::CircuitClosed { .. } => "circuit_closed",
                                _ => "other",
                            };
                            metrics.record_p2p_message("in", "relay", kind);
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::RelayClient(event)) => {
                            match event {
                                relay::client::Event::ReservationReqAccepted { relay_peer_id, renewal, .. } => {
                                    metrics.record_p2p_message("out", "relay", "reservation_accepted");
                                    if !renewal {
                                        tracing::info!(relay = %relay_peer_id, "relay reservation accepted: reachable via /p2p-circuit");
                                    }
                                }
                                relay::client::Event::OutboundCircuitEstablished { .. } => {
                                    metrics.record_p2p_message("out", "relay", "circuit_established");
                                }
                                relay::client::Event::InboundCircuitEstablished { .. } => {
                                    metrics.record_p2p_message("in", "relay", "circuit_established");
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Dcutr(dcutr::Event {
                            remote_peer_id,
                            result,
                        })) => match result {
                            Ok(_) => {
                                metrics.record_p2p_message("in", "dcutr", "success");
                                tracing::info!(peer = %remote_peer_id, "hole punch succeeded: direct connection");
                            }
                            Err(e) => {
                                metrics.record_p2p_message("in", "dcutr", "failure");
                                tracing::info!(peer = %remote_peer_id, error = %e, "hole punch failed; staying relayed");
                            }
                        },
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Kad(event)) => {
                            match event {
                                kad::Event::RoutingUpdated { .. } => {
                                    metrics.record_p2p_message("in", "kad", "routing_updated");
                                }
                                kad::Event::OutboundQueryProgressed { result, .. } => {
                                    let kind = match result {
                                        kad::QueryResult::Bootstrap(Ok(_))
                                        | kad::QueryResult::GetClosestPeers(Ok(_)) => "query_ok",
                                        _ => "query_err",
                                    };
                                    metrics.record_p2p_message("in", "kad", kind);
                                }
                                kad::Event::ModeChanged { new_mode } => {
                                    tracing::info!(mode = %new_mode, "Kademlia mode changed");
                                }
                                _ => {}
                            }
                            let size = kad_table_peers(&mut swarm).len();
                            metrics.set_p2p_kad_routing_table_peers(size as u64);
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
                            for (peer, addr) in peers {
                                metrics.record_p2p_message("in", "mdns", "discovered");
                                tracing::debug!(%peer, %addr, "mDNS UDP discovered peer");
                                trusted_peers.insert(peer);
                                swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer);
                                let _ = swarm.dial(addr);
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Mdns(mdns::Event::Expired(peers))) => {
                            for (peer, _) in peers {
                                metrics.record_p2p_message("in", "mdns", "expired");
                                if !connected_peers.contains(&peer) {
                                    swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer);
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                            propagation_source,
                            message_id,
                            message,
                        })) => {
                            let comp_len = message.data.len() as u64;
                            let topic = if message.topic == tx_topic.hash() {
                                Some(GossipTopic::Tx)
                            } else if message.topic == block_topic.hash() {
                                Some(GossipTopic::Blocks)
                            } else if message.topic == bft_topic.hash() {
                                Some(GossipTopic::Bft)
                            } else {
                                None
                            };
                            let acceptance = match topic {
                                // Only subscribed topics are delivered; be defensive anyway.
                                None => gossipsub::MessageAcceptance::Ignore,
                                Some(topic) => match decode_zstd_with_stats::<WireMessage>(&message.data) {
                                Ok((decoded_msg, raw_len)) => {
                                    let (wire_msg, remote_ctx) =
                                        match unwrap_traced_wire_message(decoded_msg, trace_propagation) {
                                            Ok(unwrapped) => unwrapped,
                                            Err(err_kind) => {
                                                metrics.record_p2p_message("in", "gossipsub", err_kind);
                                                tracing::warn!(%propagation_source, err_kind, "rejected invalid WireMessage::Traced");
                                                report_gossip_validation(
                                                    &mut swarm,
                                                    &metrics,
                                                    &message_id,
                                                    &propagation_source,
                                                    gossipsub::MessageAcceptance::Reject,
                                                );
                                                continue;
                                            }
                                        };
                                    let kind = wire_message_kind(&wire_msg);
                                    metrics.record_p2p_message("in", "gossipsub", kind);
                                    metrics.record_p2p_wire_bytes(
                                        "in",
                                        "gossipsub",
                                        comp_len,
                                        raw_len as u64,
                                    );
                                    let source = message.source.unwrap_or(propagation_source);
                                    let span = tracing::info_span!(
                                        "p2p.gossip.recv",
                                        kind,
                                        peer = %source
                                    );
                                    if let Some(ctx) = remote_ctx
                                        && let Some(otel_cx) = ctx.to_remote_context()
                                    {
                                        let _ = span.set_parent(otel_cx);
                                    }
                                    if topic.carries(&wire_msg) {
                                        handle_wire_message(
                                            &mut swarm,
                                            &node_handle,
                                            &bft_tx_loop,
                                            &connected_peers,
                                            Some(source),
                                            kem_secret.as_deref(),
                                            trace_propagation,
                                            remote_ctx,
                                            &mut pending_sync,
                                            &metrics,
                                            committee_view.as_ref().map(|v| (v, chain_id)),
                                            topic,
                                            wire_msg,
                                        )
                                        .instrument(span)
                                        .await
                                    } else {
                                        tracing::warn!(%propagation_source, kind, ?topic, "rejected gossip message published on the wrong topic");
                                        gossipsub::MessageAcceptance::Reject
                                    }
                                }
                                Err(err) => {
                                    metrics.record_p2p_message("in", "gossipsub", "decode_error");
                                    tracing::warn!(%propagation_source, error = %err, "rejected malformed or oversized gossipsub message");
                                    gossipsub::MessageAcceptance::Reject
                                }
                            },
                            };
                            report_gossip_validation(
                                &mut swarm,
                                &metrics,
                                &message_id,
                                &propagation_source,
                                acceptance,
                            );
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Sync(sync_ev)) => {
                            match sync_ev {
                                request_response::Event::Message { peer, message, .. } => {
                                    handle_sync_event(
                                        &mut swarm,
                                        &node_handle,
                                        peer,
                                        message,
                                        trace_propagation,
                                        &mut pending_sync,
                                        &mut pending_candidates,
                                        &candidate_server,
                                        &mut sync_limiter,
                                        &mut anchor_banned,
                                        &metrics,
                                    )
                                    .await;
                                }
                                request_response::Event::OutboundFailure {
                                    peer,
                                    request_id,
                                    error,
                                    ..
                                } => {
                                    pending_candidates.remove(&request_id);
                                    if let Some((_, kind, _)) = pending_sync.remove(&request_id) {
                                        metrics.record_p2p_message("in", "sync_unicast", "failure");
                                        tracing::warn!(%peer, kind, error = %error, "unicast sync request failed");
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    Ok(P2pHandle {
        peer_id,
        ctrl_tx,
        listen_addrs_rx,
        peer_count_rx,
        bft_tx,
        shutdown_tx,
        trace_propagation,
        chain_id,
    })
}

fn kad_table_peers(swarm: &mut Swarm<BlockchainBehaviour>) -> Vec<PeerId> {
    match swarm.behaviour_mut().kad.as_mut() {
        Some(kad) => kad
            .kbuckets()
            .flat_map(|bucket| {
                bucket
                    .iter()
                    .map(|entry| *entry.node.key.preimage())
                    .collect::<Vec<_>>()
            })
            .collect(),
        None => Vec::new(),
    }
}

/// Dials routing-table peers until this node has `target` outbound peers. Outbound peers are
/// chosen by this node (an attacker cannot push itself into them) and, in WAN mode, spread
/// across IPv4 /16 prefixes. When the table runs dry, a random-key lookup refills it.
fn top_up_outbound_peers(
    swarm: &mut Swarm<BlockchainBehaviour>,
    connected: &HashSet<PeerId>,
    outbound_peers: &HashMap<ConnectionId, PeerId>,
    outbound_addrs: &HashMap<ConnectionId, Multiaddr>,
    target: usize,
    allow_private: bool,
    metrics: &QtreexoMetrics,
) {
    let current: HashSet<PeerId> = outbound_peers.values().copied().collect();
    let Some(deficit) = target.checked_sub(current.len()).filter(|d| *d > 0) else {
        return;
    };
    let mut used_prefixes: HashSet<[u8; 2]> =
        outbound_addrs.values().filter_map(ipv4_slash16).collect();
    let local = *swarm.local_peer_id();
    let Some(kad) = swarm.behaviour_mut().kad.as_mut() else {
        return;
    };
    let mut picks: Vec<(PeerId, Vec<Multiaddr>)> = Vec::new();
    let mut table_size = 0usize;
    for bucket in kad.kbuckets() {
        table_size += bucket.num_entries();
        for entry in bucket.iter() {
            if picks.len() >= deficit {
                break;
            }
            let peer = *entry.node.key.preimage();
            if peer == local || connected.contains(&peer) {
                continue;
            }
            let addrs: Vec<Multiaddr> = entry
                .node
                .value
                .iter()
                .filter(|a| is_acceptable_peer_addr(a, allow_private))
                .cloned()
                .collect();
            let Some(first) = addrs.first() else {
                continue;
            };
            if !allow_private
                && let Some(prefix) = ipv4_slash16(first)
                && !used_prefixes.insert(prefix)
            {
                continue;
            }
            picks.push((peer, addrs));
        }
    }
    // An empty table has nobody to ask; the periodic bootstrap / identify refill it.
    if picks.len() < deficit && table_size > 0 {
        kad.get_closest_peers(PeerId::random());
        metrics.record_p2p_message("out", "kad", "random_walk");
    }
    for (peer, addrs) in picks {
        let opts = libp2p::swarm::dial_opts::DialOpts::peer_id(peer)
            .addresses(addrs)
            .build();
        let result = if swarm.dial(opts).is_ok() {
            "dial"
        } else {
            "dial_error"
        };
        metrics.record_p2p_message("out", "kad", result);
    }
}

fn encode_traced_payload<T: Serialize>(value: &T) -> Option<Vec<u8>> {
    let payload = postcard::to_allocvec(value).ok()?;
    if payload.len() > MAX_WIRE_DECOMPRESSED_BYTES {
        return None;
    }
    Some(payload)
}

fn wrap_traced_wire_if_enabled(
    msg: WireMessage,
    trace_propagation: bool,
    trace_ctx: Option<WireTraceContext>,
) -> WireMessage {
    if trace_propagation
        && let Some(ctx) = trace_ctx
        && !matches!(msg, WireMessage::Traced { .. })
        && let Some(payload) = encode_traced_payload(&msg)
    {
        return WireMessage::Traced { ctx, payload };
    }
    msg
}

fn unwrap_traced_payload<T: for<'de> Deserialize<'de>>(
    ctx: WireTraceContext,
    payload: &[u8],
    trace_propagation: bool,
    is_traced: fn(&T) -> bool,
) -> Result<(T, Option<WireTraceContext>), &'static str> {
    if payload.len() > MAX_WIRE_DECOMPRESSED_BYTES {
        return Err("decode_error");
    }
    let inner: T = postcard::from_bytes(payload).map_err(|_| "decode_error")?;
    if is_traced(&inner) {
        return Err("invalid_nested_traced");
    }
    let effective_ctx = if trace_propagation { Some(ctx) } else { None };
    Ok((inner, effective_ctx))
}

/// Strips at most one non-recursive `WireMessage::Traced` layer, rejecting nested `Traced` payloads,
/// and retains the remote `WireTraceContext` only when `trace_propagation == true`.
///
/// Applied by the gossip handler to every decoded inbound message (public for fuzzing).
pub fn unwrap_traced_wire_message(
    msg: WireMessage,
    trace_propagation: bool,
) -> Result<(WireMessage, Option<WireTraceContext>), &'static str> {
    match msg {
        WireMessage::Traced { ctx, payload } => {
            unwrap_traced_payload(ctx, &payload, trace_propagation, |inner| {
                matches!(inner, WireMessage::Traced { .. })
            })
        }
        other => Ok((other, None)),
    }
}

/// `SyncRequest` counterpart of [`unwrap_traced_wire_message`], applied to every inbound unicast
/// sync request (public for fuzzing).
pub fn unwrap_traced_sync_request(
    req: SyncRequest,
    trace_propagation: bool,
) -> Result<(SyncRequest, Option<WireTraceContext>), &'static str> {
    match req {
        SyncRequest::Traced { ctx, payload } => {
            unwrap_traced_payload(ctx, &payload, trace_propagation, |inner| {
                matches!(inner, SyncRequest::Traced { .. })
            })
        }
        other => Ok((other, None)),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_sync_request(
    swarm: &mut Swarm<BlockchainBehaviour>,
    peer: &PeerId,
    req: SyncRequest,
    trace_propagation: bool,
    trace_ctx: Option<WireTraceContext>,
    span: tracing::Span,
    pending_sync: &mut HashMap<OutboundRequestId, (Instant, &'static str, tracing::Span)>,
    metrics: &QtreexoMetrics,
) -> OutboundRequestId {
    let kind = sync_request_kind(&req);
    let wire_req = if trace_propagation
        && let Some(ctx) = trace_ctx
        && !matches!(req, SyncRequest::Traced { .. })
        && let Some(payload) = encode_traced_payload(&req)
    {
        SyncRequest::Traced { ctx, payload }
    } else {
        req
    };
    if pending_sync.len() >= 128 {
        pending_sync.retain(|_, (started, _, _)| started.elapsed() < Duration::from_secs(60));
    }
    let req_id = swarm.behaviour_mut().sync.send_request(peer, wire_req);
    pending_sync.insert(req_id, (Instant::now(), kind, span));
    metrics.record_p2p_message("out", "sync_unicast", kind);
    req_id
}

#[allow(clippy::too_many_arguments)]
async fn handle_sync_event(
    swarm: &mut Swarm<BlockchainBehaviour>,
    node_handle: &NodeHandle,
    peer: PeerId,
    message: request_response::Message<SyncRequest, SyncResponse>,
    trace_propagation: bool,
    pending_sync: &mut HashMap<OutboundRequestId, (Instant, &'static str, tracing::Span)>,
    pending_candidates: &mut HashMap<OutboundRequestId, mpsc::Sender<BlockPackage>>,
    candidate_server: &CandidateServer,
    sync_limiter: &mut Option<SyncRateLimiter>,
    anchor_banned: &mut HashSet<PeerId>,
    metrics: &QtreexoMetrics,
) {
    match message {
        request_response::Message::Request {
            request, channel, ..
        } => {
            let (inner_req, remote_ctx) =
                match unwrap_traced_sync_request(request, trace_propagation) {
                    Ok(unwrapped) => unwrapped,
                    Err(err_kind) => {
                        metrics.record_p2p_message("in", "sync_unicast", err_kind);
                        tracing::warn!(%peer, err_kind, "rejected invalid SyncRequest::Traced");
                        return;
                    }
                };
            let kind = sync_request_kind(&inner_req);
            metrics.record_p2p_message("in", "sync_unicast", kind);

            let span = tracing::info_span!("p2p.sync.handle_request", kind, %peer);
            if let Some(ctx) = remote_ctx
                && let Some(otel_cx) = ctx.to_remote_context()
            {
                let _ = span.set_parent(otel_cx);
            }

            if let SyncRequest::BuildCandidate {
                parent_hash,
                reward_to,
                anchor_txid,
                max_txs,
            } = inner_req
            {
                if !candidate_server.clients.contains(&peer) {
                    // Only the committee may occupy the single build slot.
                    metrics.record_p2p_message("in", "sync_unicast", "build_candidate_denied");
                    tracing::debug!(%peer, "BuildCandidate from a non-client peer declined");
                    if swarm
                        .behaviour_mut()
                        .sync
                        .send_response(channel, SyncResponse::Candidate(None))
                        .is_ok()
                    {
                        metrics.record_p2p_message("out", "sync_unicast", "candidate");
                    }
                    return;
                }
                serve_build_candidate(
                    node_handle,
                    candidate_server,
                    channel,
                    parent_hash,
                    reward_to,
                    anchor_txid,
                    max_txs,
                    span,
                );
                return;
            }

            let over_rate = sync_limiter
                .as_mut()
                .is_some_and(|limiter| !limiter.allow(peer, Instant::now()));
            if over_rate {
                metrics.record_p2p_message("in", "sync_unicast", "rate_limited");
                tracing::debug!(%peer, kind, "unicast sync request over the per-peer rate");
                let empty = match inner_req {
                    SyncRequest::GetBlockTxs { block_hash, .. } => SyncResponse::BlockTxs {
                        block_hash,
                        txs: Vec::new(),
                    },
                    _ => SyncResponse::Blocks(Vec::new()),
                };
                let _ = swarm.behaviour_mut().sync.send_response(channel, empty);
                return;
            }

            let response = async {
                match inner_req {
                    SyncRequest::GetBlocks {
                        from_height,
                        max_blocks,
                    } => {
                        let capped = max_blocks.min(64);
                        let blocks = node_handle
                            .get_blocks_from(from_height, capped)
                            .await
                            .unwrap_or_default();
                        tracing::debug!(
                            from_height,
                            returned = blocks.len(),
                            "serving unicast GetBlocks sync request"
                        );
                        SyncResponse::Blocks(blocks)
                    }
                    SyncRequest::GetBlockTxs {
                        block_hash,
                        missing_indices,
                    } => {
                        let mut txs = Vec::new();
                        if let Ok(Some(pkg)) = node_handle.get_block_by_hash(block_hash).await {
                            for idx in missing_indices {
                                if let Some(tx) = pkg.block.transactions.get(idx as usize) {
                                    txs.push((idx, tx.clone()));
                                }
                            }
                        }
                        tracing::debug!(
                            tx_count = txs.len(),
                            "serving unicast GetBlockTxs sync request"
                        );
                        SyncResponse::BlockTxs { block_hash, txs }
                    }
                    SyncRequest::Traced { .. } => SyncResponse::Blocks(Vec::new()),
                    // Intercepted above and served off the swarm loop.
                    SyncRequest::BuildCandidate { .. } => SyncResponse::Candidate(None),
                }
            }
            .instrument(span)
            .await;

            let resp_kind = sync_response_kind(&response);
            if swarm
                .behaviour_mut()
                .sync
                .send_response(channel, response)
                .is_ok()
            {
                metrics.record_p2p_message("out", "sync_unicast", resp_kind);
            }
        }
        request_response::Message::Response {
            request_id,
            response,
        } => {
            let caller_span = if let Some((started, kind, span)) = pending_sync.remove(&request_id)
            {
                metrics.record_p2p_sync_rtt(kind, started.elapsed().as_secs_f64());
                span
            } else {
                tracing::Span::none()
            };

            let resp_kind = sync_response_kind(&response);
            metrics.record_p2p_message("in", "sync_unicast", resp_kind);

            if let SyncResponse::Candidate(offer) = response {
                // Dropping the collector clone (answered) lets the caller stop waiting early.
                if let Some(collector) = pending_candidates.remove(&request_id)
                    && let Some(pkg) = offer
                {
                    let _ = collector.try_send(pkg);
                }
                return;
            }

            async {
                match response {
                    SyncResponse::Blocks(mut blocks) => {
                        tracing::debug!(
                            count = blocks.len(),
                            "applying unicast SyncResponse::Blocks"
                        );
                        blocks.sort_by_key(|p| p.block.header.height);
                        for pkg in blocks {
                            match node_handle.apply_remote_block(pkg).await {
                                Err(NodeError::Domain(DomainError::AnchorConflict {
                                    height, ..
                                })) => {
                                    // A history the L1 anchors contradict (R6): never ask
                                    // this peer again.
                                    tracing::warn!(
                                        %peer,
                                        height,
                                        "sync peer served a block contradicting an L1 anchor; graylisted"
                                    );
                                    metrics.record_p2p_message(
                                        "in",
                                        "sync_unicast",
                                        "anchor_conflict",
                                    );
                                    swarm.behaviour_mut().gossipsub.blacklist_peer(&peer);
                                    anchor_banned.insert(peer);
                                    let _ = swarm.disconnect_peer_id(peer);
                                    break;
                                }
                                Err(NodeError::AnchoredForkRewound { rewound_to, .. }) => {
                                    // This peer serves the anchored history: resume from it.
                                    dispatch_sync_request(
                                        swarm,
                                        &peer,
                                        SyncRequest::GetBlocks {
                                            from_height: rewound_to + 1,
                                            max_blocks: 64,
                                        },
                                        trace_propagation,
                                        None,
                                        tracing::Span::current(),
                                        pending_sync,
                                        metrics,
                                    );
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    SyncResponse::BlockTxs { block_hash, txs } => {
                        tracing::debug!(
                            tx_count = txs.len(),
                            "applying unicast SyncResponse::BlockTxs"
                        );
                        let _ = node_handle.complete_compact_block(block_hash, txs).await;
                    }
                    SyncResponse::Candidate(_) => {}
                }
            }
            .instrument(caller_span)
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_build_candidate(
    node_handle: &NodeHandle,
    server: &CandidateServer,
    channel: request_response::ResponseChannel<SyncResponse>,
    parent_hash: Hash256,
    reward_to: Option<Hash256>,
    anchor_txid: Hash256,
    max_txs: u32,
    span: tracing::Span,
) {
    let responses_tx = server.responses_tx.clone();
    if server.in_flight.swap(true, Ordering::AcqRel) {
        // A build is already running: decline instead of queueing work for any peer.
        let _ = responses_tx.try_send((channel, SyncResponse::Candidate(None)));
        return;
    }
    let in_flight = Arc::clone(&server.in_flight);
    let node_handle = node_handle.clone();
    tokio::spawn(
        async move {
            let offer = build_candidate_for_peer(
                &node_handle,
                parent_hash,
                reward_to,
                anchor_txid,
                max_txs,
            )
            .await;
            in_flight.store(false, Ordering::Release);
            let _ = responses_tx
                .send((channel, SyncResponse::Candidate(offer)))
                .await;
        }
        .instrument(span),
    );
}

/// Builds a candidate for a remote BFT proposer, only on a Bridge whose tip is `parent_hash`.
async fn build_candidate_for_peer(
    node_handle: &NodeHandle,
    parent_hash: Hash256,
    reward_to: Option<Hash256>,
    anchor_txid: Hash256,
    max_txs: u32,
) -> Option<BlockPackage> {
    // Subscribe before reading the tip so a commit landing in between is not missed.
    let mut events = node_handle.subscribe_events();
    let status = node_handle.status().await.ok()?;
    if status.mode != NodeMode::Bridge {
        return None;
    }
    if status.tip_hash != hex::encode(parent_hash) {
        // Long-poll: the proposer usually asks right after the parent was finalized, possibly
        // before this Bridge applied it. Answer as soon as it does instead of making the
        // proposer poll.
        let wait = async {
            loop {
                match events.recv().await {
                    Ok(NodeEvent::BlockCommitted { tip_hash, .. }) if tip_hash == parent_hash => {
                        return true;
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return false,
                }
            }
        };
        if !matches!(
            tokio::time::timeout(CANDIDATE_PARENT_WAIT, wait).await,
            Ok(true)
        ) {
            return None;
        }
    }
    let max_txs = (max_txs as usize).min(MAX_TXS_PER_BLOCK);
    match node_handle
        .build_candidate_package(reward_to, anchor_txid, max_txs)
        .await
    {
        Ok(pkg) if pkg.block.header.prev_block_hash == parent_hash => {
            tracing::debug!(
                height = pkg.block.header.height,
                tx_count = pkg.block.transactions.len(),
                "built candidate block for remote BFT proposer"
            );
            Some(pkg)
        }
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "could not build candidate block for remote proposer");
            None
        }
    }
}

fn pick_sync_peer(preferred: Option<PeerId>, connected: &HashSet<PeerId>) -> Option<PeerId> {
    if let Some(p) = preferred
        && connected.contains(&p)
    {
        return Some(p);
    }
    connected.iter().next().copied()
}

#[allow(clippy::too_many_arguments)]
fn handle_wire_message<'a>(
    swarm: &'a mut Swarm<BlockchainBehaviour>,
    node_handle: &'a NodeHandle,
    bft_tx: &'a broadcast::Sender<BftBroadcastPayload>,
    connected_peers: &'a HashSet<PeerId>,
    source_peer: Option<PeerId>,
    kem_secret: Option<&'a PqKemSecretKey>,
    trace_propagation: bool,
    remote_ctx: Option<WireTraceContext>,
    pending_sync: &'a mut HashMap<OutboundRequestId, (Instant, &'static str, tracing::Span)>,
    metrics: &'a QtreexoMetrics,
    bft_committee: Option<(&'a CommitteeView, u32)>,
    topic: GossipTopic,
    msg: WireMessage,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = gossipsub::MessageAcceptance> + Send + 'a>>
{
    use gossipsub::MessageAcceptance;
    Box::pin(async move {
        match msg {
            WireMessage::NewTransaction(tx) => {
                validation_outcome(&node_handle.submit_remote_tx(tx).await)
            }
            WireMessage::Bft(bft_msg) => {
                // With a committee configured, forged or misattributed messages are dropped and
                // penalise the sender before they reach the BFT engine (which re-verifies).
                // Judged against the committee of the message's height; beyond the known horizon
                // the committee is not certain yet, so the message is ignored (no penalty).
                let acceptance =
                    bft_committee.map_or(MessageAcceptance::Accept, |(view, chain)| {
                        match view.committee_for(bft_message_height(&bft_msg)) {
                            Some(c) => bft_validation_outcome(&bft_msg, c, chain),
                            None => MessageAcceptance::Ignore,
                        }
                    });
                if matches!(acceptance, MessageAcceptance::Accept) {
                    let _ = bft_tx.send((*bft_msg, remote_ctx));
                } else {
                    tracing::warn!(peer = ?source_peer, "rejected BFT message with an invalid committee signature");
                }
                acceptance
            }
            WireMessage::CompactBlock(compact) => {
                let result = node_handle.apply_compact_block(compact).await;
                let acceptance = validation_outcome(&result);
                match result {
                    Ok(CompactBlockOutcome::Applied) => {}
                    Ok(CompactBlockOutcome::NeedMissingTxs {
                        block_hash,
                        missing_indices,
                    }) => {
                        if let Some(peer) = pick_sync_peer(source_peer, connected_peers) {
                            let active_ctx = if trace_propagation {
                                WireTraceContext::from_current_span()
                            } else {
                                None
                            };
                            dispatch_sync_request(
                                swarm,
                                &peer,
                                SyncRequest::GetBlockTxs {
                                    block_hash,
                                    missing_indices,
                                },
                                trace_propagation,
                                active_ctx,
                                tracing::Span::current(),
                                pending_sync,
                                metrics,
                            );
                        }
                    }
                    Err(NodeError::Domain(DomainError::InvalidHeight { expected, actual }))
                        if actual > expected =>
                    {
                        if let Some(peer) = pick_sync_peer(source_peer, connected_peers) {
                            let active_ctx = if trace_propagation {
                                WireTraceContext::from_current_span()
                            } else {
                                None
                            };
                            dispatch_sync_request(
                                swarm,
                                &peer,
                                SyncRequest::GetBlocks {
                                    from_height: expected,
                                    max_blocks: 64,
                                },
                                trace_propagation,
                                active_ctx,
                                tracing::Span::current(),
                                pending_sync,
                                metrics,
                            );
                        }
                    }
                    Err(_) => {}
                }
                // A block missing transactions is still relayed (Accept): peers that already
                // have them can apply it. A block from the future is ignored, not penalised.
                acceptance
            }
            WireMessage::CommitteeUpdate(update) => {
                match node_handle.submit_committee_update(*update).await {
                    Ok(true) => MessageAcceptance::Accept,
                    // Already pooled: nothing new to relay.
                    Ok(false) => MessageAcceptance::Ignore,
                    Err(e) => validation_outcome::<()>(&Err(e)),
                }
            }
            WireMessage::FullBlock(pkg) => {
                let result = node_handle.apply_remote_block(pkg).await;
                let acceptance = validation_outcome(&result);
                match result {
                    Ok(()) => {}
                    Err(NodeError::Domain(DomainError::InvalidHeight { expected, actual }))
                        if actual > expected =>
                    {
                        if let Some(peer) = pick_sync_peer(source_peer, connected_peers) {
                            let active_ctx = if trace_propagation {
                                WireTraceContext::from_current_span()
                            } else {
                                None
                            };
                            dispatch_sync_request(
                                swarm,
                                &peer,
                                SyncRequest::GetBlocks {
                                    from_height: expected,
                                    max_blocks: 64,
                                },
                                trace_propagation,
                                active_ctx,
                                tracing::Span::current(),
                                pending_sync,
                                metrics,
                            );
                        }
                    }
                    Err(_) => {}
                }
                acceptance
            }
            WireMessage::Sealed(envelope) => {
                if let Some(dk) = kem_secret
                    && let Ok(inner_bytes) = PqKem::open_envelope(dk, P2P_SEALED_AAD, &envelope)
                    && let Ok(inner_msg) = postcard::from_bytes::<WireMessage>(&inner_bytes)
                {
                    if matches!(
                        inner_msg,
                        WireMessage::Sealed(_) | WireMessage::Traced { .. }
                    ) || !topic.carries(&inner_msg)
                    {
                        return MessageAcceptance::Reject;
                    }
                    handle_wire_message(
                        swarm,
                        node_handle,
                        bft_tx,
                        connected_peers,
                        source_peer,
                        None,
                        trace_propagation,
                        remote_ctx,
                        pending_sync,
                        metrics,
                        bft_committee,
                        topic,
                        inner_msg,
                    )
                    .await
                } else {
                    // Without our KEM key (or addressed to a different one) we cannot judge it.
                    MessageAcceptance::Ignore
                }
            }
            WireMessage::Traced { .. } => {
                // Top-level Traced envelopes are unwrapped before dispatch; reject unexpected nested forms.
                MessageAcceptance::Reject
            }
        }
    })
}

/// Reports the validation verdict so gossipsub forwards (Accept), drops (Ignore) or drops and
/// penalises the propagation source (Reject, P4 topic score).
fn report_gossip_validation(
    swarm: &mut Swarm<BlockchainBehaviour>,
    metrics: &QtreexoMetrics,
    message_id: &gossipsub::MessageId,
    propagation_source: &PeerId,
    acceptance: gossipsub::MessageAcceptance,
) {
    let kind = match acceptance {
        gossipsub::MessageAcceptance::Accept => "validation_accept",
        gossipsub::MessageAcceptance::Ignore => "validation_ignore",
        gossipsub::MessageAcceptance::Reject => "validation_reject",
    };
    metrics.record_p2p_message("in", "gossipsub", kind);
    swarm
        .behaviour_mut()
        .gossipsub
        .report_message_validation_result(message_id, propagation_source, acceptance);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_rate_limiter_allows_burst_then_refills_per_peer() {
        assert!(SyncRateLimiter::new(0).is_none(), "0 disables the limiter");

        let mut limiter = SyncRateLimiter::new(5).unwrap();
        let (a, b) = (PeerId::random(), PeerId::random());
        let t0 = Instant::now();

        // Burst = 2 x rate.
        for i in 0..10 {
            assert!(limiter.allow(a, t0), "request {i} within the burst");
        }
        assert!(
            !limiter.allow(a, t0),
            "11th request in the same instant is over the rate"
        );
        assert!(limiter.allow(b, t0), "buckets are per peer");

        // 5 tokens/s: after 400 ms two more requests fit, the third does not.
        let t1 = t0 + Duration::from_millis(400);
        assert!(limiter.allow(a, t1));
        assert!(limiter.allow(a, t1));
        assert!(!limiter.allow(a, t1));

        // Refill is capped at the burst size.
        let t2 = t1 + Duration::from_secs(60);
        for _ in 0..10 {
            assert!(limiter.allow(a, t2));
        }
        assert!(!limiter.allow(a, t2));

        limiter.forget(&a);
        assert!(
            limiter.allow(a, t2),
            "a forgotten peer starts with a full bucket"
        );
    }
}
