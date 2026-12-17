use crate::adapters::node_actor::{CompactBlockOutcome, NodeError, NodeEvent, NodeHandle};
use crate::domain::bft::BftMessage;
use crate::domain::crypto::{Hash256, PqKem, PqKemSecretKey, PqSealedEnvelope, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{BlockPackage, CompactBlock, Transaction};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt},
    gossipsub, identity, mdns, noise,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, watch};

pub const TOPIC_TX: &str = "blockchain/tx/v1";
pub const TOPIC_BLOCKS: &str = "blockchain/blocks/v1";
pub const TOPIC_SYNC: &str = "blockchain/sync/v1";
pub const TOPIC_BFT: &str = "blockchain/bft/v1";

pub const SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/qtreexo/sync/1.0.0");

pub const P2P_SEALED_AAD: &[u8] = b"blockchain/p2p/sealed/v1";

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
    GetBlockTxs {
        block_hash: Hash256,
        missing_indices: Vec<u32>,
    },
    BlockTxs {
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
    },
    FullBlock(BlockPackage),
    SyncRequest {
        from_height: u64,
        max_blocks: u32,
    },
    SyncResponse {
        blocks: Vec<BlockPackage>,
    },
    /// Distributed BFT consensus messages (`Propose`, `Prevote`, `Precommit`, `Equivocation`).
    Bft(Box<BftMessage>),
    /// Post-quantum encrypted application-layer envelope (ML-KEM-768 + ChaCha20-Poly1305)
    /// containing a `postcard`-serialized inner `WireMessage`.
    Sealed(PqSealedEnvelope),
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
}

/// Unicast `libp2p::request_response` sync protocol responses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SyncResponse {
    Blocks(Vec<BlockPackage>),
    BlockTxs {
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
    },
}

fn encode_zstd_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, NetworkError> {
    let raw = postcard::to_allocvec(value)?;
    if raw.len() > MAX_WIRE_DECOMPRESSED_BYTES {
        return Err(NetworkError::PayloadTooLarge {
            max: MAX_WIRE_DECOMPRESSED_BYTES,
        });
    }
    Ok(zstd::bulk::compress(&raw, ZSTD_COMPRESSION_LEVEL)?)
}

fn decode_zstd_bytes<T: for<'de> Deserialize<'de>>(compressed: &[u8]) -> Result<T, NetworkError> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))?;
    let mut limited = decoder.take((MAX_WIRE_DECOMPRESSED_BYTES as u64) + 1);
    let mut decompressed = Vec::new();
    limited.read_to_end(&mut decompressed)?;
    if decompressed.len() > MAX_WIRE_DECOMPRESSED_BYTES {
        return Err(NetworkError::PayloadTooLarge {
            max: MAX_WIRE_DECOMPRESSED_BYTES,
        });
    }
    Ok(postcard::from_bytes(&decompressed)?)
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
#[derive(Clone, Default)]
pub struct SyncCodec;

async fn write_framed<T: Serialize, W: AsyncWrite + Unpin + Send>(
    io: &mut W,
    val: &T,
) -> io::Result<()> {
    let compressed = encode_zstd_bytes(val).map_err(|e| io::Error::other(e.to_string()))?;
    let len = u32::try_from(compressed.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame exceeds u32 length"))?;
    io.write_all(&len.to_le_bytes()).await?;
    io.write_all(&compressed).await?;
    io.flush().await
}

async fn read_framed<T: for<'de> Deserialize<'de>, R: AsyncRead + Unpin + Send>(
    io: &mut R,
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
    decode_zstd_bytes(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

impl request_response::Codec for SyncCodec {
    type Protocol = StreamProtocol;
    type Request = SyncRequest;
    type Response = SyncResponse;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<SyncRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed(io).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<SyncResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed(io).await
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
        write_framed(io, &req).await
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
        write_framed(io, &res).await
    }
}

mod behaviour {
    #![allow(unreachable_code)]
    use super::SyncCodec;
    use libp2p::{gossipsub, mdns, request_response, swarm::NetworkBehaviour};

    #[derive(NetworkBehaviour)]
    pub struct BlockchainBehaviour {
        pub gossipsub: gossipsub::Behaviour,
        pub mdns: mdns::tokio::Behaviour,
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

#[derive(Clone)]
pub struct P2pConfig {
    pub listen_addr: Multiaddr,
    pub bootstrap_peers: Vec<Multiaddr>,
    /// Optional ML-KEM-768 decapsulation key allowing this peer to open `WireMessage::Sealed`.
    pub kem_secret: Option<Arc<PqKemSecretKey>>,
    /// Optional path to persist the libp2p Ed25519 identity keypair for a stable `PeerId`.
    pub identity_path: Option<PathBuf>,
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            listen_addr: "/ip4/0.0.0.0/tcp/0"
                .parse()
                .expect("valid default multiaddr"),
            bootstrap_peers: Vec::new(),
            kem_secret: None,
            identity_path: None,
        }
    }
}

enum P2pControl {
    Dial(Multiaddr),
    RequestSync { from_height: u64, max_blocks: u32 },
    PublishRaw { topic: String, data: Vec<u8> },
}

#[derive(Clone)]
pub struct P2pHandle {
    pub peer_id: PeerId,
    ctrl_tx: mpsc::Sender<P2pControl>,
    listen_addrs_rx: watch::Receiver<Vec<Multiaddr>>,
    peer_count_rx: watch::Receiver<usize>,
    bft_tx: broadcast::Sender<BftMessage>,
    shutdown_tx: watch::Sender<bool>,
}

impl P2pHandle {
    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs_rx.borrow().clone()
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
        self.ctrl_tx
            .send(P2pControl::RequestSync {
                from_height,
                max_blocks,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    pub async fn publish_message(
        &self,
        topic: &str,
        msg: &WireMessage,
    ) -> Result<(), NetworkError> {
        let data = encode_wire_message(msg)?;
        self.ctrl_tx
            .send(P2pControl::PublishRaw {
                topic: topic.to_string(),
                data,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    pub fn subscribe_bft(&self) -> broadcast::Receiver<BftMessage> {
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
    let builder = match keypair {
        Some(kp) => SwarmBuilder::with_existing_identity(kp),
        None => SwarmBuilder::with_new_identity(),
    };

    let swarm = builder
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?
        .with_behaviour(|key| {
            let message_id_fn = |message: &gossipsub::Message| {
                let h = hash::raw(&message.data);
                gossipsub::MessageId::from(h.to_vec())
            };

            let gossipsub_config = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_millis(200))
                .validation_mode(gossipsub::ValidationMode::Strict)
                .max_transmit_size(MAX_WIRE_DECOMPRESSED_BYTES)
                .message_id_fn(message_id_fn)
                .build()
                .map_err(std::io::Error::other)?;

            let gossipsub = gossipsub::Behaviour::new(
                gossipsub::MessageAuthenticity::Signed(key.clone()),
                gossipsub_config,
            )
            .map_err(std::io::Error::other)?;

            let mdns = mdns::tokio::Behaviour::new(
                mdns::Config::default(),
                key.public().to_peer_id(),
            )?;

            let sync = request_response::Behaviour::with_codec(
                SyncCodec,
                [(SYNC_PROTOCOL, ProtocolSupport::Full)],
                request_response::Config::default(),
            );

            Ok(BlockchainBehaviour {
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
    let mut swarm = build_swarm_with_identity(keypair)?;
    let peer_id = *swarm.local_peer_id();

    let tx_topic = gossipsub::IdentTopic::new(TOPIC_TX);
    let block_topic = gossipsub::IdentTopic::new(TOPIC_BLOCKS);
    let sync_topic = gossipsub::IdentTopic::new(TOPIC_SYNC);
    let bft_topic = gossipsub::IdentTopic::new(TOPIC_BFT);

    for topic in [&tx_topic, &block_topic, &sync_topic, &bft_topic] {
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(topic)
            .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;
    }

    swarm
        .listen_on(config.listen_addr.clone())
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;

    for peer_addr in config.bootstrap_peers {
        let _ = swarm.dial(peer_addr);
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<P2pControl>(128);
    let (listen_addrs_tx, listen_addrs_rx) = watch::channel::<Vec<Multiaddr>>(Vec::new());
    let (peer_count_tx, peer_count_rx) = watch::channel::<usize>(0);
    let (bft_tx, _) = broadcast::channel::<BftMessage>(512);
    let (shutdown_tx, mut shutdown_rx) = watch::channel::<bool>(false);

    let kem_secret = config.kem_secret;
    let bft_tx_loop = bft_tx.clone();
    let mut node_events = node_handle.subscribe_events();

    tokio::spawn(async move {
        let mut known_addrs: Vec<Multiaddr> = Vec::new();
        let mut connected_peers: HashSet<PeerId> = HashSet::new();

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(ctrl) = ctrl_rx.recv() => {
                    match ctrl {
                        P2pControl::Dial(addr) => {
                            let _ = swarm.dial(addr);
                        }
                        P2pControl::RequestSync { from_height, max_blocks } => {
                            if let Some(peer) = connected_peers.iter().next().copied() {
                                swarm.behaviour_mut().sync.send_request(
                                    &peer,
                                    SyncRequest::GetBlocks { from_height, max_blocks },
                                );
                            } else if let Ok(bytes) = encode_wire_message(&WireMessage::SyncRequest { from_height, max_blocks }) {
                                let _ = swarm.behaviour_mut().gossipsub.publish(sync_topic.clone(), bytes);
                            }
                        }
                        P2pControl::PublishRaw { topic, data } => {
                            let ident = gossipsub::IdentTopic::new(topic);
                            let _ = swarm.behaviour_mut().gossipsub.publish(ident, data);
                        }
                    }
                }
                Ok(event) = node_events.recv() => {
                    match event {
                        NodeEvent::NewTransaction(tx) => {
                            if let Ok(bytes) = encode_wire_message(&WireMessage::NewTransaction(tx)) {
                                let _ = swarm.behaviour_mut().gossipsub.publish(tx_topic.clone(), bytes);
                            }
                        }
                        NodeEvent::NewBlockPackage(pkg) => {
                            // Propagate as CompactBlock for >90% PQC witness bandwidth savings!
                            if let Ok(compact) = CompactBlock::from_package(&pkg)
                                && let Ok(bytes) = encode_wire_message(&WireMessage::CompactBlock(compact))
                            {
                                let _ = swarm.behaviour_mut().gossipsub.publish(block_topic.clone(), bytes);
                            }
                        }
                        NodeEvent::BlockCommitted { .. } => {}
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
                        SwarmEvent::ConnectionEstablished { peer_id: remote_peer, .. } => {
                            connected_peers.insert(remote_peer);
                            swarm.behaviour_mut().gossipsub.add_explicit_peer(&remote_peer);
                            let _ = peer_count_tx.send(connected_peers.len());
                            tracing::info!(%remote_peer, peers = connected_peers.len(), "P2P peer connected");
                        }
                        SwarmEvent::ConnectionClosed { peer_id: remote_peer, num_established, .. } => {
                            if num_established == 0 {
                                connected_peers.remove(&remote_peer);
                                swarm.behaviour_mut().gossipsub.remove_explicit_peer(&remote_peer);
                                let _ = peer_count_tx.send(connected_peers.len());
                                tracing::info!(%remote_peer, peers = connected_peers.len(), "P2P peer disconnected");
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
                            for (peer, addr) in peers {
                                swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer);
                                let _ = swarm.dial(addr);
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Mdns(mdns::Event::Expired(peers))) => {
                            for (peer, _) in peers {
                                if !connected_peers.contains(&peer) {
                                    swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer);
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                            propagation_source,
                            message,
                            ..
                        })) => {
                            match decode_wire_message(&message.data) {
                                Ok(wire_msg) => {
                                    let source = message.source.unwrap_or(propagation_source);
                                    handle_wire_message(
                                        &mut swarm,
                                        &sync_topic,
                                        &node_handle,
                                        &bft_tx_loop,
                                        &connected_peers,
                                        Some(source),
                                        kem_secret.as_deref(),
                                        wire_msg,
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    tracing::warn!(%propagation_source, error = %err, "rejected malformed or oversized gossipsub message");
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Sync(request_response::Event::Message {
                            message,
                            ..
                        })) => {
                            handle_sync_event(&mut swarm, &node_handle, message).await;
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
    })
}

async fn handle_sync_event(
    swarm: &mut Swarm<BlockchainBehaviour>,
    node_handle: &NodeHandle,
    message: request_response::Message<SyncRequest, SyncResponse>,
) {
    match message {
        request_response::Message::Request {
            request, channel, ..
        } => {
            let response = match request {
                SyncRequest::GetBlocks {
                    from_height,
                    max_blocks,
                } => {
                    let capped = max_blocks.min(64);
                    let blocks = node_handle
                        .get_blocks_from(from_height, capped)
                        .await
                        .unwrap_or_default();
                    tracing::debug!(from_height, returned = blocks.len(), "serving unicast GetBlocks sync request");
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
                    SyncResponse::BlockTxs { block_hash, txs }
                }
            };
            let _ = swarm.behaviour_mut().sync.send_response(channel, response);
        }
        request_response::Message::Response { response, .. } => match response {
            SyncResponse::Blocks(mut blocks) => {
                tracing::debug!(count = blocks.len(), "applying unicast SyncResponse::Blocks");
                blocks.sort_by_key(|p| p.block.header.height);
                for pkg in blocks {
                    let _ = node_handle.apply_remote_block(pkg).await;
                }
            }
            SyncResponse::BlockTxs { block_hash, txs } => {
                tracing::debug!(tx_count = txs.len(), "applying unicast SyncResponse::BlockTxs");
                let _ = node_handle.complete_compact_block(block_hash, txs).await;
            }
        },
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
    sync_topic: &'a gossipsub::IdentTopic,
    node_handle: &'a NodeHandle,
    bft_tx: &'a broadcast::Sender<BftMessage>,
    connected_peers: &'a HashSet<PeerId>,
    source_peer: Option<PeerId>,
    kem_secret: Option<&'a PqKemSecretKey>,
    msg: WireMessage,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        match msg {
            WireMessage::NewTransaction(tx) => {
                let _ = node_handle.submit_remote_tx(tx).await;
            }
            WireMessage::Bft(bft_msg) => {
                let _ = bft_tx.send(*bft_msg);
            }
            WireMessage::CompactBlock(compact) => {
                match node_handle.apply_compact_block(compact).await {
                    Ok(CompactBlockOutcome::Applied) => {}
                    Ok(CompactBlockOutcome::NeedMissingTxs {
                        block_hash,
                        missing_indices,
                    }) => {
                        if let Some(peer) = pick_sync_peer(source_peer, connected_peers) {
                            swarm.behaviour_mut().sync.send_request(
                                &peer,
                                SyncRequest::GetBlockTxs {
                                    block_hash,
                                    missing_indices,
                                },
                            );
                        } else if let Ok(req) = encode_wire_message(&WireMessage::GetBlockTxs {
                            block_hash,
                            missing_indices,
                        }) {
                            let _ = swarm
                                .behaviour_mut()
                                .gossipsub
                                .publish(sync_topic.clone(), req);
                        }
                    }
                    Err(NodeError::Domain(DomainError::InvalidHeight { expected, actual }))
                        if actual > expected =>
                    {
                        if let Some(peer) = pick_sync_peer(source_peer, connected_peers) {
                            swarm.behaviour_mut().sync.send_request(
                                &peer,
                                SyncRequest::GetBlocks {
                                    from_height: expected,
                                    max_blocks: 64,
                                },
                            );
                        }
                    }
                    Err(_) => {}
                }
            }
            WireMessage::GetBlockTxs {
                block_hash,
                missing_indices,
            } => {
                if let Ok(Some(pkg)) = node_handle.get_block_by_hash(block_hash).await {
                    let mut txs = Vec::with_capacity(missing_indices.len());
                    for idx in missing_indices {
                        if let Some(tx) = pkg.block.transactions.get(idx as usize) {
                            txs.push((idx, tx.clone()));
                        }
                    }
                    if !txs.is_empty()
                        && let Ok(resp) =
                            encode_wire_message(&WireMessage::BlockTxs { block_hash, txs })
                    {
                        let _ = swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(sync_topic.clone(), resp);
                    }
                }
            }
            WireMessage::BlockTxs { block_hash, txs } => {
                let _ = node_handle.complete_compact_block(block_hash, txs).await;
            }
            WireMessage::FullBlock(pkg) => match node_handle.apply_remote_block(pkg).await {
                Ok(()) => {}
                Err(NodeError::Domain(DomainError::InvalidHeight { expected, actual }))
                    if actual > expected =>
                {
                    if let Some(peer) = pick_sync_peer(source_peer, connected_peers) {
                        swarm.behaviour_mut().sync.send_request(
                            &peer,
                            SyncRequest::GetBlocks {
                                from_height: expected,
                                max_blocks: 64,
                            },
                        );
                    }
                }
                Err(_) => {}
            },
            WireMessage::SyncRequest {
                from_height,
                max_blocks,
            } => {
                let capped = max_blocks.min(64);
                if let Ok(blocks) = node_handle.get_blocks_from(from_height, capped).await
                    && !blocks.is_empty()
                    && let Ok(resp) = encode_wire_message(&WireMessage::SyncResponse { blocks })
                {
                    let _ = swarm
                        .behaviour_mut()
                        .gossipsub
                        .publish(sync_topic.clone(), resp);
                }
            }
            WireMessage::SyncResponse { mut blocks } => {
                blocks.sort_by_key(|p| p.block.header.height);
                for pkg in blocks {
                    let _ = node_handle.apply_remote_block(pkg).await;
                }
            }
            WireMessage::Sealed(envelope) => {
                if let Some(dk) = kem_secret
                    && let Ok(inner_bytes) = PqKem::open_envelope(dk, P2P_SEALED_AAD, &envelope)
                    && let Ok(inner_msg) = postcard::from_bytes::<WireMessage>(&inner_bytes)
                    && !matches!(inner_msg, WireMessage::Sealed(_))
                {
                    handle_wire_message(
                        swarm,
                        sync_topic,
                        node_handle,
                        bft_tx,
                        connected_peers,
                        source_peer,
                        None,
                        inner_msg,
                    )
                    .await;
                }
            }
        }
    })
}
