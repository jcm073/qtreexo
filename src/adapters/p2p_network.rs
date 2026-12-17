use crate::adapters::node_actor::{CompactBlockOutcome, NodeError, NodeEvent, NodeHandle};
use crate::domain::crypto::{Hash256, PqKem, PqKemSecretKey, PqSealedEnvelope, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{BlockPackage, CompactBlock, Transaction};
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    futures::StreamExt,
    gossipsub, mdns, noise,
    swarm::SwarmEvent,
    tcp, yamux,
};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, watch};

pub const TOPIC_TX: &str = "blockchain/tx/v1";
pub const TOPIC_BLOCKS: &str = "blockchain/blocks/v1";
pub const TOPIC_SYNC: &str = "blockchain/sync/v1";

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
    /// Post-quantum encrypted application-layer envelope (ML-KEM-768 + ChaCha20-Poly1305)
    /// containing a `postcard`-serialized inner `WireMessage`.
    Sealed(PqSealedEnvelope),
}

/// Serializes `msg` with `postcard` and compresses it using `zstd`.
pub fn encode_wire_message(msg: &WireMessage) -> Result<Vec<u8>, NetworkError> {
    let raw = postcard::to_allocvec(msg)?;
    if raw.len() > MAX_WIRE_DECOMPRESSED_BYTES {
        return Err(NetworkError::PayloadTooLarge {
            max: MAX_WIRE_DECOMPRESSED_BYTES,
        });
    }
    let compressed = zstd::bulk::compress(&raw, ZSTD_COMPRESSION_LEVEL)?;
    Ok(compressed)
}

/// Decompresses a `zstd` payload using streaming cap (anti-zip-bomb, zero 4 MiB pre-alloc)
/// and deserializes a `WireMessage`.
pub fn decode_wire_message(compressed: &[u8]) -> Result<WireMessage, NetworkError> {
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

mod behaviour {
    #![allow(unreachable_code)]
    use libp2p::{gossipsub, mdns, swarm::NetworkBehaviour};

    #[derive(NetworkBehaviour)]
    pub struct BlockchainBehaviour {
        pub gossipsub: gossipsub::Behaviour,
        pub mdns: mdns::tokio::Behaviour,
    }
}

pub use behaviour::{BlockchainBehaviour, BlockchainBehaviourEvent};

#[derive(Clone)]
pub struct P2pConfig {
    pub listen_addr: Multiaddr,
    pub bootstrap_peers: Vec<Multiaddr>,
    /// Optional ML-KEM-768 decapsulation key allowing this peer to open `WireMessage::Sealed`.
    pub kem_secret: Option<Arc<PqKemSecretKey>>,
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            listen_addr: "/ip4/0.0.0.0/tcp/0"
                .parse()
                .expect("valid default multiaddr"),
            bootstrap_peers: Vec::new(),
            kem_secret: None,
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
    shutdown_tx: watch::Sender<bool>,
}

impl P2pHandle {
    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs_rx.borrow().clone()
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

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub fn build_swarm() -> Result<Swarm<BlockchainBehaviour>, NetworkError> {
    let swarm = SwarmBuilder::with_new_identity()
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
                .heartbeat_interval(Duration::from_millis(250))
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

            Ok(BlockchainBehaviour { gossipsub, mdns })
        })
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?
        .build();

    Ok(swarm)
}

pub fn spawn_p2p(config: P2pConfig, node_handle: NodeHandle) -> Result<P2pHandle, NetworkError> {
    let mut swarm = build_swarm()?;
    let peer_id = *swarm.local_peer_id();

    let tx_topic = gossipsub::IdentTopic::new(TOPIC_TX);
    let block_topic = gossipsub::IdentTopic::new(TOPIC_BLOCKS);
    let sync_topic = gossipsub::IdentTopic::new(TOPIC_SYNC);

    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&tx_topic)
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;
    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&block_topic)
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;
    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&sync_topic)
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;

    swarm
        .listen_on(config.listen_addr.clone())
        .map_err(|e| NetworkError::Libp2p(format!("{e:?}")))?;

    for peer_addr in config.bootstrap_peers {
        let _ = swarm.dial(peer_addr);
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<P2pControl>(64);
    let (listen_addrs_tx, listen_addrs_rx) = watch::channel::<Vec<Multiaddr>>(Vec::new());
    let (shutdown_tx, mut shutdown_rx) = watch::channel::<bool>(false);

    let kem_secret = config.kem_secret;
    let mut node_events = node_handle.subscribe_events();

    tokio::spawn(async move {
        let mut known_addrs: Vec<Multiaddr> = Vec::new();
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
                            if let Ok(bytes) = encode_wire_message(&WireMessage::SyncRequest { from_height, max_blocks }) {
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
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
                            for (peer, addr) in peers {
                                swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer);
                                let _ = swarm.dial(addr);
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Mdns(mdns::Event::Expired(peers))) => {
                            for (peer, _) in peers {
                                swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer);
                            }
                        }
                        SwarmEvent::Behaviour(BlockchainBehaviourEvent::Gossipsub(gossipsub::Event::Message { message, .. })) => {
                            if let Ok(wire_msg) = decode_wire_message(&message.data) {
                                handle_wire_message(&mut swarm, &sync_topic, &node_handle, kem_secret.as_deref(), wire_msg).await;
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
        shutdown_tx,
    })
}

fn handle_wire_message<'a>(
    swarm: &'a mut Swarm<BlockchainBehaviour>,
    sync_topic: &'a gossipsub::IdentTopic,
    node_handle: &'a NodeHandle,
    kem_secret: Option<&'a PqKemSecretKey>,
    msg: WireMessage,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        match msg {
            WireMessage::NewTransaction(tx) => {
                let _ = node_handle.submit_remote_tx(tx).await;
            }
            WireMessage::CompactBlock(compact) => {
                match node_handle.apply_compact_block(compact).await {
                    Ok(CompactBlockOutcome::Applied) => {}
                    Ok(CompactBlockOutcome::NeedMissingTxs {
                        block_hash,
                        missing_indices,
                    }) => {
                        if let Ok(req) = encode_wire_message(&WireMessage::GetBlockTxs {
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
                        if let Ok(req) = encode_wire_message(&WireMessage::SyncRequest {
                            from_height: expected,
                            max_blocks: 64,
                        }) {
                            let _ = swarm
                                .behaviour_mut()
                                .gossipsub
                                .publish(sync_topic.clone(), req);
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
                    if let Ok(req) = encode_wire_message(&WireMessage::SyncRequest {
                        from_height: expected,
                        max_blocks: 64,
                    }) {
                        let _ = swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(sync_topic.clone(), req);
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
                    handle_wire_message(swarm, sync_topic, node_handle, None, inner_msg).await;
                }
            }
        }
    })
}
