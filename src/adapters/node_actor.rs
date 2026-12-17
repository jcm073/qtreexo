use crate::adapters::bridge_service::BridgeService;
use crate::adapters::l1_settlement::StaticL1Settlement;
use crate::adapters::mempool::{
    CompactBlockReconstruction, Mempool, MempoolConfig, MempoolError, MempoolSummary,
};
use crate::adapters::redb_store::RedbStore;
use crate::domain::crypto::{Hash256, MlDsaPublicKey, MlDsaSecretSeed};
use crate::domain::error::DomainError;
use crate::domain::model::{
    BlockPackage, ChainTip, CommitteeConfig, CompactBlock, DEFAULT_CHAIN_ID, OutPoint, Transaction,
    TxOut, UndoData, UtxoEntry, block_subsidy,
};
use crate::domain::state::StumpValidator;
use crate::ports::proof_provider::{ProofService, ProofServiceError};
use crate::ports::settlement::L1Settlement;
use crate::ports::storage::{
    AtomicBlockCommit, FOREST_CHECKPOINT_INTERVAL, RepositoryError, StateRepository,
};
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot};

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("node actor channel closed")]
    ActorClosed,
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    #[error("repository error: {0}")]
    Repository(#[from] RepositoryError),
    #[error("proof service error: {0}")]
    ProofService(#[from] ProofServiceError),
    #[error("mempool error: {0}")]
    Mempool(#[from] MempoolError),
    #[error("insufficient balance: available {available}, needed {needed}")]
    InsufficientBalance { available: u64, needed: u64 },
    #[error("invalid payment amount: must be greater than 0")]
    ZeroAmount,
    #[error("bridge mode is required for this operation")]
    BridgeModeRequired,
    #[error("failed to spawn actor thread: {0}")]
    ThreadSpawn(#[from] std::io::Error),
}

/// Operating mode of a node (mirroring the hexagonal Bridge vs. Stateless Validator topology).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeMode {
    /// 100% stateless Utreexo Validator: zero `UTXO_TABLE` on disk, kilobytes of RAM (`Stump` only).
    Validator,
    /// Full Utreexo Bridge: maintains `MemForest` + O(1) anti-DoS filter + `UTXO_TABLE` + proof generation.
    Bridge,
}

#[derive(Clone)]
pub struct NodeConfig {
    pub db_path: PathBuf,
    pub mode: NodeMode,
    pub chain_id: u32,
    pub committee: Option<CommitteeConfig>,
    pub mempool_config: MempoolConfig,
    pub l1_settlement: Arc<dyn L1Settlement>,
}

impl NodeConfig {
    pub fn bridge<P: Into<PathBuf>>(db_path: P) -> Self {
        Self {
            db_path: db_path.into(),
            mode: NodeMode::Bridge,
            chain_id: DEFAULT_CHAIN_ID,
            committee: None,
            mempool_config: MempoolConfig::default(),
            l1_settlement: Arc::new(StaticL1Settlement::new(100)),
        }
    }

    pub fn validator<P: Into<PathBuf>>(db_path: P) -> Self {
        Self {
            db_path: db_path.into(),
            mode: NodeMode::Validator,
            chain_id: DEFAULT_CHAIN_ID,
            committee: None,
            mempool_config: MempoolConfig::default(),
            l1_settlement: Arc::new(StaticL1Settlement::new(100)),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStatus {
    pub mode: NodeMode,
    pub chain_id: u32,
    pub height: u64,
    pub tip_hash: String,
    pub tip_timestamp: u64,
    pub utxo_count: u64,
    pub mempool_size: usize,
    pub committee_size: usize,
    pub committee_quorum: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceInfo {
    pub address: String,
    pub balance: u64,
    pub utxos: Vec<(OutPoint, UtxoEntry)>,
}

#[derive(Clone, Debug)]
pub enum NodeEvent {
    NewTransaction(Transaction),
    NewBlockPackage(BlockPackage),
    /// Emitted for every committed block (local BFT, CompactBlock, or Sync) so BFT drivers advance reliably.
    BlockCommitted { height: u64, tip_hash: Hash256 },
}

/// Outcome of applying a compact block received over P2P.
#[derive(Clone, Debug)]
pub enum CompactBlockOutcome {
    Applied,
    NeedMissingTxs {
        block_hash: Hash256,
        missing_indices: Vec<u32>,
    },
}

enum NodeCommand {
    GetStatus {
        reply: oneshot::Sender<Result<NodeStatus, NodeError>>,
    },
    GetBlockPackage {
        height: u64,
        reply: oneshot::Sender<Result<Option<BlockPackage>, NodeError>>,
    },
    GetBlockByHash {
        block_hash: Hash256,
        reply: oneshot::Sender<Result<Option<BlockPackage>, NodeError>>,
    },
    GetBlocksFrom {
        from_height: u64,
        max_blocks: u32,
        reply: oneshot::Sender<Result<Vec<BlockPackage>, NodeError>>,
    },
    GetBalance {
        pk_hash: Hash256,
        reply: oneshot::Sender<Result<BalanceInfo, NodeError>>,
    },
    GetMempoolInfo {
        reply: oneshot::Sender<Result<MempoolSummary, NodeError>>,
    },
    SubmitTransaction {
        tx: Transaction,
        broadcast: bool,
        reply: oneshot::Sender<Result<Hash256, NodeError>>,
    },
    BuildAndSubmitPayment {
        seed: MlDsaSecretSeed,
        recipient_pk_hash: Hash256,
        amount: u64,
        fee: u64,
        reply: oneshot::Sender<Result<Transaction, NodeError>>,
    },
    ApplyBlockPackage {
        package: BlockPackage,
        broadcast: bool,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    ApplyCompactBlock {
        compact: CompactBlock,
        reply: oneshot::Sender<Result<CompactBlockOutcome, NodeError>>,
    },
    CompletePendingCompactBlock {
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
        reply: oneshot::Sender<Result<bool, NodeError>>,
    },
    ProduceBlock {
        reward_to: Option<Hash256>,
        extra_txs: Vec<Transaction>,
        voters: Vec<(u16, MlDsaSecretSeed)>,
        anchor_txid: Hash256,
        max_txs: usize,
        reply: oneshot::Sender<Result<BlockPackage, NodeError>>,
    },
    BuildCandidatePackage {
        reward_to: Option<Hash256>,
        anchor_txid: Hash256,
        max_txs: usize,
        reply: oneshot::Sender<Result<BlockPackage, NodeError>>,
    },
    ValidateCandidatePackage {
        package: BlockPackage,
        reply: oneshot::Sender<Result<Hash256, NodeError>>,
    },
    CommitBftBlock {
        package: BlockPackage,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    RollbackTip {
        reply: oneshot::Sender<Result<UndoData, NodeError>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Async-friendly, `Clone + Send + Sync` handle to the dedicated `NodeActor` thread.
#[derive(Clone)]
pub struct NodeHandle {
    tx: mpsc::Sender<NodeCommand>,
    events: broadcast::Sender<NodeEvent>,
}

impl NodeHandle {
    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    pub async fn status(&self) -> Result<NodeStatus, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::GetStatus { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block_package(&self, height: u64) -> Result<Option<BlockPackage>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::GetBlockPackage { height, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block_by_hash(
        &self,
        block_hash: Hash256,
    ) -> Result<Option<BlockPackage>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::GetBlockByHash { block_hash, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_blocks_from(
        &self,
        from_height: u64,
        max_blocks: u32,
    ) -> Result<Vec<BlockPackage>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::GetBlocksFrom {
                from_height,
                max_blocks,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_balance(&self, pk_hash: Hash256) -> Result<BalanceInfo, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::GetBalance { pk_hash, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_mempool_info(&self) -> Result<MempoolSummary, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::GetMempoolInfo { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn submit_tx(&self, tx: Transaction) -> Result<Hash256, NodeError> {
        self.submit_tx_inner(tx, true).await
    }

    pub async fn submit_remote_tx(&self, tx: Transaction) -> Result<Hash256, NodeError> {
        self.submit_tx_inner(tx, false).await
    }

    async fn submit_tx_inner(
        &self,
        tx: Transaction,
        broadcast: bool,
    ) -> Result<Hash256, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::SubmitTransaction {
                tx,
                broadcast,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn build_and_submit_payment(
        &self,
        seed: MlDsaSecretSeed,
        recipient_pk_hash: Hash256,
        amount: u64,
        fee: u64,
    ) -> Result<Transaction, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::BuildAndSubmitPayment {
                seed,
                recipient_pk_hash,
                amount,
                fee,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn apply_remote_block(&self, package: BlockPackage) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::ApplyBlockPackage {
                package,
                broadcast: false,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn apply_compact_block(
        &self,
        compact: CompactBlock,
    ) -> Result<CompactBlockOutcome, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::ApplyCompactBlock { compact, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn complete_compact_block(
        &self,
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
    ) -> Result<bool, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::CompletePendingCompactBlock {
                block_hash,
                txs,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn produce_block(
        &self,
        reward_to: Option<Hash256>,
        extra_txs: Vec<Transaction>,
        voters: Vec<(u16, MlDsaSecretSeed)>,
        anchor_txid: Hash256,
        max_txs: usize,
    ) -> Result<BlockPackage, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::ProduceBlock {
                reward_to,
                extra_txs,
                voters,
                anchor_txid,
                max_txs,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn build_candidate_package(
        &self,
        reward_to: Option<Hash256>,
        anchor_txid: Hash256,
        max_txs: usize,
    ) -> Result<BlockPackage, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::BuildCandidatePackage {
                reward_to,
                anchor_txid,
                max_txs,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn validate_candidate_package(
        &self,
        package: BlockPackage,
    ) -> Result<Hash256, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::ValidateCandidatePackage { package, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn commit_bft_block(&self, package: BlockPackage) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::CommitBftBlock { package, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn rollback_tip(&self) -> Result<UndoData, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::RollbackTip { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Gracefully shuts down the `NodeActor` thread and waits until `redb` lock is released.
    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(NodeCommand::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// Maximum number of incomplete `CompactBlock` packages buffered in memory awaiting `BlockTxs`.
pub const MAX_PENDING_COMPACT_BLOCKS: usize = 16;

struct NodeActor {
    mode: NodeMode,
    chain_id: u32,
    store: RedbStore,
    stump: Stump,
    tip: ChainTip,
    committee: CommitteeConfig,
    mempool: Mempool,
    bridge: Option<BridgeService>,
    l1_settlement: Arc<dyn L1Settlement>,
    pending_compact: HashMap<Hash256, CompactBlock>,
    pending_compact_order: VecDeque<Hash256>,
    block_hash_index: HashMap<Hash256, u64>,
    events: broadcast::Sender<NodeEvent>,
}

impl NodeActor {
    fn handle_command(&mut self, cmd: NodeCommand) -> Option<oneshot::Sender<()>> {
        match cmd {
            NodeCommand::GetStatus { reply } => {
                let res = self.store.utxo_count().map(|utxo_count| NodeStatus {
                    mode: self.mode,
                    chain_id: self.chain_id,
                    height: self.tip.height,
                    tip_hash: hex::encode(self.tip.tip_hash),
                    tip_timestamp: self.tip.tip_timestamp,
                    utxo_count,
                    mempool_size: self.mempool.len(),
                    committee_size: self.committee.members.len(),
                    committee_quorum: self.committee.quorum_threshold,
                });
                let _ = reply.send(res.map_err(NodeError::from));
            }
            NodeCommand::GetBlockPackage { height, reply } => {
                let _ = reply.send(self.store.get_block_package(height).map_err(NodeError::from));
            }
            NodeCommand::GetBlockByHash { block_hash, reply } => {
                let res = match self.block_hash_index.get(&block_hash).copied() {
                    Some(h) => self.store.get_block_package(h).map_err(NodeError::from),
                    None => Ok(None),
                };
                let _ = reply.send(res);
            }
            NodeCommand::GetBlocksFrom {
                from_height,
                max_blocks,
                reply,
            } => {
                let _ = reply.send(self.get_blocks_from(from_height, max_blocks));
            }
            NodeCommand::GetBalance { pk_hash, reply } => {
                let res = self.store.get_utxos_by_pk_hash(&pk_hash).map(|utxos| {
                    let balance = utxos
                        .iter()
                        .fold(0u64, |acc, (_, e)| acc.saturating_add(e.value));
                    BalanceInfo {
                        address: hex::encode(pk_hash),
                        balance,
                        utxos,
                    }
                });
                let _ = reply.send(res.map_err(NodeError::from));
            }
            NodeCommand::GetMempoolInfo { reply } => {
                let _ = reply.send(Ok(self.mempool.summary()));
            }
            NodeCommand::SubmitTransaction {
                tx,
                broadcast,
                reply,
            } => {
                let res = self.submit_transaction(tx, broadcast);
                let _ = reply.send(res);
            }
            NodeCommand::BuildAndSubmitPayment {
                seed,
                recipient_pk_hash,
                amount,
                fee,
                reply,
            } => {
                let res = self.build_and_submit_payment(&seed, recipient_pk_hash, amount, fee);
                let _ = reply.send(res);
            }
            NodeCommand::ApplyBlockPackage {
                package,
                broadcast,
                reply,
            } => {
                let res = self.apply_package(package, broadcast);
                let _ = reply.send(res);
            }
            NodeCommand::ApplyCompactBlock { compact, reply } => {
                let res = self.apply_compact_block(compact);
                let _ = reply.send(res);
            }
            NodeCommand::CompletePendingCompactBlock {
                block_hash,
                txs,
                reply,
            } => {
                let res = self.complete_pending_compact(block_hash, txs);
                let _ = reply.send(res);
            }
            NodeCommand::ProduceBlock {
                reward_to,
                extra_txs,
                voters,
                anchor_txid,
                max_txs,
                reply,
            } => {
                let res = self.produce_block(reward_to, extra_txs, &voters, anchor_txid, max_txs);
                let _ = reply.send(res);
            }
            NodeCommand::BuildCandidatePackage {
                reward_to,
                anchor_txid,
                max_txs,
                reply,
            } => {
                let res = self.build_candidate_package(reward_to, vec![], anchor_txid, max_txs);
                let _ = reply.send(res);
            }
            NodeCommand::ValidateCandidatePackage { package, reply } => {
                let res = self.validate_candidate_package(&package);
                let _ = reply.send(res);
            }
            NodeCommand::CommitBftBlock { package, reply } => {
                let res = if package.block.header.height <= self.tip.height {
                    Ok(())
                } else {
                    self.apply_package(package, true)
                };
                let _ = reply.send(res);
            }
            NodeCommand::RollbackTip { reply } => {
                let res = self.rollback_tip();
                let _ = reply.send(res);
            }
            NodeCommand::Shutdown { reply } => return Some(reply),
        }
        None
    }

    fn get_blocks_from(
        &self,
        from_height: u64,
        max_blocks: u32,
    ) -> Result<Vec<BlockPackage>, NodeError> {
        let mut out = Vec::new();
        let start = from_height.max(1);
        let end = self
            .tip
            .height
            .min(start.saturating_add(max_blocks as u64).saturating_sub(1));
        for h in start..=end {
            if let Some(pkg) = self.store.get_block_package(h)? {
                out.push(pkg);
            }
        }
        Ok(out)
    }

    fn submit_transaction(
        &mut self,
        tx: Transaction,
        broadcast: bool,
    ) -> Result<Hash256, NodeError> {
        let txid = match self.mode {
            NodeMode::Bridge => {
                let bridge_ref = self.bridge.as_ref();
                let store_ref = &self.store;
                let filter = bridge_ref.map(|b| move |op: &OutPoint| b.contains_utxo_fast(op));
                let lookup = |op: &OutPoint| store_ref.get_utxo(op).ok().flatten();
                self.mempool
                    .insert(tx.clone(), self.chain_id, filter, lookup)?
            }
            NodeMode::Validator => {
                // Stateless Validator has no UTXO_TABLE; caches tx for Compact Block Relay.
                self.mempool
                    .insert_for_compact_relay(tx.clone(), self.chain_id)?
            }
        };

        if broadcast {
            let _ = self.events.send(NodeEvent::NewTransaction(tx));
        }
        Ok(txid)
    }

    fn build_and_submit_payment(
        &mut self,
        seed: &MlDsaSecretSeed,
        recipient_pk_hash: Hash256,
        amount: u64,
        fee: u64,
    ) -> Result<Transaction, NodeError> {
        if self.mode != NodeMode::Bridge {
            return Err(NodeError::BridgeModeRequired);
        }
        if amount == 0 {
            return Err(NodeError::ZeroAmount);
        }
        let needed = amount
            .checked_add(fee)
            .ok_or(NodeError::Domain(DomainError::ArithmeticOverflow))?;

        let sender_pk: MlDsaPublicKey = seed.public_key();
        let sender_pk_hash = sender_pk.to_pubkey_hash();
        let owned = self.store.get_utxos_by_pk_hash(&sender_pk_hash)?;

        let mut selected: Vec<(OutPoint, UtxoEntry)> = Vec::new();
        let mut total_in = 0u64;
        for (op, entry) in owned {
            if self.mempool.is_outpoint_spent(&op) {
                continue;
            }
            total_in = total_in
                .checked_add(entry.value)
                .ok_or(NodeError::Domain(DomainError::ArithmeticOverflow))?;
            selected.push((op, entry));
            if total_in >= needed {
                break;
            }
        }

        if total_in < needed {
            return Err(NodeError::InsufficientBalance {
                available: total_in,
                needed,
            });
        }

        let inputs: Vec<OutPoint> = selected.iter().map(|(op, _)| op.clone()).collect();
        let mut outputs = vec![TxOut::standard(amount, recipient_pk_hash)];
        let change = total_in - needed;
        if change > 0 {
            outputs.push(TxOut::standard(change, sender_pk_hash));
        }

        let mut tx = Transaction::unsigned(self.chain_id, inputs, outputs);
        let signer_pairs: Vec<(&MlDsaSecretSeed, &UtxoEntry)> =
            selected.iter().map(|(_, e)| (seed, e)).collect();
        tx.sign_all_inputs(&signer_pairs)?;

        self.submit_transaction(tx.clone(), true)?;
        Ok(tx)
    }

    fn apply_package(&mut self, package: BlockPackage, broadcast: bool) -> Result<(), NodeError> {
        let proof = if package.proof_bytes.is_empty() {
            Proof::default()
        } else {
            Proof::<BitcoinNodeHash>::deserialize(Cursor::new(&package.proof_bytes))
                .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?
        };

        let current_l1_height = self.l1_settlement.current_l1_height();

        // 100% pure stateless validation with parallel rayon ML-DSA-65 verification!
        let transition = StumpValidator::validate_block_stateless(
            &self.stump,
            &self.tip,
            &self.committee,
            self.chain_id,
            current_l1_height,
            &package.block,
            &package.spent_utxos,
            &proof,
        )?;

        let persist_utxo_index = self.mode == NodeMode::Bridge;
        let commit = AtomicBlockCommit {
            height: transition.new_tip.height,
            tip: &transition.new_tip,
            package: &package,
            added_utxos: &transition.added_utxos,
            removed_utxos: &transition.removed_utxos,
            stump: &transition.new_stump,
            undo_data: &transition.undo_data,
            persist_utxo_index,
            forest_checkpoint_bytes: None,
        };
        self.store.commit_block_atomic(&commit)?;

        if let Some(ref mut bridge) = self.bridge {
            bridge.apply_delta(
                &transition.added_utxos,
                &transition.removed_utxos,
                &transition.utreexo_adds,
                &transition.utreexo_spends,
            )?;
            // Periodic checkpointing avoids O(N) full-forest serialization on every block!
            if transition.new_tip.height.is_multiple_of(FOREST_CHECKPOINT_INTERVAL) {
                let cp_bytes = bridge.to_bytes()?;
                self.store
                    .save_forest_checkpoint(transition.new_tip.height, &cp_bytes)?;
            }
        }

        self.stump = transition.new_stump;
        self.tip = transition.new_tip;
        self.block_hash_index
            .insert(self.tip.tip_hash, self.tip.height);

        if self.mode == NodeMode::Bridge {
            let store_ref = &self.store;
            self.mempool.revalidate_after_block(
                &package.block,
                self.chain_id,
                Some(|op: &OutPoint| store_ref.get_utxo(op).ok().flatten()),
            );
        } else {
            self.mempool.revalidate_after_block::<fn(&OutPoint) -> Option<UtxoEntry>>(
                &package.block,
                self.chain_id,
                None,
            );
        }

        let _ = self.events.send(NodeEvent::BlockCommitted {
            height: self.tip.height,
            tip_hash: self.tip.tip_hash,
        });

        if broadcast {
            let _ = self.events.send(NodeEvent::NewBlockPackage(package));
        }

        Ok(())
    }

    fn apply_compact_block(
        &mut self,
        compact: CompactBlock,
    ) -> Result<CompactBlockOutcome, NodeError> {
        match self.mempool.reconstruct_compact_block(&compact) {
            CompactBlockReconstruction::Complete(pkg) => {
                self.apply_package(pkg, false)?;
                Ok(CompactBlockOutcome::Applied)
            }
            CompactBlockReconstruction::MissingTxs {
                block_hash,
                missing_indices,
            } => {
                self.insert_pending_compact(block_hash, compact);
                Ok(CompactBlockOutcome::NeedMissingTxs {
                    block_hash,
                    missing_indices,
                })
            }
        }
    }

    fn complete_pending_compact(
        &mut self,
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
    ) -> Result<bool, NodeError> {
        let Some(mut compact) = self.pending_compact.remove(&block_hash) else {
            return Ok(false);
        };
        compact.prefilled_txs.extend(txs);
        match self.mempool.reconstruct_compact_block(&compact) {
            CompactBlockReconstruction::Complete(pkg) => {
                self.apply_package(pkg, false)?;
                Ok(true)
            }
            CompactBlockReconstruction::MissingTxs { .. } => {
                self.insert_pending_compact(block_hash, compact);
                Ok(false)
            }
        }
    }

    fn insert_pending_compact(&mut self, block_hash: Hash256, compact: CompactBlock) {
        if !self.pending_compact.contains_key(&block_hash) {
            while self.pending_compact.len() >= MAX_PENDING_COMPACT_BLOCKS {
                if let Some(oldest) = self.pending_compact_order.pop_front() {
                    self.pending_compact.remove(&oldest);
                } else {
                    break;
                }
            }
            self.pending_compact_order.push_back(block_hash);
        }
        self.pending_compact.insert(block_hash, compact);
    }

    fn build_candidate_package(
        &self,
        reward_to: Option<Hash256>,
        extra_txs: Vec<Transaction>,
        anchor_txid: Hash256,
        max_txs: usize,
    ) -> Result<BlockPackage, NodeError> {
        let next_height = self.tip.height + 1;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let timestamp = now.max(self.tip.tip_timestamp);
        let current_l1_height = self.l1_settlement.current_l1_height();

        if self.mode == NodeMode::Bridge {
            let (selected_txs, total_fees) = self.mempool.select_transactions(max_txs);
            let mut txs = Vec::with_capacity(selected_txs.len() + extra_txs.len() + 1);
            if let Some(recipient) = reward_to {
                let coinbase_val = block_subsidy(next_height)
                    .checked_add(total_fees)
                    .ok_or(DomainError::ArithmeticOverflow)?;
                if coinbase_val > 0 {
                    txs.push(Transaction::coinbase(
                        self.chain_id,
                        next_height,
                        vec![TxOut::standard(coinbase_val, recipient)],
                    ));
                }
            }
            txs.extend(extra_txs);
            txs.extend(selected_txs);

            let bridge = self.bridge.as_ref().ok_or(NodeError::BridgeModeRequired)?;
            let store_ref = &self.store;
            let plan = bridge.plan_block_proof(next_height, &txs, |op| {
                store_ref.get_utxo(op).ok().flatten()
            })?;

            let block = StumpValidator::build_candidate_block(
                &self.stump,
                &self.tip,
                self.chain_id,
                current_l1_height,
                txs,
                &plan.spent_utxos,
                &plan.proof,
                anchor_txid,
                timestamp,
            )?;

            Ok(BlockPackage {
                block,
                spent_utxos: plan.spent_utxos,
                proof_bytes: plan.proof_bytes,
            })
        } else {
            // Stateless Validator has no UTXO_TABLE/Bridge: builds a coinbase-only or empty block.
            let mut txs = Vec::new();
            if let Some(recipient) = reward_to {
                let coinbase_val = block_subsidy(next_height);
                if coinbase_val > 0 {
                    txs.push(Transaction::coinbase(
                        self.chain_id,
                        next_height,
                        vec![TxOut::standard(coinbase_val, recipient)],
                    ));
                }
            }
            let proof = Proof::default();
            let block = StumpValidator::build_candidate_block(
                &self.stump,
                &self.tip,
                self.chain_id,
                current_l1_height,
                txs,
                &[],
                &proof,
                anchor_txid,
                timestamp,
            )?;
            Ok(BlockPackage {
                block,
                spent_utxos: Vec::new(),
                proof_bytes: Vec::new(),
            })
        }
    }

    fn validate_candidate_package(&self, package: &BlockPackage) -> Result<Hash256, NodeError> {
        let proof = if package.proof_bytes.is_empty() {
            Proof::default()
        } else {
            Proof::<BitcoinNodeHash>::deserialize(Cursor::new(&package.proof_bytes))
                .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?
        };
        let current_l1_height = self.l1_settlement.current_l1_height();
        let _ = StumpValidator::validate_block_stateless(
            &self.stump,
            &self.tip,
            &CommitteeConfig::open_test(),
            self.chain_id,
            current_l1_height,
            &package.block,
            &package.spent_utxos,
            &proof,
        )?;
        Ok(package.block.hash())
    }

    fn produce_block(
        &mut self,
        reward_to: Option<Hash256>,
        extra_txs: Vec<Transaction>,
        voters: &[(u16, MlDsaSecretSeed)],
        anchor_txid: Hash256,
        max_txs: usize,
    ) -> Result<BlockPackage, NodeError> {
        if self.mode != NodeMode::Bridge {
            return Err(NodeError::BridgeModeRequired);
        }
        let mut package =
            self.build_candidate_package(reward_to, extra_txs, anchor_txid, max_txs)?;
        for (validator_index, seed) in voters {
            package.block.add_validator_vote(*validator_index, seed);
        }
        self.apply_package(package.clone(), true)?;
        Ok(package)
    }

    fn rollback_tip(&mut self) -> Result<UndoData, NodeError> {
        let restore_utxo_index = self.mode == NodeMode::Bridge;
        let (restored_tip, restored_stump, undo) =
            self.store.rollback_tip_atomic(restore_utxo_index)?;

        self.block_hash_index.remove(&self.tip.tip_hash);
        self.tip = restored_tip;
        self.stump = restored_stump;

        if self.mode == NodeMode::Bridge {
            self.bridge = Some(recover_bridge_at_height(
                &self.store,
                self.tip.height,
                &self.stump,
            )?);
        }

        Ok(undo)
    }

    fn flush_bridge_checkpoint_on_shutdown(&self) {
        if let Some(ref bridge) = self.bridge
            && self.tip.height > 0
            && let Ok(bytes) = bridge.to_bytes()
        {
            let _ = self.store.save_forest_checkpoint(self.tip.height, &bytes);
        }
    }
}

/// Reconstructs `BridgeService` at `target_height` by loading the nearest persisted checkpoint
/// `<= target_height` and replaying at most `FOREST_CHECKPOINT_INTERVAL - 1` blocks from disk.
fn recover_bridge_at_height(
    store: &RedbStore,
    target_height: u64,
    expected_stump: &Stump,
) -> Result<BridgeService, NodeError> {
    let live_ops: Vec<OutPoint> = store
        .all_utxos()?
        .into_iter()
        .map(|(op, _)| op)
        .collect();
    if expected_stump.leaves > 0 && live_ops.is_empty() && target_height > 0 {
        return Err(NodeError::ProofService(ProofServiceError::Proving(
            "cannot open stateless validator DB in bridge mode (UTXO index is empty)".into(),
        )));
    }

    let (cp_height, cp_bytes) = store
        .load_latest_forest_checkpoint_at_or_below(target_height)?
        .unwrap_or((0, Vec::new()));

    let mut bridge = BridgeService::from_bytes_and_utxos(&cp_bytes, live_ops)?;
    for h in (cp_height + 1)..=target_height {
        let pkg = store.get_block_package(h)?.ok_or_else(|| {
            NodeError::ProofService(ProofServiceError::Proving(format!(
                "missing block package at height {h} while recovering bridge forest"
            )))
        })?;
        let (adds, spends) = StumpValidator::compute_block_leaf_delta(
            h,
            &pkg.block.transactions,
            &pkg.spent_utxos,
        )?;
        bridge.replay_leaf_delta(&adds, &spends)?;
    }

    if !bridge.roots_match(expected_stump) {
        return Err(NodeError::ProofService(ProofServiceError::Proving(
            "recovered bridge forest roots do not match chain stump".into(),
        )));
    }
    Ok(bridge)
}

/// Spawns the dedicated `NodeActor` thread isolating `!Send` Utreexo forest structures.
pub fn spawn_node_actor(config: NodeConfig) -> Result<NodeHandle, NodeError> {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NodeCommand>(256);
    let (events_tx, _) = broadcast::channel::<NodeEvent>(256);
    let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(), NodeError>>();

    let events_clone = events_tx.clone();
    std::thread::Builder::new()
        .name("blockchain-actor".to_string())
        .spawn(move || {
            let init_res = (|| -> Result<NodeActor, NodeError> {
                let store = RedbStore::open(&config.db_path)?;
                let tip = store.load_tip()?;
                let stump = store.load_stump()?;
                let committee = match config.committee {
                    Some(c) => {
                        store.save_committee(&c)?;
                        c
                    }
                    None => store.load_committee()?.unwrap_or_else(CommitteeConfig::open_test),
                };

                let bridge = match config.mode {
                    NodeMode::Bridge => Some(recover_bridge_at_height(&store, tip.height, &stump)?),
                    NodeMode::Validator => None,
                };

                let mut block_hash_index = HashMap::new();
                for h in 1..=tip.height {
                    if let Some(pkg) = store.get_block_package(h)? {
                        block_hash_index.insert(pkg.block.hash(), h);
                    }
                }

                Ok(NodeActor {
                    mode: config.mode,
                    chain_id: config.chain_id,
                    store,
                    stump,
                    tip,
                    committee,
                    mempool: Mempool::new(config.mempool_config),
                    bridge,
                    l1_settlement: config.l1_settlement,
                    pending_compact: HashMap::new(),
                    pending_compact_order: VecDeque::new(),
                    block_hash_index,
                    events: events_clone,
                })
            })();

            match init_res {
                Ok(mut actor) => {
                    let _ = init_tx.send(Ok(()));
                    let mut shutdown_reply = None;
                    while let Some(cmd) = cmd_rx.blocking_recv() {
                        if let Some(reply) = actor.handle_command(cmd) {
                            shutdown_reply = Some(reply);
                            break;
                        }
                    }
                    actor.flush_bridge_checkpoint_on_shutdown();
                    drop(actor);
                    if let Some(reply) = shutdown_reply {
                        let _ = reply.send(());
                    }
                }
                Err(err) => {
                    let _ = init_tx.send(Err(err));
                }
            }
        })?;

    match init_rx.recv() {
        Ok(Ok(())) => Ok(NodeHandle {
            tx: cmd_tx,
            events: events_tx,
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(NodeError::ActorClosed),
    }
}
