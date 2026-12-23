use crate::domain::crypto::Hash256;
use crate::domain::l1::{L1AnchorRecord, PegOutReceipt};
use crate::domain::model::{BlockPackage, ChainTip, CommitteeEpoch, OutPoint, UndoData, UtxoEntry};
use crate::ports::zk_prover::{ZkAccumulatorState, ZkBlockProof, ZkEpochProof};
use rustreexo::stump::Stump;
use thiserror::Error;

/// Sliding window of reversible blocks retained in `UNDO_TABLE` for reorg handling.
pub const MAX_UNDO_HISTORY: u64 = 128;

/// Interval (in blocks) between full Utreexo `MemForest` disk checkpoints in Bridge mode.
pub const FOREST_CHECKPOINT_INTERVAL: u64 = 32;

#[derive(Debug, Error)]
pub enum RepositoryError {
    #[error("storage backend error: {0}")]
    Backend(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("utreexo stump serialization error: {0}")]
    Stump(String),
    #[error("no undo data available for block height {0} (pruned or missing)")]
    UndoNotFound(u64),
    #[error("cannot rollback genesis block (height 0)")]
    CannotRollbackGenesis,
}

/// Atomic state transition committed in a single ACID transaction.
pub struct AtomicBlockCommit<'a> {
    pub height: u64,
    pub tip: &'a ChainTip,
    pub package: &'a BlockPackage,
    pub added_utxos: &'a [(OutPoint, UtxoEntry)],
    pub removed_utxos: &'a [OutPoint],
    pub stump: &'a Stump,
    pub undo_data: &'a UndoData,
    /// When `false` (Validator stateless mode), `UTXO_TABLE` and `ADDRESS_UTXO_TABLE` remain empty.
    pub persist_utxo_index: bool,
    /// Optional periodic serialized bridge forest checkpoint (`Some` every `FOREST_CHECKPOINT_INTERVAL` blocks).
    pub forest_checkpoint_bytes: Option<&'a [u8]>,
    /// Peg-Out burn receipts emitted in this block, persisted atomically outside Utreexo.
    pub pegout_receipts: &'a [PegOutReceipt],
    /// Committee epoch scheduled by this block's `CommitteeUpdate`, persisted in the same
    /// transaction (and removed by `rollback_tip_atomic` with the block).
    pub new_committee_epoch: Option<&'a CommitteeEpoch>,
    /// Vault epoch created by this block's `VaultUpdate` (same transaction, same rollback).
    pub new_vault_epoch: Option<&'a crate::domain::vault::VaultEpoch>,
}

/// Hexagonal storage port abstracting ACID persistence, O(log N) address UTXO index,
/// periodic bridge checkpoints, and bounded UndoData reorgs.
pub trait StateRepository {
    fn commit_block_atomic(&self, commit: &AtomicBlockCommit<'_>) -> Result<(), RepositoryError>;

    /// Atomically rolls back the current tip block using its persisted [`UndoData`],
    /// returning the restored `(ChainTip, Stump, UndoData)`.
    fn rollback_tip_atomic(
        &self,
        restore_utxo_index: bool,
    ) -> Result<(ChainTip, Stump, UndoData), RepositoryError>;

    fn load_tip(&self) -> Result<ChainTip, RepositoryError>;
    fn load_stump(&self) -> Result<Stump, RepositoryError>;
    /// All persisted committee epochs (ascending epoch number).
    fn load_committee_epochs(&self) -> Result<Vec<CommitteeEpoch>, RepositoryError>;
    fn save_committee_epoch(&self, epoch: &CommitteeEpoch) -> Result<(), RepositoryError>;
    /// Epoch with the greatest `activation_height <= height` (cold path: proofs, API).
    fn committee_epoch_at(&self, height: u64) -> Result<Option<CommitteeEpoch>, RepositoryError>;
    /// All persisted Peg-In vault epochs (ascending `seq`).
    fn load_vault_epochs(&self) -> Result<Vec<crate::domain::vault::VaultEpoch>, RepositoryError>;
    fn save_vault_epoch(
        &self,
        epoch: &crate::domain::vault::VaultEpoch,
    ) -> Result<(), RepositoryError>;
    /// Every mature anchor of a key that was ever authorized (R6/R7; the index filters them).
    fn load_anchors(&self) -> Result<Vec<crate::domain::anchor::AnchorRecord>, RepositoryError>;
    /// Stores an observed anchor (idempotent per `(l1_txid, signer)`).
    fn save_anchor(
        &self,
        anchor: &crate::domain::anchor::AnchorRecord,
    ) -> Result<(), RepositoryError>;
    /// Mature recovery transactions (R7).
    fn load_anchor_recoveries(
        &self,
    ) -> Result<Vec<crate::domain::anchor_recovery::RecoveryRecord>, RepositoryError>;
    fn save_anchor_recovery(
        &self,
        record: &crate::domain::anchor_recovery::RecoveryRecord,
    ) -> Result<(), RepositoryError>;
    /// Anchors this node quarantined (R7, PROTOCOL.md §4.5).
    fn load_anchor_quarantine(&self) -> Result<Vec<Hash256>, RepositoryError>;
    fn save_anchor_quarantine(&self, l1_txid: &Hash256) -> Result<(), RepositoryError>;
    fn load_genesis_hash(&self) -> Result<Option<Hash256>, RepositoryError>;
    fn save_genesis_hash(&self, genesis_hash: &Hash256) -> Result<(), RepositoryError>;

    fn get_block_package(&self, height: u64) -> Result<Option<BlockPackage>, RepositoryError>;
    fn get_undo_data(&self, height: u64) -> Result<Option<UndoData>, RepositoryError>;

    fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, RepositoryError>;
    fn utxo_count(&self) -> Result<u64, RepositoryError>;
    fn all_utxos(&self) -> Result<Vec<(OutPoint, UtxoEntry)>, RepositoryError>;
    fn get_utxos_by_pk_hash(
        &self,
        pk_hash: &Hash256,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, RepositoryError>;

    /// Persists an explicit bridge `MemForest` checkpoint at `height` (e.g. on graceful shutdown).
    fn save_forest_checkpoint(
        &self,
        height: u64,
        forest_bytes: &[u8],
    ) -> Result<(), RepositoryError>;

    /// Finds the highest persisted bridge `MemForest` checkpoint with `cp_height <= target_height`.
    fn load_latest_forest_checkpoint_at_or_below(
        &self,
        target_height: u64,
    ) -> Result<Option<(u64, Vec<u8>)>, RepositoryError>;

    /// Lists persisted Peg-Out burn receipts starting at `from_height` (inclusive).
    fn list_pegouts(&self, from_height: u64) -> Result<Vec<PegOutReceipt>, RepositoryError>;

    /// Looks up a single Peg-Out burn receipt by `(l2_txid, l2_vout)`.
    fn find_pegout(
        &self,
        l2_txid: &Hash256,
        l2_vout: u32,
    ) -> Result<Option<PegOutReceipt>, RepositoryError>;

    /// Persists a Bitcoin L1 Taproot checkpoint anchor record keyed by `record.commitment.l2_height`.
    fn save_l1_anchor(&self, record: &L1AnchorRecord) -> Result<(), RepositoryError>;

    /// Lists all persisted Bitcoin L1 anchor records ordered by `l2_height`.
    fn list_l1_anchors(&self) -> Result<Vec<L1AnchorRecord>, RepositoryError>;

    /// Returns the most recent persisted Bitcoin L1 anchor record (highest `l2_height`).
    fn latest_l1_anchor(&self) -> Result<Option<L1AnchorRecord>, RepositoryError>;

    /// Persists a verified or proved Plonky3 ZK-STARK block proof at `height`.
    fn save_zk_proof(&self, height: u64, proof: &ZkBlockProof) -> Result<(), RepositoryError>;

    /// Loads a persisted Plonky3 ZK-STARK block proof for `height`.
    fn get_zk_proof(&self, height: u64) -> Result<Option<ZkBlockProof>, RepositoryError>;

    /// Persists the 40-byte dual Poseidon2 accumulator state (`root` + `next_leaf_index`) at `height`.
    fn save_zk_state_root(
        &self,
        height: u64,
        state: &ZkAccumulatorState,
    ) -> Result<(), RepositoryError>;

    /// Loads the persisted 40-byte dual Poseidon2 accumulator state at `height`.
    fn get_zk_state_root(&self, height: u64)
    -> Result<Option<ZkAccumulatorState>, RepositoryError>;

    /// Persists a zstd-compressed `Poseidon2UtxoTree` checkpoint at `height` (with sliding-window pruning).
    fn save_zk_tree_checkpoint(&self, height: u64, bytes: &[u8]) -> Result<(), RepositoryError>;

    /// Finds the highest persisted `Poseidon2UtxoTree` checkpoint with `cp_height <= target_height`.
    fn load_latest_zk_tree_checkpoint_at_or_below(
        &self,
        target_height: u64,
    ) -> Result<Option<(u64, Vec<u8>)>, RepositoryError>;

    /// Persists a multi-block Plonky3 ZK-STARK epoch proof keyed by `(start_height, end_height)`.
    fn save_zk_epoch_proof(&self, proof: &ZkEpochProof) -> Result<(), RepositoryError>;

    /// Loads a persisted Plonky3 ZK-STARK epoch proof for `(start_height, end_height)`.
    fn get_zk_epoch_proof(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> Result<Option<ZkEpochProof>, RepositoryError>;

    /// Finds the latest persisted `ZkEpochProof` whose `end_height == target_height`.
    fn find_zk_epoch_proof_ending_at(
        &self,
        target_height: u64,
    ) -> Result<Option<ZkEpochProof>, RepositoryError>;

    /// Persisted epoch proofs with `after < end_height <= up_to`, ascending by end height.
    fn zk_epoch_proofs_ending_in(
        &self,
        after: u64,
        up_to: u64,
    ) -> Result<Vec<ZkEpochProof>, RepositoryError>;

    /// Highest height `<= height` with a persisted accumulator state.
    fn latest_zk_state_root_at_or_below(&self, height: u64)
    -> Result<Option<u64>, RepositoryError>;
}
