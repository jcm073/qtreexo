use crate::adapters::anchor_signer::{AnchorCheckRequest, AnchorRefusal, decode_proofs};
use crate::adapters::bridge_service::BridgeService;
use crate::adapters::l1_settlement::StaticL1Settlement;
use crate::adapters::mempool::{
    CompactBlockReconstruction, Mempool, MempoolConfig, MempoolError, MempoolSummary,
};
use crate::adapters::observability::{
    AnchorFormat, QtreexoMetrics, WireTraceContext, ZkKind, ZkReason, ZkResult,
};
use crate::adapters::peer_identity::Libp2pPeerVerifier;
use crate::adapters::plonky3_prover::{Plonky3BlockProver, extract_verified_block_witness};
use crate::adapters::poseidon2_accumulator::{
    Poseidon2UtxoTree, compute_stateless_epoch_io_commitment,
};
use crate::adapters::redb_store::RedbStore;
use crate::domain::anchor::{AnchorIndex, AnchorSource, AnchoringRules};
use crate::domain::anchor_recovery::{OutputKey, RecoveryRecord};
use crate::domain::crypto::{Hash256, MlDsaSecretSeed};
use crate::domain::error::DomainError;
use crate::domain::l1::{
    AnchorLink, L1AnchorRecord, L2AnchorCommitment, MAX_ANCHOR_LINK_HEADERS, PegOutBurnProof,
    PegOutReceipt, ZkL1AnchorExtension, anchor_link_len, compute_pegout_merkle_root,
};
use crate::domain::model::{
    BitcoinL1Origin, Block, BlockHeader, BlockPackage, ChainTip, CommitteeConfig, CompactBlock,
    DEFAULT_CHAIN_ID, MAX_L1_SCRIPT_PUBKEY_LEN, MAX_OUTPUTS_PER_TX, MIN_L1_CONFIRMATIONS,
    MIN_L1_SCRIPT_PUBKEY_LEN, MIN_PEGOUT_SATS, OutPoint, Transaction, TxOut, UndoData, UtxoEntry,
    block_subsidy,
};
use crate::domain::rotation::{
    CommitteeSchedule, CommitteeTransition, CommitteeUpdate, MAX_EPOCH_CHAIN_STEPS,
    PeerSignatureVerifier, RotationParams, validate_included_update, verify_update_authorization,
};
use crate::domain::state::StumpValidator;
use crate::domain::vault::{
    VaultDescriptor, VaultEpoch, VaultRotationParams, VaultSchedule, VaultUpdate, VaultWindow,
    validate_included_vault_update, verify_vault_update_authorization,
};
use crate::domain::wallet::build_signed_transfer;
use crate::ports::proof_provider::{ProofService, ProofServiceError};
use crate::ports::settlement::{EpochProofSource, L1Settlement, ObservedL1PegIn, SettlementError};
use crate::ports::storage::{
    AtomicBlockCommit, FOREST_CHECKPOINT_INTERVAL, RepositoryError, StateRepository,
};
use crate::ports::zk_prover::{
    DEFAULT_ZK_EPOCH_BLOCKS, MAX_ZK_EPOCH_BLOCKS, ZkAccumulatorState, ZkBlockProof, ZkEpochProof,
    ZkEpochWitness, ZkProverError, ZkStateProver,
};
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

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
    #[error("settlement error: {0}")]
    Settlement(#[from] SettlementError),
    #[error("zk prover error: {0}")]
    ZkProver(#[from] ZkProverError),
    #[error("invalid peg-out request: {0}")]
    InvalidPegOut(String),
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
    #[error("genesis mismatch: {0}")]
    GenesisMismatch(String),
    #[error(
        "the L1-anchored block at height {height} does not extend the local chain: rewound \
         the unanchored blocks down to height {rewound_to}"
    )]
    AnchoredForkRewound { height: u64, rewound_to: u64 },
    #[error("peg-out proof of the burn at height {burn_height} is pending: {reason}")]
    PegOutProofPending {
        burn_height: u64,
        /// Newest L1-anchored height this node knows.
        anchored_height: Option<u64>,
        reason: String,
    },
    #[error(
        "this node holds a block at height {height} that an L1 anchor contradicts; it does not \
         serve proofs linked through that height"
    )]
    PegOutProofConflict { height: u64 },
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
    /// Hash of the network genesis (`--genesis`). The database remembers the first one it was
    /// opened with and refuses any other; the height-0 tip hash is set to it, so block 1
    /// (and through it the whole chain) commits to the genesis.
    pub genesis_hash: Option<Hash256>,
    /// Committee rotation rules of the network (from the genesis).
    pub rotation: RotationParams,
    /// First Peg-In vault (from the genesis); `None`: no Peg-Ins until a `VaultUpdate`.
    pub vault: Option<VaultDescriptor>,
    /// Vault replacement windows of the network (from the genesis).
    pub vault_rotation: VaultRotationParams,
    /// Bitcoin network of the vaults (for addresses served by the API).
    pub btc_network: crate::adapters::bitcoin_taproot::BitcoinNetwork,
    /// Keys whose L1 anchors order competing histories (from the genesis, R6).
    pub anchoring: AnchoringRules,
    /// Operator-trusted `height -> block hash` checkpoints (take precedence over anchors).
    pub checkpoints: BTreeMap<u64, Hash256>,
    /// L1 anchors (txid, internal byte order) the operator quarantines (`--quarantine-anchor`):
    /// a node that was offline during a poisoning unblocks without waiting for the recovery
    /// (PROTOCOL.md §4.5). Persisted with the node's own quarantine.
    pub operator_quarantine: Vec<Hash256>,
    /// Verifies the libp2p half of committee possession proofs.
    pub peer_verifier: Arc<dyn PeerSignatureVerifier>,
    pub mempool_config: MempoolConfig,
    pub l1_settlement: Arc<dyn L1Settlement>,
    pub zk_prover: Option<Arc<dyn ZkStateProver>>,
    pub zk_epoch_blocks: u64,
    pub metrics: Arc<QtreexoMetrics>,
    /// How recent the tip must be for the node to count as live and quarantine anchors above
    /// it (default [`ANCHOR_LIVE_WINDOW_SECS`]).
    pub anchor_live_window_secs: u64,
}

impl NodeConfig {
    pub fn bridge<P: Into<PathBuf>>(db_path: P) -> Self {
        Self {
            db_path: db_path.into(),
            mode: NodeMode::Bridge,
            chain_id: DEFAULT_CHAIN_ID,
            committee: None,
            genesis_hash: None,
            rotation: RotationParams::default(),
            vault: None,
            vault_rotation: VaultRotationParams::default(),
            btc_network: Default::default(),
            anchoring: AnchoringRules::default(),
            checkpoints: BTreeMap::new(),
            operator_quarantine: Vec::new(),
            peer_verifier: Arc::new(Libp2pPeerVerifier),
            mempool_config: MempoolConfig::default(),
            l1_settlement: Arc::new(StaticL1Settlement::new(100)),
            zk_prover: None,
            zk_epoch_blocks: DEFAULT_ZK_EPOCH_BLOCKS,
            metrics: Arc::new(QtreexoMetrics::from_global()),
            anchor_live_window_secs: ANCHOR_LIVE_WINDOW_SECS,
        }
    }

    pub fn validator<P: Into<PathBuf>>(db_path: P) -> Self {
        Self {
            db_path: db_path.into(),
            mode: NodeMode::Validator,
            chain_id: DEFAULT_CHAIN_ID,
            committee: None,
            genesis_hash: None,
            rotation: RotationParams::default(),
            vault: None,
            vault_rotation: VaultRotationParams::default(),
            btc_network: Default::default(),
            anchoring: AnchoringRules::default(),
            checkpoints: BTreeMap::new(),
            operator_quarantine: Vec::new(),
            peer_verifier: Arc::new(Libp2pPeerVerifier),
            mempool_config: MempoolConfig::default(),
            l1_settlement: Arc::new(StaticL1Settlement::new(100)),
            zk_prover: None,
            zk_epoch_blocks: DEFAULT_ZK_EPOCH_BLOCKS,
            metrics: Arc::new(QtreexoMetrics::from_global()),
            anchor_live_window_secs: ANCHOR_LIVE_WINDOW_SECS,
        }
    }

    /// Overrides the L2 chain id (default [`DEFAULT_CHAIN_ID`]).
    pub fn with_chain_id(mut self, chain_id: u32) -> Self {
        self.chain_id = chain_id;
        self
    }
}

/// The chain's Peg-In vaults as seen at the local tip (`GET /vaults`).
#[derive(Clone, Debug)]
pub struct VaultsSnapshot {
    /// Every vault with its accepting window in L1 heights, oldest first.
    pub windows: Vec<VaultWindow>,
    /// The vault a depositor should pay now (newest one accepting at the next L1 height).
    pub deposit_vault: Option<VaultWindow>,
    /// A replacement is pending or draining: no other one can be included yet.
    pub busy: bool,
    /// What a new vault update must be signed for (`vault_state_hash`).
    pub state_hash: Hash256,
    pub tip_height: u64,
    /// L1 height anchored by the tip.
    pub l1_anchor_height: u64,
    pub params: VaultRotationParams,
    /// Committee whose quorum approves an update included in the next block.
    pub approving_committee_hash: Hash256,
    pub pending_update: Option<VaultUpdate>,
    pub btc_network: crate::adapters::bitcoin_taproot::BitcoinNetwork,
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
    pub l1_anchor_height: u64,
    pub latest_bitcoin_anchor_txid: String,
    /// Highest L2 height with an authorized, mature L1 anchor (R6).
    pub anchored_height: Option<u64>,
    /// Set when an anchor (or checkpoint) contradicts a block this node holds: the node keeps
    /// its chain (no automatic revert) and stops serving sync from that height.
    pub anchor_conflict: Option<AnchorConflictInfo>,
    /// Lowest quarantined anchor above the tip: it appeared before its block could exist, so
    /// anchor signer keys were misused (R7). Trigger for a recovery transaction.
    pub anchor_ahead_of_tip: Option<AnchorAheadInfo>,
}

/// An authorized anchor this live node saw appear above its tip (R7, PROTOCOL.md §4.5).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorAheadInfo {
    pub l2_height: u64,
    pub l1_height: u64,
    /// Bitcoin txid (display byte order).
    pub l1_txid: String,
}

/// Anchoring authority in force and its history (`GET /anchoring`, R7).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchoringStatus {
    pub enforced: bool,
    /// P2TR output keys (hex) of the anchor scripts in force.
    pub anchor_keys: Vec<String>,
    /// m-of-n signer policies (R8) behind the anchor scripts in force, when the genesis or a
    /// release amendment names them; a policy installed by a recovery is only an output key.
    pub signers: Vec<SignerPolicyInfo>,
    /// P2TR output key (hex) of the recovery script in force.
    pub recovery_key: Option<String>,
    pub max_revoke_l1_blocks: Option<u64>,
    /// Release amendments in force (`checkpoints.json`, R7b): operators compare the hashes.
    pub amendments: Vec<AmendmentInfo>,
    pub recoveries: Vec<AppliedRecoveryInfo>,
    pub quarantined: Vec<AnchorAheadInfo>,
    pub anchor_ahead_of_tip: Option<AnchorAheadInfo>,
}

/// An m-of-n anchor signer policy and the output key of its script.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignerPolicyInfo {
    /// P2TR output key (hex) of the policy's script.
    pub output_key: String,
    pub threshold: u8,
    /// x-only keys (hex), in script order.
    pub keys: Vec<String>,
}

/// A release amendment of the anchoring rules.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmendmentInfo {
    /// Identity of the amendment (hex), the same on every node running the release.
    pub hash: String,
    pub from_l1_height: u64,
    pub revoke_from_l1: u64,
    /// P2TR output keys (hex) of the anchor scripts it installs.
    pub anchor_keys: Vec<String>,
    /// P2TR output key (hex) of the recovery script it installs.
    pub recovery_key: String,
    pub reason: String,
}

/// A recovery transaction that took effect.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedRecoveryInfo {
    pub l1_height: u64,
    /// Bitcoin txid (display byte order).
    pub l1_txid: String,
    pub new_anchor_keys: Vec<String>,
    pub next_recovery_key: String,
    pub revoke_from_l1: Option<u64>,
}

/// How recent the tip must be (wall clock) for the node to count as live: only a live node
/// quarantines anchors above its tip (R7, PROTOCOL.md §4.5).
pub const ANCHOR_LIVE_WINDOW_SECS: u64 = 120;

fn display_txid(txid: &Hash256) -> String {
    let mut d = *txid;
    d.reverse();
    hex::encode(d)
}

fn ahead_info(a: &crate::domain::anchor::AnchorRecord) -> AnchorAheadInfo {
    AnchorAheadInfo {
        l2_height: a.l2_height,
        l1_height: a.l1_height,
        l1_txid: display_txid(&a.l1_txid),
    }
}

/// A block this node holds that an authorized L1 anchor or a checkpoint contradicts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorConflictInfo {
    pub height: u64,
    /// Block hash the anchor/checkpoint commits to (hex).
    pub anchored: String,
    /// Block hash this node holds at that height (hex).
    pub actual: String,
    /// `checkpoint` or `l1:<l1 height>:<txid>`.
    pub source: String,
}

/// A confirmed coin of an address, flagged when a mempool transaction already spends it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletUtxo {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
    pub spent_in_mempool: bool,
}

/// Balance of an address as seen by a Bridge (the node with the UTXO index).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceInfo {
    pub address: String,
    /// Sum of all confirmed coins.
    pub confirmed: u64,
    /// Confirmed coins not already spent by a mempool transaction: what a new transaction
    /// can use right now.
    pub spendable: u64,
    /// Paid to this address by mempool transactions; spendable after the next block.
    pub pending_incoming: u64,
    pub utxos: Vec<WalletUtxo>,
}

impl BalanceInfo {
    /// Coins a new transaction can spend now.
    pub fn spendable_utxos(&self) -> impl Iterator<Item = (OutPoint, UtxoEntry)> + '_ {
        self.utxos
            .iter()
            .filter(|u| !u.spent_in_mempool)
            .map(|u| (u.outpoint.clone(), u.entry.clone()))
    }
}

#[derive(Clone, Debug)]
pub enum NodeEvent {
    NewTransaction(Transaction, Option<WireTraceContext>),
    NewBlockPackage(Box<BlockPackage>, Option<WireTraceContext>),
    /// Emitted for every committed block (local BFT, CompactBlock, or Sync) so BFT drivers advance reliably.
    ///
    /// `trace_ctx` carries the committing span so asynchronous ZK workers can link back to it.
    BlockCommitted {
        height: u64,
        tip_hash: Hash256,
        trace_ctx: Option<WireTraceContext>,
    },
    /// The committee schedule changed (an update was included or rolled back); also sent at
    /// startup. P2P re-derives its BFT verification, allowlist and builder clients from it.
    CommitteeChanged(CommitteeSchedule),
    /// A new, fully approved committee update entered the pool (to be gossiped).
    CommitteeUpdateSubmitted(Box<CommitteeUpdate>),
    /// A recovery transaction changed which anchors count (R7): peers penalized for serving
    /// blocks that contradicted a now-revoked anchor are forgiven.
    AnchorsRevised,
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
    BuildAndSubmitPegOut {
        seed: MlDsaSecretSeed,
        l1_script_pubkey: Vec<u8>,
        amount: u64,
        fee: u64,
        forced_exit: bool,
        reply: oneshot::Sender<Result<Transaction, NodeError>>,
    },
    ListPegOuts {
        from_height: u64,
        reply: oneshot::Sender<Result<Vec<PegOutReceipt>, NodeError>>,
    },
    GetPegOutProof {
        l2_txid: Hash256,
        l2_vout: u32,
        from_epoch: Option<u32>,
        allow_unanchored: bool,
        reply: oneshot::Sender<Result<Option<PegOutBurnProof>, NodeError>>,
    },
    BuildAnchorCommitment {
        height: Option<u64>,
        reply: oneshot::Sender<Result<L2AnchorCommitment, NodeError>>,
    },
    /// Rules 3–5 of an anchor signer's policy, answered by its own node (R8b, PROTOCOL.md §5.3).
    CheckAnchorRequest {
        req: Box<AnchorCheckRequest>,
        reply: oneshot::Sender<Result<(), AnchorRefusal>>,
    },
    ZkEpochProofsEndingIn {
        after: u64,
        up_to: u64,
        reply: oneshot::Sender<Vec<ZkEpochProof>>,
    },
    SaveL1Anchor {
        record: Box<L1AnchorRecord>,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    GetAnchoring {
        reply: oneshot::Sender<AnchoringStatus>,
    },
    ListL1Anchors {
        reply: oneshot::Sender<Result<Vec<L1AnchorRecord>, NodeError>>,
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
    SubmitCommitteeUpdate {
        update: Box<CommitteeUpdate>,
        reply: oneshot::Sender<Result<bool, NodeError>>,
    },
    GetCommitteeSchedule {
        reply: oneshot::Sender<CommitteeSchedule>,
    },
    GetPendingCommitteeUpdate {
        reply: oneshot::Sender<Option<CommitteeUpdate>>,
    },
    SubmitVaultUpdate {
        update: Box<VaultUpdate>,
        reply: oneshot::Sender<Result<bool, NodeError>>,
    },
    GetVaults {
        reply: oneshot::Sender<VaultsSnapshot>,
    },
    MissingMaturedPegins {
        package: BlockPackage,
        reply: oneshot::Sender<Option<Vec<BitcoinL1Origin>>>,
    },
    CommitBftBlock {
        package: BlockPackage,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    RollbackTip {
        reply: oneshot::Sender<Result<UndoData, NodeError>>,
    },
    GetZkProof {
        height: u64,
        reply: oneshot::Sender<Result<Option<ZkBlockProof>, NodeError>>,
    },
    SaveZkProof {
        height: u64,
        proof: ZkBlockProof,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    GetZkStateRoot {
        height: u64,
        reply: oneshot::Sender<Result<Option<ZkAccumulatorState>, NodeError>>,
    },
    BuildZkEpochWitness {
        start_height: u64,
        end_height: u64,
        reply: oneshot::Sender<Result<ZkEpochWitness, NodeError>>,
    },
    GetZkEpochProof {
        start_height: u64,
        end_height: u64,
        reply: oneshot::Sender<Result<Option<ZkEpochProof>, NodeError>>,
    },
    SaveZkEpochProof {
        proof: ZkEpochProof,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

impl NodeCommand {
    /// Closed-set label (bounded Prometheus cardinality) for actor command timing.
    fn label(&self) -> &'static str {
        match self {
            Self::GetStatus { .. } => "get_status",
            Self::GetBlockPackage { .. } => "get_block_package",
            Self::GetBlockByHash { .. } => "get_block_by_hash",
            Self::GetBlocksFrom { .. } => "get_blocks_from",
            Self::GetBalance { .. } => "get_balance",
            Self::GetMempoolInfo { .. } => "get_mempool_info",
            Self::SubmitTransaction { .. } => "submit_transaction",
            Self::BuildAndSubmitPayment { .. } => "build_and_submit_payment",
            Self::BuildAndSubmitPegOut { .. } => "build_and_submit_pegout",
            Self::ListPegOuts { .. } => "list_pegouts",
            Self::GetPegOutProof { .. } => "get_pegout_proof",
            Self::BuildAnchorCommitment { .. } => "build_anchor_commitment",
            Self::CheckAnchorRequest { .. } => "check_anchor_request",
            Self::ZkEpochProofsEndingIn { .. } => "zk_epoch_proofs_ending_in",
            Self::SaveL1Anchor { .. } => "save_l1_anchor",
            Self::ListL1Anchors { .. } => "list_l1_anchors",
            Self::GetAnchoring { .. } => "get_anchoring",
            Self::ApplyBlockPackage { .. } => "apply_block_package",
            Self::ApplyCompactBlock { .. } => "apply_compact_block",
            Self::CompletePendingCompactBlock { .. } => "complete_pending_compact_block",
            Self::ProduceBlock { .. } => "produce_block",
            Self::BuildCandidatePackage { .. } => "build_candidate_package",
            Self::ValidateCandidatePackage { .. } => "validate_candidate_package",
            Self::SubmitCommitteeUpdate { .. } => "submit_committee_update",
            Self::GetCommitteeSchedule { .. } => "get_committee_schedule",
            Self::GetPendingCommitteeUpdate { .. } => "get_pending_committee_update",
            Self::SubmitVaultUpdate { .. } => "submit_vault_update",
            Self::GetVaults { .. } => "get_vaults",
            Self::MissingMaturedPegins { .. } => "missing_matured_pegins",
            Self::CommitBftBlock { .. } => "commit_bft_block",
            Self::RollbackTip { .. } => "rollback_tip",
            Self::GetZkProof { .. } => "get_zk_proof",
            Self::SaveZkProof { .. } => "save_zk_proof",
            Self::GetZkStateRoot { .. } => "get_zk_state_root",
            Self::BuildZkEpochWitness { .. } => "build_zk_epoch_witness",
            Self::GetZkEpochProof { .. } => "get_zk_epoch_proof",
            Self::SaveZkEpochProof { .. } => "save_zk_epoch_proof",
            Self::Shutdown { .. } => "shutdown",
        }
    }

    /// Commands that can occupy the actor thread for long (ZK witness/verification work).
    fn is_zk_heavy(&self) -> bool {
        matches!(
            self,
            Self::BuildAnchorCommitment { .. }
                | Self::CheckAnchorRequest { .. }
                | Self::GetZkStateRoot { .. }
                | Self::BuildZkEpochWitness { .. }
                | Self::SaveZkEpochProof { .. }
        )
    }
}

/// RAII guard keeping `qtreexo_zk_gate_waiters` exact even if the awaiting future is cancelled.
struct GateWaiterGuard {
    metrics: Arc<QtreexoMetrics>,
}

impl GateWaiterGuard {
    fn new(metrics: Arc<QtreexoMetrics>) -> Self {
        metrics.add_zk_gate_waiters(1);
        Self { metrics }
    }
}

impl Drop for GateWaiterGuard {
    fn drop(&mut self) {
        self.metrics.add_zk_gate_waiters(-1);
    }
}

/// RAII guard keeping `qtreexo_zk_prover_inflight` exact on every exit path.
struct ProverInflightGuard {
    metrics: Arc<QtreexoMetrics>,
    kind: ZkKind,
}

impl ProverInflightGuard {
    fn new(metrics: Arc<QtreexoMetrics>, kind: ZkKind) -> Self {
        metrics.add_zk_prover_inflight(kind, 1);
        Self { metrics, kind }
    }
}

impl Drop for ProverInflightGuard {
    fn drop(&mut self) {
        self.metrics.add_zk_prover_inflight(self.kind, -1);
    }
}

struct TracedCommand {
    cmd: NodeCommand,
    span: tracing::Span,
}

/// Async-friendly, `Clone + Send + Sync` handle to the dedicated `NodeActor` thread.
#[derive(Clone)]
pub struct NodeHandle {
    tx: mpsc::Sender<TracedCommand>,
    events: broadcast::Sender<NodeEvent>,
    zk_prover: Option<Arc<dyn ZkStateProver>>,
    zk_epoch_blocks: u64,
    zk_prove_gate: Arc<Semaphore>,
    metrics: Arc<QtreexoMetrics>,
    l1_settlement: Arc<dyn L1Settlement>,
    /// One anchor at a time: concurrent anchors would spend the same funding output.
    anchor_lock: Arc<tokio::sync::Mutex<()>>,
}

/// The node's epoch proofs, read from a blocking thread (the anchor signing round).
struct HandleEpochProofs {
    handle: NodeHandle,
    rt: tokio::runtime::Handle,
}

impl EpochProofSource for HandleEpochProofs {
    fn epoch_proofs_ending_in(&self, after: u64, up_to: u64) -> Vec<ZkEpochProof> {
        self.rt
            .block_on(self.handle.zk_epoch_proofs_ending_in(after, up_to))
            .unwrap_or_default()
    }
}

impl NodeHandle {
    async fn send_cmd(&self, cmd: NodeCommand) -> Result<(), NodeError> {
        self.tx
            .send(TracedCommand {
                cmd,
                span: tracing::Span::current(),
            })
            .await
            .map_err(|_| NodeError::ActorClosed)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    pub async fn status(&self) -> Result<NodeStatus, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetStatus { reply }).await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block_package(&self, height: u64) -> Result<Option<BlockPackage>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetBlockPackage { height, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block_by_hash(
        &self,
        block_hash: Hash256,
    ) -> Result<Option<BlockPackage>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetBlockByHash { block_hash, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_blocks_from(
        &self,
        from_height: u64,
        max_blocks: u32,
    ) -> Result<Vec<BlockPackage>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetBlocksFrom {
            from_height,
            max_blocks,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_balance(&self, pk_hash: Hash256) -> Result<BalanceInfo, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetBalance { pk_hash, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_mempool_info(&self) -> Result<MempoolSummary, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetMempoolInfo { reply }).await?;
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
        self.send_cmd(NodeCommand::SubmitTransaction {
            tx,
            broadcast,
            reply,
        })
        .await?;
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
        self.send_cmd(NodeCommand::BuildAndSubmitPayment {
            seed,
            recipient_pk_hash,
            amount,
            fee,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn build_and_submit_pegout(
        &self,
        seed: MlDsaSecretSeed,
        l1_script_pubkey: Vec<u8>,
        amount: u64,
        fee: u64,
        forced_exit: bool,
    ) -> Result<Transaction, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::BuildAndSubmitPegOut {
            seed,
            l1_script_pubkey,
            amount,
            fee,
            forced_exit,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn list_pegouts(&self, from_height: u64) -> Result<Vec<PegOutReceipt>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::ListPegOuts { from_height, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Peg-Out proof whose epoch chain starts at `from_epoch` (the epoch the verifier trusts;
    /// `None` = the genesis committee).
    /// Peg-Out burn proof. On a network with anchor keys it is linked to the first L1-anchored
    /// block at or above the burn (R6b), or fails with `PegOutProofPending` until that anchor
    /// is mature; `allow_unanchored` exports it without the link (inspection only).
    pub async fn get_pegout_proof(
        &self,
        l2_txid: Hash256,
        l2_vout: u32,
        from_epoch: Option<u32>,
        allow_unanchored: bool,
    ) -> Result<Option<PegOutBurnProof>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetPegOutProof {
            l2_txid,
            l2_vout,
            from_epoch,
            allow_unanchored,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn build_anchor_commitment(
        &self,
        height: Option<u64>,
    ) -> Result<L2AnchorCommitment, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::BuildAnchorCommitment { height, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Builds the commitment on the actor, runs the signing round and the broadcast on a
    /// blocking thread (remote signers take up to the round timeout, R8b) and records the
    /// anchor. The record carries the commitment actually anchored (`QTRX` when a `QTRZ`
    /// did not gather the threshold).
    pub async fn publish_l1_anchor(
        &self,
        height: Option<u64>,
    ) -> Result<L1AnchorRecord, NodeError> {
        let _one_at_a_time = self.anchor_lock.lock().await;
        let commitment = self.build_anchor_commitment(height).await?;
        let settlement = self.l1_settlement.clone();
        let source = HandleEpochProofs {
            handle: self.clone(),
            rt: tokio::runtime::Handle::current(),
        };
        let span = tracing::info_span!("node.publish_l1_anchor", l2_height = commitment.l2_height);
        let record = tokio::task::spawn_blocking(move || {
            let _entered = span.enter();
            settlement.publish_anchor_commitment(&commitment, &source)
        })
        .await
        .map_err(|e| SettlementError::Connector(format!("anchor task: {e}")))??;
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::SaveL1Anchor {
            record: Box::new(record.clone()),
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)??;
        Ok(record)
    }

    /// Rules 3–5 of an anchor signer's policy on this node (`POST /anchoring/check`, R8b).
    pub async fn check_anchor_request(
        &self,
        req: AnchorCheckRequest,
    ) -> Result<Result<(), AnchorRefusal>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::CheckAnchorRequest {
            req: Box::new(req),
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    /// Persisted epoch proofs with `after < end_height <= up_to`, ascending.
    pub async fn zk_epoch_proofs_ending_in(
        &self,
        after: u64,
        up_to: u64,
    ) -> Result<Vec<ZkEpochProof>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::ZkEpochProofsEndingIn {
            after,
            up_to,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    /// Anchor keys in force, recoveries applied and quarantined anchors (R7).
    pub async fn anchoring_status(&self) -> Result<AnchoringStatus, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetAnchoring { reply }).await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    pub async fn list_l1_anchors(&self) -> Result<Vec<L1AnchorRecord>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::ListL1Anchors { reply }).await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn apply_remote_block(&self, package: BlockPackage) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::ApplyBlockPackage {
            package,
            broadcast: false,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn apply_compact_block(
        &self,
        compact: CompactBlock,
    ) -> Result<CompactBlockOutcome, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::ApplyCompactBlock { compact, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn complete_compact_block(
        &self,
        block_hash: Hash256,
        txs: Vec<(u32, Transaction)>,
    ) -> Result<bool, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::CompletePendingCompactBlock {
            block_hash,
            txs,
            reply,
        })
        .await?;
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
        self.send_cmd(NodeCommand::ProduceBlock {
            reward_to,
            extra_txs,
            voters,
            anchor_txid,
            max_txs,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn build_candidate_package(
        &self,
        reward_to: Option<Hash256>,
        anchor_txid: Hash256,
        max_txs: usize,
    ) -> Result<BlockPackage, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::BuildCandidatePackage {
            reward_to,
            anchor_txid,
            max_txs,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn validate_candidate_package(
        &self,
        package: BlockPackage,
    ) -> Result<Hash256, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::ValidateCandidatePackage { package, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Matured L1 Peg-Ins (per this node's own L1 view) inside the window `package` claims
    /// (`(tip.l1_anchor_height, header.l1_anchor_height]`) that it does *not* mint. A non-empty
    /// result means the block censors deposits. Answered from the background L1 snapshot (no
    /// I/O); `None` when that view is unavailable or stale. Validator policy, not consensus:
    /// L1 views may differ slightly between nodes.
    pub async fn missing_matured_pegins(
        &self,
        package: BlockPackage,
    ) -> Result<Option<Vec<BitcoinL1Origin>>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::MissingMaturedPegins { package, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    pub async fn commit_bft_block(&self, package: BlockPackage) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::CommitBftBlock { package, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Validates a fully approved committee update against the latest committee and adds it to
    /// the pool; `Ok(true)` when it is new (and was announced for gossip).
    pub async fn submit_committee_update(
        &self,
        update: CommitteeUpdate,
    ) -> Result<bool, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::SubmitCommitteeUpdate {
            update: Box::new(update),
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// The chain's committee epochs (current, pending and past).
    pub async fn committee_schedule(&self) -> Result<CommitteeSchedule, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetCommitteeSchedule { reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    /// Committee that signs the block at `height`.
    pub async fn committee_at(&self, height: u64) -> Result<CommitteeConfig, NodeError> {
        Ok(self.committee_schedule().await?.at(height).clone())
    }

    /// The approved update waiting to be included, if any.
    pub async fn pending_committee_update(&self) -> Result<Option<CommitteeUpdate>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetPendingCommitteeUpdate { reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    /// Validates a fully signed vault update against the current vaults and committee and adds
    /// it to the pool; `Ok(true)` when it is new.
    pub async fn submit_vault_update(&self, update: VaultUpdate) -> Result<bool, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::SubmitVaultUpdate {
            update: Box::new(update),
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// The chain's Peg-In vaults, the pooled update and what signers need to build one.
    pub async fn vaults(&self) -> Result<VaultsSnapshot, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetVaults { reply }).await?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    pub async fn rollback_tip(&self) -> Result<UndoData, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::RollbackTip { reply }).await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_zk_proof(&self, height: u64) -> Result<Option<ZkBlockProof>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetZkProof { height, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn save_zk_proof(&self, height: u64, proof: ZkBlockProof) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::SaveZkProof {
            height,
            proof,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Acquires the single-flight proving gate while tracking queue depth and wait time.
    async fn acquire_zk_gate(
        &self,
        kind: ZkKind,
    ) -> Result<tokio::sync::SemaphorePermit<'_>, NodeError> {
        let waiter = GateWaiterGuard::new(self.metrics.clone());
        let started = Instant::now();
        let permit = self
            .zk_prove_gate
            .acquire()
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        drop(waiter);
        self.metrics
            .record_zk_gate_wait(kind, started.elapsed().as_secs_f64());
        Ok(permit)
    }

    fn note_zk_cache_hit(&self, kind: ZkKind, covered_height: u64) {
        self.metrics.record_zk_proof(kind, ZkResult::CacheHit, None);
        self.metrics.set_zk_last_proven_height(kind, covered_height);
    }

    fn note_zk_proof_error(&self, kind: ZkKind, err: &NodeError) {
        let reason = match err {
            NodeError::ZkProver(z) => Some(ZkReason::from_error(z)),
            _ => None,
        };
        self.metrics.record_zk_proof(kind, ZkResult::Error, reason);
        tracing::debug!(error = %err, kind = kind.as_str(), "zk proof request failed");
    }

    /// Runs a CPU-bound verification on the blocking pool, preserving the current span and
    /// recording `valid` / `invalid` / `error` outcomes (including failures).
    async fn run_zk_verification<F>(&self, kind: ZkKind, job: F) -> Result<(), NodeError>
    where
        F: FnOnce() -> Result<(), ZkProverError> + Send + 'static,
    {
        let blocking_span = tracing::Span::current();
        let started = Instant::now();
        let joined = tokio::task::spawn_blocking(move || blocking_span.in_scope(job)).await;
        let res = match joined {
            Ok(r) => r,
            Err(e) => Err(ZkProverError::Proving(format!(
                "verifier worker failed: {e}"
            ))),
        };
        let secs = started.elapsed().as_secs_f64();
        match res {
            Ok(()) => {
                self.metrics
                    .record_zk_verification(kind, ZkResult::Valid, None, secs);
                self.metrics.record_zk_verify(secs);
                Ok(())
            }
            Err(e) => {
                let (result, reason) = ZkReason::verification_outcome(&e);
                self.metrics
                    .record_zk_verification(kind, result, Some(reason), secs);
                tracing::debug!(error = %e, kind = kind.as_str(), "zk verification rejected");
                Err(e.into())
            }
        }
    }

    /// Generates (or loads cached) Plonky3 STARK validity proof for `height` on a blocking worker pool.
    pub async fn prove_block_at_height(&self, height: u64) -> Result<ZkBlockProof, NodeError> {
        let span = tracing::info_span!(
            "zk.block.prove",
            height,
            cache_hit = tracing::field::Empty,
            trace_rows = tracing::field::Empty,
            proof_bytes = tracing::field::Empty
        );
        let res = self
            .prove_block_inner(height, &span)
            .instrument(span.clone())
            .await;
        if let Err(ref e) = res {
            self.note_zk_proof_error(ZkKind::Block, e);
        }
        res
    }

    async fn prove_block_inner(
        &self,
        height: u64,
        span: &tracing::Span,
    ) -> Result<ZkBlockProof, NodeError> {
        if height == 0 {
            return Err(ZkProverError::InvalidWitness(
                "cannot prove genesis block (height 0)".into(),
            )
            .into());
        }
        let pkg = self
            .get_block_package(height)
            .await?
            .ok_or(ZkProverError::BlockNotFound(height))?;
        if pkg.block.header.height == 0 {
            return Err(ZkProverError::InvalidWitness(
                "cannot prove genesis block (height 0)".into(),
            )
            .into());
        }
        let expected_hash = pkg.block.hash();
        if let Some(existing) = self.get_zk_proof(height).await?
            && existing.public_inputs.block_hash == expected_hash
        {
            span.record("cache_hit", true);
            self.note_zk_cache_hit(ZkKind::Block, height);
            return Ok(existing);
        }
        let prover = self.zk_prover.clone().ok_or(ZkProverError::NotConfigured(
            "pass --zk-prover to enable Plonky3 STARK proving",
        ))?;

        let _permit = self.acquire_zk_gate(ZkKind::Block).await?;

        // Re-check persisted cache inside the single-flight gate to coalesce concurrent callers.
        if let Some(existing) = self.get_zk_proof(height).await?
            && existing.public_inputs.block_hash == expected_hash
        {
            span.record("cache_hit", true);
            self.note_zk_cache_hit(ZkKind::Block, height);
            return Ok(existing);
        }
        span.record("cache_hit", false);

        let _inflight = ProverInflightGuard::new(self.metrics.clone(), ZkKind::Block);
        let blocking_span = tracing::Span::current();
        let start = Instant::now();
        let proof = tokio::task::spawn_blocking(move || {
            blocking_span.in_scope(|| {
                let witness = extract_verified_block_witness(&pkg)?;
                prover.prove_block(&witness)
            })
        })
        .await
        .map_err(|e| ZkProverError::Proving(format!("prover worker failed: {e}")))??;

        let elapsed = start.elapsed().as_secs_f64();
        span.record("trace_rows", u64::from(proof.trace_rows));
        span.record("proof_bytes", proof.proof_bytes.len() as u64);
        self.metrics
            .record_zk_prove(elapsed, proof.proof_bytes.len() as u64);
        self.metrics
            .record_zk_proof(ZkKind::Block, ZkResult::Generated, None);
        self.metrics
            .record_zk_trace_rows(ZkKind::Block, u64::from(proof.trace_rows));
        self.save_zk_proof(height, proof.clone()).await?;
        self.metrics
            .set_zk_last_proven_height(ZkKind::Block, height);
        Ok(proof)
    }

    /// Cryptographically verifies a Plonky3 STARK block proof in `spawn_blocking`.
    pub async fn verify_zk_proof(&self, proof: ZkBlockProof) -> Result<(), NodeError> {
        let prover = self
            .zk_prover
            .clone()
            .unwrap_or_else(|| Arc::new(Plonky3BlockProver::new()));
        let span = tracing::info_span!("zk.block.verify", height = proof.public_inputs.height);
        self.run_zk_verification(ZkKind::Block, move || prover.verify_block(&proof))
            .instrument(span)
            .await
    }

    pub fn zk_epoch_blocks(&self) -> u64 {
        self.zk_epoch_blocks
    }

    pub async fn get_zk_state_root(
        &self,
        height: u64,
    ) -> Result<Option<ZkAccumulatorState>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetZkStateRoot { height, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_zk_epoch_proof(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> Result<Option<ZkEpochProof>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::GetZkEpochProof {
            start_height,
            end_height,
            reply,
        })
        .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn save_zk_epoch_proof(&self, proof: ZkEpochProof) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::SaveZkEpochProof { proof, reply })
            .await?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    /// Generates (or loads cached) a Marco 4B Plonky3 STARK proof covering `[start_height..=end_height]`.
    pub async fn prove_epoch(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> Result<ZkEpochProof, NodeError> {
        let span = tracing::info_span!(
            "zk.epoch.prove",
            start_height,
            end_height,
            cache_hit = tracing::field::Empty,
            trace_rows = tracing::field::Empty,
            proof_bytes = tracing::field::Empty
        );
        let res = self
            .prove_epoch_inner(start_height, end_height, &span)
            .instrument(span.clone())
            .await;
        if let Err(ref e) = res {
            self.note_zk_proof_error(ZkKind::Epoch, e);
        }
        res
    }

    async fn prove_epoch_inner(
        &self,
        start_height: u64,
        end_height: u64,
        span: &tracing::Span,
    ) -> Result<ZkEpochProof, NodeError> {
        if start_height == 0 || end_height < start_height {
            return Err(ZkProverError::InvalidWitness(format!(
                "invalid epoch range {start_height}..={end_height}"
            ))
            .into());
        }
        let count = end_height - start_height + 1;
        if count > MAX_ZK_EPOCH_BLOCKS as u64 {
            return Err(ZkProverError::InvalidWitness(format!(
                "epoch range {start_height}..={end_height} ({count} blocks) exceeds max {MAX_ZK_EPOCH_BLOCKS}"
            ))
            .into());
        }
        let end_pkg = self
            .get_block_package(end_height)
            .await?
            .ok_or(ZkProverError::BlockNotFound(end_height))?;
        let expected_last_hash = end_pkg.block.hash();

        if let Some(existing) = self.get_zk_epoch_proof(start_height, end_height).await?
            && existing.public_inputs.last_block_hash == expected_last_hash
        {
            span.record("cache_hit", true);
            self.note_zk_cache_hit(ZkKind::Epoch, end_height);
            return Ok(existing);
        }

        let prover = self.zk_prover.clone().ok_or(ZkProverError::NotConfigured(
            "pass --zk-prover to enable Plonky3 STARK epoch proving",
        ))?;

        let _permit = self.acquire_zk_gate(ZkKind::Epoch).await?;

        if let Some(existing) = self.get_zk_epoch_proof(start_height, end_height).await?
            && existing.public_inputs.last_block_hash == expected_last_hash
        {
            span.record("cache_hit", true);
            self.note_zk_cache_hit(ZkKind::Epoch, end_height);
            return Ok(existing);
        }
        span.record("cache_hit", false);

        let (reply, rx) = oneshot::channel();
        self.send_cmd(NodeCommand::BuildZkEpochWitness {
            start_height,
            end_height,
            reply,
        })
        .await?;
        let witness = rx.await.map_err(|_| NodeError::ActorClosed)??;

        let _inflight = ProverInflightGuard::new(self.metrics.clone(), ZkKind::Epoch);
        let blocking_span = tracing::Span::current();
        let start = Instant::now();
        let proof = tokio::task::spawn_blocking(move || {
            blocking_span.in_scope(|| prover.prove_epoch(&witness))
        })
        .await
        .map_err(|e| ZkProverError::Proving(format!("epoch prover worker failed: {e}")))??;

        let elapsed = start.elapsed().as_secs_f64();
        span.record("trace_rows", u64::from(proof.trace_rows));
        span.record("proof_bytes", proof.proof_bytes.len() as u64);
        self.metrics
            .record_zk_epoch_prove(elapsed, proof.proof_bytes.len() as u64);
        self.metrics
            .record_zk_proof(ZkKind::Epoch, ZkResult::Generated, None);
        self.metrics
            .record_zk_trace_rows(ZkKind::Epoch, u64::from(proof.trace_rows));
        self.save_zk_epoch_proof(proof.clone()).await?;
        self.metrics
            .set_zk_last_proven_height(ZkKind::Epoch, end_height);
        Ok(proof)
    }

    /// Cryptographically verifies a Marco 4B Plonky3 STARK epoch proof in `spawn_blocking`.
    pub async fn verify_zk_epoch_proof(&self, proof: ZkEpochProof) -> Result<(), NodeError> {
        let prover = self
            .zk_prover
            .clone()
            .unwrap_or_else(|| Arc::new(Plonky3BlockProver::new()));
        let span = tracing::info_span!(
            "zk.epoch.verify",
            start_height = proof.public_inputs.start_height,
            end_height = proof.public_inputs.end_height
        );
        self.run_zk_verification(ZkKind::Epoch, move || prover.verify_epoch(&proof))
            .instrument(span)
            .await
    }

    /// Gracefully shuts down the `NodeActor` thread and waits until `redb` lock is released.
    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.send_cmd(NodeCommand::Shutdown { reply }).await.is_ok() {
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
    schedule: CommitteeSchedule,
    rotation: RotationParams,
    peer_verifier: Arc<dyn PeerSignatureVerifier>,
    /// Approved committee update waiting for inclusion (at most one).
    pending_update: Option<CommitteeUpdate>,
    vaults: VaultSchedule,
    vault_rotation: VaultRotationParams,
    btc_network: crate::adapters::bitcoin_taproot::BitcoinNetwork,
    /// Signed vault update waiting for inclusion (at most one).
    pending_vault_update: Option<VaultUpdate>,
    /// Vault scripts last handed to the L1 observer.
    watched_vault_scripts: Vec<Vec<u8>>,
    /// Deposits already reported as paying a vault closed at their height (alert once).
    alerted_vault_deposits: std::cell::RefCell<HashSet<(Hash256, u32)>>,
    mempool: Mempool,
    bridge: Option<BridgeService>,
    zk_tree: Option<Poseidon2UtxoTree>,
    l1_settlement: Arc<dyn L1Settlement>,
    pending_compact: HashMap<Hash256, CompactBlock>,
    pending_compact_order: VecDeque<Hash256>,
    block_hash_index: HashMap<Hash256, u64>,
    /// Earliest authorized L1 anchor per height plus checkpoints (R6).
    anchors: AnchorIndex,
    /// Position in the settlement's anchor log already merged into `anchors`.
    anchor_cursor: usize,
    /// Position in the settlement's recovery log already merged.
    recovery_cursor: usize,
    /// Mature recovery transactions seen (applied or not; the epochs decide).
    recoveries: Vec<RecoveryRecord>,
    /// Bitcoin tip when this node last became live (initial anchor scan done and recent tip);
    /// only anchors mined after it may be quarantined. `None` while not live.
    live_since_l1: Option<u64>,
    anchor_live_window_secs: u64,
    anchoring: AnchoringRules,
    /// Lowest height where an anchor contradicts the local chain.
    anchor_conflict: Option<AnchorConflictInfo>,
    /// The gap warning was logged and the gap has not halved since.
    anchor_gap_alerted: bool,
    events: broadcast::Sender<NodeEvent>,
    metrics: Arc<QtreexoMetrics>,
}

impl NodeActor {
    fn mode_label(&self) -> &'static str {
        match self.mode {
            NodeMode::Bridge => "bridge",
            NodeMode::Validator => "validator",
        }
    }

    fn refresh_chain_gauges(&self) {
        let utxos = self.store.utxo_count().unwrap_or(0);
        self.metrics.set_chain_gauges(
            self.mode_label(),
            self.tip.height,
            utxos,
            self.mempool.len() as u64,
            self.tip.l1_anchor_height,
        );
        if let Some(ref zk_tree) = self.zk_tree {
            self.metrics
                .set_zk_accumulator_leaves(zk_tree.next_leaf_index());
            self.metrics
                .set_zk_accumulator_live_utxos(zk_tree.live_utxo_count() as u64);
        }
    }

    fn handle_command(&mut self, cmd: NodeCommand) -> Option<oneshot::Sender<()>> {
        match cmd {
            NodeCommand::GetStatus { reply } => {
                // An idle node still notices late anchors (`/health` is polled).
                self.refresh_anchor_index();
                let res = (|| -> Result<NodeStatus, NodeError> {
                    let utxo_count = self.store.utxo_count()?;
                    let latest_txid = self.l1_settlement.latest_anchor_txid();
                    let latest_bitcoin_anchor_txid = if latest_txid != [0u8; 32] {
                        hex::encode(latest_txid)
                    } else if let Some(rec) = self.store.latest_l1_anchor()? {
                        hex::encode(rec.bitcoin_txid)
                    } else {
                        hex::encode([0u8; 32])
                    };
                    Ok(NodeStatus {
                        mode: self.mode,
                        chain_id: self.chain_id,
                        height: self.tip.height,
                        tip_hash: hex::encode(self.tip.tip_hash),
                        tip_timestamp: self.tip.tip_timestamp,
                        utxo_count,
                        mempool_size: self.mempool.len(),
                        committee_size: self.current_committee().members.len(),
                        committee_quorum: self.current_committee().quorum_threshold,
                        l1_anchor_height: self.tip.l1_anchor_height,
                        latest_bitcoin_anchor_txid,
                        anchored_height: self.anchors.latest_anchored_height(),
                        anchor_conflict: self.anchor_conflict.clone(),
                        anchor_ahead_of_tip: self.anchor_ahead_of_tip(),
                    })
                })();
                let _ = reply.send(res);
            }
            NodeCommand::GetBlockPackage { height, reply } => {
                let _ = reply.send(
                    self.store
                        .get_block_package(height)
                        .map_err(NodeError::from),
                );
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
                let res = self.store.get_utxos_by_pk_hash(&pk_hash).map(|coins| {
                    let utxos: Vec<WalletUtxo> = coins
                        .into_iter()
                        .map(|(outpoint, entry)| WalletUtxo {
                            spent_in_mempool: self.mempool.is_outpoint_spent(&outpoint),
                            outpoint,
                            entry,
                        })
                        .collect();
                    let sum = |pred: fn(&WalletUtxo) -> bool| {
                        utxos
                            .iter()
                            .filter(|u| pred(u))
                            .fold(0u64, |acc, u| acc.saturating_add(u.entry.value))
                    };
                    BalanceInfo {
                        address: hex::encode(pk_hash),
                        confirmed: sum(|_| true),
                        spendable: sum(|u| !u.spent_in_mempool),
                        pending_incoming: self.mempool.pending_incoming(&pk_hash),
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
            NodeCommand::BuildAndSubmitPegOut {
                seed,
                l1_script_pubkey,
                amount,
                fee,
                forced_exit,
                reply,
            } => {
                let res =
                    self.build_and_submit_pegout(&seed, l1_script_pubkey, amount, fee, forced_exit);
                let _ = reply.send(res);
            }
            NodeCommand::ListPegOuts { from_height, reply } => {
                let _ = reply.send(
                    self.store
                        .list_pegouts(from_height)
                        .map_err(NodeError::from),
                );
            }
            NodeCommand::GetPegOutProof {
                l2_txid,
                l2_vout,
                from_epoch,
                allow_unanchored,
                reply,
            } => {
                self.refresh_anchor_index();
                let _ = reply.send(self.get_pegout_proof(
                    l2_txid,
                    l2_vout,
                    from_epoch,
                    allow_unanchored,
                ));
            }
            NodeCommand::BuildAnchorCommitment { height, reply } => {
                let _ = reply.send(self.build_anchor_commitment(height));
            }
            NodeCommand::CheckAnchorRequest { req, reply } => {
                let _ = reply.send(self.check_anchor_request(&req));
            }
            NodeCommand::ZkEpochProofsEndingIn {
                after,
                up_to,
                reply,
            } => {
                let proofs = self
                    .store
                    .zk_epoch_proofs_ending_in(after, up_to)
                    .unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "reading epoch proofs failed");
                        Vec::new()
                    });
                let _ = reply.send(proofs);
            }
            NodeCommand::SaveL1Anchor { record, reply } => {
                let res = self.store.save_l1_anchor(&record).map_err(NodeError::from);
                self.metrics
                    .set_l1_anchor_height(self.l1_settlement.current_l1_height());
                let _ = reply.send(res);
            }
            NodeCommand::GetAnchoring { reply } => {
                self.refresh_anchor_index();
                let _ = reply.send(self.anchoring_status());
            }
            NodeCommand::ListL1Anchors { reply } => {
                let _ = reply.send(self.store.list_l1_anchors().map_err(NodeError::from));
            }
            NodeCommand::ApplyBlockPackage {
                package,
                broadcast,
                reply,
            } => {
                let res = self.apply_package(package, broadcast, "sync");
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
            NodeCommand::SubmitCommitteeUpdate { update, reply } => {
                let res = self.submit_committee_update(*update);
                let _ = reply.send(res);
            }
            NodeCommand::GetCommitteeSchedule { reply } => {
                let _ = reply.send(self.schedule.clone());
            }
            NodeCommand::GetPendingCommitteeUpdate { reply } => {
                let _ = reply.send(self.pending_update.clone());
            }
            NodeCommand::SubmitVaultUpdate { update, reply } => {
                let res = self.submit_vault_update(*update);
                let _ = reply.send(res);
            }
            NodeCommand::GetVaults { reply } => {
                let _ = reply.send(self.vaults_snapshot());
            }
            NodeCommand::MissingMaturedPegins { package, reply } => {
                let res = self.missing_matured_pegins(&package.block);
                let _ = reply.send(res);
            }
            NodeCommand::CommitBftBlock { package, reply } => {
                let res = if package.block.header.height <= self.tip.height {
                    Ok(())
                } else {
                    self.apply_package(package, true, "bft")
                };
                let _ = reply.send(res);
            }
            NodeCommand::RollbackTip { reply } => {
                let res = self.rollback_tip();
                let _ = reply.send(res);
            }
            NodeCommand::GetZkProof { height, reply } => {
                let res = self.store.get_zk_proof(height).map_err(NodeError::from);
                let _ = reply.send(res);
            }
            NodeCommand::SaveZkProof {
                height,
                proof,
                reply,
            } => {
                let res = (|| -> Result<(), NodeError> {
                    let Some(pkg) = self.store.get_block_package(height)? else {
                        return Err(ZkProverError::BlockNotFound(height).into());
                    };
                    let hdr = &pkg.block.header;
                    let pis = &proof.public_inputs;
                    if pis.height != height
                        || hdr.height != height
                        || pis.block_hash != pkg.block.hash()
                        || pis.prev_block_hash != hdr.prev_block_hash
                        || pis.merkle_root != hdr.merkle_root
                        || pis.utreexo_root_hash != hdr.utreexo_root_hash
                        || pis.l1_anchor_height != hdr.l1_anchor_height
                        || pis.block_subsidy != block_subsidy(height)
                    {
                        return Err(ZkProverError::InvalidWitness(format!(
                            "zk proof public header mismatch at height {height}"
                        ))
                        .into());
                    }
                    self.store.save_zk_proof(height, &proof)?;
                    Ok(())
                })();
                let _ = reply.send(res);
            }
            NodeCommand::GetZkStateRoot { height, reply } => {
                let res = self.get_zk_state_root_at(height);
                let _ = reply.send(res);
            }
            NodeCommand::BuildZkEpochWitness {
                start_height,
                end_height,
                reply,
            } => {
                let res = self.build_zk_epoch_witness(start_height, end_height);
                let _ = reply.send(res);
            }
            NodeCommand::GetZkEpochProof {
                start_height,
                end_height,
                reply,
            } => {
                let res = self
                    .store
                    .get_zk_epoch_proof(start_height, end_height)
                    .map_err(NodeError::from);
                let _ = reply.send(res);
            }
            NodeCommand::SaveZkEpochProof { proof, reply } => {
                let res = self.validate_and_save_zk_epoch_proof(proof);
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
            .servable_height()
            .min(self.tip.height)
            .min(start.saturating_add(max_blocks as u64).saturating_sub(1));
        for h in start..=end {
            if let Some(pkg) = self.store.get_block_package(h)? {
                out.push(pkg);
            }
        }
        Ok(out)
    }

    /// Highest height this node serves to syncing peers: never a history a checkpoint or an
    /// enforced anchor contradicts. A conflict that rests only on quarantined anchors (a
    /// poisoning the live network passed) does not stop sync, so a validator that was offline
    /// can catch up once its operator quarantines the same anchors (PROTOCOL.md §4.5).
    fn servable_height(&self) -> u64 {
        let Some(conflict) = &self.anchor_conflict else {
            return self.tip.height;
        };
        let contradicted = |h: u64| {
            self.anchors
                .expected_enforced(h)
                .is_some_and(|e| self.block_hash_index.get(&e.block_hash) != Some(&h))
        };
        let mut heights: Vec<u64> = self
            .anchors
            .checkpoints()
            .keys()
            .copied()
            .chain(self.anchors.anchors().map(|a| a.l2_height))
            .filter(|h| (conflict.height..=self.tip.height).contains(h))
            .collect();
        heights.sort_unstable();
        heights
            .into_iter()
            .find(|&h| contradicted(h))
            .map_or(self.tip.height, |h| h - 1)
    }

    fn submit_transaction(
        &mut self,
        tx: Transaction,
        broadcast: bool,
    ) -> Result<Hash256, NodeError> {
        let _span = tracing::info_span!(
            "node.submit_transaction",
            mode = self.mode_label(),
            broadcast
        )
        .entered();
        let txid = match self.mode {
            NodeMode::Bridge => {
                let bridge_ref = self.bridge.as_ref();
                let store_ref = &self.store;
                let filter = bridge_ref.map(|b| move |op: &OutPoint| b.contains_utxo_fast(op));
                let lookup = |op: &OutPoint| store_ref.get_utxo(op).ok().flatten();
                self.mempool.insert_at_height(
                    tx.clone(),
                    self.chain_id,
                    self.tip.height + 1,
                    filter,
                    lookup,
                )?
            }
            NodeMode::Validator => {
                // Stateless Validator has no UTXO_TABLE; caches tx for Compact Block Relay.
                self.mempool
                    .insert_for_compact_relay(tx.clone(), self.chain_id)?
            }
        };

        self.metrics
            .set_mempool_size(self.mode_label(), self.mempool.len() as u64);
        if broadcast {
            let trace_ctx = WireTraceContext::from_current_span();
            let _ = self.events.send(NodeEvent::NewTransaction(tx, trace_ctx));
        }
        Ok(txid)
    }

    /// Builds, signs (shared [`build_signed_transfer`]) and submits a transaction from
    /// `seed`'s coins, skipping outpoints already spent in the mempool.
    fn build_and_sign_and_submit(
        &mut self,
        seed: &MlDsaSecretSeed,
        outputs: Vec<TxOut>,
        fee: u64,
    ) -> Result<Transaction, NodeError> {
        let sender_pk_hash = seed.public_key().to_pubkey_hash();
        let owned: Vec<(OutPoint, UtxoEntry)> = self
            .store
            .get_utxos_by_pk_hash(&sender_pk_hash)?
            .into_iter()
            .filter(|(op, _)| !self.mempool.is_outpoint_spent(op))
            .collect();
        let tx =
            build_signed_transfer(self.chain_id, seed, owned, outputs, fee).map_err(
                |e| match e {
                    DomainError::InsufficientBalance { available, needed } => {
                        NodeError::InsufficientBalance { available, needed }
                    }
                    other => NodeError::Domain(other),
                },
            )?;
        self.submit_transaction(tx.clone(), true)?;
        Ok(tx)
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
        let outputs = vec![TxOut::standard(amount, recipient_pk_hash)];
        self.build_and_sign_and_submit(seed, outputs, fee)
    }

    fn build_and_submit_pegout(
        &mut self,
        seed: &MlDsaSecretSeed,
        l1_script_pubkey: Vec<u8>,
        amount: u64,
        fee: u64,
        forced_exit: bool,
    ) -> Result<Transaction, NodeError> {
        if self.mode != NodeMode::Bridge {
            return Err(NodeError::BridgeModeRequired);
        }
        if amount < MIN_PEGOUT_SATS {
            return Err(NodeError::InvalidPegOut(format!(
                "peg-out amount {amount} sats is below dust minimum {MIN_PEGOUT_SATS} sats"
            )));
        }
        if l1_script_pubkey.len() < MIN_L1_SCRIPT_PUBKEY_LEN
            || l1_script_pubkey.len() > MAX_L1_SCRIPT_PUBKEY_LEN
        {
            return Err(NodeError::InvalidPegOut(format!(
                "L1 script_pubkey length {} must be within {}..={} bytes",
                l1_script_pubkey.len(),
                MIN_L1_SCRIPT_PUBKEY_LEN,
                MAX_L1_SCRIPT_PUBKEY_LEN
            )));
        }
        let outputs = vec![TxOut::pegout(amount, l1_script_pubkey, forced_exit)];
        self.build_and_sign_and_submit(seed, outputs, fee)
    }

    fn get_pegout_proof(
        &self,
        l2_txid: Hash256,
        l2_vout: u32,
        from_epoch: Option<u32>,
        allow_unanchored: bool,
    ) -> Result<Option<PegOutBurnProof>, NodeError> {
        let Some(receipt) = self.store.find_pegout(&l2_txid, l2_vout)? else {
            return Ok(None);
        };
        let Some(pkg) = self.store.get_block_package(receipt.l2_block_height)? else {
            return Ok(None);
        };
        let mut found_idx = None;
        for (idx, tx) in pkg.block.transactions.iter().enumerate() {
            if tx.txid()? == l2_txid {
                found_idx = Some(idx);
                break;
            }
        }
        let Some(tx_index) = found_idx else {
            return Ok(None);
        };
        let committee = self.committee_for_block(&pkg.block.header)?;
        let epoch_chain = self.epoch_chain(from_epoch.unwrap_or(0), committee.epoch().epoch)?;
        let proof = PegOutBurnProof::build_from_block(&pkg.block, &committee, tx_index, l2_vout)?
            .with_epoch_chain(epoch_chain);
        if allow_unanchored || !self.anchoring.enforced() {
            return Ok(Some(proof));
        }
        Ok(Some(proof.with_anchor_link(self.anchor_link_for(
            receipt.l2_block_height,
            pkg.block.hash(),
        )?)))
    }

    /// Headers from the burn block to the first L1-anchored block at or above it (R6b).
    fn anchor_link_for(
        &self,
        burn_height: u64,
        burn_hash: Hash256,
    ) -> Result<AnchorLink, NodeError> {
        let pending = |reason: String| NodeError::PegOutProofPending {
            burn_height,
            anchored_height: self.anchors.latest_anchored_height(),
            reason,
        };
        let anchor = *self.anchors.first_anchor_from(burn_height).ok_or_else(|| {
            pending(format!(
                "no authorized L1 anchor with {MIN_L1_CONFIRMATIONS} confirmations at or above \
                 L2 height {burn_height} yet"
            ))
        })?;
        if let Some(c) = &self.anchor_conflict
            && c.height <= anchor.l2_height
        {
            return Err(NodeError::PegOutProofConflict { height: c.height });
        }
        let Some(len) = anchor_link_len(burn_height, anchor.l2_height) else {
            return Err(pending(format!(
                "the next anchored height {} is {} blocks after the burn (limit \
                 {MAX_ANCHOR_LINK_HEADERS})",
                anchor.l2_height,
                anchor.l2_height - burn_height
            )));
        };
        if anchor.l2_height > self.tip.height {
            return Err(pending(format!(
                "this node has not synced up to the anchored height {}",
                anchor.l2_height
            )));
        }
        let mut headers = Vec::with_capacity(len);
        for h in burn_height + 1..=anchor.l2_height {
            let pkg = self.store.get_block_package(h)?.ok_or_else(|| {
                NodeError::Repository(RepositoryError::Backend(format!(
                    "block {h} missing below the tip"
                )))
            })?;
            headers.push(pkg.block.header);
        }
        // With no headers the anchored block is the burn block itself.
        let reached = headers.last().map_or(burn_hash, |h| h.hash());
        if reached != anchor.l2_block_hash {
            return Err(NodeError::PegOutProofConflict {
                height: anchor.l2_height,
            });
        }
        Ok(AnchorLink {
            headers,
            l1_txid: anchor.l1_txid,
            l1_block_height: anchor.l1_height,
        })
    }

    /// Transitions `from -> from + 1 -> ... -> to`, each with the block that included it.
    fn epoch_chain(&self, from: u32, to: u32) -> Result<Vec<CommitteeTransition>, NodeError> {
        if from > to {
            return Err(NodeError::InvalidPegOut(format!(
                "from_epoch {from} is after epoch {to}, which signed the burn block"
            )));
        }
        let steps = (to - from) as usize;
        if steps > MAX_EPOCH_CHAIN_STEPS {
            return Err(NodeError::InvalidPegOut(format!(
                "epoch chain {from}..{to} has {steps} steps, above the limit \
                 {MAX_EPOCH_CHAIN_STEPS}; request it from a more recent from_epoch"
            )));
        }
        let mut chain = Vec::with_capacity(steps);
        for epoch in from + 1..=to {
            let config = self
                .schedule
                .epochs()
                .get(epoch as usize)
                .filter(|c| c.epoch().epoch == epoch)
                .ok_or(DomainError::InvalidCommitteeConfig(
                    "committee epoch missing from the schedule",
                ))?;
            let inclusion_height = config
                .epoch()
                .activation_height
                .checked_sub(self.rotation.activation_delay)
                .ok_or(DomainError::ArithmeticOverflow)?;
            let pkg = self.store.get_block_package(inclusion_height)?.ok_or(
                DomainError::InvalidCommitteeConfig("inclusion block of a committee epoch missing"),
            )?;
            let step = CommitteeTransition::from_inclusion_block(&pkg.block)?;
            if step.update.new_epoch != epoch
                || step.update.activation_height != config.epoch().activation_height
            {
                return Err(DomainError::InvalidCommitteeConfig(
                    "stored inclusion block does not schedule the expected epoch",
                )
                .into());
            }
            chain.push(step);
        }
        Ok(chain)
    }

    /// Committee that signed a stored block: the one in force, or a persisted older epoch.
    fn committee_for_block(&self, header: &BlockHeader) -> Result<CommitteeConfig, NodeError> {
        let in_schedule = self.schedule.at(header.height);
        if header.committee_hash == in_schedule.committee_hash {
            return Ok(in_schedule.clone());
        }
        if let Some(epoch) = self.store.committee_epoch_at(header.height)? {
            let c = CommitteeConfig::from_epoch(self.chain_id, epoch)?;
            if c.committee_hash == header.committee_hash {
                return Ok(c);
            }
        }
        Err(DomainError::CommitteeHashMismatch {
            expected: hex::encode(header.committee_hash),
            actual: hex::encode(in_schedule.committee_hash),
        }
        .into())
    }

    fn build_anchor_commitment(
        &self,
        height: Option<u64>,
    ) -> Result<L2AnchorCommitment, NodeError> {
        let target_h = height.unwrap_or(self.tip.height);
        if target_h == 0 {
            return Err(NodeError::InvalidPegOut(
                "cannot build L1 anchor commitment for genesis height 0".into(),
            ));
        }
        let pkg = self.store.get_block_package(target_h)?.ok_or_else(|| {
            NodeError::InvalidPegOut(format!("block at L2 height {target_h} not found"))
        })?;
        let pegout_merkle_root = self.pegout_root_at(target_h)?;

        let pre_anchor_span = tracing::info_span!(
            "zk.l1.pre_anchor_verify",
            l2_height = target_h,
            epoch_start_height = tracing::field::Empty,
            epoch_end_height = tracing::field::Empty
        );
        let _pre_anchor_guard = pre_anchor_span.enter();
        let pre_anchor_started = Instant::now();
        let zk_res = (|| -> Result<Option<ZkL1AnchorExtension>, NodeError> {
            Ok(
                if let Some(epoch_proof) = self.store.find_zk_epoch_proof_ending_at(target_h)? {
                    let pis = &epoch_proof.public_inputs;
                    pre_anchor_span.record("epoch_start_height", pis.start_height);
                    pre_anchor_span.record("epoch_end_height", pis.end_height);
                    if pis.start_height == 0
                        || pis.end_height != target_h
                        || pis.start_height > target_h
                    {
                        return Err(ZkProverError::InvalidWitness(
                            "persisted epoch proof range does not match anchor height".into(),
                        )
                        .into());
                    }
                    let packages = self.load_contiguous_packages(pis.start_height, target_h)?;
                    let expected_io = compute_stateless_epoch_io_commitment(&packages)?;
                    if pis.tx_io_commitment != expected_io
                        || pis.last_block_hash != pkg.block.hash()
                        || pis.last_utreexo_root_hash != pkg.block.header.utreexo_root_hash
                        || pis.last_l1_anchor_height != pkg.block.header.l1_anchor_height
                    {
                        return Err(ZkProverError::Verification(
                    "persisted epoch proof tx_io_commitment or header mismatch before L1 anchor"
                        .into(),
                )
                .into());
                    }
                    if let Some(expected_prev) = self.get_zk_state_root_at(pis.start_height - 1)?
                        && pis.prev_zk_state != expected_prev
                    {
                        return Err(ZkProverError::Verification(
                    "persisted epoch proof prev_zk_state does not match local Poseidon2 accumulator"
                        .into(),
                )
                .into());
                    }
                    if let Some(expected_state) = self.get_zk_state_root_at(target_h)?
                        && pis.new_zk_state != expected_state
                    {
                        return Err(ZkProverError::Verification(
                    "persisted epoch proof new_zk_state does not match local Poseidon2 accumulator"
                        .into(),
                )
                .into());
                    }
                    Plonky3BlockProver::new().verify_epoch(&epoch_proof)?;
                    Some(ZkL1AnchorExtension {
                        epoch_start_height: pis.start_height,
                        prev_zk_utxo_root: pis.prev_zk_state.root_to_hash256(),
                        new_zk_utxo_root: pis.new_zk_state.root_to_hash256(),
                        new_next_leaf_index: pis.new_zk_state.next_leaf_index,
                        zk_proof_hash: epoch_proof.commitment_hash()?,
                    })
                } else {
                    None
                },
            )
        })();
        let pre_anchor_secs = pre_anchor_started.elapsed().as_secs_f64();
        let zk_anchor = match zk_res {
            Ok(Some(ext)) => {
                self.metrics.record_zk_verification(
                    ZkKind::PreAnchor,
                    ZkResult::Valid,
                    None,
                    pre_anchor_secs,
                );
                self.metrics.record_l1_anchor(AnchorFormat::Qtrz, true);
                tracing::info!(
                    epoch_start_height = ext.epoch_start_height,
                    new_next_leaf_index = ext.new_next_leaf_index,
                    zk_proof_hash = %hex::encode(ext.zk_proof_hash),
                    "verified epoch proof before L1 anchor; promoting to QTRZ"
                );
                Some(ext)
            }
            Ok(None) => {
                self.metrics.record_l1_anchor(AnchorFormat::Qtrx, true);
                tracing::debug!(
                    l2_height = target_h,
                    "no epoch proof ends here; QTRX anchor"
                );
                None
            }
            Err(e) => {
                let (result, reason) = match &e {
                    NodeError::ZkProver(z) => {
                        let (r, why) = ZkReason::verification_outcome(z);
                        (r, Some(why))
                    }
                    _ => (ZkResult::Error, None),
                };
                self.metrics.record_zk_verification(
                    ZkKind::PreAnchor,
                    result,
                    reason,
                    pre_anchor_secs,
                );
                self.metrics.record_l1_anchor(AnchorFormat::Qtrz, false);
                tracing::warn!(error = %e, l2_height = target_h, "pre-anchor epoch proof check failed");
                return Err(e);
            }
        };

        Ok(L2AnchorCommitment {
            chain_id: self.chain_id,
            l2_height: target_h,
            l2_block_hash: pkg.block.hash(),
            utreexo_root_hash: pkg.block.header.utreexo_root_hash,
            pegout_merkle_root,
            zk_anchor,
        })
    }

    fn load_contiguous_packages(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> Result<Vec<BlockPackage>, NodeError> {
        if start_height == 0 || end_height < start_height {
            return Err(ZkProverError::InvalidWitness(format!(
                "invalid block range {start_height}..={end_height}"
            ))
            .into());
        }
        let count = end_height - start_height + 1;
        if count > MAX_ZK_EPOCH_BLOCKS as u64 {
            return Err(ZkProverError::InvalidWitness(format!(
                "epoch block count {count} exceeds max {MAX_ZK_EPOCH_BLOCKS}"
            ))
            .into());
        }
        let mut packages = Vec::with_capacity(count as usize);
        for h in start_height..=end_height {
            let p = self
                .store
                .get_block_package(h)?
                .ok_or(ZkProverError::BlockNotFound(h))?;
            packages.push(p);
        }
        Ok(packages)
    }

    fn get_zk_state_root_at(&self, height: u64) -> Result<Option<ZkAccumulatorState>, NodeError> {
        if height == 0 {
            return Ok(Some(Poseidon2UtxoTree::new().state()));
        }
        if height > self.tip.height {
            return Ok(None);
        }
        if let Some(st) = self.store.get_zk_state_root(height)? {
            return Ok(Some(st));
        }
        if height == self.tip.height
            && let Some(ref tree) = self.zk_tree
        {
            return Ok(Some(tree.state()));
        }
        // Preserve the 0-UTXO stateless profile on Validator nodes: never reconstruct
        // the full UTXO tree or mutate redb during a read-only state root query.
        if self.mode == NodeMode::Validator {
            return Ok(None);
        }
        let tree = recover_zk_tree_at_height(&self.store, height)?;
        let st = tree.state();
        self.store.save_zk_state_root(height, &st)?;
        Ok(Some(st))
    }

    fn build_zk_epoch_witness(
        &self,
        start_height: u64,
        end_height: u64,
    ) -> Result<ZkEpochWitness, NodeError> {
        let packages = self.load_contiguous_packages(start_height, end_height)?;
        let mut base_tree = recover_zk_tree_at_height(&self.store, start_height - 1)?;
        let witness = base_tree.extract_epoch_witness(&packages)?;
        Ok(witness)
    }

    fn validate_and_save_zk_epoch_proof(&self, proof: ZkEpochProof) -> Result<(), NodeError> {
        let pis = &proof.public_inputs;
        let packages = self.load_contiguous_packages(pis.start_height, pis.end_height)?;
        let first = &packages[0].block;
        let last = &packages[packages.len() - 1].block;
        let expected_io = compute_stateless_epoch_io_commitment(&packages)?;
        if pis.first_prev_block_hash != first.header.prev_block_hash
            || pis.last_block_hash != last.hash()
            || pis.last_utreexo_root_hash != last.header.utreexo_root_hash
            || pis.last_l1_anchor_height != last.header.l1_anchor_height
            || pis.tx_io_commitment != expected_io
        {
            return Err(ZkProverError::InvalidWitness(
                "zk epoch proof public header or tx_io_commitment mismatch".into(),
            )
            .into());
        }
        if let Some(expected_prev) = self.get_zk_state_root_at(pis.start_height - 1)?
            && pis.prev_zk_state != expected_prev
        {
            return Err(ZkProverError::InvalidWitness(
                "zk epoch proof prev_zk_state mismatch against accumulator state".into(),
            )
            .into());
        }
        if let Some(expected_new) = self.get_zk_state_root_at(pis.end_height)?
            && pis.new_zk_state != expected_new
        {
            return Err(ZkProverError::InvalidWitness(
                "zk epoch proof new_zk_state mismatch against accumulator state".into(),
            )
            .into());
        }
        self.store.save_zk_epoch_proof(&proof)?;
        Ok(())
    }

    /// Rules 3–5 of an anchor signer's policy (PROTOCOL.md §5.3), on the signer's own node: the node is
    /// live and without anchor conflict, the height is not above its tip, the policy's script
    /// is in the anchor set in force, and the commitment is byte for byte what this node
    /// computes. For `QTRZ`, each epoch proof is verified (header, stateless I/O commitment,
    /// STARK) and must extend this node's chain of ZK states; a stateless node learns the new
    /// state of every proof that does (PROTOCOL.md §5.4).
    fn check_anchor_request(&mut self, req: &AnchorCheckRequest) -> Result<(), AnchorRefusal> {
        let internal = |e: NodeError| AnchorRefusal::Internal {
            detail: e.to_string(),
        };
        self.refresh_anchor_index();
        if self.live_since_l1.is_none() {
            return Err(AnchorRefusal::NodeNotLive);
        }
        if self.anchor_conflict.is_some() {
            return Err(AnchorRefusal::AnchorConflict);
        }
        let c = &req.commitment;
        if c.chain_id != self.chain_id {
            return Err(AnchorRefusal::ChainIdMismatch {
                got: c.chain_id,
                expected: self.chain_id,
            });
        }
        if c.l2_height == 0 || c.l2_height > self.tip.height {
            return Err(AnchorRefusal::HeightAboveTip {
                height: c.l2_height,
                tip: self.tip.height,
            });
        }
        let key: OutputKey = hex::decode(&req.policy_output_key)
            .ok()
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| AnchorRefusal::Malformed {
                detail: "policy_output_key must be 32 bytes of hex".into(),
            })?;
        let epochs = self.anchors.epochs();
        if !epochs.is_unrestricted() && !epochs.current_keys().contains(&key) {
            return Err(AnchorRefusal::RetiredSignerSet);
        }
        let pkg = self
            .store
            .get_block_package(c.l2_height)
            .map_err(|e| internal(e.into()))?
            .ok_or(AnchorRefusal::HeightAboveTip {
                height: c.l2_height,
                tip: self.tip.height,
            })?;
        if c.l2_block_hash != pkg.block.hash() {
            return Err(AnchorRefusal::BlockHashMismatch);
        }
        if c.utreexo_root_hash != pkg.block.header.utreexo_root_hash {
            return Err(AnchorRefusal::UtreexoRootMismatch);
        }
        if c.pegout_merkle_root != self.pegout_root_at(c.l2_height).map_err(internal)? {
            return Err(AnchorRefusal::PegoutRootMismatch);
        }
        let Some(ext) = &c.zk_anchor else {
            return Ok(());
        };
        let proofs = decode_proofs(&req.epoch_proofs_hex)?;
        if proofs.last().map(|p| p.public_inputs.end_height) != Some(c.l2_height) {
            return Err(AnchorRefusal::EpochProofMissing);
        }
        let mut last = None;
        for proof in &proofs {
            last = Some(self.learn_epoch_proof(proof)?);
        }
        if last.as_ref() != Some(ext) {
            return Err(AnchorRefusal::ZkExtensionMismatch);
        }
        Ok(())
    }

    /// Verifies `proof` against the local chain and this node's chain of ZK states, and
    /// records its new state when this (stateless) node did not know it.
    fn learn_epoch_proof(
        &self,
        proof: &ZkEpochProof,
    ) -> Result<ZkL1AnchorExtension, AnchorRefusal> {
        let invalid = |detail: String| AnchorRefusal::ZkProofInvalid { detail };
        let internal = |e: NodeError| AnchorRefusal::Internal {
            detail: e.to_string(),
        };
        let pis = &proof.public_inputs;
        if pis.start_height == 0
            || pis.end_height < pis.start_height
            || pis.end_height > self.tip.height
        {
            return Err(invalid(format!(
                "range {}..={} outside the local chain",
                pis.start_height, pis.end_height
            )));
        }
        let packages = self
            .load_contiguous_packages(pis.start_height, pis.end_height)
            .map_err(|e| invalid(e.to_string()))?;
        let first = &packages[0].block;
        let last = &packages[packages.len() - 1].block;
        let io =
            compute_stateless_epoch_io_commitment(&packages).map_err(|e| invalid(e.to_string()))?;
        if pis.first_prev_block_hash != first.header.prev_block_hash
            || pis.last_block_hash != last.hash()
            || pis.last_utreexo_root_hash != last.header.utreexo_root_hash
            || pis.last_l1_anchor_height != last.header.l1_anchor_height
            || pis.tx_io_commitment != io
        {
            return Err(invalid(
                "public header or tx_io_commitment differs from the local blocks".into(),
            ));
        }
        match self
            .get_zk_state_root_at(pis.start_height - 1)
            .map_err(internal)?
        {
            Some(prev) if prev != pis.prev_zk_state => return Err(AnchorRefusal::ZkStateMismatch),
            Some(_) => {}
            None => {
                let known_height = self
                    .store
                    .latest_zk_state_root_at_or_below(pis.start_height - 1)
                    .map_err(|e| internal(e.into()))?
                    .unwrap_or(0);
                return Err(AnchorRefusal::ZkStateGap { known_height });
            }
        }
        Plonky3BlockProver::new()
            .verify_epoch(proof)
            .map_err(|e| invalid(e.to_string()))?;
        match self
            .get_zk_state_root_at(pis.end_height)
            .map_err(internal)?
        {
            Some(new) if new != pis.new_zk_state => return Err(AnchorRefusal::ZkStateMismatch),
            Some(_) => {}
            None => self
                .store
                .save_zk_state_root(pis.end_height, &pis.new_zk_state)
                .map_err(|e| internal(e.into()))?,
        }
        Ok(ZkL1AnchorExtension {
            epoch_start_height: pis.start_height,
            prev_zk_utxo_root: pis.prev_zk_state.root_to_hash256(),
            new_zk_utxo_root: pis.new_zk_state.root_to_hash256(),
            new_next_leaf_index: pis.new_zk_state.next_leaf_index,
            zk_proof_hash: proof.commitment_hash().map_err(|e| internal(e.into()))?,
        })
    }

    /// Merkle root of the Peg-Out receipts of the block at `height`.
    fn pegout_root_at(&self, height: u64) -> Result<Hash256, NodeError> {
        let receipts: Vec<PegOutReceipt> = self
            .store
            .list_pegouts(height)?
            .into_iter()
            .filter(|r| r.l2_block_height == height)
            .collect();
        Ok(compute_pegout_merkle_root(&receipts))
    }

    fn verify_block_pegin_outputs(&self, block: &Block) -> Result<(), NodeError> {
        for tx in &block.transactions {
            if tx.is_pegin() {
                for out in &tx.body.outputs {
                    if let Some(ref origin) = out.origin_l1 {
                        let verified = self.l1_settlement.verify_pegin_output(
                            origin,
                            out.value,
                            &out.recipient_pk_hash,
                        )?;
                        if !self
                            .vaults
                            .accepts(&verified.vault_script, origin.l1_block_height)
                        {
                            return Err(DomainError::PegInVaultNotAccepted {
                                l1_height: origin.l1_block_height,
                            }
                            .into());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_package(
        &mut self,
        package: BlockPackage,
        broadcast: bool,
        source: &'static str,
    ) -> Result<(), NodeError> {
        let start = Instant::now();
        let height = package.block.header.height;
        let tx_count = package.block.transactions.len();
        let _span = tracing::info_span!(
            "node.apply_package",
            mode = self.mode_label(),
            source,
            height,
            tx_count
        )
        .entered();
        let proof = if package.proof_bytes.is_empty() {
            Proof::default()
        } else {
            Proof::<BitcoinNodeHash>::deserialize(Cursor::new(&package.proof_bytes))
                .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?
        };

        // Cheapest check first: a block an anchor contradicts is rejected before any
        // signature or L1 verification.
        self.refresh_anchor_index();
        self.anchors.check(height, &package.block.hash())?;
        if height == self.tip.height + 1
            && package.block.header.prev_block_hash != self.tip.tip_hash
            && self.anchors.expected_enforced(height).is_some()
        {
            return Err(self.rewind_unanchored_suffix(&package.block));
        }
        self.verify_block_pegin_outputs(&package.block)?;
        let current_l1_height = self.observed_l1_height_for(package.block.header.l1_anchor_height);
        let scheduled = self.check_committee_update(&package.block)?;
        let new_vault = self.check_vault_update(&package.block)?;

        // 100% pure stateless validation with parallel rayon ML-DSA-65 verification!
        let transition = StumpValidator::validate_block_stateless(
            &self.stump,
            &self.tip,
            self.schedule.at(height),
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
            pegout_receipts: &transition.pegout_receipts,
            new_committee_epoch: scheduled.as_ref().map(|c| c.epoch()),
            new_vault_epoch: new_vault.as_ref(),
        };
        self.store.commit_block_atomic(&commit)?;
        if let Some(next) = scheduled {
            tracing::info!(
                epoch = next.epoch().epoch,
                activation_height = next.epoch().activation_height,
                members = next.members.len(),
                quorum = next.quorum_threshold,
                committee_hash = %hex::encode(next.committee_hash),
                "committee update included; new committee scheduled"
            );
            self.schedule.push(next)?;
            let _ = self
                .events
                .send(NodeEvent::CommitteeChanged(self.schedule.clone()));
        }

        if let Some(ref mut bridge) = self.bridge {
            bridge.apply_delta(
                &transition.added_utxos,
                &transition.removed_utxos,
                &transition.utreexo_adds,
                &transition.utreexo_spends,
            )?;
            // Periodic checkpointing avoids O(N) full-forest serialization on every block!
            if transition
                .new_tip
                .height
                .is_multiple_of(FOREST_CHECKPOINT_INTERVAL)
            {
                let cp_bytes = bridge.to_bytes()?;
                self.store
                    .save_forest_checkpoint(transition.new_tip.height, &cp_bytes)?;
            }
        }

        if let Some(ref mut zk_tree) = self.zk_tree {
            let zk_started = Instant::now();
            let zk_state = zk_tree.apply_block_fast(&package)?;
            self.metrics
                .record_zk_accumulator_apply(zk_started.elapsed().as_secs_f64());
            self.store
                .save_zk_state_root(transition.new_tip.height, &zk_state)?;
            if transition
                .new_tip
                .height
                .is_multiple_of(FOREST_CHECKPOINT_INTERVAL)
            {
                let zk_cp = zk_tree.to_compressed_bytes()?;
                self.metrics.set_zk_checkpoint_bytes(zk_cp.len() as u64);
                self.store
                    .save_zk_tree_checkpoint(transition.new_tip.height, &zk_cp)?;
            }
        }

        if let Some(epoch) = new_vault {
            tracing::warn!(
                seq = epoch.seq,
                start_l1 = epoch.start_l1,
                previous_vault_closes_at_l1 = epoch.predecessor_close_l1,
                emergency = package
                    .block
                    .vault_update
                    .as_ref()
                    .is_some_and(|u| u.kind == crate::domain::vault::VaultUpdateKind::Emergency),
                "Peg-In vault replacement included"
            );
            self.vaults.push(epoch)?;
        }

        self.stump = transition.new_stump;
        self.tip = transition.new_tip;
        self.prune_pending_update();
        self.prune_pending_vault_update();
        self.sync_watched_vaults();
        self.block_hash_index
            .insert(self.tip.tip_hash, self.tip.height);
        // A quarantined anchor here contradicts the block just applied (R7): conflict state,
        // so this node stops serving sync from this height until a recovery revokes it.
        if self.anchors.expected(self.tip.height).is_some() {
            self.check_local_block_against_index(self.tip.height);
        }
        self.update_anchor_gap();

        if self.mode == NodeMode::Bridge {
            let store_ref = &self.store;
            self.mempool.revalidate_after_block(
                &package.block,
                self.chain_id,
                Some(|op: &OutPoint| store_ref.get_utxo(op).ok().flatten()),
            );
        } else {
            self.mempool
                .revalidate_after_block::<fn(&OutPoint) -> Option<UtxoEntry>>(
                    &package.block,
                    self.chain_id,
                    None,
                );
        }

        let _ = self.events.send(NodeEvent::BlockCommitted {
            height: self.tip.height,
            tip_hash: self.tip.tip_hash,
            trace_ctx: WireTraceContext::from_current_span(),
        });

        if broadcast {
            let trace_ctx = WireTraceContext::from_current_span();
            let _ = self
                .events
                .send(NodeEvent::NewBlockPackage(Box::new(package), trace_ctx));
        }

        let elapsed = start.elapsed().as_secs_f64();
        self.metrics
            .record_block_commit(self.mode_label(), source, elapsed);
        for receipt in &transition.pegout_receipts {
            self.metrics.record_pegout(receipt.forced_exit);
        }
        self.refresh_chain_gauges();

        tracing::info!(
            mode = self.mode_label(),
            source,
            height = self.tip.height,
            tx_count,
            duration_ms = (elapsed * 1000.0) as u64,
            "committed block"
        );

        Ok(())
    }

    fn apply_compact_block(
        &mut self,
        compact: CompactBlock,
    ) -> Result<CompactBlockOutcome, NodeError> {
        match self.mempool.reconstruct_compact_block(&compact) {
            CompactBlockReconstruction::Complete(pkg) => {
                self.apply_package(pkg, false, "compact")?;
                Ok(CompactBlockOutcome::Applied)
            }
            CompactBlockReconstruction::MissingTxs {
                block_hash,
                missing_indices,
            } => {
                self.metrics
                    .record_compact_miss(missing_indices.len() as u64);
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
                self.apply_package(pkg, false, "compact")?;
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
        let mut package =
            self.build_candidate_package_inner(reward_to, extra_txs, anchor_txid, max_txs)?;
        self.attach_committee_update(&mut package.block)?;
        self.attach_vault_update(&mut package.block)?;
        Ok(package)
    }

    /// Includes the pooled vault update when it is valid in this block (no other change
    /// pending or draining at the block's L1 anchor, not expired).
    fn attach_vault_update(&self, block: &mut Block) -> Result<(), NodeError> {
        let Some(update) = &self.pending_vault_update else {
            return Ok(());
        };
        let height = block.header.height;
        if let Err(e) = validate_included_vault_update(
            update,
            &self.vaults,
            self.schedule.at(height),
            &self.vault_rotation,
            self.chain_id,
            height,
            block.header.l1_anchor_height,
        ) {
            tracing::debug!(height, error = %e, "pooled vault update not includable here");
            return Ok(());
        }
        block.header.vault_update_hash = update.hash()?;
        block.vault_update = Some(Box::new(update.clone()));
        Ok(())
    }

    /// Rules of the block's vault update (if any); returns the vault epoch it creates.
    fn check_vault_update(&self, block: &Block) -> Result<Option<VaultEpoch>, NodeError> {
        let Some(update) = &block.vault_update else {
            return Ok(None);
        };
        Ok(Some(validate_included_vault_update(
            update,
            &self.vaults,
            self.schedule.at(block.header.height),
            &self.vault_rotation,
            self.chain_id,
            block.header.height,
            block.header.l1_anchor_height,
        )?))
    }

    /// Pool admission: fully signed for the current vault state and the committee of the
    /// next block. A change still pending or draining is fine: the update waits for it.
    fn submit_vault_update(&mut self, update: VaultUpdate) -> Result<bool, NodeError> {
        if let Some(existing) = &self.pending_vault_update
            && existing.hash()? == update.hash()?
        {
            return Ok(false);
        }
        let next = self.tip.height.saturating_add(1);
        if next > update.valid_until_height {
            return Err(DomainError::InvalidVaultUpdate("vault update expired").into());
        }
        verify_vault_update_authorization(
            &update,
            &self.vaults,
            self.current_committee(),
            self.chain_id,
        )?;
        tracing::info!(
            kind = ?update.kind,
            valid_until_height = update.valid_until_height,
            "vault update accepted into the pool"
        );
        self.pending_vault_update = Some(update);
        Ok(true)
    }

    /// Drops the pooled vault update once it can no longer be included (expired, or the vault
    /// state it was signed for changed).
    fn prune_pending_vault_update(&mut self) {
        let next = self.tip.height.saturating_add(1);
        let stale = self.pending_vault_update.as_ref().is_some_and(|u| {
            next > u.valid_until_height
                || verify_vault_update_authorization(
                    u,
                    &self.vaults,
                    self.schedule.at(next),
                    self.chain_id,
                )
                .is_err()
        });
        if stale {
            self.pending_vault_update = None;
        }
    }

    /// Merges anchors the L1 observer found since the last call (no I/O: the observer scans
    /// in the background), persists the new winners and checks them against the local chain.
    fn refresh_anchor_index(&mut self) {
        self.refresh_liveness();
        self.merge_recoveries();
        let (records, next) = self.l1_settlement.anchor_records_since(self.anchor_cursor);
        self.anchor_cursor = next;
        let mut changed = Vec::new();
        for rec in records {
            if let Err(e) = self.store.save_anchor(&rec) {
                tracing::error!(error = %e, l2_height = rec.l2_height, "failed to persist L1 anchor");
            }
            self.maybe_quarantine(&rec);
            if self.anchors.insert(rec) {
                changed.push(rec.l2_height);
            }
        }
        for height in changed {
            self.check_local_block_against_index(height);
        }
        if self.anchoring.enforced() {
            self.update_anchor_gap();
            self.metrics
                .set_anchor_ahead_of_tip(self.anchors_ahead_of_tip().count() as u64);
        }
    }

    /// Live: the initial anchor scan finished and the tip is recent by the wall clock. The
    /// Bitcoin tip at the moment the node became live bounds what it may quarantine: anchors
    /// that already existed are always enforced (they are what stops a forged chain fed to a
    /// syncing node, whose block timestamps the attacker chooses).
    fn refresh_liveness(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let live = self.tip.height > 0
            && now.saturating_sub(self.tip.tip_timestamp) <= self.anchor_live_window_secs
            && self.l1_settlement.anchor_scan_ready();
        if !live {
            self.live_since_l1 = None;
        } else if self.live_since_l1.is_none() {
            self.live_since_l1 = Some(self.l1_settlement.current_l1_height());
        }
    }

    /// Quarantines an anchor mined after this node became live that points above its tip: an
    /// honest anchor never precedes its block (R7, PROTOCOL.md §4.5). Quarantined anchors are known but
    /// not enforced when applying blocks, so a leaked anchor key cannot halt a live network.
    fn maybe_quarantine(&mut self, rec: &crate::domain::anchor::AnchorRecord) {
        let Some(live_since) = self.live_since_l1 else {
            return;
        };
        if rec.l1_height <= live_since
            || rec.l2_height <= self.tip.height
            || self.anchors.is_quarantined(&rec.l1_txid)
            || !self.anchors.epochs().authorizes(&rec.signer, rec.l1_height)
        {
            return;
        }
        tracing::error!(
            l2_height = rec.l2_height,
            tip = self.tip.height,
            l1_height = rec.l1_height,
            l1_txid = %display_txid(&rec.l1_txid),
            "authorized L1 anchor appeared above the tip: anchor signer keys were misused; \
             quarantined (not enforced). Recover the anchor signers with a recovery transaction \
             revoking from before this anchor"
        );
        self.anchors.quarantine(rec.l1_txid);
        if let Err(e) = self.store.save_anchor_quarantine(&rec.l1_txid) {
            tracing::error!(error = %e, "failed to persist an anchor quarantine");
        }
    }

    /// Merges new recovery transactions; when the key epochs change, recomputes the index,
    /// re-checks the local chain and tells P2P to forgive anchor-conflict penalties.
    fn merge_recoveries(&mut self) {
        let (records, next) = self
            .l1_settlement
            .recovery_records_since(self.recovery_cursor);
        self.recovery_cursor = next;
        let mut added = false;
        for rec in records {
            if self.recoveries.iter().any(|r| r.l1_txid == rec.l1_txid) {
                continue;
            }
            if let Err(e) = self.store.save_anchor_recovery(&rec) {
                tracing::error!(error = %e, "failed to persist an anchor recovery");
            }
            self.recoveries.push(rec);
            added = true;
        }
        if !added {
            return;
        }
        let Ok(genesis) = self.anchoring.key_epochs() else {
            return;
        };
        let epochs = genesis.with_recoveries(&self.recoveries);
        if epochs.applied() == self.anchors.epochs().applied() {
            return;
        }
        let applied = epochs.applied().len() - self.anchors.epochs().applied().len();
        tracing::warn!(
            applied,
            anchor_keys = ?epochs.current_keys().iter().map(hex::encode).collect::<Vec<_>>(),
            "anchor recovery took effect: anchor keys replaced, index recomputed"
        );
        for _ in 0..applied {
            self.metrics.record_anchor_recovery();
        }
        self.anchors.set_epochs(epochs);
        // A conflict may have rested on a now-revoked anchor: re-derive it from scratch.
        self.anchor_conflict = None;
        let heights: Vec<u64> = self
            .anchors
            .checkpoints()
            .keys()
            .copied()
            .chain(self.anchors.anchors().map(|a| a.l2_height))
            .filter(|h| *h <= self.tip.height)
            .collect();
        for height in heights {
            self.check_local_block_against_index(height);
        }
        let _ = self.events.send(NodeEvent::AnchorsRevised);
    }

    fn anchors_ahead_of_tip(&self) -> impl Iterator<Item = &crate::domain::anchor::AnchorRecord> {
        let tip = self.tip.height;
        self.anchors
            .quarantined_anchors()
            .filter(move |a| a.l2_height > tip)
    }

    fn anchor_ahead_of_tip(&self) -> Option<AnchorAheadInfo> {
        self.anchors_ahead_of_tip().next().map(ahead_info)
    }

    fn anchoring_status(&self) -> AnchoringStatus {
        let epochs = self.anchors.epochs();
        let current = epochs.current_keys();
        AnchoringStatus {
            enforced: self.anchoring.enforced(),
            anchor_keys: current.iter().map(hex::encode).collect(),
            signers: self
                .anchoring
                .known_policies()
                .into_iter()
                .filter_map(|p| {
                    let key = p.output_key().ok()?;
                    current.contains(&key).then(|| SignerPolicyInfo {
                        output_key: hex::encode(key),
                        threshold: p.threshold,
                        keys: p.keys.iter().map(hex::encode).collect(),
                    })
                })
                .collect(),
            recovery_key: epochs.current_recovery_key().map(hex::encode),
            max_revoke_l1_blocks: epochs.max_revoke_l1_blocks(),
            amendments: epochs
                .amendments()
                .iter()
                .map(|a| AmendmentInfo {
                    hash: hex::encode(a.hash),
                    from_l1_height: a.from_l1_height,
                    revoke_from_l1: a.revoke_from_l1,
                    anchor_keys: a.keys.iter().map(hex::encode).collect(),
                    recovery_key: hex::encode(a.recovery_key),
                    reason: a.reason.clone(),
                })
                .collect(),
            recoveries: epochs
                .applied()
                .iter()
                .map(|r| AppliedRecoveryInfo {
                    l1_height: r.l1_height,
                    l1_txid: display_txid(&r.l1_txid),
                    new_anchor_keys: r.new_anchor_keys.iter().map(hex::encode).collect(),
                    next_recovery_key: hex::encode(r.next_recovery_key),
                    revoke_from_l1: (r.revoke_from_l1 != 0).then_some(r.revoke_from_l1),
                })
                .collect(),
            quarantined: self.anchors.quarantined_anchors().map(ahead_info).collect(),
            anchor_ahead_of_tip: self.anchor_ahead_of_tip(),
        }
    }

    /// An anchor arriving after the block (the normal live case): compares it with the block
    /// held at that height and enters the conflict state on a mismatch, without reverting.
    fn check_local_block_against_index(&mut self, height: u64) {
        if height == 0 || height > self.tip.height {
            return;
        }
        let Some(expected) = self.anchors.expected(height) else {
            return;
        };
        if self.block_hash_index.get(&expected.block_hash) == Some(&height) {
            return;
        }
        let actual = self
            .store
            .get_block_package(height)
            .ok()
            .flatten()
            .map(|p| p.block.hash())
            .unwrap_or([0u8; 32]);
        let source = match expected.source {
            AnchorSource::Checkpoint => "checkpoint".to_string(),
            AnchorSource::L1 { l1_height, l1_txid } => {
                let mut display = l1_txid;
                display.reverse();
                format!("l1:{l1_height}:{}", hex::encode(display))
            }
        };
        tracing::error!(
            height,
            anchored = %hex::encode(expected.block_hash),
            actual = %hex::encode(actual),
            source,
            "L1 anchor contradicts the local chain: not serving sync from this height; \
             operator decision required (no automatic revert)"
        );
        self.metrics.record_anchor_conflict();
        if self
            .anchor_conflict
            .as_ref()
            .is_none_or(|c| height < c.height)
        {
            self.anchor_conflict = Some(AnchorConflictInfo {
                height,
                anchored: hex::encode(expected.block_hash),
                actual: hex::encode(actual),
                source,
            });
        }
    }

    /// The anchored block for the next height does not extend our tip: the blocks since the
    /// last height we hold that matches an anchor (or checkpoint) came from another history
    /// (typically a sync peer serving a chain forged with retired keys). Those blocks are
    /// unprotected by construction, so they are rolled back and re-synced.
    ///
    /// The block must carry the quorum of the committee scheduled at its height: a leaked
    /// anchor key alone cannot make nodes rewind. A forged committee cannot be active there
    /// yet, since activation takes at least 16 blocks and anchors come every few blocks.
    fn rewind_unanchored_suffix(&mut self, block: &crate::domain::model::Block) -> NodeError {
        let height = block.header.height;
        if let Err(e) = StumpValidator::verify_committee_quorum(self.schedule.at(height), block) {
            return e.into();
        }
        let target = (1..height)
            .rev()
            .find(|&h| {
                self.anchors
                    .expected_enforced(h)
                    .is_some_and(|e| self.block_hash_index.get(&e.block_hash) == Some(&h))
            })
            .unwrap_or(0);
        let steps = self.tip.height - target;
        if steps > crate::ports::storage::MAX_UNDO_HISTORY {
            tracing::error!(
                height,
                target,
                steps,
                "anchored block conflicts with more unanchored blocks than the undo window"
            );
            return DomainError::AnchorConflict {
                height,
                anchored: block.hash(),
                actual: self.tip.tip_hash,
            }
            .into();
        }
        tracing::warn!(
            height,
            rewound_to = target,
            blocks = steps,
            "L1-anchored block does not extend the local chain; rolling back unanchored blocks"
        );
        for _ in 0..steps {
            if let Err(e) = self.rollback_tip() {
                return e;
            }
        }
        NodeError::AnchoredForkRewound {
            height,
            rewound_to: self.tip.height,
        }
    }

    /// Gap between the tip and the newest anchored height (monitoring, not consensus).
    fn update_anchor_gap(&mut self) {
        if !self.anchoring.enforced() {
            return;
        }
        let anchored = self.anchors.latest_anchored_height().unwrap_or(0);
        let gap = self.tip.height.saturating_sub(anchored);
        self.metrics
            .set_anchor_index(self.anchors.len() as u64, gap);
        // Hysteresis: warn once per excursion; re-arm only after the gap halves.
        if gap > self.anchoring.params.max_gap_blocks {
            if !self.anchor_gap_alerted {
                tracing::warn!(
                    tip = self.tip.height,
                    anchored_height = anchored,
                    gap,
                    max_gap_blocks = self.anchoring.params.max_gap_blocks,
                    "newest L1 anchor lags the tip beyond anchoring.max_gap_blocks"
                );
                self.anchor_gap_alerted = true;
            }
        } else if gap <= self.anchoring.params.max_gap_blocks / 2 {
            self.anchor_gap_alerted = false;
        }
    }

    /// Hands the L1 observer the vault scripts whose deposits can still be minted.
    fn sync_watched_vaults(&mut self) {
        let scripts = self.vaults.watched_scripts(self.tip.l1_anchor_height);
        if scripts != self.watched_vault_scripts {
            self.l1_settlement.set_watched_vaults(scripts.clone());
            self.watched_vault_scripts = scripts;
        }
    }

    /// Keeps only deposits to a vault accepting them at their L1 height; others are reported
    /// once (metric + warning) and never minted.
    fn retain_accepted_pegins(&self, pegins: &mut Vec<ObservedL1PegIn>) {
        let vaults = &self.vaults;
        let mut rejected = Vec::new();
        pegins.retain(|p| {
            let ok = vaults.accepts(&p.vault_script, p.origin.l1_block_height);
            if !ok {
                rejected.push(p.origin.clone());
            }
            ok
        });
        let mut alerted = self.alerted_vault_deposits.borrow_mut();
        for origin in rejected {
            if alerted.len() >= 10_000 {
                alerted.clear();
            }
            if alerted.insert((origin.l1_txid, origin.l1_vout)) {
                self.metrics.record_pegin_expired_vault();
                tracing::warn!(
                    l1_txid = %hex::encode(origin.l1_txid),
                    l1_vout = origin.l1_vout,
                    l1_height = origin.l1_block_height,
                    "deposit to a vault closed at its L1 height: not minted (refund off-node)"
                );
            }
        }
    }

    fn vaults_snapshot(&self) -> VaultsSnapshot {
        let next = self.tip.height.saturating_add(1);
        let l1 = self.tip.l1_anchor_height;
        VaultsSnapshot {
            windows: self.vaults.windows(),
            deposit_vault: self.vaults.deposit_vault_at(l1.saturating_add(1)),
            busy: self.vaults.is_busy(l1),
            state_hash: self.vaults.state_hash(self.chain_id),
            tip_height: self.tip.height,
            l1_anchor_height: l1,
            params: self.vault_rotation,
            approving_committee_hash: self.schedule.at(next).committee_hash,
            pending_update: self.pending_vault_update.clone(),
            btc_network: self.btc_network,
        }
    }

    /// Includes the pooled committee update when it is valid at this height (no change
    /// pending, not expired); the activation height is fixed here, at inclusion.
    fn attach_committee_update(&self, block: &mut Block) -> Result<(), NodeError> {
        let Some(pooled) = &self.pending_update else {
            return Ok(());
        };
        let height = block.header.height;
        let mut update = pooled.clone();
        update.activation_height = height.saturating_add(self.rotation.activation_delay);
        if let Err(e) = validate_included_update(
            &update,
            &self.schedule,
            &self.rotation,
            self.chain_id,
            height,
            self.peer_verifier.as_ref(),
        ) {
            tracing::debug!(height, error = %e, "pooled committee update not includable here");
            return Ok(());
        }
        block.header.committee_update_hash = update.hash()?;
        block.committee_update = Some(Box::new(update));
        Ok(())
    }

    /// Rules of the block's committee update (if any) against the committee history; returns
    /// the epoch it schedules.
    fn check_committee_update(&self, block: &Block) -> Result<Option<CommitteeConfig>, NodeError> {
        let Some(update) = &block.committee_update else {
            return Ok(None);
        };
        Ok(Some(validate_included_update(
            update,
            &self.schedule,
            &self.rotation,
            self.chain_id,
            block.header.height,
            self.peer_verifier.as_ref(),
        )?))
    }

    /// Committee in force for the next block.
    fn current_committee(&self) -> &CommitteeConfig {
        self.schedule.at(self.tip.height.saturating_add(1))
    }

    /// Pool admission: complete approvals from the latest committee, nothing pending.
    fn submit_committee_update(&mut self, mut update: CommitteeUpdate) -> Result<bool, NodeError> {
        let next = self.tip.height.saturating_add(1);
        update.activation_height = 0;
        if let Some(existing) = &self.pending_update
            && existing.hash()? == update.hash()?
        {
            return Ok(false);
        }
        if self.schedule.has_pending(next) {
            return Err(DomainError::InvalidCommitteeUpdate(
                "another committee change is already pending",
            )
            .into());
        }
        if next > update.valid_until_height {
            return Err(DomainError::InvalidCommitteeUpdate("committee update expired").into());
        }
        verify_update_authorization(
            &update,
            self.schedule.latest(),
            &self.rotation,
            self.chain_id,
            self.peer_verifier.as_ref(),
        )?;
        tracing::info!(
            new_epoch = update.new_epoch,
            members = update.members.len(),
            valid_until_height = update.valid_until_height,
            "committee update accepted into the pool"
        );
        self.pending_update = Some(update.clone());
        let _ = self
            .events
            .send(NodeEvent::CommitteeUpdateSubmitted(Box::new(update)));
        Ok(true)
    }

    /// Drops the pooled update once included (its epoch exists) or expired.
    fn prune_pending_update(&mut self) {
        let latest_epoch = self.schedule.latest().epoch().epoch;
        let next = self.tip.height.saturating_add(1);
        if self
            .pending_update
            .as_ref()
            .is_some_and(|u| u.new_epoch <= latest_epoch || next > u.valid_until_height)
        {
            self.pending_update = None;
        }
    }

    fn build_candidate_package_inner(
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
        let resolved_anchor_txid = if anchor_txid == [0u8; 32] {
            self.l1_settlement.latest_anchor_txid()
        } else {
            anchor_txid
        };

        if self.mode == NodeMode::Bridge {
            let mut auto_pegins = Vec::new();
            if extra_txs.is_empty() {
                let prev_anchor = if self.tip.height == 0 {
                    0
                } else {
                    self.tip.l1_anchor_height
                };
                let mut matured = self
                    .l1_settlement
                    .fetch_matured_pegins(prev_anchor, current_l1_height)?;
                self.retain_accepted_pegins(&mut matured);
                for chunk in matured.chunks(MAX_OUTPUTS_PER_TX) {
                    let pegin_outputs: Vec<TxOut> = chunk
                        .iter()
                        .map(|obs| {
                            TxOut::pegin(obs.amount_sats, obs.recipient_pk_hash, obs.origin.clone())
                        })
                        .collect();
                    auto_pegins.push(Transaction::pegin(self.chain_id, pegin_outputs));
                }
            }

            let (selected_txs, total_fees) = self.mempool.select_transactions(max_txs);
            let mut txs =
                Vec::with_capacity(selected_txs.len() + extra_txs.len() + auto_pegins.len() + 1);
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
            txs.extend(auto_pegins);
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
                self.schedule.at(next_height).committee_hash,
                current_l1_height,
                txs,
                &plan.spent_utxos,
                &plan.proof,
                resolved_anchor_txid,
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
            // A stateless block mints no Peg-Ins, so it must not advance the L1 window: deposits
            // maturing in `(prev, new]` could never be minted later (`StaleOrReplayedPegInOrigin`)
            // and would stay locked in the vault. Keep the parent's L1 height instead.
            let l1_anchor_height = if self.tip.height == 0 {
                0
            } else {
                self.tip.l1_anchor_height
            };
            let block = StumpValidator::build_candidate_block(
                &self.stump,
                &self.tip,
                self.chain_id,
                self.schedule.at(next_height).committee_hash,
                l1_anchor_height,
                txs,
                &[],
                &proof,
                resolved_anchor_txid,
                timestamp,
            )?;
            Ok(BlockPackage {
                block,
                spent_utxos: Vec::new(),
                proof_bytes: Vec::new(),
            })
        }
    }

    /// L1 tip to validate a block claiming L1 height `claimed` against: the cached poller value,
    /// or a fresh on-demand query when the block is ahead of it (the block builder's poller may
    /// simply have run more recently than ours, which must not reject an honest block).
    fn observed_l1_height_for(&self, claimed: u64) -> u64 {
        let cached = self.l1_settlement.current_l1_height();
        if claimed <= cached {
            cached
        } else {
            self.l1_settlement.refresh_l1_height().max(cached)
        }
    }

    fn missing_matured_pegins(&self, block: &Block) -> Option<Vec<BitcoinL1Origin>> {
        let prev_anchor = if self.tip.height == 0 {
            0
        } else {
            self.tip.l1_anchor_height
        };
        let mut expected = self
            .l1_settlement
            .cached_matured_pegins(prev_anchor, block.header.l1_anchor_height)?;
        // Deposits to a vault closed at their height are not owed to anyone on L2.
        expected.retain(|p| {
            self.vaults
                .accepts(&p.vault_script, p.origin.l1_block_height)
        });
        let minted: std::collections::HashSet<(Hash256, u32)> = block
            .transactions
            .iter()
            .filter(|tx| tx.is_pegin())
            .flat_map(|tx| tx.body.outputs.iter())
            .filter_map(|o| o.origin_l1.as_ref())
            .map(|o| (o.l1_txid, o.l1_vout))
            .collect();
        Some(
            expected
                .into_iter()
                .map(|p| p.origin)
                .filter(|o| !minted.contains(&(o.l1_txid, o.l1_vout)))
                .collect(),
        )
    }

    fn validate_candidate_package(&self, package: &BlockPackage) -> Result<Hash256, NodeError> {
        let proof = if package.proof_bytes.is_empty() {
            Proof::default()
        } else {
            Proof::<BitcoinNodeHash>::deserialize(Cursor::new(&package.proof_bytes))
                .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?
        };
        self.anchors
            .check(package.block.header.height, &package.block.hash())?;
        self.verify_block_pegin_outputs(&package.block)?;
        let current_l1_height = self.observed_l1_height_for(package.block.header.l1_anchor_height);
        let expected = self.schedule.at(package.block.header.height);
        if package.block.header.committee_hash != expected.committee_hash {
            return Err(DomainError::CommitteeHashMismatch {
                expected: hex::encode(expected.committee_hash),
                actual: hex::encode(package.block.header.committee_hash),
            }
            .into());
        }
        self.check_committee_update(&package.block)?;
        self.check_vault_update(&package.block)?;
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
        // Blocks carry exactly a quorum of votes (lowest indices first).
        let mut voters: Vec<&(u16, MlDsaSecretSeed)> = voters.iter().collect();
        voters.sort_by_key(|(idx, _)| *idx);
        voters.dedup_by_key(|(idx, _)| *idx);
        let committee = self.schedule.at(package.block.header.height);
        if committee.is_enforced() {
            voters.truncate(committee.quorum_threshold);
        }
        for (validator_index, seed) in voters {
            package.block.add_validator_vote(*validator_index, seed);
        }
        self.apply_package(package.clone(), true, "local")?;
        Ok(package)
    }

    fn rollback_tip(&mut self) -> Result<UndoData, NodeError> {
        let restore_utxo_index = self.mode == NodeMode::Bridge;
        let (restored_tip, restored_stump, undo) =
            self.store.rollback_tip_atomic(restore_utxo_index)?;

        self.block_hash_index.remove(&self.tip.tip_hash);
        let rolled_back_height = self.tip.height;
        self.tip = restored_tip;
        self.stump = restored_stump;
        // The store removed any epoch scheduled by the rolled-back block in the same transaction.
        if let Some(reloaded) =
            CommitteeSchedule::from_epochs(self.chain_id, self.store.load_committee_epochs()?)?
            && reloaded != self.schedule
        {
            tracing::warn!(
                height = rolled_back_height,
                "rolled back a block that scheduled a committee change"
            );
            self.schedule = reloaded;
            let _ = self
                .events
                .send(NodeEvent::CommitteeChanged(self.schedule.clone()));
        }

        let reloaded_vaults = VaultSchedule::from_epochs(self.store.load_vault_epochs()?)?;
        if reloaded_vaults != self.vaults {
            tracing::warn!(
                height = rolled_back_height,
                "rolled back a block that replaced the Peg-In vault"
            );
            self.vaults = reloaded_vaults;
        }
        self.prune_pending_vault_update();
        self.sync_watched_vaults();

        if self.mode == NodeMode::Bridge {
            self.bridge = Some(recover_bridge_at_height(
                &self.store,
                self.tip.height,
                &self.stump,
            )?);
            self.zk_tree = Some(recover_zk_tree_at_height(&self.store, self.tip.height)?);
        }

        if self
            .anchor_conflict
            .as_ref()
            .is_some_and(|c| c.height > self.tip.height)
        {
            self.anchor_conflict = None;
        }
        self.metrics.clamp_zk_last_proven_height(self.tip.height);
        tracing::warn!(
            mode = self.mode_label(),
            height = self.tip.height,
            "rolled back chain tip"
        );
        self.refresh_chain_gauges();

        Ok(undo)
    }

    fn flush_bridge_checkpoint_on_shutdown(&self) {
        if let Some(ref bridge) = self.bridge
            && self.tip.height > 0
            && let Ok(bytes) = bridge.to_bytes()
        {
            let _ = self.store.save_forest_checkpoint(self.tip.height, &bytes);
        }
        if let Some(ref zk_tree) = self.zk_tree
            && self.tip.height > 0
            && let Ok(bytes) = zk_tree.to_compressed_bytes()
        {
            let _ = self.store.save_zk_tree_checkpoint(self.tip.height, &bytes);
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
    let live_ops: Vec<OutPoint> = store.all_utxos()?.into_iter().map(|(op, _)| op).collect();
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
        let (adds, spends) =
            StumpValidator::compute_block_leaf_delta(h, &pkg.block.transactions, &pkg.spent_utxos)?;
        bridge.replay_leaf_delta(&adds, &spends)?;
    }

    if !bridge.roots_match(expected_stump) {
        return Err(NodeError::ProofService(ProofServiceError::Proving(
            "recovered bridge forest roots do not match chain stump".into(),
        )));
    }
    Ok(bridge)
}

/// Reconstructs `Poseidon2UtxoTree` at `target_height` from the nearest `ZK_TREE_CHECKPOINTS_TABLE`
/// snapshot `<= target_height` plus fast block replay.
fn recover_zk_tree_at_height(
    store: &RedbStore,
    target_height: u64,
) -> Result<Poseidon2UtxoTree, NodeError> {
    if target_height == 0 {
        return Ok(Poseidon2UtxoTree::new());
    }
    let span = tracing::info_span!(
        "zk.accumulator.recover",
        target_height,
        checkpoint_height = tracing::field::Empty,
        replayed_blocks = tracing::field::Empty
    );
    let _guard = span.enter();
    let (cp_height, cp_bytes) = store
        .load_latest_zk_tree_checkpoint_at_or_below(target_height)?
        .unwrap_or((0, Vec::new()));
    span.record("checkpoint_height", cp_height);
    span.record("replayed_blocks", target_height.saturating_sub(cp_height));
    let mut tree = Poseidon2UtxoTree::from_compressed_bytes(&cp_bytes)?;
    for h in (cp_height + 1)..=target_height {
        let pkg = store
            .get_block_package(h)?
            .ok_or(ZkProverError::BlockNotFound(h))?;
        let st = tree.apply_block_fast(&pkg)?;
        if store.get_zk_state_root(h)?.is_none() {
            store.save_zk_state_root(h, &st)?;
        }
        if h.is_multiple_of(FOREST_CHECKPOINT_INTERVAL) {
            let zk_cp = tree.to_compressed_bytes()?;
            store.save_zk_tree_checkpoint(h, &zk_cp)?;
        }
    }
    Ok(tree)
}

/// Background worker handle that asynchronously proves committed blocks with Plonky3.
pub struct ZkProverWorkerHandle {
    shutdown_tx: watch::Sender<bool>,
}

impl ZkProverWorkerHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Subscribes to `NodeEvent::BlockCommitted` and generates Plonky3 STARK proofs off the critical
/// `NodeActor` / BFT path via `tokio::task::spawn_blocking`.
pub fn spawn_zk_prover_worker(handle: NodeHandle) -> ZkProverWorkerHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut events_rx = handle.subscribe_events();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                ev = events_rx.recv() => {
                    match ev {
                        Ok(NodeEvent::BlockCommitted { height, trace_ctx, .. }) if height > 0 => {
                            // Proving outlives the commit span: open a fresh trace and *link* to the commit.
                            let job_span =
                                tracing::info_span!(parent: None, "zk.worker.on_block_committed", height);
                            if let Some(sc) = trace_ctx.and_then(WireTraceContext::to_span_context) {
                                job_span.add_link(sc);
                            }
                            zk_worker_prove_committed(&handle, height)
                                .instrument(job_span)
                                .await;
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            handle.metrics.record_zk_worker_lagged();
                            tracing::warn!(
                                skipped,
                                "zk prover worker lagged behind node events; catching up current tip"
                            );
                            let catch_up_span =
                                tracing::info_span!(parent: None, "zk.worker.catch_up", skipped);
                            zk_worker_catch_up(&handle).instrument(catch_up_span).await;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });
    ZkProverWorkerHandle { shutdown_tx }
}

async fn zk_worker_prove_committed(handle: &NodeHandle, height: u64) {
    match handle.prove_block_at_height(height).await {
        Ok(proof) => tracing::info!(
            height,
            trace_rows = proof.trace_rows,
            proof_bytes = proof.proof_bytes.len(),
            proving_time_ms = proof.proving_time_ms,
            "generated Plonky3 ZK-STARK block proof"
        ),
        Err(e) => tracing::warn!(
            height,
            error = %e,
            "background Plonky3 ZK-STARK proving skipped"
        ),
    }
    let ep_len = handle.zk_epoch_blocks();
    if ep_len > 0 && height.is_multiple_of(ep_len) {
        let start_h = height - ep_len + 1;
        match handle.prove_epoch(start_h, height).await {
            Ok(ep_proof) => tracing::info!(
                start_height = start_h,
                end_height = height,
                trace_rows = ep_proof.trace_rows,
                proof_bytes = ep_proof.proof_bytes.len(),
                proving_time_ms = ep_proof.proving_time_ms,
                "generated Plonky3 ZK-STARK multi-block epoch proof"
            ),
            Err(e) => tracing::warn!(
                start_height = start_h,
                end_height = height,
                error = %e,
                "background Plonky3 ZK-STARK epoch proving skipped"
            ),
        }
    }
}

async fn zk_worker_catch_up(handle: &NodeHandle) {
    let st = match handle.status().await {
        Ok(st) => st,
        Err(e) => {
            tracing::warn!(error = %e, "zk worker catch-up could not read node status");
            return;
        }
    };
    if st.height == 0 {
        return;
    }
    if let Err(e) = handle.prove_block_at_height(st.height).await {
        tracing::warn!(height = st.height, error = %e, "zk worker catch-up block proof failed");
    }
    let ep_len = handle.zk_epoch_blocks();
    if ep_len > 0 && st.height >= ep_len {
        let end_h = (st.height / ep_len) * ep_len;
        let start_h = end_h - ep_len + 1;
        if let Err(e) = handle.prove_epoch(start_h, end_h).await {
            tracing::warn!(
                start_height = start_h,
                end_height = end_h,
                error = %e,
                "zk worker catch-up epoch proof failed"
            );
        }
    }
}

/// Spawns the dedicated `NodeActor` thread isolating `!Send` Utreexo forest structures.
pub fn spawn_node_actor(config: NodeConfig) -> Result<NodeHandle, NodeError> {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<TracedCommand>(256);
    let (events_tx, _) = broadcast::channel::<NodeEvent>(256);
    let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(), NodeError>>();

    let handle_zk_prover = config.zk_prover.clone();
    let handle_zk_epoch_blocks = config.zk_epoch_blocks;
    let handle_metrics = config.metrics.clone();
    let handle_settlement = config.l1_settlement.clone();
    let events_clone = events_tx.clone();
    std::thread::Builder::new()
        .name("blockchain-actor".to_string())
        .spawn(move || {
            let init_res = (|| -> Result<NodeActor, NodeError> {
                let store = RedbStore::open(&config.db_path)?;
                let mut tip = store.load_tip()?;
                let stump = store.load_stump()?;
                let stored_genesis = store.load_genesis_hash()?;
                match (config.genesis_hash, stored_genesis) {
                    (Some(g), Some(stored)) if g != stored => {
                        return Err(NodeError::GenesisMismatch(format!(
                            "database was created with genesis {}, not {}",
                            hex::encode(stored),
                            hex::encode(g)
                        )));
                    }
                    (Some(g), None) => {
                        if tip.height > 0 {
                            return Err(NodeError::GenesisMismatch(
                                "database already holds a chain created without a genesis".into(),
                            ));
                        }
                        store.save_genesis_hash(&g)?;
                    }
                    (None, Some(stored)) if config.committee.is_some() => {
                        return Err(NodeError::GenesisMismatch(format!(
                            "database belongs to genesis {}; start it with that --genesis",
                            hex::encode(stored)
                        )));
                    }
                    _ => {}
                }
                if tip.height == 0
                    && let Some(g) = config.genesis_hash.or(stored_genesis)
                {
                    tip.tip_hash = g;
                }
                let stored = CommitteeSchedule::from_epochs(
                    config.chain_id,
                    store.load_committee_epochs()?,
                )?;
                let schedule = match (config.committee, stored) {
                    // Same genesis committee: keep the history (rotations) from the database.
                    (Some(c), Some(s)) if s.epochs()[0].epoch() == c.epoch() => s,
                    (Some(_), Some(s)) if s.epochs().len() > 1 => {
                        return Err(NodeError::GenesisMismatch(format!(
                            "database committee history starts with another committee \
                             (genesis committee hash {})",
                            hex::encode(s.epochs()[0].committee_hash)
                        )));
                    }
                    (Some(c), _) => {
                        store.save_committee_epoch(c.epoch())?;
                        CommitteeSchedule::new(c)
                    }
                    (None, Some(s)) => s,
                    (None, None) => CommitteeSchedule::new(CommitteeConfig::open_test()),
                };

                let stored_vaults = store.load_vault_epochs()?;
                let vaults = if stored_vaults.is_empty() {
                    let s = VaultSchedule::from_genesis(config.vault)?;
                    if let Some(e) = s.latest() {
                        store.save_vault_epoch(e)?;
                    }
                    s
                } else {
                    let s = VaultSchedule::from_epochs(stored_vaults)?;
                    let genesis_vault = s.epochs().first().filter(|e| e.inclusion_height == 0);
                    if genesis_vault.map(|e| e.descriptor) != config.vault {
                        return Err(NodeError::GenesisMismatch(
                            "database vault history starts with another genesis vault".into(),
                        ));
                    }
                    s
                };

                let bridge = match config.mode {
                    NodeMode::Bridge => Some(recover_bridge_at_height(&store, tip.height, &stump)?),
                    NodeMode::Validator => None,
                };
                let zk_tree = match config.mode {
                    NodeMode::Bridge => Some(recover_zk_tree_at_height(&store, tip.height)?),
                    NodeMode::Validator => None,
                };

                let mut block_hash_index = HashMap::new();
                for h in 1..=tip.height {
                    if let Some(pkg) = store.get_block_package(h)? {
                        block_hash_index.insert(pkg.block.hash(), h);
                    }
                }

                let recoveries = store.load_anchor_recoveries()?;
                let epochs = config.anchoring.key_epochs()?.with_recoveries(&recoveries);
                let mut anchors = AnchorIndex::with_epochs(config.checkpoints, epochs);
                for rec in store.load_anchors()? {
                    anchors.insert(rec);
                }
                for txid in store.load_anchor_quarantine()? {
                    anchors.quarantine(txid);
                }
                for txid in &config.operator_quarantine {
                    if anchors.quarantine(*txid) {
                        store.save_anchor_quarantine(txid)?;
                        tracing::warn!(
                            l1_txid = %display_txid(txid),
                            "L1 anchor quarantined by the operator (--quarantine-anchor): not enforced"
                        );
                    }
                }
                config.l1_settlement.set_anchoring(&config.anchoring);

                Ok(NodeActor {
                    mode: config.mode,
                    chain_id: config.chain_id,
                    store,
                    stump,
                    tip,
                    schedule,
                    rotation: config.rotation,
                    peer_verifier: config.peer_verifier,
                    pending_update: None,
                    vaults,
                    vault_rotation: config.vault_rotation,
                    btc_network: config.btc_network,
                    pending_vault_update: None,
                    watched_vault_scripts: Vec::new(),
                    alerted_vault_deposits: std::cell::RefCell::new(HashSet::new()),
                    mempool: Mempool::new(config.mempool_config),
                    bridge,
                    zk_tree,
                    l1_settlement: config.l1_settlement,
                    pending_compact: HashMap::new(),
                    pending_compact_order: VecDeque::new(),
                    block_hash_index,
                    anchors,
                    anchor_cursor: 0,
                    recovery_cursor: 0,
                    recoveries,
                    live_since_l1: None,
                    anchor_live_window_secs: config.anchor_live_window_secs,
                    anchoring: config.anchoring,
                    anchor_conflict: None,
                    anchor_gap_alerted: false,
                    events: events_clone,
                    metrics: config.metrics,
                })
            })();

            match init_res {
                Ok(mut actor) => {
                    actor.refresh_chain_gauges();
                    actor.sync_watched_vaults();
                    // Persisted anchors and checkpoints against the stored chain, then
                    // whatever the observer already found.
                    let known: Vec<u64> = actor
                        .anchors
                        .checkpoints()
                        .keys()
                        .copied()
                        .chain(actor.anchors.anchors().map(|a| a.l2_height))
                        .collect();
                    for height in known {
                        actor.check_local_block_against_index(height);
                    }
                    actor.refresh_anchor_index();
                    let _ = init_tx.send(Ok(()));
                    let mut shutdown_reply = None;
                    while let Some(traced) = cmd_rx.blocking_recv() {
                        let _entered = traced.span.enter();
                        let label = traced.cmd.label();
                        let cmd_span = if traced.cmd.is_zk_heavy() {
                            tracing::info_span!("actor.command", command = label)
                        } else {
                            tracing::debug_span!("actor.command", command = label)
                        };
                        let _cmd_entered = cmd_span.enter();
                        let cmd_started = Instant::now();
                        let shutdown = actor.handle_command(traced.cmd);
                        actor
                            .metrics
                            .record_actor_command(label, cmd_started.elapsed().as_secs_f64());
                        if let Some(reply) = shutdown {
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
            zk_prover: handle_zk_prover,
            zk_epoch_blocks: handle_zk_epoch_blocks,
            zk_prove_gate: Arc::new(Semaphore::new(1)),
            metrics: handle_metrics,
            l1_settlement: handle_settlement,
            anchor_lock: Arc::new(tokio::sync::Mutex::new(())),
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(NodeError::ActorClosed),
    }
}
