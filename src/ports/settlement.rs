use crate::domain::anchor::{AnchorRecord, AnchoringRules};
use crate::domain::anchor_recovery::RecoveryRecord;
use crate::domain::crypto::Hash256;
use crate::domain::l1::{L1AnchorRecord, L2AnchorCommitment};
use crate::domain::model::BitcoinL1Origin;
use crate::ports::zk_prover::ZkEpochProof;
use thiserror::Error;

/// Epoch proofs the node holds, for anchor signers whose own node must verify the chain of ZK
/// states up to the anchored epoch (R8b, PROTOCOL.md §5.4).
pub trait EpochProofSource: Send + Sync {
    /// Persisted epoch proofs with `after < end_height <= up_to`, ascending by end height.
    fn epoch_proofs_ending_in(&self, after: u64, up_to: u64) -> Vec<ZkEpochProof>;
}

/// No epoch proofs (nodes without a ZK prover, tests).
pub struct NoEpochProofs;

impl EpochProofSource for NoEpochProofs {
    fn epoch_proofs_ending_in(&self, _after: u64, _up_to: u64) -> Vec<ZkEpochProof> {
        Vec::new()
    }
}

/// Observed, confirmed Bitcoin L1 Peg-In deposit targeting Qtreexo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedL1PegIn {
    pub origin: BitcoinL1Origin,
    pub amount_sats: u64,
    pub recipient_pk_hash: Hash256,
    /// `script_pubkey` the deposit paid. Whether that vault accepted deposits at
    /// `origin.l1_block_height` is a consensus rule decided by the node (`VaultSchedule`).
    pub vault_script: Vec<u8>,
}

/// An L1 output proven to exist with the claimed value and QPI1 recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPegIn {
    pub confirmations: u64,
    /// `script_pubkey` the output paid (checked by the node against the vault schedule).
    pub vault_script: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum SettlementError {
    #[error("Bitcoin L1 Peg-In origin not observed on L1: {0}")]
    OriginNotFound(String),
    #[error("Bitcoin L1 connector error: {0}")]
    Connector(String),
    #[error("Bitcoin L1 feature not configured: {0}")]
    NotConfigured(String),
    #[error("Bitcoin L1 Peg-In output mismatch: {0}")]
    InvalidOriginOutput(String),
    #[error("Bitcoin L1 Taproot error: {0}")]
    Taproot(String),
}

/// Hexagonal port abstracting Bitcoin Layer 1 observation (6-confirmation Peg-In maturity
/// and Taproot checkpoint anchoring).
pub trait L1Settlement: Send + Sync {
    /// Returns the latest observed Bitcoin L1 tip height.
    fn current_l1_height(&self) -> u64;

    /// Returns a freshly queried L1 tip height when the backend supports on-demand queries
    /// (falls back to the cached `current_l1_height`).
    fn refresh_l1_height(&self) -> u64 {
        self.current_l1_height()
    }

    /// Verifies that `origin` exists on Bitcoin L1 and returns its confirmation count.
    fn verify_pegin_confirmations(&self, origin: &BitcoinL1Origin) -> Result<u64, SettlementError>;

    /// Verifies that `origin` exists on Bitcoin L1 AND matches `expected_value` +
    /// `expected_recipient_pk_hash`, returning its confirmations and the script it paid.
    fn verify_pegin_output(
        &self,
        origin: &BitcoinL1Origin,
        expected_value: u64,
        expected_recipient_pk_hash: &Hash256,
    ) -> Result<VerifiedPegIn, SettlementError>;

    /// Vault scripts whose deposits the observer must report (the node keeps this in sync
    /// with the chain's vault schedule).
    fn set_watched_vaults(&self, _scripts: Vec<Vec<u8>>) {}

    /// Anchoring rules (genesis plus release amendments, R6/R7): the observer scans the
    /// recovery chain and every anchor key that was ever authorized.
    fn set_anchoring(&self, _rules: &AnchoringRules) {}

    /// Anchors with at least `MIN_L1_CONFIRMATIONS` spending a key that was ever authorized
    /// (the node filters them by key epoch). The log is append-only: returns the entries from
    /// position `cursor` on and the next cursor (never blocks on L1 I/O). Duplicates are
    /// allowed; the node's index dedups.
    fn anchor_records_since(&self, cursor: usize) -> (Vec<AnchorRecord>, usize) {
        (Vec::new(), cursor)
    }

    /// Recovery transactions (R7) with at least `MIN_L1_CONFIRMATIONS`, append-only like
    /// [`Self::anchor_records_since`].
    fn recovery_records_since(&self, cursor: usize) -> (Vec<RecoveryRecord>, usize) {
        (Vec::new(), cursor)
    }

    /// Whether the first full anchor scan finished (the node only quarantines anchors that
    /// appear after it, see PROTOCOL.md §4.5).
    fn anchor_scan_ready(&self) -> bool {
        true
    }

    /// Returns the most recently anchored Bitcoin L1 transaction ID (all zeros if none).
    fn latest_anchor_txid(&self) -> Hash256 {
        [0u8; 32]
    }

    /// Returns matured Bitcoin L1 Peg-In deposits falling inside `(prev_l1_anchor ..= current_l1_height]`.
    fn fetch_matured_pegins(
        &self,
        _prev_l1_anchor: u64,
        _current_l1_height: u64,
    ) -> Result<Vec<ObservedL1PegIn>, SettlementError> {
        Ok(Vec::new())
    }

    /// Matured Peg-Ins in `(prev_l1_anchor ..= current_l1_height]` from state refreshed in
    /// the background, **without blocking on L1 I/O** (safe inside a BFT round). `None` means
    /// no sufficiently fresh view is available: callers must treat the answer as unknown.
    fn cached_matured_pegins(
        &self,
        prev_l1_anchor: u64,
        current_l1_height: u64,
    ) -> Option<Vec<ObservedL1PegIn>> {
        self.fetch_matured_pegins(prev_l1_anchor, current_l1_height)
            .ok()
    }

    /// Builds the anchor transaction of an L2 checkpoint commitment, collects `threshold`
    /// signatures of the signer policy in force (local keys and remote `anchor-signer`s, R8)
    /// and broadcasts it onto Bitcoin L1. Blocks on network I/O: never call it on the node
    /// actor thread. A `QTRZ` commitment that does not gather enough signatures falls back to
    /// `QTRX`; the returned record carries the commitment actually anchored.
    fn publish_anchor_commitment(
        &self,
        _commitment: &L2AnchorCommitment,
        _epochs: &dyn EpochProofSource,
    ) -> Result<L1AnchorRecord, SettlementError> {
        Err(SettlementError::NotConfigured(
            "Bitcoin L1 anchor signer is not configured".into(),
        ))
    }

    /// Broadcasts a signed raw Bitcoin L1 transaction (hex-encoded) and returns its txid bytes.
    fn broadcast_raw_tx_hex(&self, _tx_hex: &str) -> Result<Hash256, SettlementError> {
        Err(SettlementError::NotConfigured(
            "Bitcoin L1 Esplora client is not configured".into(),
        ))
    }
}
