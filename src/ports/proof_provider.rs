use crate::domain::model::{OutPoint, SpentUtxo, Transaction, UtxoEntry};
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProofServiceError {
    #[error("utreexo proof generation error: {0}")]
    Proving(String),
    #[error("utreexo forest I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("UTXO not found while generating proof for {0:?}")]
    UtxoNotFound(OutPoint),
}

/// Complete proving plan for a candidate block.
pub struct BridgeProofPlan {
    pub proof: Proof<BitcoinNodeHash>,
    pub proof_bytes: Vec<u8>,
    pub spent_utxos: Vec<SpentUtxo>,
    pub add_hashes: Vec<BitcoinNodeHash>,
    pub spend_hashes: Vec<BitcoinNodeHash>,
}

/// Hexagonal port for Utreexo Bridge proof generation, O(1) pre-signature DoS filtering,
/// and mempool batch proof caching.
pub trait ProofService {
    /// O(1) pre-signature anti-DoS membership check before spending CPU on ML-DSA-65 verification.
    fn contains_utxo_fast(&self, outpoint: &OutPoint) -> bool;

    /// Generates (or fetches from Batch Proof Cache) a proof for a set of historical outpoints.
    fn prove_outpoints(
        &mut self,
        targets: &[(OutPoint, UtxoEntry)],
    ) -> Result<Proof<BitcoinNodeHash>, ProofServiceError>;

    /// Plans the full Utreexo proof, `spent_utxos`, and leaf deltas for a block.
    fn plan_block_proof<F>(
        &self,
        next_height: u64,
        transactions: &[Transaction],
        lookup_utxo: F,
    ) -> Result<BridgeProofPlan, ProofServiceError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>;

    /// Replays raw Utreexo leaf hashes onto the forest during fast recovery from a checkpoint.
    fn replay_leaf_delta(
        &mut self,
        add_hashes: &[BitcoinNodeHash],
        spend_hashes: &[BitcoinNodeHash],
    ) -> Result<(), ProofServiceError>;

    /// Applies a committed block's leaf delta to the in-memory forest and invalidates stale cache entries.
    fn apply_delta(
        &mut self,
        added: &[(OutPoint, UtxoEntry)],
        removed: &[OutPoint],
        add_hashes: &[BitcoinNodeHash],
        spend_hashes: &[BitcoinNodeHash],
    ) -> Result<(), ProofServiceError>;

    fn to_bytes(&self) -> Result<Vec<u8>, ProofServiceError>;
    fn roots_match(&self, stump: &Stump) -> bool;
}
