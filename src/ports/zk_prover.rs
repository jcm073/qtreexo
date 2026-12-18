use crate::domain::crypto::Hash256;
use crate::domain::model::{BlockPackage, OutPoint, UtxoEntry, block_subsidy, compute_merkle_root};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Current binary format version for Qtreexo Plonky3 single-block accounting proofs (Marco 4A).
pub const ZK_PROOF_VERSION: u8 = 1;

/// Current binary format version for Qtreexo Plonky3 Merkle-accumulator & multi-block epoch proofs (Marco 4B).
pub const ZK_EPOCH_PROOF_VERSION: u8 = 2;

/// Fixed height of the sequential-index Poseidon2 UTXO Merkle tree ($2^{32} \approx 4.29 \times 10^9$ leaves).
pub const ZK_UTXO_TREE_DEPTH: usize = 32;

/// Maximum number of contiguous blocks aggregated inside a single `ZkEpochProof`.
pub const MAX_ZK_EPOCH_BLOCKS: usize = 64;

/// Default automatic epoch proving window (`--zk-epoch-blocks`).
pub const DEFAULT_ZK_EPOCH_BLOCKS: u64 = 64;

/// Hard decompression cap (8 MiB) on serialized STARK proofs to mitigate zip-bomb DoS.
pub const MAX_ZK_PROOF_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ZkProverError {
    #[error("zk-stark prover is not enabled on this node: {0}")]
    NotConfigured(&'static str),
    #[error("block at height {0} not found")]
    BlockNotFound(u64),
    #[error("invalid block witness for zk-stark proving: {0}")]
    InvalidWitness(String),
    #[error("zk-stark proof generation failed: {0}")]
    Proving(String),
    #[error("zk-stark proof verification failed: {0}")]
    Verification(String),
    #[error("zk-stark proof serialization error: {0}")]
    Serialization(String),
    #[error("zk-stark proof compression error: {0}")]
    Compression(String),
}

/// Atomic accounting event proved step-by-step inside the Plonky3 execution trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZkBlockEvent {
    Coinbase(u64),
    PegIn(u64),
    TxInput(u64),
    TxOutput(u64),
    PegOut(u64),
    TxFee(u64),
}

/// Public inputs cryptographically bound to the Plonky3 STARK transcript and AIR last-row constraints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkBlockPublicInputs {
    pub height: u64,
    pub l1_anchor_height: u64,
    pub block_subsidy: u64,
    pub prev_block_hash: Hash256,
    pub block_hash: Hash256,
    pub utreexo_root_hash: Hash256,
    pub merkle_root: Hash256,
    pub total_coinbase: u64,
    pub total_fees: u64,
    pub total_pegin: u64,
    pub total_pegout: u64,
    pub total_tx_in: u64,
    pub total_tx_out: u64,
    /// 8 canonical BabyBear elements produced by Poseidon2 over the block's UTXO delta.
    pub utxo_delta_commitment: [u32; 8],
}

/// Prover witness extracted from a validated [`BlockPackage`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkBlockWitness {
    pub public_inputs: ZkBlockPublicInputs,
    pub events: Vec<ZkBlockEvent>,
    /// Exact non-negative remainder `block_subsidy + total_fees - total_coinbase`.
    pub coinbase_slack: u64,
}

/// Self-contained zstd-compressed Plonky3 STARK proof for a committed block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkBlockProof {
    pub version: u8,
    pub public_inputs: ZkBlockPublicInputs,
    pub trace_rows: u32,
    pub proving_time_ms: u64,
    pub proof_bytes: Vec<u8>,
}

/// Compact 40-byte stateless verifier state for the dual Poseidon2 UTXO Merkle accumulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkAccumulatorState {
    /// 8 canonical BabyBear elements representing the depth-32 Poseidon2 Merkle root.
    pub root: [u32; 8],
    /// Monotonic sequential leaf index (`0 .. 2^32`) for the next spendable UTXO creation.
    pub next_leaf_index: u64,
}

impl ZkAccumulatorState {
    /// Bijective 32-byte little-endian encoding of the 8 canonical BabyBear root elements.
    pub fn root_to_hash256(&self) -> Hash256 {
        let mut out = [0u8; 32];
        for (i, &limb) in self.root.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    pub fn root_from_hash256(bytes: &Hash256) -> [u32; 8] {
        let mut root = [0u32; 8];
        for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            root[i] = u32::from_le_bytes(*chunk);
        }
        root
    }
}

/// Logical UTXO role for an in-circuit Poseidon2 Merkle tree update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZkMerkleOpKind {
    CoinbaseCreate,
    PegInCreate,
    TxInputSpend,
    TxOutputCreate,
}

impl ZkMerkleOpKind {
    pub const fn tag_u16(self) -> u16 {
        match self {
            Self::CoinbaseCreate => 1,
            Self::PegInCreate => 2,
            Self::TxInputSpend => 3,
            Self::TxOutputCreate => 4,
        }
    }

    pub const fn is_creation(self) -> bool {
        !matches!(self, Self::TxInputSpend)
    }
}

/// Complete depth-32 Poseidon2 Merkle inclusion & update witness for one UTXO touch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkMerkleUpdateWitness {
    pub kind: ZkMerkleOpKind,
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
    pub pos: u32,
    pub leaf_hash: [u32; 8],
    pub siblings: [[u32; 8]; ZK_UTXO_TREE_DEPTH],
    pub old_root: [u32; 8],
    pub new_root: [u32; 8],
}

/// Atomic event proved step-by-step inside the Marco 4B `QtreexoEpochStateAir` trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZkEpochStep {
    MerkleUtxo(Box<ZkMerkleUpdateWitness>),
    PegOut {
        value: u64,
        recipient_pk_hash: Hash256,
    },
    TxFee(u64),
}

/// Per-block witness slice inside a multi-block [`ZkEpochWitness`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkEpochBlockWitness {
    pub height: u64,
    pub l1_anchor_height: u64,
    pub prev_block_hash: Hash256,
    pub block_hash: Hash256,
    pub utreexo_root_hash: Hash256,
    pub merkle_root: Hash256,
    pub steps: Vec<ZkEpochStep>,
    pub coinbase_slack: u64,
}

/// Public inputs cryptographically bound to a Marco 4B multi-block [`ZkEpochProof`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkEpochPublicInputs {
    pub start_height: u64,
    pub end_height: u64,
    pub first_prev_block_hash: Hash256,
    pub last_block_hash: Hash256,
    pub last_utreexo_root_hash: Hash256,
    pub last_l1_anchor_height: u64,
    pub prev_zk_state: ZkAccumulatorState,
    pub new_zk_state: ZkAccumulatorState,
    pub total_coinbase: u64,
    pub total_fees: u64,
    pub total_pegin: u64,
    pub total_pegout: u64,
    pub total_tx_in: u64,
    pub total_tx_out: u64,
    /// In-circuit Poseidon2 rolling transcript commitment over all UTXO touches, Peg-Outs, and block headers.
    pub tx_io_commitment: [u32; 8],
}

/// Complete multi-block epoch witness (`1 ..= 64` contiguous blocks).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkEpochWitness {
    pub public_inputs: ZkEpochPublicInputs,
    pub blocks: Vec<ZkEpochBlockWitness>,
}

/// Self-contained zstd-compressed Plonky3 STARK validity proof for an epoch `[start_height..=end_height]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkEpochProof {
    pub version: u8,
    pub public_inputs: ZkEpochPublicInputs,
    pub trace_rows: u32,
    pub proving_time_ms: u64,
    pub proof_bytes: Vec<u8>,
}

impl ZkEpochProof {
    /// Deterministic domain-separated BLAKE3 digest of this serialized epoch proof for Bitcoin L1 `QTRZ` anchoring.
    pub fn commitment_hash(&self) -> Result<Hash256, ZkProverError> {
        let encoded = postcard::to_allocvec(self)
            .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
        Ok(blake3::derive_key(
            "qtreexo/zk/epoch-proof-commitment/v1",
            &encoded,
        ))
    }
}

/// Hexagonal port for zero-knowledge STARK block and epoch validity proving and verification.
pub trait ZkStateProver: Send + Sync {
    fn prove_block(&self, witness: &ZkBlockWitness) -> Result<ZkBlockProof, ZkProverError>;
    fn verify_block(&self, proof: &ZkBlockProof) -> Result<(), ZkProverError>;
    fn prove_epoch(&self, witness: &ZkEpochWitness) -> Result<ZkEpochProof, ZkProverError>;
    fn verify_epoch(&self, proof: &ZkEpochProof) -> Result<(), ZkProverError>;
}

/// Extracts a deterministic [`ZkBlockWitness`] from a committed [`BlockPackage`] and its
/// externally computed Poseidon2 UTXO-delta commitment.
pub fn extract_block_zk_witness(
    pkg: &BlockPackage,
    utxo_delta_commitment: [u32; 8],
) -> Result<ZkBlockWitness, ZkProverError> {
    let block = &pkg.block;
    if block.header.height == 0 {
        return Err(ZkProverError::InvalidWitness(
            "cannot extract zk witness for genesis block (height 0)".into(),
        ));
    }
    let merkle_root = compute_merkle_root(&block.transactions)
        .map_err(|e| ZkProverError::InvalidWitness(format!("merkle root error: {e}")))?;
    if merkle_root != block.header.merkle_root {
        return Err(ZkProverError::InvalidWitness(
            "block header merkle_root mismatch".to_string(),
        ));
    }

    let mut provided_spent: HashMap<OutPoint, UtxoEntry> =
        HashMap::with_capacity(pkg.spent_utxos.len());
    for su in &pkg.spent_utxos {
        if provided_spent
            .insert(su.outpoint.clone(), su.entry.clone())
            .is_some()
        {
            return Err(ZkProverError::InvalidWitness(format!(
                "duplicate spent UTXO in block package: {:?}",
                su.outpoint
            )));
        }
    }

    let mut intra_created: HashMap<OutPoint, UtxoEntry> = HashMap::new();
    let mut spent_all: HashSet<OutPoint> = HashSet::new();
    let mut events = Vec::new();

    let mut total_coinbase: u64 = 0;
    let mut total_pegin: u64 = 0;
    let mut total_pegout: u64 = 0;
    let mut total_tx_in: u64 = 0;
    let mut total_tx_out: u64 = 0;
    let mut total_fees: u64 = 0;

    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let txid = tx
            .txid()
            .map_err(|e| ZkProverError::InvalidWitness(format!("txid error at {tx_index}: {e}")))?;

        if tx.is_coinbase() {
            if tx_index != 0 {
                return Err(ZkProverError::InvalidWitness(
                    "coinbase transaction must be at index 0".to_string(),
                ));
            }
            let mut cb_sum: u64 = 0;
            for (vout, out) in tx.body.outputs.iter().enumerate() {
                cb_sum = cb_sum
                    .checked_add(out.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("coinbase u64 overflow".into()))?;
                intra_created.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height: block.header.height,
                    },
                );
            }
            total_coinbase = cb_sum;
            events.push(ZkBlockEvent::Coinbase(cb_sum));
            continue;
        }

        if tx.is_pegin() {
            let mut pegin_sum: u64 = 0;
            for (vout, out) in tx.body.outputs.iter().enumerate() {
                pegin_sum = pegin_sum
                    .checked_add(out.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("pegin u64 overflow".into()))?;
                intra_created.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height: block.header.height,
                    },
                );
            }
            total_pegin = total_pegin
                .checked_add(pegin_sum)
                .ok_or_else(|| ZkProverError::InvalidWitness("total_pegin overflow".into()))?;
            events.push(ZkBlockEvent::PegIn(pegin_sum));
            continue;
        }

        let mut tx_in: u64 = 0;
        for outpoint in &tx.body.inputs {
            if !spent_all.insert(outpoint.clone()) {
                return Err(ZkProverError::InvalidWitness(format!(
                    "double spend within block at {outpoint:?}"
                )));
            }
            let entry = if let Some(e) = intra_created.remove(outpoint) {
                e
            } else if let Some(e) = provided_spent.remove(outpoint) {
                e
            } else {
                return Err(ZkProverError::InvalidWitness(format!(
                    "missing spent UTXO for input {outpoint:?}"
                )));
            };
            tx_in = tx_in
                .checked_add(entry.value)
                .ok_or_else(|| ZkProverError::InvalidWitness("tx_in overflow".into()))?;
            total_tx_in = total_tx_in
                .checked_add(entry.value)
                .ok_or_else(|| ZkProverError::InvalidWitness("total_tx_in overflow".into()))?;
            events.push(ZkBlockEvent::TxInput(entry.value));
        }

        let mut tx_out: u64 = 0;
        for (vout, out) in tx.body.outputs.iter().enumerate() {
            tx_out = tx_out
                .checked_add(out.value)
                .ok_or_else(|| ZkProverError::InvalidWitness("tx_out overflow".into()))?;
            total_tx_out = total_tx_out
                .checked_add(out.value)
                .ok_or_else(|| ZkProverError::InvalidWitness("total_tx_out overflow".into()))?;
            if out.is_pegout() {
                total_pegout = total_pegout
                    .checked_add(out.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("total_pegout overflow".into()))?;
                events.push(ZkBlockEvent::PegOut(out.value));
            } else {
                intra_created.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height: block.header.height,
                    },
                );
                events.push(ZkBlockEvent::TxOutput(out.value));
            }
        }

        if tx_in < tx_out {
            return Err(ZkProverError::InvalidWitness(format!(
                "inflation detected at tx {tx_index}: inputs {tx_in} < outputs {tx_out}"
            )));
        }
        let fee = tx_in - tx_out;
        total_fees = total_fees
            .checked_add(fee)
            .ok_or_else(|| ZkProverError::InvalidWitness("total_fees overflow".into()))?;
        events.push(ZkBlockEvent::TxFee(fee));
    }

    if let Some((extra, _)) = provided_spent.into_iter().next() {
        return Err(ZkProverError::InvalidWitness(format!(
            "unconsumed spent_utxo in block package: {extra:?}"
        )));
    }

    let subsidy = block_subsidy(block.header.height);
    let max_coinbase = subsidy
        .checked_add(total_fees)
        .ok_or_else(|| ZkProverError::InvalidWitness("max_coinbase overflow".into()))?;
    if total_coinbase > max_coinbase {
        return Err(ZkProverError::InvalidWitness(format!(
            "coinbase {total_coinbase} exceeds subsidy+fees {max_coinbase}"
        )));
    }
    let coinbase_slack = max_coinbase - total_coinbase;

    Ok(ZkBlockWitness {
        public_inputs: ZkBlockPublicInputs {
            height: block.header.height,
            l1_anchor_height: block.header.l1_anchor_height,
            block_subsidy: subsidy,
            prev_block_hash: block.header.prev_block_hash,
            block_hash: block.hash(),
            utreexo_root_hash: block.header.utreexo_root_hash,
            merkle_root: block.header.merkle_root,
            total_coinbase,
            total_fees,
            total_pegin,
            total_pegout,
            total_tx_in,
            total_tx_out,
            utxo_delta_commitment,
        },
        events,
        coinbase_slack,
    })
}
