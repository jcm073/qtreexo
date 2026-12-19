use crate::domain::crypto::Hash256;
use crate::domain::model::{BlockPackage, OutPoint, UtxoEntry, block_subsidy, compute_merkle_root};
use crate::ports::zk_prover::{
    MAX_ZK_EPOCH_BLOCKS, ZK_UTXO_TREE_DEPTH, ZkAccumulatorState, ZkEpochBlockWitness,
    ZkEpochPublicInputs, ZkEpochStep, ZkEpochWitness, ZkMerkleOpKind, ZkMerkleUpdateWitness,
    ZkProverError,
};
use p3_baby_bear::{BabyBear, default_babybear_poseidon2_16};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::sync::OnceLock;

type Val = BabyBear;

/// Hard decompression cap (64 MiB) on serialized `Poseidon2UtxoTree` checkpoints.
pub const MAX_ZK_TREE_CHECKPOINT_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const CHECKPOINT_ZSTD_LEVEL: i32 = 3;

/// Fixed 8-element zero leaf representing an untouched slot in the depth-32 tree.
pub const EMPTY_ZK_LEAF: [u32; 8] = [0u32; 8];

/// Domain tags encoded as canonical 16-bit limbs inside `Poseidon2BabyBear<16>`.
pub const IO_TAG_PEGOUT: u32 = 5;
pub const IO_TAG_BLOCK_END: u32 = 6;

static EMPTY_SUBTREES: OnceLock<[[u32; 8]; ZK_UTXO_TREE_DEPTH + 1]> = OnceLock::new();
static SPENT_TOMBSTONE: OnceLock<[u32; 8]> = OnceLock::new();

/// Computes one 2-to-1 `Poseidon2BabyBear<16>` compression (`TruncatedPermutation<Perm, 2, 8, 16>`).
pub fn poseidon2_compress2(left: &[u32; 8], right: &[u32; 8]) -> [u32; 8] {
    let perm = default_babybear_poseidon2_16();
    let mut state = [Val::ZERO; 16];
    for i in 0..8 {
        state[i] = Val::from_u32(left[i]);
        state[8 + i] = Val::from_u32(right[i]);
    }
    perm.permute_mut(&mut state);
    core::array::from_fn(|i| state[i].as_canonical_u32())
}

/// Precomputed empty-subtree Poseidon2 roots for levels `0..=32`.
pub fn empty_subtree_hashes() -> &'static [[u32; 8]; ZK_UTXO_TREE_DEPTH + 1] {
    EMPTY_SUBTREES.get_or_init(|| {
        let mut levels = [[0u32; 8]; ZK_UTXO_TREE_DEPTH + 1];
        levels[0] = EMPTY_ZK_LEAF;
        for lvl in 0..ZK_UTXO_TREE_DEPTH {
            let prev = levels[lvl];
            levels[lvl + 1] = poseidon2_compress2(&prev, &prev);
        }
        levels
    })
}

/// Domain-separated non-zero tombstone written to a leaf slot when its UTXO is spent.
pub fn spent_tombstone_leaf() -> [u32; 8] {
    *SPENT_TOMBSTONE.get_or_init(|| {
        let tag_bytes = b"QTRX_TOMBSTONE01";
        let left: [u32; 8] = core::array::from_fn(|i| {
            u16::from_le_bytes([tag_bytes[i * 2], tag_bytes[i * 2 + 1]]) as u32
        });
        let right = [1u32, 0, 0, 0, 0, 0, 0, 0];
        poseidon2_compress2(&left, &right)
    })
}

#[inline]
pub fn u64_to_u16_limbs(val: u64) -> [u32; 4] {
    [
        (val & 0xFFFF) as u32,
        ((val >> 16) & 0xFFFF) as u32,
        ((val >> 32) & 0xFFFF) as u32,
        ((val >> 48) & 0xFFFF) as u32,
    ]
}

#[inline]
pub fn hash256_half_to_u16_limbs(half16: &[u8]) -> [u32; 8] {
    core::array::from_fn(|i| {
        let lo = half16.get(i * 2).copied().unwrap_or(0);
        let hi = half16.get(i * 2 + 1).copied().unwrap_or(0);
        u16::from_le_bytes([lo, hi]) as u32
    })
}

/// Encodes `(OutPoint, UtxoEntry)` into 6 exact rate-8 chunks (`48` 16-bit elements, zero padding ambiguity).
///
/// Layout:
/// - Chunk 0: `"QTRX_UTXO_V1"` (`6` u16 limbs) + `vout` (`2` u16 limbs)
/// - Chunk 1: `txid[0..16]` (`8` u16 limbs)
/// - Chunk 2: `txid[16..32]` (`8` u16 limbs)
/// - Chunk 3: `recipient_pk_hash[0..16]` (`8` u16 limbs)
/// - Chunk 4: `recipient_pk_hash[16..32]` (`8` u16 limbs)
/// - Chunk 5: `entry.value` (`4` u16 limbs) + `entry.height` (`4` u16 limbs)
pub fn encode_utxo_leaf_chunks(outpoint: &OutPoint, entry: &UtxoEntry) -> [[u32; 8]; 6] {
    let tag = b"QTRX_UTXO_V1";
    let mut c0 = [0u32; 8];
    for i in 0..6 {
        c0[i] = u16::from_le_bytes([tag[i * 2], tag[i * 2 + 1]]) as u32;
    }
    c0[6] = outpoint.vout & 0xFFFF;
    c0[7] = (outpoint.vout >> 16) & 0xFFFF;

    let c1 = hash256_half_to_u16_limbs(&outpoint.txid[0..16]);
    let c2 = hash256_half_to_u16_limbs(&outpoint.txid[16..32]);
    let c3 = hash256_half_to_u16_limbs(&entry.recipient_pk_hash[0..16]);
    let c4 = hash256_half_to_u16_limbs(&entry.recipient_pk_hash[16..32]);

    let val_limbs = u64_to_u16_limbs(entry.value);
    let h_limbs = u64_to_u16_limbs(entry.height);
    let c5 = [
        val_limbs[0],
        val_limbs[1],
        val_limbs[2],
        val_limbs[3],
        h_limbs[0],
        h_limbs[1],
        h_limbs[2],
        h_limbs[3],
    ];

    [c0, c1, c2, c3, c4, c5]
}

/// Hashes a UTXO leaf with overwrite-mode `Poseidon2BabyBear<16>` sponge (exact parity with `PaddingFreeSponge<Perm, 16, 8, 8>`).
pub fn hash_utxo_leaf_poseidon2(outpoint: &OutPoint, entry: &UtxoEntry) -> [u32; 8] {
    let chunks = encode_utxo_leaf_chunks(outpoint, entry);
    let perm = default_babybear_poseidon2_16();
    let mut state = [Val::ZERO; 16];
    for chunk in &chunks {
        for i in 0..8 {
            state[i] = Val::from_u32(chunk[i]);
        }
        perm.permute_mut(&mut state);
    }
    core::array::from_fn(|i| state[i].as_canonical_u32())
}

/// Folds a Merkle UTXO operation into the rolling `tx_io_commitment` accumulator.
pub fn fold_io_utxo_op(
    io_acc: &[u32; 8],
    kind: ZkMerkleOpKind,
    block_height: u64,
    leaf_hash: &[u32; 8],
) -> [u32; 8] {
    let h = u64_to_u16_limbs(block_height);
    let meta = [kind.tag_u16() as u32, h[0], h[1], h[2], h[3], 0, 0, 0];
    let mid = poseidon2_compress2(io_acc, &meta);
    poseidon2_compress2(&mid, leaf_hash)
}

/// Folds a Peg-Out burn output into the rolling `tx_io_commitment` accumulator.
pub fn fold_io_pegout_op(
    io_acc: &[u32; 8],
    block_height: u64,
    value: u64,
    recipient_pk_hash: &Hash256,
) -> [u32; 8] {
    let h = u64_to_u16_limbs(block_height);
    let v = u64_to_u16_limbs(value);
    let meta = [IO_TAG_PEGOUT, h[0], h[1], h[2], h[3], 0, 0, 0];
    let val_chunk = [v[0], v[1], v[2], v[3], 0, 0, 0, 0];
    let p0 = poseidon2_compress2(&meta, &val_chunk);
    let p1 = poseidon2_compress2(&p0, &hash256_half_to_u16_limbs(&recipient_pk_hash[0..16]));
    let peg_digest =
        poseidon2_compress2(&p1, &hash256_half_to_u16_limbs(&recipient_pk_hash[16..32]));
    poseidon2_compress2(io_acc, &peg_digest)
}

/// Folds a committed block header summary into the rolling `tx_io_commitment` accumulator.
pub fn fold_io_block_end(
    io_acc: &[u32; 8],
    height: u64,
    l1_anchor_height: u64,
    block_hash: &Hash256,
    utreexo_root_hash: &Hash256,
) -> [u32; 8] {
    let h = u64_to_u16_limbs(height);
    let a = u64_to_u16_limbs(l1_anchor_height);
    let meta = [IO_TAG_BLOCK_END, h[0], h[1], h[2], h[3], 0, 0, 0];
    let anchor_chunk = [a[0], a[1], a[2], a[3], 0, 0, 0, 0];
    let b0 = poseidon2_compress2(&meta, &anchor_chunk);
    let b1 = poseidon2_compress2(&b0, &hash256_half_to_u16_limbs(&block_hash[0..16]));
    let b2 = poseidon2_compress2(&b1, &hash256_half_to_u16_limbs(&block_hash[16..32]));
    let b3 = poseidon2_compress2(&b2, &hash256_half_to_u16_limbs(&utreexo_root_hash[0..16]));
    let hdr_digest =
        poseidon2_compress2(&b3, &hash256_half_to_u16_limbs(&utreexo_root_hash[16..32]));
    poseidon2_compress2(io_acc, &hdr_digest)
}

/// Computes `tx_io_commitment` 100% statelessly from `&[BlockPackage]` (`0` UTXOs on disk, `0` Merkle tree).
///
/// Allows any Stateless Validator, Watchtower, or Bitcoin L1 anchor signer to verify in sub-millisecond
/// time that a `ZkEpochProof` was generated over the exact BFT-signed transactions and headers.
pub fn compute_stateless_epoch_io_commitment(
    packages: &[BlockPackage],
) -> Result<[u32; 8], ZkProverError> {
    let _span =
        tracing::info_span!("zk.stateless.io_commitment", blocks = packages.len()).entered();
    if packages.is_empty() || packages.len() > MAX_ZK_EPOCH_BLOCKS {
        return Err(ZkProverError::InvalidWitness(format!(
            "epoch package count {} must be in 1..={MAX_ZK_EPOCH_BLOCKS}",
            packages.len()
        )));
    }

    let mut io_acc = [0u32; 8];
    for (blk_idx, pkg) in packages.iter().enumerate() {
        let block = &pkg.block;
        let height = block.header.height;
        if height == 0 {
            return Err(ZkProverError::InvalidWitness(
                "genesis block (height 0) cannot be part of an epoch".into(),
            ));
        }
        if blk_idx > 0 {
            let prev_pkg = &packages[blk_idx - 1];
            if height != prev_pkg.block.header.height + 1 {
                return Err(ZkProverError::InvalidWitness(
                    "non-contiguous block heights in epoch".into(),
                ));
            }
            if block.header.prev_block_hash != prev_pkg.block.hash() {
                return Err(ZkProverError::InvalidWitness(
                    "prev_block_hash mismatch in epoch".into(),
                ));
            }
        }
        let merkle_root = compute_merkle_root(&block.transactions).map_err(|e| {
            ZkProverError::InvalidWitness(format!("merkle root error at height {height}: {e}"))
        })?;
        if merkle_root != block.header.merkle_root {
            return Err(ZkProverError::InvalidWitness(format!(
                "block header merkle_root mismatch at height {height}"
            )));
        }

        let mut provided_spent: HashMap<OutPoint, UtxoEntry> =
            HashMap::with_capacity(pkg.spent_utxos.len());
        for su in &pkg.spent_utxos {
            if provided_spent
                .insert(su.outpoint.clone(), su.entry.clone())
                .is_some()
            {
                return Err(ZkProverError::InvalidWitness(format!(
                    "duplicate spent_utxo {:?} at height {height}",
                    su.outpoint
                )));
            }
        }
        let mut intra_created: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        let mut spent_in_block: HashSet<OutPoint> = HashSet::new();

        for (tx_idx, tx) in block.transactions.iter().enumerate() {
            if tx.body.outputs.is_empty() {
                return Err(ZkProverError::InvalidWitness(format!(
                    "transaction {tx_idx} at height {height} has empty outputs"
                )));
            }
            let txid = tx.txid().map_err(|e| {
                ZkProverError::InvalidWitness(format!(
                    "txid error at height {height} tx {tx_idx}: {e}"
                ))
            })?;

            if tx.is_coinbase() {
                if tx_idx != 0 {
                    return Err(ZkProverError::InvalidWitness(
                        "coinbase must be at index 0".into(),
                    ));
                }
                for (vout, out) in tx.body.outputs.iter().enumerate() {
                    if out.is_pegout() {
                        return Err(ZkProverError::InvalidWitness(
                            "coinbase output cannot be pegout".into(),
                        ));
                    }
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let entry = UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height,
                    };
                    let leaf_hash = hash_utxo_leaf_poseidon2(&op, &entry);
                    io_acc = fold_io_utxo_op(
                        &io_acc,
                        ZkMerkleOpKind::CoinbaseCreate,
                        height,
                        &leaf_hash,
                    );
                    intra_created.insert(op, entry);
                }
                continue;
            }

            if tx.is_pegin() {
                for (vout, out) in tx.body.outputs.iter().enumerate() {
                    if out.is_pegout() {
                        return Err(ZkProverError::InvalidWitness(
                            "pegin output cannot be pegout".into(),
                        ));
                    }
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let entry = UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height,
                    };
                    let leaf_hash = hash_utxo_leaf_poseidon2(&op, &entry);
                    io_acc =
                        fold_io_utxo_op(&io_acc, ZkMerkleOpKind::PegInCreate, height, &leaf_hash);
                    intra_created.insert(op, entry);
                }
                continue;
            }

            if tx.body.inputs.is_empty() {
                return Err(ZkProverError::InvalidWitness(format!(
                    "standard transaction {tx_idx} at height {height} has empty inputs"
                )));
            }

            for outpoint in &tx.body.inputs {
                if !spent_in_block.insert(outpoint.clone()) {
                    return Err(ZkProverError::InvalidWitness(format!(
                        "double spend within block at {outpoint:?} (height {height})"
                    )));
                }
                let entry = if let Some(e) = intra_created.remove(outpoint) {
                    e
                } else if let Some(e) = provided_spent.remove(outpoint) {
                    e
                } else {
                    return Err(ZkProverError::InvalidWitness(format!(
                        "missing spent UTXO {outpoint:?} at height {height}"
                    )));
                };
                let leaf_hash = hash_utxo_leaf_poseidon2(outpoint, &entry);
                io_acc = fold_io_utxo_op(&io_acc, ZkMerkleOpKind::TxInputSpend, height, &leaf_hash);
            }

            for (vout, out) in tx.body.outputs.iter().enumerate() {
                if out.is_pegout() {
                    io_acc = fold_io_pegout_op(&io_acc, height, out.value, &out.recipient_pk_hash);
                } else {
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let entry = UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height,
                    };
                    let leaf_hash = hash_utxo_leaf_poseidon2(&op, &entry);
                    io_acc = fold_io_utxo_op(
                        &io_acc,
                        ZkMerkleOpKind::TxOutputCreate,
                        height,
                        &leaf_hash,
                    );
                    intra_created.insert(op, entry);
                }
            }
        }

        if let Some((extra, _)) = provided_spent.into_iter().next() {
            return Err(ZkProverError::InvalidWitness(format!(
                "unconsumed spent_utxo {extra:?} at height {height}"
            )));
        }

        io_acc = fold_io_block_end(
            &io_acc,
            height,
            block.header.l1_anchor_height,
            &block.hash(),
            &block.header.utreexo_root_hash,
        );
    }

    Ok(io_acc)
}

#[derive(Serialize, Deserialize)]
struct Poseidon2TreeSnapshot {
    next_leaf_index: u64,
    nodes: Vec<((u8, u64), [u32; 8])>,
    live_positions: Vec<(OutPoint, (u32, UtxoEntry))>,
}

/// Depth-32 sequential-index sparse Poseidon2 Merkle accumulator synchronized with Qtreexo blocks.
#[derive(Clone, Debug)]
pub struct Poseidon2UtxoTree {
    next_leaf_index: u64,
    nodes: HashMap<(u8, u64), [u32; 8]>,
    live_positions: HashMap<OutPoint, (u32, UtxoEntry)>,
}

impl Default for Poseidon2UtxoTree {
    fn default() -> Self {
        Self::new()
    }
}

impl Poseidon2UtxoTree {
    pub fn new() -> Self {
        Self {
            next_leaf_index: 0,
            nodes: HashMap::new(),
            live_positions: HashMap::new(),
        }
    }

    pub fn state(&self) -> ZkAccumulatorState {
        ZkAccumulatorState {
            root: self.root(),
            next_leaf_index: self.next_leaf_index,
        }
    }

    pub fn root(&self) -> [u32; 8] {
        self.node_at(ZK_UTXO_TREE_DEPTH as u8, 0)
    }

    pub fn next_leaf_index(&self) -> u64 {
        self.next_leaf_index
    }

    pub fn live_utxo_count(&self) -> usize {
        self.live_positions.len()
    }

    #[inline]
    fn node_at(&self, level: u8, index: u64) -> [u32; 8] {
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or_else(|| empty_subtree_hashes()[level as usize])
    }

    fn update_leaf_at(
        &mut self,
        pos: u32,
        new_leaf: [u32; 8],
    ) -> ([[u32; 8]; ZK_UTXO_TREE_DEPTH], [u32; 8], [u32; 8]) {
        let old_root = self.root();
        let mut cur_idx = pos as u64;
        let siblings: [[u32; 8]; ZK_UTXO_TREE_DEPTH] = core::array::from_fn(|lvl| {
            let sib = self.node_at(lvl as u8, cur_idx ^ 1);
            cur_idx >>= 1;
            sib
        });

        let defaults = empty_subtree_hashes();
        let mut cur_hash = new_leaf;
        let mut idx = pos as u64;
        for (lvl, sib) in siblings.iter().enumerate() {
            let lvl_u8 = lvl as u8;
            if cur_hash == defaults[lvl] {
                self.nodes.remove(&(lvl_u8, idx));
            } else {
                self.nodes.insert((lvl_u8, idx), cur_hash);
            }
            cur_hash = if (idx & 1) == 0 {
                poseidon2_compress2(&cur_hash, sib)
            } else {
                poseidon2_compress2(sib, &cur_hash)
            };
            idx >>= 1;
        }
        let root_lvl = ZK_UTXO_TREE_DEPTH as u8;
        if cur_hash == defaults[ZK_UTXO_TREE_DEPTH] {
            self.nodes.remove(&(root_lvl, 0));
        } else {
            self.nodes.insert((root_lvl, 0), cur_hash);
        }

        (siblings, old_root, cur_hash)
    }

    /// Inserts a newly created spendable UTXO at `next_leaf_index` and returns its Merkle update witness.
    pub fn insert_utxo(
        &mut self,
        kind: ZkMerkleOpKind,
        outpoint: OutPoint,
        entry: UtxoEntry,
    ) -> Result<ZkMerkleUpdateWitness, ZkProverError> {
        if !kind.is_creation() {
            return Err(ZkProverError::InvalidWitness(
                "insert_utxo requires a creation op kind".into(),
            ));
        }
        if self.next_leaf_index >= (1u64 << ZK_UTXO_TREE_DEPTH) {
            return Err(ZkProverError::InvalidWitness(
                "Poseidon2UtxoTree capacity (2^32 leaves) exhausted".into(),
            ));
        }
        let pos = self.next_leaf_index as u32;
        if self.node_at(0, pos as u64) != EMPTY_ZK_LEAF {
            return Err(ZkProverError::InvalidWitness(format!(
                "expected EMPTY_ZK_LEAF at fresh leaf index {pos}"
            )));
        }
        if self.live_positions.contains_key(&outpoint) {
            return Err(ZkProverError::InvalidWitness(format!(
                "duplicate live outpoint {outpoint:?} in Poseidon2UtxoTree"
            )));
        }

        let leaf_hash = hash_utxo_leaf_poseidon2(&outpoint, &entry);
        let (siblings, old_root, new_root) = self.update_leaf_at(pos, leaf_hash);
        self.live_positions
            .insert(outpoint.clone(), (pos, entry.clone()));
        self.next_leaf_index += 1;

        Ok(ZkMerkleUpdateWitness {
            kind,
            outpoint,
            entry,
            pos,
            leaf_hash,
            siblings,
            old_root,
            new_root,
        })
    }

    /// Spends a live UTXO by replacing its leaf with `SPENT_TOMBSTONE` and returns its Merkle witness.
    pub fn spend_utxo(
        &mut self,
        outpoint: &OutPoint,
        expected_entry: &UtxoEntry,
    ) -> Result<ZkMerkleUpdateWitness, ZkProverError> {
        let (pos, stored_entry) = self.live_positions.remove(outpoint).ok_or_else(|| {
            ZkProverError::InvalidWitness(format!(
                "spent outpoint {outpoint:?} is not live in Poseidon2UtxoTree"
            ))
        })?;
        if &stored_entry != expected_entry {
            return Err(ZkProverError::InvalidWitness(format!(
                "UTXO entry mismatch when spending {outpoint:?}"
            )));
        }
        let leaf_hash = hash_utxo_leaf_poseidon2(outpoint, &stored_entry);
        if self.node_at(0, pos as u64) != leaf_hash {
            return Err(ZkProverError::InvalidWitness(format!(
                "corrupted leaf hash at position {pos} for {outpoint:?}"
            )));
        }

        let (siblings, old_root, new_root) = self.update_leaf_at(pos, spent_tombstone_leaf());
        Ok(ZkMerkleUpdateWitness {
            kind: ZkMerkleOpKind::TxInputSpend,
            outpoint: outpoint.clone(),
            entry: stored_entry,
            pos,
            leaf_hash,
            siblings,
            old_root,
            new_root,
        })
    }

    /// Applies one committed [`BlockPackage`] without retaining per-step Merkle witnesses (fast replay).
    pub fn apply_block_fast(
        &mut self,
        pkg: &BlockPackage,
    ) -> Result<ZkAccumulatorState, ZkProverError> {
        let _span = tracing::debug_span!(
            "zk.accumulator.apply_block",
            height = pkg.block.header.height
        )
        .entered();
        let _ = self.apply_block_for_witness(pkg, &mut [0u32; 8])?;
        Ok(self.state())
    }

    fn apply_block_for_witness(
        &mut self,
        pkg: &BlockPackage,
        io_acc: &mut [u32; 8],
    ) -> Result<(ZkEpochBlockWitness, [u64; 6]), ZkProverError> {
        let block = &pkg.block;
        let height = block.header.height;
        if height == 0 {
            return Err(ZkProverError::InvalidWitness(
                "cannot apply genesis block (height 0) to Poseidon2UtxoTree".into(),
            ));
        }
        let merkle_root = compute_merkle_root(&block.transactions)
            .map_err(|e| ZkProverError::InvalidWitness(format!("merkle root error: {e}")))?;
        if merkle_root != block.header.merkle_root {
            return Err(ZkProverError::InvalidWitness(format!(
                "block header merkle_root mismatch at height {height}"
            )));
        }

        let mut provided_spent: HashMap<OutPoint, UtxoEntry> =
            HashMap::with_capacity(pkg.spent_utxos.len());
        for su in &pkg.spent_utxos {
            if provided_spent
                .insert(su.outpoint.clone(), su.entry.clone())
                .is_some()
            {
                return Err(ZkProverError::InvalidWitness(format!(
                    "duplicate spent_utxo {:?} at height {height}",
                    su.outpoint
                )));
            }
        }
        let mut intra_created: HashSet<OutPoint> = HashSet::new();
        let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
        let mut steps = Vec::new();

        let mut blk_coinbase: u64 = 0;
        let mut blk_fees: u64 = 0;
        let mut blk_pegin: u64 = 0;
        let mut blk_pegout: u64 = 0;
        let mut blk_tx_in: u64 = 0;
        let mut blk_tx_out: u64 = 0;

        for (tx_idx, tx) in block.transactions.iter().enumerate() {
            let txid = tx
                .txid()
                .map_err(|e| ZkProverError::InvalidWitness(format!("txid error: {e}")))?;

            if tx.is_coinbase() {
                if tx_idx != 0 {
                    return Err(ZkProverError::InvalidWitness(
                        "coinbase transaction must be at index 0".into(),
                    ));
                }
                for (vout, out) in tx.body.outputs.iter().enumerate() {
                    if out.is_pegout() {
                        return Err(ZkProverError::InvalidWitness(
                            "coinbase output cannot be pegout".into(),
                        ));
                    }
                    blk_coinbase = blk_coinbase
                        .checked_add(out.value)
                        .ok_or_else(|| ZkProverError::InvalidWitness("coinbase overflow".into()))?;
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let entry = UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height,
                    };
                    let w = self.insert_utxo(ZkMerkleOpKind::CoinbaseCreate, op.clone(), entry)?;
                    *io_acc = fold_io_utxo_op(
                        io_acc,
                        ZkMerkleOpKind::CoinbaseCreate,
                        height,
                        &w.leaf_hash,
                    );
                    intra_created.insert(op);
                    steps.push(ZkEpochStep::MerkleUtxo(Box::new(w)));
                }
                continue;
            }

            if tx.is_pegin() {
                for (vout, out) in tx.body.outputs.iter().enumerate() {
                    if out.is_pegout() {
                        return Err(ZkProverError::InvalidWitness(
                            "pegin output cannot be pegout".into(),
                        ));
                    }
                    blk_pegin = blk_pegin
                        .checked_add(out.value)
                        .ok_or_else(|| ZkProverError::InvalidWitness("pegin overflow".into()))?;
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let entry = UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height,
                    };
                    let w = self.insert_utxo(ZkMerkleOpKind::PegInCreate, op.clone(), entry)?;
                    *io_acc =
                        fold_io_utxo_op(io_acc, ZkMerkleOpKind::PegInCreate, height, &w.leaf_hash);
                    intra_created.insert(op);
                    steps.push(ZkEpochStep::MerkleUtxo(Box::new(w)));
                }
                continue;
            }

            if tx.body.inputs.is_empty() {
                return Err(ZkProverError::InvalidWitness(
                    "standard transaction cannot have empty inputs".into(),
                ));
            }

            let mut tx_in: u64 = 0;
            for outpoint in &tx.body.inputs {
                if !spent_in_block.insert(outpoint.clone()) {
                    return Err(ZkProverError::InvalidWitness(format!(
                        "double spend within block at {outpoint:?}"
                    )));
                }
                let expected_entry = if intra_created.remove(outpoint) {
                    self.live_positions
                        .get(outpoint)
                        .map(|(_, e)| e.clone())
                        .ok_or_else(|| {
                            ZkProverError::InvalidWitness(format!(
                                "missing intra-block UTXO {outpoint:?}"
                            ))
                        })?
                } else {
                    provided_spent.remove(outpoint).ok_or_else(|| {
                        ZkProverError::InvalidWitness(format!(
                            "missing spent_utxo for input {outpoint:?}"
                        ))
                    })?
                };
                tx_in = tx_in
                    .checked_add(expected_entry.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("tx_in overflow".into()))?;
                blk_tx_in = blk_tx_in
                    .checked_add(expected_entry.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("blk_tx_in overflow".into()))?;
                let w = self.spend_utxo(outpoint, &expected_entry)?;
                *io_acc =
                    fold_io_utxo_op(io_acc, ZkMerkleOpKind::TxInputSpend, height, &w.leaf_hash);
                steps.push(ZkEpochStep::MerkleUtxo(Box::new(w)));
            }

            let mut tx_out: u64 = 0;
            for (vout, out) in tx.body.outputs.iter().enumerate() {
                tx_out = tx_out
                    .checked_add(out.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("tx_out overflow".into()))?;
                blk_tx_out = blk_tx_out
                    .checked_add(out.value)
                    .ok_or_else(|| ZkProverError::InvalidWitness("blk_tx_out overflow".into()))?;
                if out.is_pegout() {
                    blk_pegout = blk_pegout.checked_add(out.value).ok_or_else(|| {
                        ZkProverError::InvalidWitness("blk_pegout overflow".into())
                    })?;
                    *io_acc = fold_io_pegout_op(io_acc, height, out.value, &out.recipient_pk_hash);
                    steps.push(ZkEpochStep::PegOut {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                    });
                } else {
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let entry = UtxoEntry {
                        value: out.value,
                        recipient_pk_hash: out.recipient_pk_hash,
                        height,
                    };
                    let w = self.insert_utxo(ZkMerkleOpKind::TxOutputCreate, op.clone(), entry)?;
                    *io_acc = fold_io_utxo_op(
                        io_acc,
                        ZkMerkleOpKind::TxOutputCreate,
                        height,
                        &w.leaf_hash,
                    );
                    intra_created.insert(op);
                    steps.push(ZkEpochStep::MerkleUtxo(Box::new(w)));
                }
            }

            if tx_in < tx_out {
                return Err(ZkProverError::InvalidWitness(format!(
                    "inflation at height {height} tx {tx_idx}: {tx_in} < {tx_out}"
                )));
            }
            let fee = tx_in - tx_out;
            blk_fees = blk_fees
                .checked_add(fee)
                .ok_or_else(|| ZkProverError::InvalidWitness("blk_fees overflow".into()))?;
            steps.push(ZkEpochStep::TxFee(fee));
        }

        if let Some((extra, _)) = provided_spent.into_iter().next() {
            return Err(ZkProverError::InvalidWitness(format!(
                "unconsumed spent_utxo {extra:?} at height {height}"
            )));
        }

        let subsidy = block_subsidy(height);
        let max_cb = subsidy
            .checked_add(blk_fees)
            .ok_or_else(|| ZkProverError::InvalidWitness("max_coinbase overflow".into()))?;
        if blk_coinbase > max_cb {
            return Err(ZkProverError::InvalidWitness(format!(
                "coinbase {blk_coinbase} exceeds subsidy+fees {max_cb} at height {height}"
            )));
        }
        let coinbase_slack = max_cb - blk_coinbase;

        *io_acc = fold_io_block_end(
            io_acc,
            height,
            block.header.l1_anchor_height,
            &block.hash(),
            &block.header.utreexo_root_hash,
        );

        Ok((
            ZkEpochBlockWitness {
                height,
                l1_anchor_height: block.header.l1_anchor_height,
                prev_block_hash: block.header.prev_block_hash,
                block_hash: block.hash(),
                utreexo_root_hash: block.header.utreexo_root_hash,
                merkle_root,
                steps,
                coinbase_slack,
            },
            [
                blk_coinbase,
                blk_fees,
                blk_pegin,
                blk_pegout,
                blk_tx_in,
                blk_tx_out,
            ],
        ))
    }

    /// Advances the tree across a contiguous slice of `1..=64` [`BlockPackage`]s and produces
    /// the complete [`ZkEpochWitness`] ready for `Plonky3BlockProver::prove_epoch`.
    pub fn extract_epoch_witness(
        &mut self,
        packages: &[BlockPackage],
    ) -> Result<ZkEpochWitness, ZkProverError> {
        if packages.is_empty() || packages.len() > MAX_ZK_EPOCH_BLOCKS {
            return Err(ZkProverError::InvalidWitness(format!(
                "epoch block count {} must be within 1..={MAX_ZK_EPOCH_BLOCKS}",
                packages.len()
            )));
        }

        let _span = tracing::info_span!(
            "zk.accumulator.extract_witness",
            blocks = packages.len(),
            start_height = packages[0].block.header.height,
            end_height = packages[packages.len() - 1].block.header.height
        )
        .entered();
        let prev_zk_state = self.state();
        let mut io_acc = [0u32; 8];
        let mut blocks = Vec::with_capacity(packages.len());

        let mut total_coinbase: u64 = 0;
        let mut total_fees: u64 = 0;
        let mut total_pegin: u64 = 0;
        let mut total_pegout: u64 = 0;
        let mut total_tx_in: u64 = 0;
        let mut total_tx_out: u64 = 0;

        for (idx, pkg) in packages.iter().enumerate() {
            if idx > 0 {
                let prev = &packages[idx - 1];
                if pkg.block.header.height != prev.block.header.height + 1 {
                    return Err(ZkProverError::InvalidWitness(
                        "epoch blocks must have strictly consecutive heights".into(),
                    ));
                }
                if pkg.block.header.prev_block_hash != prev.block.hash() {
                    return Err(ZkProverError::InvalidWitness(
                        "epoch blocks failed prev_block_hash chain check".into(),
                    ));
                }
            }
            let (bw, [cb, fees, pi, po, ti, to]) =
                self.apply_block_for_witness(pkg, &mut io_acc)?;
            total_coinbase = total_coinbase
                .checked_add(cb)
                .ok_or_else(|| ZkProverError::InvalidWitness("epoch coinbase overflow".into()))?;
            total_fees = total_fees
                .checked_add(fees)
                .ok_or_else(|| ZkProverError::InvalidWitness("epoch fees overflow".into()))?;
            total_pegin = total_pegin
                .checked_add(pi)
                .ok_or_else(|| ZkProverError::InvalidWitness("epoch pegin overflow".into()))?;
            total_pegout = total_pegout
                .checked_add(po)
                .ok_or_else(|| ZkProverError::InvalidWitness("epoch pegout overflow".into()))?;
            total_tx_in = total_tx_in
                .checked_add(ti)
                .ok_or_else(|| ZkProverError::InvalidWitness("epoch tx_in overflow".into()))?;
            total_tx_out = total_tx_out
                .checked_add(to)
                .ok_or_else(|| ZkProverError::InvalidWitness("epoch tx_out overflow".into()))?;
            blocks.push(bw);
        }

        let first = &packages[0].block;
        let last = &packages[packages.len() - 1].block;
        let new_zk_state = self.state();

        Ok(ZkEpochWitness {
            public_inputs: ZkEpochPublicInputs {
                start_height: first.header.height,
                end_height: last.header.height,
                first_prev_block_hash: first.header.prev_block_hash,
                last_block_hash: last.hash(),
                last_utreexo_root_hash: last.header.utreexo_root_hash,
                last_l1_anchor_height: last.header.l1_anchor_height,
                prev_zk_state,
                new_zk_state,
                total_coinbase,
                total_fees,
                total_pegin,
                total_pegout,
                total_tx_in,
                total_tx_out,
                tx_io_commitment: io_acc,
            },
            blocks,
        })
    }

    /// Serializes and zstd-compresses the sparse tree for `ZK_TREE_CHECKPOINTS_TABLE`.
    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>, ZkProverError> {
        let _span = tracing::debug_span!("zk.accumulator.checkpoint_encode").entered();
        let mut nodes: Vec<_> = self.nodes.iter().map(|(&k, &v)| (k, v)).collect();
        nodes.sort_by_key(|&(k, _)| k);
        let mut live_positions: Vec<_> = self
            .live_positions
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        live_positions.sort_by_key(|(a, _)| (a.txid, a.vout));

        let snap = Poseidon2TreeSnapshot {
            next_leaf_index: self.next_leaf_index,
            nodes,
            live_positions,
        };
        let raw = postcard::to_allocvec(&snap)
            .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
        zstd::bulk::compress(&raw, CHECKPOINT_ZSTD_LEVEL)
            .map_err(|e| ZkProverError::Compression(e.to_string()))
    }

    /// Reconstructs a `Poseidon2UtxoTree` from a zstd-compressed checkpoint (with anti-zip-bomb limit).
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, ZkProverError> {
        let _span = tracing::debug_span!(
            "zk.accumulator.checkpoint_decode",
            compressed_bytes = bytes.len()
        )
        .entered();
        if bytes.is_empty() {
            return Ok(Self::new());
        }
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes))
            .map_err(|e| ZkProverError::Compression(e.to_string()))?;
        let mut limited = decoder.take((MAX_ZK_TREE_CHECKPOINT_DECOMPRESSED_BYTES as u64) + 1);
        let mut raw = Vec::new();
        limited
            .read_to_end(&mut raw)
            .map_err(|e| ZkProverError::Compression(e.to_string()))?;
        if raw.len() > MAX_ZK_TREE_CHECKPOINT_DECOMPRESSED_BYTES {
            return Err(ZkProverError::Compression(
                "decompressed Poseidon2UtxoTree checkpoint exceeds 64 MiB limit".into(),
            ));
        }

        let (snap, rem) = postcard::take_from_bytes::<Poseidon2TreeSnapshot>(&raw)
            .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
        if !rem.is_empty() {
            return Err(ZkProverError::Serialization(
                "trailing bytes in Poseidon2UtxoTree checkpoint".into(),
            ));
        }
        if snap.next_leaf_index > (1u64 << ZK_UTXO_TREE_DEPTH) {
            return Err(ZkProverError::Serialization(format!(
                "checkpoint next_leaf_index {} exceeds 2^{ZK_UTXO_TREE_DEPTH}",
                snap.next_leaf_index
            )));
        }
        for &((lvl, idx), ref digest) in &snap.nodes {
            let lvl_usize = lvl as usize;
            if lvl_usize > ZK_UTXO_TREE_DEPTH {
                return Err(ZkProverError::Serialization(format!(
                    "checkpoint node level {lvl} exceeds tree depth {ZK_UTXO_TREE_DEPTH}"
                )));
            }
            let max_nodes = 1u64 << (ZK_UTXO_TREE_DEPTH - lvl_usize);
            if idx >= max_nodes {
                return Err(ZkProverError::Serialization(format!(
                    "checkpoint node index {idx} out of bounds at level {lvl}"
                )));
            }
            if digest.iter().any(|&limb| limb >= Val::ORDER_U32) {
                return Err(ZkProverError::Serialization(
                    "non-canonical BabyBear element in Poseidon2UtxoTree checkpoint".into(),
                ));
            }
        }
        for (_, (pos, _)) in &snap.live_positions {
            if (*pos as u64) >= snap.next_leaf_index {
                return Err(ZkProverError::Serialization(format!(
                    "checkpoint live UTXO pos {pos} >= next_leaf_index {}",
                    snap.next_leaf_index
                )));
            }
        }
        Ok(Self {
            next_leaf_index: snap.next_leaf_index,
            nodes: snap.nodes.into_iter().collect(),
            live_positions: snap.live_positions.into_iter().collect(),
        })
    }
}
