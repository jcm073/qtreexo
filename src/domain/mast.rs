use crate::domain::crypto::{Hash256, MlDsaPublicKey, MlDsaSignature, hash};
use crate::domain::error::DomainError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// BIP-360-inspired P2MR leaf version and parity-bit control byte (`0xc1`).
pub const MAST_LEAF_VERSION_V1: u8 = 0xc0;
pub const MAST_CONTROL_PARITY_BIT: u8 = 0x01;

pub const MAX_MAST_DEPTH: usize = 32;
pub const MAX_MAST_SCRIPT_OPS: usize = 64;
pub const MAX_MAST_WITNESS_ARGS: usize = 16;
pub const MAX_MAST_SIGS_PER_INPUT: usize = 16;
pub const MAX_MAST_PREIMAGE_BYTES: usize = 64;

/// Key-path-free P2MR control block: `1 + 32*m` bytes (`(leaf_version & 0xfe) | 0x01 || branch`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MastControlBlock {
    pub leaf_version: u8,
    pub merkle_branch: Vec<Hash256>,
}

impl MastControlBlock {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.merkle_branch.len() * 32);
        out.push((self.leaf_version & 0xfe) | MAST_CONTROL_PARITY_BIT);
        for sibling in &self.merkle_branch {
            out.extend_from_slice(sibling);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.is_empty() {
            return Err(DomainError::InvalidMastControlBlock(
                "control block cannot be empty",
            ));
        }
        if !(bytes.len() - 1).is_multiple_of(32) {
            return Err(DomainError::InvalidMastControlBlock(
                "P2MR control block length must be 1 + 32*m bytes",
            ));
        }
        let depth = (bytes.len() - 1) / 32;
        if depth > MAX_MAST_DEPTH {
            return Err(DomainError::InvalidMastControlBlock(
                "P2MR Merkle branch exceeds MAX_MAST_DEPTH",
            ));
        }
        let control = bytes[0];
        if (control & MAST_CONTROL_PARITY_BIT) == 0 {
            return Err(DomainError::InvalidMastControlBlock(
                "P2MR control block parity bit (0x01) must be set",
            ));
        }
        let leaf_version = control & 0xfe;
        if leaf_version != MAST_LEAF_VERSION_V1 {
            return Err(DomainError::InvalidMastControlBlock(
                "unsupported MAST leaf version",
            ));
        }

        let mut merkle_branch = Vec::with_capacity(depth);
        for chunk in bytes[1..].as_chunks::<32>().0 {
            merkle_branch.push(*chunk);
        }

        Ok(Self {
            leaf_version,
            merkle_branch,
        })
    }

    /// Reconstructs the 32-byte MAST Merkle root from `leaf_script_bytes`.
    pub fn compute_root(&self, leaf_script_bytes: &[u8]) -> Hash256 {
        let mut current = hash::mast_leaf(self.leaf_version, leaf_script_bytes);
        for sibling in &self.merkle_branch {
            current = hash::mast_branch(&current, sibling);
        }
        current
    }

    /// Computes the domain-separated 32-byte P2MR output commitment stored in `TxOut::mast`.
    pub fn output_commitment(&self, leaf_script_bytes: &[u8]) -> Hash256 {
        hash::mast_p2mr_output(&self.compute_root(leaf_script_bytes))
    }
}

/// Deterministic, loop-free post-quantum Mini-Tapscript opcodes executed inside L2 MAST leaves.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MastOp {
    CheckSig {
        pubkey_hash: Hash256,
    },
    CheckMultiSig {
        threshold: u8,
        pubkey_hashes: Vec<Hash256>,
    },
    CheckLockTimeVerify {
        min_block_height: u64,
    },
    CheckSequenceVerify {
        min_relative_blocks: u64,
    },
    CheckHashLockBlake3 {
        expected_hash: Hash256,
    },
    CheckHashLockSha256 {
        expected_hash: Hash256,
    },
}

/// Executable MAST script leaf.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MastScript {
    pub version: u8,
    pub ops: Vec<MastOp>,
}

impl MastScript {
    pub fn new(ops: Vec<MastOp>) -> Self {
        Self {
            version: MAST_LEAF_VERSION_V1,
            ops,
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        Ok(postcard::to_allocvec(self)?)
    }

    pub fn leaf_hash(&self) -> Result<Hash256, DomainError> {
        let bytes = self.canonical_bytes()?;
        Ok(hash::mast_leaf(self.version, &bytes))
    }
}

/// Complete L2 MAST tree producing a single 32-byte P2MR commitment (`TxOut::mast`)
/// with compact `1 + 32*m` inclusion proofs per leaf.
#[derive(Clone, Debug)]
pub struct MastTree {
    leaves: Vec<MastScript>,
    leaf_hashes: Vec<Hash256>,
    merkle_root: Hash256,
}

impl MastTree {
    pub fn from_leaves(leaves: Vec<MastScript>) -> Result<Self, DomainError> {
        if leaves.is_empty() {
            return Err(DomainError::InvalidMastControlBlock(
                "MAST tree must contain at least one leaf",
            ));
        }

        let mut leaf_hashes = Vec::with_capacity(leaves.len());
        for leaf in &leaves {
            if leaf.version != MAST_LEAF_VERSION_V1 {
                return Err(DomainError::InvalidMastControlBlock(
                    "unsupported MAST leaf version in tree",
                ));
            }
            if leaf.ops.is_empty() || leaf.ops.len() > MAX_MAST_SCRIPT_OPS {
                return Err(DomainError::InvalidMastControlBlock(
                    "MAST leaf script ops out of bounds",
                ));
            }
            leaf_hashes.push(leaf.leaf_hash()?);
        }

        let mut level = leaf_hashes.clone();
        let mut depth = 0usize;
        while level.len() > 1 {
            depth += 1;
            if depth > MAX_MAST_DEPTH {
                return Err(DomainError::InvalidMastControlBlock(
                    "MAST tree exceeds MAX_MAST_DEPTH",
                ));
            }
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                if pair.len() == 2 {
                    next.push(hash::mast_branch(&pair[0], &pair[1]));
                } else {
                    next.push(pair[0]);
                }
            }
            level = next;
        }

        Ok(Self {
            leaves,
            leaf_hashes,
            merkle_root: level[0],
        })
    }

    pub fn merkle_root(&self) -> Hash256 {
        self.merkle_root
    }

    pub fn output_commitment(&self) -> Hash256 {
        hash::mast_p2mr_output(&self.merkle_root)
    }

    pub fn leaf(&self, index: usize) -> Option<&MastScript> {
        self.leaves.get(index)
    }

    pub fn proof_for_leaf(&self, leaf_index: usize) -> Result<MastControlBlock, DomainError> {
        let leaf = self
            .leaves
            .get(leaf_index)
            .ok_or(DomainError::InvalidMastControlBlock(
                "MAST leaf index out of bounds",
            ))?;

        let mut level = self.leaf_hashes.clone();
        let mut idx = leaf_index;
        let mut branch = Vec::new();

        while level.len() > 1 {
            if idx.is_multiple_of(2) {
                if idx + 1 < level.len() {
                    branch.push(level[idx + 1]);
                }
            } else {
                branch.push(level[idx - 1]);
            }

            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                if pair.len() == 2 {
                    next.push(hash::mast_branch(&pair[0], &pair[1]));
                } else {
                    next.push(pair[0]);
                }
            }
            level = next;
            idx /= 2;
        }

        Ok(MastControlBlock {
            leaf_version: leaf.version,
            merkle_branch: branch,
        })
    }
}

/// Witness stack item consumed in sequence by `MastOp`s inside a revealed leaf script.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MastWitnessArg {
    Sig {
        public_key: Box<MlDsaPublicKey>,
        signature: Box<MlDsaSignature>,
    },
    IndexedSig {
        key_index: u8,
        public_key: Box<MlDsaPublicKey>,
        signature: Box<MlDsaSignature>,
    },
    Preimage(Vec<u8>),
}

/// Self-contained P2MR witness revealing only the executed leaf script + compact control block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MastWitness {
    pub leaf_script: MastScript,
    pub control_block: MastControlBlock,
    pub args: Vec<MastWitnessArg>,
}

/// Deferred post-quantum ML-DSA-65 verification dispatched to the block-wide `rayon` batch.
pub struct DeferredMastSig<'a> {
    pub pk: &'a MlDsaPublicKey,
    pub digest: Hash256,
    pub sig: &'a MlDsaSignature,
}

fn next_arg<'a>(
    args: &'a [MastWitnessArg],
    cursor: &mut usize,
    tx_index: usize,
    in_index: usize,
) -> Result<&'a MastWitnessArg, DomainError> {
    let arg = args.get(*cursor).ok_or(DomainError::MastScriptError {
        tx_index,
        in_index,
        reason: "missing MAST witness argument",
    })?;
    *cursor += 1;
    Ok(arg)
}

/// Validates control-block inclusion against `expected_commitment`, executes `MastOp`s
/// deterministically, checks timelocks/hashlocks, and returns ML-DSA-65 tasks for `rayon`.
pub fn evaluate_mast_witness<'a>(
    witness: &'a MastWitness,
    expected_commitment: &Hash256,
    utxo_height: u64,
    spending_block_height: u64,
    mast_sighash: Hash256,
    tx_index: usize,
    in_index: usize,
) -> Result<Vec<DeferredMastSig<'a>>, DomainError> {
    if witness.leaf_script.version != MAST_LEAF_VERSION_V1 {
        return Err(DomainError::MastScriptError {
            tx_index,
            in_index,
            reason: "unsupported MAST leaf version",
        });
    }
    if witness.control_block.leaf_version != witness.leaf_script.version {
        return Err(DomainError::MastScriptError {
            tx_index,
            in_index,
            reason: "control block leaf version mismatch",
        });
    }
    if witness.control_block.merkle_branch.len() > MAX_MAST_DEPTH {
        return Err(DomainError::InvalidMastControlBlock(
            "P2MR Merkle branch exceeds MAX_MAST_DEPTH",
        ));
    }
    if witness.leaf_script.ops.is_empty() || witness.leaf_script.ops.len() > MAX_MAST_SCRIPT_OPS {
        return Err(DomainError::MastScriptError {
            tx_index,
            in_index,
            reason: "MAST script opcode count out of bounds",
        });
    }
    if witness.args.len() > MAX_MAST_WITNESS_ARGS {
        return Err(DomainError::MastScriptError {
            tx_index,
            in_index,
            reason: "MAST witness argument count exceeds limit",
        });
    }

    let leaf_bytes = witness.leaf_script.canonical_bytes()?;
    let actual_commitment = witness.control_block.output_commitment(&leaf_bytes);
    if &actual_commitment != expected_commitment {
        return Err(DomainError::MastCommitmentMismatch { tx_index, in_index });
    }

    let mut cursor = 0usize;
    let mut sigs = Vec::new();

    for op in &witness.leaf_script.ops {
        match op {
            MastOp::CheckSig { pubkey_hash } => {
                let arg = next_arg(&witness.args, &mut cursor, tx_index, in_index)?;
                let MastWitnessArg::Sig {
                    public_key,
                    signature,
                } = arg
                else {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "expected Sig witness argument for CheckSig",
                    });
                };
                if &public_key.to_pubkey_hash() != pubkey_hash {
                    return Err(DomainError::PublicKeyHashMismatch { tx_index, in_index });
                }
                if sigs.len() >= MAX_MAST_SIGS_PER_INPUT {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "exceeded MAX_MAST_SIGS_PER_INPUT",
                    });
                }
                sigs.push(DeferredMastSig {
                    pk: public_key.as_ref(),
                    digest: mast_sighash,
                    sig: signature.as_ref(),
                });
            }
            MastOp::CheckMultiSig {
                threshold,
                pubkey_hashes,
            } => {
                let k = usize::from(*threshold);
                if k == 0
                    || k > pubkey_hashes.len()
                    || pubkey_hashes.len() > MAX_MAST_SIGS_PER_INPUT
                {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "invalid multisig threshold or key count",
                    });
                }
                let mut prev_idx: Option<u8> = None;
                for _ in 0..k {
                    let arg = next_arg(&witness.args, &mut cursor, tx_index, in_index)?;
                    let MastWitnessArg::IndexedSig {
                        key_index,
                        public_key,
                        signature,
                    } = arg
                    else {
                        return Err(DomainError::MastScriptError {
                            tx_index,
                            in_index,
                            reason: "expected IndexedSig witness argument for CheckMultiSig",
                        });
                    };
                    if let Some(prev) = prev_idx
                        && *key_index <= prev
                    {
                        return Err(DomainError::MastScriptError {
                            tx_index,
                            in_index,
                            reason: "multisig key indices must be strictly increasing",
                        });
                    }
                    prev_idx = Some(*key_index);

                    let expected_pk_hash = pubkey_hashes.get(usize::from(*key_index)).ok_or(
                        DomainError::MastScriptError {
                            tx_index,
                            in_index,
                            reason: "multisig key_index out of bounds",
                        },
                    )?;
                    if &public_key.to_pubkey_hash() != expected_pk_hash {
                        return Err(DomainError::PublicKeyHashMismatch { tx_index, in_index });
                    }
                    if sigs.len() >= MAX_MAST_SIGS_PER_INPUT {
                        return Err(DomainError::MastScriptError {
                            tx_index,
                            in_index,
                            reason: "exceeded MAX_MAST_SIGS_PER_INPUT",
                        });
                    }
                    sigs.push(DeferredMastSig {
                        pk: public_key.as_ref(),
                        digest: mast_sighash,
                        sig: signature.as_ref(),
                    });
                }
            }
            MastOp::CheckLockTimeVerify { min_block_height } => {
                if spending_block_height < *min_block_height {
                    return Err(DomainError::TimelockNotSatisfied {
                        tx_index,
                        in_index,
                        required: *min_block_height,
                        actual: spending_block_height,
                    });
                }
            }
            MastOp::CheckSequenceVerify {
                min_relative_blocks,
            } => {
                let required = utxo_height
                    .checked_add(*min_relative_blocks)
                    .ok_or(DomainError::ArithmeticOverflow)?;
                if spending_block_height < required {
                    return Err(DomainError::TimelockNotSatisfied {
                        tx_index,
                        in_index,
                        required,
                        actual: spending_block_height,
                    });
                }
            }
            MastOp::CheckHashLockBlake3 { expected_hash } => {
                let arg = next_arg(&witness.args, &mut cursor, tx_index, in_index)?;
                let MastWitnessArg::Preimage(preimage) = arg else {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "expected Preimage witness argument for CheckHashLockBlake3",
                    });
                };
                if preimage.len() > MAX_MAST_PREIMAGE_BYTES {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "hashlock preimage exceeds MAX_MAST_PREIMAGE_BYTES",
                    });
                }
                if &hash::raw(preimage) != expected_hash {
                    return Err(DomainError::HashLockMismatch { tx_index, in_index });
                }
            }
            MastOp::CheckHashLockSha256 { expected_hash } => {
                let arg = next_arg(&witness.args, &mut cursor, tx_index, in_index)?;
                let MastWitnessArg::Preimage(preimage) = arg else {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "expected Preimage witness argument for CheckHashLockSha256",
                    });
                };
                if preimage.len() > MAX_MAST_PREIMAGE_BYTES {
                    return Err(DomainError::MastScriptError {
                        tx_index,
                        in_index,
                        reason: "hashlock preimage exceeds MAX_MAST_PREIMAGE_BYTES",
                    });
                }
                let actual: [u8; 32] = Sha256::digest(preimage).into();
                if &actual != expected_hash {
                    return Err(DomainError::HashLockMismatch { tx_index, in_index });
                }
            }
        }
    }

    if cursor != witness.args.len() {
        return Err(DomainError::MastScriptError {
            tx_index,
            in_index,
            reason: "unused trailing witness arguments",
        });
    }

    Ok(sigs)
}
