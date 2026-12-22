use crate::domain::crypto::{Hash256, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{
    Block, BlockHeader, CommitteeConfig, CommitteeEpoch, FORCED_EXIT_TIMELOCK_L1_BLOCKS,
    MerkleInclusionProof, PROTOCOL_VERSION, Transaction, ValidatorVote, compute_merkle_proof,
};
use crate::domain::rotation::{
    CommitteeTransition, PeerSignatureVerifier, RotationParams, verify_epoch_chain,
};
use crate::domain::state::StumpValidator;
use serde::{Deserialize, Serialize};

/// Canonical magic tag identifying Qtreexo Layer 1 Taproot anchor & Peg-Out commitments.
pub const ANCHOR_MAGIC: [u8; 4] = *b"QTRX";

/// Canonical magic tag identifying Qtreexo Layer 1 dual Utreexo + Plonky3 ZK-STARK epoch anchors.
pub const ANCHOR_ZK_MAGIC: [u8; 4] = *b"QTRZ";

/// Pure L2 burn receipt emitted whenever a transaction destroys L2 coins to settle back to Bitcoin L1.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PegOutReceipt {
    pub l2_txid: Hash256,
    pub l2_vout: u32,
    pub l2_block_height: u64,
    pub l2_block_hash: Hash256,
    pub amount_sats: u64,
    pub l1_script_pubkey: Vec<u8>,
    pub forced_exit: bool,
}

impl PegOutReceipt {
    /// Deterministic domain-separated commitment hash of this Peg-Out receipt.
    pub fn receipt_hash(&self) -> Hash256 {
        let mut buf = Vec::with_capacity(32 + 4 + 8 + 32 + 8 + 1 + 4 + self.l1_script_pubkey.len());
        buf.extend_from_slice(&self.l2_txid);
        buf.extend_from_slice(&self.l2_vout.to_le_bytes());
        buf.extend_from_slice(&self.l2_block_height.to_le_bytes());
        buf.extend_from_slice(&self.l2_block_hash);
        buf.extend_from_slice(&self.amount_sats.to_le_bytes());
        buf.push(u8::from(self.forced_exit));
        buf.extend_from_slice(&(self.l1_script_pubkey.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.l1_script_pubkey);
        hash::pegout_receipt(&buf)
    }
}

/// Binary Merkle root over a block's [`PegOutReceipt`]s (with odd-trailing-node promotion).
pub fn compute_pegout_merkle_root(receipts: &[PegOutReceipt]) -> Hash256 {
    if receipts.is_empty() {
        return [0u8; 32];
    }

    let mut level: Vec<Hash256> = receipts
        .iter()
        .map(|r| hash::merkle_leaf(&r.receipt_hash()))
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(hash::merkle_node(&pair[0], &pair[1]));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }

    level[0]
}

/// Self-contained cryptographic proof of an L2 Peg-Out burn, verifiable statelessly against
/// the BFT committee public keys and the block's Merkle root. After committee rotations,
/// `epoch_chain` links a committee the verifier trusts (the genesis one, or a recent epoch)
/// to the committee that signed the burn block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PegOutBurnProof {
    pub receipt: PegOutReceipt,
    pub burn_tx: Transaction,
    pub merkle_proof: MerkleInclusionProof,
    pub block_header: BlockHeader,
    pub committee_votes: Vec<ValidatorVote>,
    /// Committee epoch that signed the block (`H(committee) == block_header.committee_hash`),
    /// so the proof is verifiable without the chain's committee history.
    pub committee: CommitteeEpoch,
    pub forced_exit_timelock_blocks: u16,
    /// Consecutive committee transitions from the verifier's trusted epoch to `committee`
    /// (empty when the trusted epoch signed the block). At most
    /// [`crate::domain::rotation::MAX_EPOCH_CHAIN_STEPS`].
    #[serde(default)]
    pub epoch_chain: Vec<CommitteeTransition>,
    /// Hash link from the burn block to a block anchored on Bitcoin L1 (R6b). `None` on
    /// networks without anchor keys, or when exported unanchored for inspection.
    #[serde(default)]
    pub anchor_link: Option<AnchorLink>,
}

/// At most this many headers between the burn block and the anchored block (bounds the
/// proof size; requires `L1_ANCHOR_INTERVAL <= 1024`).
pub const MAX_ANCHOR_LINK_HEADERS: usize = 1024;

/// Headers needed to link a burn at `burn_height` to an anchor at `anchored_height`, or
/// `None` when the anchor is below the burn or more than [`MAX_ANCHOR_LINK_HEADERS`] above it.
pub fn anchor_link_len(burn_height: u64, anchored_height: u64) -> Option<usize> {
    let distance = anchored_height.checked_sub(burn_height)?;
    (distance <= MAX_ANCHOR_LINK_HEADERS as u64).then_some(distance as usize)
}

/// Headers linking a burn block, by `prev_block_hash`, to a block anchored on Bitcoin L1.
/// The headers carry no signatures: the hash chain alone ties the burn to the anchored
/// block, and the anchor (or a checkpoint) is what makes that block canonical.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorLink {
    /// Headers of heights `burn + 1 ..= anchored`, in order (empty: the burn block itself is
    /// the anchored one).
    pub headers: Vec<BlockHeader>,
    /// Anchor the proof builder used. Informational: a full verifier rebuilds the anchor
    /// index from Bitcoin and never trusts these fields.
    pub l1_txid: Hash256,
    pub l1_block_height: u64,
}

impl AnchorLink {
    /// Checks the hash chain from `burn_header` and returns the `(height, block hash)` it
    /// reaches (the block that must be anchored or checkpointed).
    pub fn target(
        &self,
        burn_header: &BlockHeader,
        chain_id: u32,
    ) -> Result<(u64, Hash256), DomainError> {
        if self.headers.len() > MAX_ANCHOR_LINK_HEADERS {
            return Err(DomainError::InvalidPegOutProof(
                "anchor link exceeds MAX_ANCHOR_LINK_HEADERS",
            ));
        }
        let mut prev = burn_header.hash();
        let mut height = burn_header.height;
        for header in &self.headers {
            if header.chain_id != chain_id {
                return Err(DomainError::InvalidChainId {
                    expected: chain_id,
                    actual: header.chain_id,
                });
            }
            if Some(header.height) != height.checked_add(1) {
                return Err(DomainError::InvalidPegOutProof(
                    "anchor link headers are not consecutive",
                ));
            }
            if header.prev_block_hash != prev {
                return Err(DomainError::InvalidPegOutProof(
                    "anchor link header does not extend the previous one",
                ));
            }
            prev = header.hash();
            height = header.height;
        }
        Ok((height, prev))
    }
}

impl PegOutBurnProof {
    /// Extracts and builds a [`PegOutBurnProof`] for `block.transactions[tx_index].body.outputs[vout]`.
    /// `committee` must be the committee that signed `block`.
    pub fn build_from_block(
        block: &Block,
        committee: &CommitteeConfig,
        tx_index: usize,
        vout: u32,
    ) -> Result<Self, DomainError> {
        if committee.committee_hash != block.header.committee_hash {
            return Err(DomainError::CommitteeHashMismatch {
                expected: hex::encode(block.header.committee_hash),
                actual: hex::encode(committee.committee_hash),
            });
        }
        let tx = block
            .transactions
            .get(tx_index)
            .ok_or(DomainError::InvalidPegOutProof(
                "transaction index out of bounds in block",
            ))?;
        let out = tx
            .body
            .outputs
            .get(vout as usize)
            .ok_or(DomainError::InvalidPegOutProof(
                "output index out of bounds in transaction",
            ))?;

        out.validate_pegout_output(tx_index, vout as usize)?;
        let pegout = out
            .pegout_l1
            .as_ref()
            .ok_or(DomainError::InvalidPegOutProof(
                "specified output is not a peg-out burn",
            ))?;

        let merkle_proof = compute_merkle_proof(&block.transactions, tx_index)?;
        let receipt = PegOutReceipt {
            l2_txid: tx.txid()?,
            l2_vout: vout,
            l2_block_height: block.header.height,
            l2_block_hash: block.header.hash(),
            amount_sats: out.value,
            l1_script_pubkey: pegout.l1_script_pubkey.clone(),
            forced_exit: pegout.forced_exit,
        };

        Ok(Self {
            receipt,
            burn_tx: tx.clone(),
            merkle_proof,
            block_header: block.header.clone(),
            committee_votes: block.committee_votes.clone(),
            committee: committee.epoch().clone(),
            forced_exit_timelock_blocks: FORCED_EXIT_TIMELOCK_L1_BLOCKS,
            epoch_chain: Vec::new(),
            anchor_link: None,
        })
    }

    /// Attaches the epoch chain from the verifier's trusted epoch to the signing committee.
    pub fn with_epoch_chain(mut self, epoch_chain: Vec<CommitteeTransition>) -> Self {
        self.epoch_chain = epoch_chain;
        self
    }

    pub fn with_anchor_link(mut self, link: AnchorLink) -> Self {
        self.anchor_link = Some(link);
        self
    }

    /// The anchored `(height, block hash)` the burn block links to, if the proof carries a
    /// link (checked hash by hash). Trusting that target is up to the verifier: it must be
    /// the winning authorized L1 anchor at that height, or a trusted checkpoint.
    pub fn anchor_target(&self) -> Result<Option<(u64, Hash256)>, DomainError> {
        self.anchor_link
            .as_ref()
            .map(|l| l.target(&self.block_header, self.block_header.chain_id))
            .transpose()
    }

    /// [`Self::verify_self_contained`] plus a check that the block was signed by `trusted` (a
    /// committee the verifier already knows, e.g. the genesis committee) or by the committee
    /// reached from it through `epoch_chain`. `params` are the network's genesis rotation
    /// parameters; `peer_verifier` checks the libp2p half of new members' possession proofs.
    pub fn verify(
        &self,
        trusted: &CommitteeConfig,
        params: &RotationParams,
        expected_chain_id: u32,
        peer_verifier: &dyn PeerSignatureVerifier,
    ) -> Result<(), DomainError> {
        let signer = verify_epoch_chain(
            trusted,
            &self.epoch_chain,
            params,
            expected_chain_id,
            peer_verifier,
        )?;
        if signer.committee_hash != self.block_header.committee_hash {
            return Err(DomainError::CommitteeHashMismatch {
                expected: hex::encode(signer.committee_hash),
                actual: hex::encode(self.block_header.committee_hash),
            });
        }
        self.verify_self_contained(expected_chain_id)
    }

    /// Verifies that the burn transaction, receipt, Merkle inclusion proof, embedded committee
    /// epoch and its quorum signatures are all cryptographically consistent. This proves the
    /// burn was finalized by the embedded committee; trusting that committee is up to the
    /// verifier (a known epoch via [`Self::verify`], or an L1 anchor of the block). Anyone can
    /// fabricate a self-consistent committee, so this check alone never establishes trust.
    pub fn verify_self_contained(&self, expected_chain_id: u32) -> Result<(), DomainError> {
        if self.block_header.chain_id != expected_chain_id {
            return Err(DomainError::InvalidChainId {
                expected: expected_chain_id,
                actual: self.block_header.chain_id,
            });
        }
        let committee = CommitteeConfig::from_epoch(expected_chain_id, self.committee.clone())?;
        if committee.committee_hash != self.block_header.committee_hash {
            return Err(DomainError::CommitteeHashMismatch {
                expected: hex::encode(self.block_header.committee_hash),
                actual: hex::encode(committee.committee_hash),
            });
        }
        if self.block_header.height < self.committee.activation_height {
            return Err(DomainError::InvalidPegOutProof(
                "burn block precedes the activation of its committee",
            ));
        }
        if self.burn_tx.body.version != PROTOCOL_VERSION {
            return Err(DomainError::UnsupportedVersion(self.burn_tx.body.version));
        }
        if self.burn_tx.body.chain_id != expected_chain_id {
            return Err(DomainError::InvalidChainId {
                expected: expected_chain_id,
                actual: self.burn_tx.body.chain_id,
            });
        }
        if self.burn_tx.is_coinbase()
            || self.burn_tx.is_pegin()
            || self.burn_tx.body.inputs.is_empty()
        {
            return Err(DomainError::InvalidPegOutProof(
                "burn transaction must be a standard input-spending transfer",
            ));
        }

        if self.burn_tx.txid()? != self.receipt.l2_txid {
            return Err(DomainError::InvalidPegOutProof(
                "burn transaction txid does not match receipt",
            ));
        }
        if self.burn_tx.wtxid()? != self.merkle_proof.wtxid {
            return Err(DomainError::InvalidPegOutProof(
                "burn transaction wtxid does not match Merkle inclusion proof",
            ));
        }

        let vout = self.receipt.l2_vout as usize;
        let out = self
            .burn_tx
            .body
            .outputs
            .get(vout)
            .ok_or(DomainError::InvalidPegOutProof(
                "receipt l2_vout out of bounds in burn transaction",
            ))?;
        out.validate_pegout_output(0, vout)?;
        let pegout = out
            .pegout_l1
            .as_ref()
            .ok_or(DomainError::InvalidPegOutProof(
                "referenced burn output lacks pegout_l1 commitment",
            ))?;

        if out.value != self.receipt.amount_sats
            || pegout.l1_script_pubkey != self.receipt.l1_script_pubkey
            || pegout.forced_exit != self.receipt.forced_exit
        {
            return Err(DomainError::InvalidPegOutProof(
                "receipt fields do not match burn transaction output",
            ));
        }

        if self.receipt.l2_block_height != self.block_header.height
            || self.receipt.l2_block_hash != self.block_header.hash()
        {
            return Err(DomainError::InvalidPegOutProof(
                "receipt block metadata does not match block header",
            ));
        }

        if !self.merkle_proof.verify(&self.block_header.merkle_root) {
            return Err(DomainError::InvalidMerkleProof);
        }

        let header_only_block = Block {
            header: self.block_header.clone(),
            transactions: Vec::new(),
            committee_votes: self.committee_votes.clone(),
            committee_update: None,
            vault_update: None,
        };
        StumpValidator::verify_committee_quorum(&committee, &header_only_block)?;

        Ok(())
    }
}

/// Optional Plonky3 ZK-STARK epoch transition commitment embedded in `QTRZ` (224-byte) L1 anchors.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZkL1AnchorExtension {
    pub epoch_start_height: u64,
    pub prev_zk_utxo_root: Hash256,
    pub new_zk_utxo_root: Hash256,
    pub new_next_leaf_index: u64,
    pub zk_proof_hash: Hash256,
}

/// Deterministic checkpoint commitment anchored onto Bitcoin L1 via Taproot BIP-341 / BIP-360 P2MR.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct L2AnchorCommitment {
    pub chain_id: u32,
    pub l2_height: u64,
    pub l2_block_hash: Hash256,
    pub utreexo_root_hash: Hash256,
    pub pegout_merkle_root: Hash256,
    #[serde(default)]
    pub zk_anchor: Option<ZkL1AnchorExtension>,
}

impl L2AnchorCommitment {
    /// Tapscript / P2MR commitment payload:
    /// - `zk_anchor == None` (`QTRX`, 112 bytes):
    ///   `MAGIC(4) || chain_id_be(4) || l2_height_be(8) || l2_block_hash(32) || utreexo_root_hash(32) || pegout_merkle_root(32)`
    /// - `zk_anchor == Some` (`QTRZ`, 224 bytes <= 520-byte BIP-342 push limit):
    ///   `QTRZ(4) || ...base(108)... || epoch_start_be(8) || prev_zk_root(32) || new_zk_root(32) || new_next_leaf_index_be(8) || zk_proof_hash(32)`
    pub fn tapscript_payload(&self) -> Vec<u8> {
        match &self.zk_anchor {
            None => {
                let mut out = Vec::with_capacity(112);
                out.extend_from_slice(&ANCHOR_MAGIC);
                out.extend_from_slice(&self.chain_id.to_be_bytes());
                out.extend_from_slice(&self.l2_height.to_be_bytes());
                out.extend_from_slice(&self.l2_block_hash);
                out.extend_from_slice(&self.utreexo_root_hash);
                out.extend_from_slice(&self.pegout_merkle_root);
                out
            }
            Some(zk) => {
                let mut out = Vec::with_capacity(224);
                out.extend_from_slice(&ANCHOR_ZK_MAGIC);
                out.extend_from_slice(&self.chain_id.to_be_bytes());
                out.extend_from_slice(&self.l2_height.to_be_bytes());
                out.extend_from_slice(&self.l2_block_hash);
                out.extend_from_slice(&self.utreexo_root_hash);
                out.extend_from_slice(&self.pegout_merkle_root);
                out.extend_from_slice(&zk.epoch_start_height.to_be_bytes());
                out.extend_from_slice(&zk.prev_zk_utxo_root);
                out.extend_from_slice(&zk.new_zk_utxo_root);
                out.extend_from_slice(&zk.new_next_leaf_index.to_be_bytes());
                out.extend_from_slice(&zk.zk_proof_hash);
                out
            }
        }
    }

    /// Domain-separated BLAKE3 digest summarizing the full 112-byte (`QTRX`) or 224-byte (`QTRZ`) anchor commitment.
    pub fn commitment_hash(&self) -> Hash256 {
        hash::l1_anchor_commitment(&self.tapscript_payload())
    }

    /// `OP_RETURN` v2 payload (80 bytes, the standard relay limit for the push data):
    /// `MAGIC(4) || chain_id_be(4) || l2_height_be(8) || l2_block_hash(32) || commitment_hash(32)`.
    ///
    /// The block hash lets any node check the anchor against its chain without recomputing the
    /// commitment (which covers state a stateless validator does not keep).
    pub fn op_return_payload(&self) -> [u8; ANCHOR_OP_RETURN_LEN] {
        let magic = if self.zk_anchor.is_some() {
            ANCHOR_ZK_MAGIC
        } else {
            ANCHOR_MAGIC
        };
        let mut out = [0u8; ANCHOR_OP_RETURN_LEN];
        out[0..4].copy_from_slice(&magic);
        out[4..8].copy_from_slice(&self.chain_id.to_be_bytes());
        out[8..16].copy_from_slice(&self.l2_height.to_be_bytes());
        out[16..48].copy_from_slice(&self.l2_block_hash);
        out[48..80].copy_from_slice(&self.commitment_hash());
        out
    }
}

/// Length of the `OP_RETURN` v2 anchor payload.
pub const ANCHOR_OP_RETURN_LEN: usize = 80;

/// What an `OP_RETURN` v2 anchor payload claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorClaim {
    pub l2_height: u64,
    pub l2_block_hash: Hash256,
    pub commitment_hash: Hash256,
    /// `QTRZ` (with a ZK epoch extension) rather than `QTRX`.
    pub zk: bool,
}

/// Parses an `OP_RETURN` v2 anchor payload of network `chain_id` (`None`: not one).
pub fn parse_anchor_op_return_payload(data: &[u8], chain_id: u32) -> Option<AnchorClaim> {
    if data.len() != ANCHOR_OP_RETURN_LEN {
        return None;
    }
    let zk = match <[u8; 4]>::try_from(&data[0..4]).ok()? {
        ANCHOR_MAGIC => false,
        ANCHOR_ZK_MAGIC => true,
        _ => return None,
    };
    if u32::from_be_bytes(data[4..8].try_into().ok()?) != chain_id {
        return None;
    }
    Some(AnchorClaim {
        l2_height: u64::from_be_bytes(data[8..16].try_into().ok()?),
        l2_block_hash: data[16..48].try_into().ok()?,
        commitment_hash: data[48..80].try_into().ok()?,
        zk,
    })
}

/// Persisted record of an L2 state checkpoint anchored on Bitcoin L1.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct L1AnchorRecord {
    pub commitment: L2AnchorCommitment,
    pub bitcoin_txid: Hash256,
    pub bitcoin_txid_display: String,
    pub taproot_script_pubkey_hex: String,
    pub broadcast: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_link_len_bounds() {
        assert_eq!(anchor_link_len(2, 2), Some(0));
        let limit = MAX_ANCHOR_LINK_HEADERS as u64;
        assert_eq!(anchor_link_len(2, 2 + limit), Some(MAX_ANCHOR_LINK_HEADERS));
        assert_eq!(anchor_link_len(2, 3 + limit), None);
        assert_eq!(anchor_link_len(5, 4), None);
    }
}
