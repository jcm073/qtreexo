use crate::domain::crypto::{
    Hash256, MLDSA65_PK_SIZE, MlDsaPublicKey, MlDsaSecretSeed, MlDsaSignature, hash,
};
use crate::domain::error::DomainError;
use crate::domain::mast::MastWitness;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::stump::Stump;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u8 = 1;
/// Default Chain ID ("BTPQ" in ASCII) protecting against cross-chain replay attacks.
pub const DEFAULT_CHAIN_ID: u32 = 0x4254_5051;
/// Minimum Bitcoin L1 confirmations required before a Peg-In UTXO is accepted by L2 consensus.
pub const MIN_L1_CONFIRMATIONS: u64 = 6;

/// Consensus resource bounds protecting nodes against CPU/memory exhaustion attacks.
pub const MAX_TXS_PER_BLOCK: usize = 2_048;
pub const MAX_INPUTS_PER_TX: usize = 256;
pub const MAX_OUTPUTS_PER_TX: usize = 256;
pub const MAX_INPUTS_PER_BLOCK: usize = 4_000;

/// Consensus bounds for Bitcoin L1 Peg-Out burn outputs.
pub const MIN_PEGOUT_SATS: u64 = 546;
pub const MIN_L1_SCRIPT_PUBKEY_LEN: usize = 2;
pub const MAX_L1_SCRIPT_PUBKEY_LEN: usize = 64;
/// Relative CSV timelock (in Bitcoin L1 blocks, ~24h) for Taproot script-path Forced Exit.
pub const FORCED_EXIT_TIMELOCK_L1_BLOCKS: u16 = 144;

/// Initial block subsidy: 50 BTC in satoshis.
pub const INITIAL_BLOCK_SUBSIDY: u64 = 50 * 100_000_000;
/// Halving interval in blocks.
pub const HALVING_INTERVAL: u64 = 210_000;

/// Compute the maximum allowed coinbase subsidy for a given block height.
pub fn block_subsidy(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let halvings = (height - 1) / HALVING_INTERVAL;
    if halvings >= 64 {
        0
    } else {
        INITIAL_BLOCK_SUBSIDY >> halvings
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

/// Reference to a Bitcoin Layer 1 Taproot Peg-In deposit UTXO.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct BitcoinL1Origin {
    pub l1_txid: Hash256,
    pub l1_vout: u32,
    pub l1_block_height: u64,
}

/// Destination commitment on Bitcoin Layer 1 for an L2 Peg-Out burn output.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct BitcoinL1PegOut {
    pub l1_script_pubkey: Vec<u8>,
    pub forced_exit: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub recipient_pk_hash: Hash256,
    /// Present only on Bitcoin L1 Peg-In minting transactions; forbidden on standard transfers.
    pub origin_l1: Option<BitcoinL1Origin>,
    /// Present only on Bitcoin L1 Peg-Out burn outputs (exits L2 permanently, never creates a Utreexo leaf).
    pub pegout_l1: Option<BitcoinL1PegOut>,
}

impl TxOut {
    pub fn standard(value: u64, recipient_pk_hash: Hash256) -> Self {
        Self {
            value,
            recipient_pk_hash,
            origin_l1: None,
            pegout_l1: None,
        }
    }

    pub fn pegin(value: u64, recipient_pk_hash: Hash256, origin: BitcoinL1Origin) -> Self {
        Self {
            value,
            recipient_pk_hash,
            origin_l1: Some(origin),
            pegout_l1: None,
        }
    }

    pub fn pegout(value: u64, l1_script_pubkey: Vec<u8>, forced_exit: bool) -> Self {
        let burn_hash = hash::pegout_burn(&l1_script_pubkey, forced_exit);
        Self {
            value,
            recipient_pk_hash: burn_hash,
            origin_l1: None,
            pegout_l1: Some(BitcoinL1PegOut {
                l1_script_pubkey,
                forced_exit,
            }),
        }
    }

    /// Creates a 32-byte key-path-free P2MR MAST output commitment.
    pub fn mast(value: u64, mast_commitment: Hash256) -> Self {
        Self {
            value,
            recipient_pk_hash: mast_commitment,
            origin_l1: None,
            pegout_l1: None,
        }
    }

    #[inline]
    pub fn is_pegout(&self) -> bool {
        self.pegout_l1.is_some()
    }

    /// Validates domain-level invariants for Bitcoin L1 Peg-Out burn outputs.
    pub fn validate_pegout_output(
        &self,
        tx_index: usize,
        out_index: usize,
    ) -> Result<(), DomainError> {
        if self.origin_l1.is_some() && self.pegout_l1.is_some() {
            return Err(DomainError::InvalidPegOutOutput {
                tx_index,
                out_index,
                reason: "output cannot be both peg-in and peg-out",
            });
        }
        if let Some(ref p) = self.pegout_l1 {
            if self.value < MIN_PEGOUT_SATS {
                return Err(DomainError::PegOutBelowMinimum {
                    tx_index,
                    out_index,
                    value: self.value,
                    minimum: MIN_PEGOUT_SATS,
                });
            }
            if p.l1_script_pubkey.len() < MIN_L1_SCRIPT_PUBKEY_LEN
                || p.l1_script_pubkey.len() > MAX_L1_SCRIPT_PUBKEY_LEN
            {
                return Err(DomainError::InvalidPegOutOutput {
                    tx_index,
                    out_index,
                    reason: "invalid L1 script_pubkey length",
                });
            }
            let expected_hash = hash::pegout_burn(&p.l1_script_pubkey, p.forced_exit);
            if self.recipient_pk_hash != expected_hash {
                return Err(DomainError::InvalidPegOutOutput {
                    tx_index,
                    out_index,
                    reason: "recipient_pk_hash does not match peg-out burn commitment",
                });
            }
        }
        Ok(())
    }
}

/// Non-malleable witness-stripped transaction body.
/// Separating `TxBody` from `Vec<InputWitness>` makes `txid` non-malleable by construction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxBody {
    pub version: u8,
    pub chain_id: u32,
    pub inputs: Vec<OutPoint>,
    pub outputs: Vec<TxOut>,
    /// For coinbase transactions, commits to the block height (BIP-34) to prevent duplicate txids.
    pub coinbase_height: Option<u64>,
}

/// Detached post-quantum witness for a single input:
/// either a standard P2PKH-style ML-DSA-65 `SingleKey` or a BIP-360-inspired `MastScript` reveal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum InputWitness {
    SingleKey {
        public_key: Box<MlDsaPublicKey>,
        signature: Box<MlDsaSignature>,
    },
    MastScript(Box<MastWitness>),
}

impl InputWitness {
    pub fn single_key(public_key: MlDsaPublicKey, signature: MlDsaSignature) -> Self {
        Self::SingleKey {
            public_key: Box::new(public_key),
            signature: Box::new(signature),
        }
    }

    pub fn mast_script(witness: MastWitness) -> Self {
        Self::MastScript(Box::new(witness))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transaction {
    pub body: TxBody,
    pub witnesses: Vec<InputWitness>,
}

impl Transaction {
    /// Builds a coinbase transaction for `height` on `chain_id`.
    pub fn coinbase(chain_id: u32, height: u64, outputs: Vec<TxOut>) -> Self {
        Self {
            body: TxBody {
                version: PROTOCOL_VERSION,
                chain_id,
                inputs: Vec::new(),
                outputs,
                coinbase_height: Some(height),
            },
            witnesses: Vec::new(),
        }
    }

    /// Builds a Bitcoin L1 Peg-In mint transaction (outputs must carry `origin_l1: Some(...)`).
    pub fn pegin(chain_id: u32, outputs: Vec<TxOut>) -> Self {
        Self {
            body: TxBody {
                version: PROTOCOL_VERSION,
                chain_id,
                inputs: Vec::new(),
                outputs,
                coinbase_height: None,
            },
            witnesses: Vec::new(),
        }
    }

    /// Builds an unsigned standard transfer transaction.
    pub fn unsigned(chain_id: u32, inputs: Vec<OutPoint>, outputs: Vec<TxOut>) -> Self {
        Self {
            body: TxBody {
                version: PROTOCOL_VERSION,
                chain_id,
                inputs,
                outputs,
                coinbase_height: None,
            },
            witnesses: Vec::new(),
        }
    }

    pub fn is_coinbase(&self) -> bool {
        self.body.inputs.is_empty() && self.body.coinbase_height.is_some()
    }

    pub fn is_pegin(&self) -> bool {
        self.body.inputs.is_empty()
            && self.body.coinbase_height.is_none()
            && !self.body.outputs.is_empty()
            && self.body.outputs.iter().all(|o| o.origin_l1.is_some())
    }

    /// Canonical non-malleable `txid` derived exclusively from `TxBody`.
    pub fn txid(&self) -> Result<Hash256, DomainError> {
        let canonical = postcard::to_allocvec(&self.body)?;
        Ok(hash::tx_id(&canonical))
    }

    /// Witness transaction ID committing to both `txid` and all `InputWitness` entries.
    pub fn wtxid(&self) -> Result<Hash256, DomainError> {
        let txid = self.txid()?;
        let mut buf = Vec::with_capacity(
            32 + 4
                + self.witnesses.len()
                    * (crate::domain::crypto::MLDSA65_PK_SIZE
                        + crate::domain::crypto::MLDSA65_SIG_SIZE),
        );
        buf.extend_from_slice(&txid);
        buf.extend_from_slice(&(self.witnesses.len() as u32).to_le_bytes());
        for w in &self.witnesses {
            match w {
                InputWitness::SingleKey {
                    public_key,
                    signature,
                } => {
                    buf.push(0x00);
                    buf.extend_from_slice(public_key.as_bytes());
                    buf.extend_from_slice(signature.as_bytes());
                }
                InputWitness::MastScript(mast) => {
                    buf.push(0x01);
                    let encoded = postcard::to_allocvec(mast.as_ref())?;
                    buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&encoded);
                }
            }
        }
        Ok(hash::wtx_id(&buf))
    }

    /// Computes the BIP-143-style canonical sighash for `input_index`, committing to
    /// `txid` (including `version` and `chain_id`), `input_index`, and the spent UTXO's
    /// `value` and `recipient_pk_hash`.
    pub fn signing_digest(
        &self,
        input_index: usize,
        prev_value: u64,
        prev_recipient_pk_hash: &Hash256,
    ) -> Result<Hash256, DomainError> {
        if self.body.inputs.is_empty() {
            return Err(DomainError::CannotSignMintTransaction);
        }
        if input_index >= self.body.inputs.len() {
            return Err(DomainError::InputIndexOutOfBounds {
                index: input_index,
                len: self.body.inputs.len(),
            });
        }
        let txid = self.txid()?;
        let mut material = [0u8; 32 + 4 + 8 + 32];
        material[0..32].copy_from_slice(&txid);
        material[32..36].copy_from_slice(&(input_index as u32).to_le_bytes());
        material[36..44].copy_from_slice(&prev_value.to_le_bytes());
        material[44..76].copy_from_slice(prev_recipient_pk_hash);
        Ok(hash::tx_sighash(&material))
    }

    /// Computes the BIP-342-inspired canonical MAST sighash binding the specific `leaf_hash`
    /// being executed, preventing cross-leaf signature replay within the same MAST tree.
    pub fn mast_signing_digest(
        &self,
        input_index: usize,
        prev_value: u64,
        prev_recipient_pk_hash: &Hash256,
        leaf_hash: &Hash256,
    ) -> Result<Hash256, DomainError> {
        if self.body.inputs.is_empty() {
            return Err(DomainError::CannotSignMintTransaction);
        }
        if input_index >= self.body.inputs.len() {
            return Err(DomainError::InputIndexOutOfBounds {
                index: input_index,
                len: self.body.inputs.len(),
            });
        }
        let txid = self.txid()?;
        let mut material = [0u8; 32 + 4 + 8 + 32 + 32];
        material[0..32].copy_from_slice(&txid);
        material[32..36].copy_from_slice(&(input_index as u32).to_le_bytes());
        material[36..44].copy_from_slice(&prev_value.to_le_bytes());
        material[44..76].copy_from_slice(prev_recipient_pk_hash);
        material[76..108].copy_from_slice(leaf_hash);
        Ok(hash::tx_mast_sighash(&material))
    }

    /// Signs all inputs in order using the provided `(secret_seed, spent_entry)` pairs.
    pub fn sign_all_inputs(
        &mut self,
        signers: &[(&MlDsaSecretSeed, &UtxoEntry)],
    ) -> Result<(), DomainError> {
        if self.body.inputs.is_empty() {
            return Err(DomainError::CannotSignMintTransaction);
        }
        if signers.len() != self.body.inputs.len() {
            return Err(DomainError::WitnessCountMismatch {
                tx_index: 0,
                inputs: self.body.inputs.len(),
                witnesses: signers.len(),
            });
        }
        let mut witnesses = Vec::with_capacity(signers.len());
        for (idx, (seed, entry)) in signers.iter().enumerate() {
            let pk = seed.public_key();
            if pk.to_pubkey_hash() != entry.recipient_pk_hash {
                return Err(DomainError::PublicKeyHashMismatch {
                    tx_index: 0,
                    in_index: idx,
                });
            }
            let digest = self.signing_digest(idx, entry.value, &entry.recipient_pk_hash)?;
            let signature = seed.sign(&digest);
            witnesses.push(InputWitness::single_key(pk, signature));
        }
        self.witnesses = witnesses;
        Ok(())
    }

    pub fn serialize(&self) -> Result<Vec<u8>, DomainError> {
        Ok(postcard::to_allocvec(self)?)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, DomainError> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UtxoEntry {
    pub value: u64,
    pub recipient_pk_hash: Hash256,
    pub height: u64,
}

/// Spent UTXO leaf bundled with a block so `Validator` nodes can verify blocks
/// 100% statelessly against the Utreexo `Stump` without storing a local `UTXO_TABLE`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpentUtxo {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
}

/// Computes the domain-separated Utreexo leaf hash committing to every field of the UTXO.
pub fn hash_utxo(outpoint: &OutPoint, entry: &UtxoEntry) -> BitcoinNodeHash {
    let mut data = [0u8; 32 + 4 + 8 + 32 + 8];
    data[0..32].copy_from_slice(&outpoint.txid);
    data[32..36].copy_from_slice(&outpoint.vout.to_le_bytes());
    data[36..44].copy_from_slice(&entry.value.to_le_bytes());
    data[44..76].copy_from_slice(&entry.recipient_pk_hash);
    data[76..84].copy_from_slice(&entry.height.to_le_bytes());
    BitcoinNodeHash::from(hash::utreexo_leaf(&data))
}

// ============================================================================
// BFT Committee Quorum & Block Structures
// ============================================================================

/// Upper bound on committee size. Every member multiplies the per-block vote verification
/// cost and the size of Peg-Out proofs, so the bound is a consensus rule, not a tuning knob.
pub const MAX_COMMITTEE_SIZE: usize = 32;

/// Maximum encoded libp2p `PeerId` length accepted in a committee member (multihash bytes).
pub const MAX_PEER_ID_LEN: usize = 64;

/// One committee member: its ML-DSA-65 consensus key and its libp2p identity. The `PeerId`
/// is kept as raw multihash bytes so the domain does not depend on libp2p; an empty value
/// means "unknown" (tests and ad-hoc dev committees only, never a genesis file).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitteeMember {
    pub ml_dsa_pk: MlDsaPublicKey,
    pub p2p_peer_id: Vec<u8>,
}

/// A committee epoch: the members that sign every block from `activation_height` on.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitteeEpoch {
    /// 0 = genesis.
    pub epoch: u32,
    /// First block signed by this committee.
    pub activation_height: u64,
    pub members: Vec<CommitteeMember>,
    pub quorum_threshold: usize,
}

impl CommitteeEpoch {
    /// Builds an epoch with the canonical quorum for its size (see [`CommitteeConfig`]).
    pub fn new(
        epoch: u32,
        activation_height: u64,
        members: Vec<CommitteeMember>,
    ) -> Result<Self, DomainError> {
        let quorum_threshold = canonical_quorum(members.len())?;
        let epoch = Self {
            epoch,
            activation_height,
            members,
            quorum_threshold,
        };
        epoch.validate()?;
        Ok(epoch)
    }

    /// Structural rules every epoch (genesis, stored or embedded in a proof) must satisfy.
    pub fn validate(&self) -> Result<(), DomainError> {
        let n = self.members.len();
        if n > MAX_COMMITTEE_SIZE {
            return Err(DomainError::InvalidCommitteeConfig(
                "committee exceeds MAX_COMMITTEE_SIZE members",
            ));
        }
        if self.quorum_threshold != canonical_quorum(n)? {
            return Err(DomainError::InvalidCommitteeConfig(
                "quorum_threshold is not the canonical quorum for the committee size",
            ));
        }
        for (i, m) in self.members.iter().enumerate() {
            if m.p2p_peer_id.len() > MAX_PEER_ID_LEN {
                return Err(DomainError::InvalidCommitteeConfig(
                    "committee member PeerId is too long",
                ));
            }
            for other in &self.members[..i] {
                if other.ml_dsa_pk == m.ml_dsa_pk {
                    return Err(DomainError::InvalidCommitteeConfig(
                        "duplicate ML-DSA key in committee",
                    ));
                }
                if !m.p2p_peer_id.is_empty() && other.p2p_peer_id == m.p2p_peer_id {
                    return Err(DomainError::InvalidCommitteeConfig(
                        "duplicate PeerId in committee",
                    ));
                }
            }
        }
        Ok(())
    }

    /// `committee_hash`: identity of this epoch on network `chain_id`, committed to by every
    /// block header and BFT digest signed under it.
    pub fn hash(&self, chain_id: u32) -> Hash256 {
        let mut buf = Vec::with_capacity(
            4 + 4 + 8 + 4 + 4 + self.members.len() * (MLDSA65_PK_SIZE + 2 + MAX_PEER_ID_LEN),
        );
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(&self.activation_height.to_le_bytes());
        buf.extend_from_slice(&(self.quorum_threshold as u32).to_le_bytes());
        buf.extend_from_slice(&(self.members.len() as u32).to_le_bytes());
        for m in &self.members {
            buf.extend_from_slice(m.ml_dsa_pk.as_bytes());
            buf.extend_from_slice(&(m.p2p_peer_id.len() as u16).to_le_bytes());
            buf.extend_from_slice(&m.p2p_peer_id);
        }
        hash::committee_epoch(&buf)
    }

    /// Index of `pk` in this committee, if it is a member.
    pub fn index_of(&self, pk: &MlDsaPublicKey) -> Option<u16> {
        self.members
            .iter()
            .position(|m| &m.ml_dsa_pk == pk)
            .map(|i| i as u16)
    }
}

/// Canonical quorum: 0 members = open (dev), 1 = single dev validator, 2..=3 invalid,
/// `N >= 4` = `floor(2N/3) + 1` (tolerates `f < N/3`).
fn canonical_quorum(n: usize) -> Result<usize, DomainError> {
    match n {
        0 => Ok(0),
        1 => Ok(1),
        2 | 3 => Err(DomainError::InvalidCommitteeConfig(
            "BFT committee requires at least 4 validators (N >= 4 for f < N/3)",
        )),
        _ => Ok((2 * n) / 3 + 1),
    }
}

/// Committee in force for block validation and BFT voting: an epoch plus its derived
/// `committee_hash`. `members`/`quorum_threshold` mirror the epoch for the hot paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeConfig {
    pub members: Vec<MlDsaPublicKey>,
    pub quorum_threshold: usize,
    pub committee_hash: Hash256,
    epoch: CommitteeEpoch,
}

impl CommitteeConfig {
    /// Production constructor: the committee of `epoch` on network `chain_id`.
    pub fn from_epoch(chain_id: u32, epoch: CommitteeEpoch) -> Result<Self, DomainError> {
        epoch.validate()?;
        Ok(Self {
            members: epoch.members.iter().map(|m| m.ml_dsa_pk.clone()).collect(),
            quorum_threshold: epoch.quorum_threshold,
            committee_hash: epoch.hash(chain_id),
            epoch,
        })
    }

    /// Ad-hoc genesis committee without PeerIds (tests and local dev tools), hashed for
    /// [`DEFAULT_CHAIN_ID`]; use [`Self::with_chain_id`] to rebind it to another network.
    fn adhoc(members: Vec<MlDsaPublicKey>) -> Result<Self, DomainError> {
        let members = members
            .into_iter()
            .map(|ml_dsa_pk| CommitteeMember {
                ml_dsa_pk,
                p2p_peer_id: Vec::new(),
            })
            .collect();
        Self::from_epoch(DEFAULT_CHAIN_ID, CommitteeEpoch::new(0, 1, members)?)
    }

    /// Creates a BFT federated committee (`4 <= N <= MAX_COMMITTEE_SIZE`, quorum = `floor(2N/3) + 1`).
    pub fn bft(members: Vec<MlDsaPublicKey>) -> Result<Self, DomainError> {
        if members.len() < 4 {
            return Err(DomainError::InvalidCommitteeConfig(
                "BFT committee requires at least 4 validators (N >= 4 for f < N/3)",
            ));
        }
        Self::adhoc(members)
    }

    /// Single-validator configuration for local dev/single-sequencer setups.
    pub fn single_dev(member: MlDsaPublicKey) -> Self {
        Self::adhoc(vec![member]).expect("a one-member committee is always valid")
    }

    /// Open configuration (quorum 0) for isolated unit tests focusing on non-BFT rules.
    pub fn open_test() -> Self {
        Self::adhoc(Vec::new()).expect("an empty committee is always valid")
    }

    /// Same committee, with `committee_hash` bound to network `chain_id`.
    pub fn with_chain_id(self, chain_id: u32) -> Self {
        let committee_hash = self.epoch.hash(chain_id);
        Self {
            committee_hash,
            ..self
        }
    }

    pub fn is_enforced(&self) -> bool {
        self.quorum_threshold > 0
    }

    /// The epoch this committee was built from (persisted, embedded in Peg-Out proofs).
    pub fn epoch(&self) -> &CommitteeEpoch {
        &self.epoch
    }
}

impl Default for CommitteeConfig {
    fn default() -> Self {
        Self::open_test()
    }
}

/// Compact validator vote referencing the member by 2-byte committee index instead of repeating 1,952-byte PKs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidatorVote {
    pub validator_index: u16,
    pub signature: MlDsaSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeader {
    /// L2 network this block belongs to; covered by the header hash and therefore by every
    /// committee vote, so votes and blocks cannot be replayed across networks.
    pub chain_id: u32,
    /// `committee_hash` of the committee epoch that signs this block, so votes cannot be
    /// replayed under another committee and Peg-Out proofs name their signers.
    pub committee_hash: Hash256,
    /// `CommitteeUpdate::hash()` of `Block::committee_update`, zero when the block has none.
    pub committee_update_hash: Hash256,
    /// `VaultUpdate::hash()` of `Block::vault_update`, zero when the block has none.
    pub vault_update_hash: Hash256,
    pub height: u64,
    pub prev_block_hash: Hash256,
    pub merkle_root: Hash256,
    pub utreexo_root_hash: Hash256,
    pub bitcoin_anchor_txid: Hash256,
    /// Monotonic Bitcoin L1 height anchored by this L2 block (bounds deterministic Peg-In maturity & anti-replay).
    pub l1_anchor_height: u64,
    pub timestamp: u64,
}

impl BlockHeader {
    /// Canonical domain-separated BLAKE3 hash of the block header.
    pub fn hash(&self) -> Hash256 {
        let mut buf = [0u8; 4 + 32 * 3 + 8 + 32 * 4 + 8 + 8];
        buf[0..4].copy_from_slice(&self.chain_id.to_le_bytes());
        buf[4..36].copy_from_slice(&self.committee_hash);
        buf[36..68].copy_from_slice(&self.committee_update_hash);
        buf[68..100].copy_from_slice(&self.vault_update_hash);
        buf[100..108].copy_from_slice(&self.height.to_le_bytes());
        buf[108..140].copy_from_slice(&self.prev_block_hash);
        buf[140..172].copy_from_slice(&self.merkle_root);
        buf[172..204].copy_from_slice(&self.utreexo_root_hash);
        buf[204..236].copy_from_slice(&self.bitcoin_anchor_txid);
        buf[236..244].copy_from_slice(&self.l1_anchor_height.to_le_bytes());
        buf[244..252].copy_from_slice(&self.timestamp.to_le_bytes());
        hash::block_header(&buf)
    }

    /// Domain-separated digest signed by BFT committee validators.
    pub fn vote_digest(&self) -> Hash256 {
        hash::block_vote(&self.hash())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    /// BFT committee ML-DSA-65 votes over `header.vote_digest()`.
    pub committee_votes: Vec<ValidatorVote>,
    /// On-chain committee change scheduled by this block (bound by `committee_update_hash`).
    pub committee_update: Option<Box<crate::domain::rotation::CommitteeUpdate>>,
    /// On-chain Peg-In vault change (bound by `vault_update_hash`).
    pub vault_update: Option<Box<crate::domain::vault::VaultUpdate>>,
}

impl Block {
    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    /// Adds a BFT validator vote for `validator_index` using `seed`.
    pub fn add_validator_vote(&mut self, validator_index: u16, seed: &MlDsaSecretSeed) {
        let digest = self.header.vote_digest();
        let signature = seed.sign(&digest);
        self.committee_votes.push(ValidatorVote {
            validator_index,
            signature,
        });
    }
}

/// Complete self-contained block package allowing 100% stateless validation against a `Stump`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockPackage {
    pub block: Block,
    pub spent_utxos: Vec<SpentUtxo>,
    pub proof_bytes: Vec<u8>,
}

/// Compact Block representation for P2P relay (avoids retransmitting 5.2 KB/input ML-DSA-65
/// witnesses already present in peers' mempools).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompactBlock {
    pub header: BlockHeader,
    pub committee_votes: Vec<ValidatorVote>,
    /// Short 8-byte IDs for every transaction in `block.transactions` (index-aligned).
    pub short_txids: Vec<[u8; 8]>,
    /// Transactions always sent inline (e.g., coinbase at index 0 and any peg-in txs).
    pub prefilled_txs: Vec<(u32, Transaction)>,
    pub spent_utxos: Vec<SpentUtxo>,
    pub proof_bytes: Vec<u8>,
    /// Sent inline: the header commits to it and no peer can rebuild it from its mempool.
    pub committee_update: Option<Box<crate::domain::rotation::CommitteeUpdate>>,
    /// Sent inline, like `committee_update`.
    pub vault_update: Option<Box<crate::domain::vault::VaultUpdate>>,
}

impl CompactBlock {
    /// Converts a full [`BlockPackage`] into a [`CompactBlock`], prefilling coinbase/peg-in txs
    /// and replacing mempool-propagated regular txs with 8-byte short IDs.
    pub fn from_package(pkg: &BlockPackage) -> Result<Self, DomainError> {
        let header_hash = pkg.block.header.hash();
        let mut short_txids = Vec::with_capacity(pkg.block.transactions.len());
        let mut prefilled_txs = Vec::new();

        for (idx, tx) in pkg.block.transactions.iter().enumerate() {
            let wtxid = tx.wtxid()?;
            short_txids.push(hash::compact_short_id(&header_hash, &wtxid));
            if tx.is_coinbase() || tx.is_pegin() {
                prefilled_txs.push((idx as u32, tx.clone()));
            }
        }

        Ok(Self {
            header: pkg.block.header.clone(),
            committee_votes: pkg.block.committee_votes.clone(),
            short_txids,
            prefilled_txs,
            spent_utxos: pkg.spent_utxos.clone(),
            proof_bytes: pkg.proof_bytes.clone(),
            committee_update: pkg.block.committee_update.clone(),
            vault_update: pkg.block.vault_update.clone(),
        })
    }
}

/// Persisted chain tip metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    pub height: u64,
    pub tip_hash: Hash256,
    pub tip_timestamp: u64,
    pub l1_anchor_height: u64,
}

/// Reversible block state delta persisted to support atomic reorgs (`Stump::undo`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UndoData {
    pub height: u64,
    pub prev_tip: ChainTip,
    pub prev_stump_bytes: Vec<u8>,
    /// Historical UTXOs removed from storage by this block (to restore on rollback).
    pub spent_utxos: Vec<SpentUtxo>,
    /// Net newly created UTXOs inserted into storage by this block (to delete on rollback).
    pub created_outpoints: Vec<OutPoint>,
}

/// Non-malleable binary Merkle root over transactions' `wtxid`s.
/// Uses distinct BLAKE3 contexts for leaves vs. internal nodes and promotes odd trailing nodes
/// rather than duplicating them (immune to CVE-2012-2459).
pub fn compute_merkle_root(transactions: &[Transaction]) -> Result<Hash256, DomainError> {
    if transactions.is_empty() {
        return Ok([0u8; 32]);
    }

    let mut level: Vec<Hash256> = Vec::with_capacity(transactions.len());
    for tx in transactions {
        let wtxid = tx.wtxid()?;
        level.push(hash::merkle_leaf(&wtxid));
    }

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

    Ok(level[0])
}

/// Single step in a binary Merkle inclusion proof over transaction `wtxid`s.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleProofStep {
    pub sibling: Hash256,
    pub sibling_is_left: bool,
}

/// Deterministic binary Merkle inclusion proof matching `compute_merkle_root`
/// (with odd-trailing-node promotion).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    pub wtxid: Hash256,
    pub steps: Vec<MerkleProofStep>,
}

impl MerkleInclusionProof {
    /// Verifies that `self.wtxid` commits to `expected_root` via `self.steps`.
    pub fn verify(&self, expected_root: &Hash256) -> bool {
        let mut current = hash::merkle_leaf(&self.wtxid);
        for step in &self.steps {
            current = if step.sibling_is_left {
                hash::merkle_node(&step.sibling, &current)
            } else {
                hash::merkle_node(&current, &step.sibling)
            };
        }
        &current == expected_root
    }
}

/// Builds a [`MerkleInclusionProof`] for `transactions[tx_index]`.
pub fn compute_merkle_proof(
    transactions: &[Transaction],
    tx_index: usize,
) -> Result<MerkleInclusionProof, DomainError> {
    if tx_index >= transactions.len() {
        return Err(DomainError::InvalidMerkleProof);
    }

    let mut level: Vec<Hash256> = Vec::with_capacity(transactions.len());
    let mut target_wtxid = [0u8; 32];
    for (idx, tx) in transactions.iter().enumerate() {
        let wtxid = tx.wtxid()?;
        if idx == tx_index {
            target_wtxid = wtxid;
        }
        level.push(hash::merkle_leaf(&wtxid));
    }

    let mut idx = tx_index;
    let mut steps = Vec::new();
    while level.len() > 1 {
        if idx.is_multiple_of(2) {
            if idx + 1 < level.len() {
                steps.push(MerkleProofStep {
                    sibling: level[idx + 1],
                    sibling_is_left: false,
                });
            }
        } else {
            steps.push(MerkleProofStep {
                sibling: level[idx - 1],
                sibling_is_left: true,
            });
        }

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(hash::merkle_node(&pair[0], &pair[1]));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
        idx /= 2;
    }

    Ok(MerkleInclusionProof {
        wtxid: target_wtxid,
        steps,
    })
}

/// Deterministic domain-separated commitment hash of a Utreexo `Stump`.
pub fn compute_stump_hash(stump: &Stump) -> Result<Hash256, DomainError> {
    let mut bytes = Vec::new();
    stump
        .serialize(&mut bytes)
        .map_err(|e| DomainError::InvalidUtreexoProof(format!("{e:?}")))?;
    Ok(hash::utreexo_stump(&bytes))
}
