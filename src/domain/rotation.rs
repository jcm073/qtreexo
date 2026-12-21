//! On-chain committee rotation (COMMITTEE_ROTATION.md §5–§6).
//!
//! A [`CommitteeUpdate`] travels in a block (`Block::committee_update`, bound by
//! `BlockHeader::committee_update_hash`). It is valid only with a quorum of approvals from the
//! committee in force (D1), keeps enough continuing members to finalize blocks on their own
//! (D2, the safety floor), and activates `activation_delay` blocks after inclusion (D3).

use crate::domain::crypto::{Hash256, MlDsaPublicKey, MlDsaSignature, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{
    Block, BlockHeader, CommitteeConfig, CommitteeEpoch, CommitteeMember, MAX_COMMITTEE_SIZE,
    ValidatorVote,
};
use crate::domain::state::StumpValidator;
use serde::{Deserialize, Serialize};

/// Default `activation_delay` (blocks between inclusion and activation of an update).
pub const DEFAULT_ACTIVATION_DELAY: u64 = 64;
/// Lower bound on `activation_delay`: the window in which every node learns the next committee
/// before it signs, and the P2P horizon for judging BFT messages of future heights.
pub const MIN_ACTIVATION_DELAY: u64 = 16;
/// Upper bound on `activation_delay` (keeps the P2P horizon and exposure window sane).
pub const MAX_ACTIVATION_DELAY: u64 = 100_000;
/// Minimum size of a rotated committee (BFT needs `N >= 4`).
pub const MIN_ROTATED_COMMITTEE_SIZE: usize = 4;
/// Upper bound on an encoded libp2p public key in a possession proof (protobuf).
pub const MAX_P2P_PUBLIC_KEY_LEN: usize = 128;
/// Upper bound on a libp2p signature in a possession proof.
pub const MAX_P2P_SIGNATURE_LEN: usize = 128;
/// Upper bound on the steps of an epoch chain in one proof (bounds verifier work and proof
/// size). Verifiers that trust a recent epoch start the chain there instead.
pub const MAX_EPOCH_CHAIN_STEPS: usize = 64;

/// Network rotation parameters, fixed by the genesis (consensus: identical on every node).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RotationParams {
    /// Blocks between the inclusion of an update and its activation (D3).
    pub activation_delay: u64,
    /// Optional network limit on member changes per update, applied on top of the safety
    /// floor (D2); the stricter of the two wins. `None` = the floor only.
    pub max_member_changes_per_update: Option<u32>,
}

impl Default for RotationParams {
    fn default() -> Self {
        Self {
            activation_delay: DEFAULT_ACTIVATION_DELAY,
            max_member_changes_per_update: None,
        }
    }
}

impl RotationParams {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(MIN_ACTIVATION_DELAY..=MAX_ACTIVATION_DELAY).contains(&self.activation_delay) {
            return Err(DomainError::InvalidGenesis(
                "rotation.activation_delay must be within 16..=100000 blocks",
            ));
        }
        if self.max_member_changes_per_update == Some(0) {
            return Err(DomainError::InvalidGenesis(
                "rotation.max_member_changes_per_update must be at least 1 (omit it for no limit)",
            ));
        }
        Ok(())
    }
}

/// Proof that a NEW member controls both its ML-DSA consensus key and its libp2p identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PossessionProof {
    /// Index of the member in `CommitteeUpdate::members`.
    pub member_index: u16,
    pub ml_dsa_signature: MlDsaSignature,
    /// Protobuf-encoded libp2p public key whose PeerId is the member's `p2p_peer_id`.
    pub p2p_public_key: Vec<u8>,
    pub p2p_signature: Vec<u8>,
}

/// Approval of an update by a member of the committee in force.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitteeApproval {
    pub validator_index: u16,
    pub signature: MlDsaSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitteeUpdate {
    pub new_epoch: u32,
    /// Set by the block builder at inclusion (`block height + activation_delay`); approvals do
    /// not cover it, so an approved update can be included at any height up to
    /// `valid_until_height`.
    pub activation_height: u64,
    pub valid_until_height: u64,
    pub members: Vec<CommitteeMember>,
    /// One per new member, ascending `member_index`.
    pub possession_proofs: Vec<PossessionProof>,
    /// Exactly the parent quorum, ascending `validator_index`.
    pub approvals: Vec<CommitteeApproval>,
}

/// Verifies libp2p signatures for possession proofs. Implemented by an adapter so the domain
/// does not depend on libp2p.
pub trait PeerSignatureVerifier: Send + Sync {
    /// `true` when `public_key` (protobuf) hashes to `peer_id` and signs `message` as `signature`.
    fn verify(&self, peer_id: &[u8], public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// Approval and possession digests, all scoped by chain id.
impl CommitteeUpdate {
    /// What approvers sign about the update itself (not its inclusion height).
    pub fn body_hash(&self, chain_id: u32) -> Hash256 {
        let mut buf = Vec::with_capacity(4 + 4 + 8 + 4 + self.members.len() * 2_000);
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(&self.new_epoch.to_le_bytes());
        buf.extend_from_slice(&self.valid_until_height.to_le_bytes());
        buf.extend_from_slice(&(self.members.len() as u32).to_le_bytes());
        for m in &self.members {
            buf.extend_from_slice(m.ml_dsa_pk.as_bytes());
            buf.extend_from_slice(&(m.p2p_peer_id.len() as u16).to_le_bytes());
            buf.extend_from_slice(&m.p2p_peer_id);
        }
        hash::committee_update_body(&buf)
    }

    /// Digest signed by each approver: binds the network, the parent committee (so an approval
    /// cannot be reused in a later epoch) and the update body (incl. `valid_until_height`).
    pub fn approval_digest(&self, chain_id: u32, parent_committee_hash: &Hash256) -> Hash256 {
        let mut buf = [0u8; 4 + 32 + 32];
        buf[0..4].copy_from_slice(&chain_id.to_le_bytes());
        buf[4..36].copy_from_slice(parent_committee_hash);
        buf[36..68].copy_from_slice(&self.body_hash(chain_id));
        hash::committee_approval(&buf)
    }

    /// Digest a new member signs with both its ML-DSA key and its libp2p key.
    pub fn possession_digest(chain_id: u32, new_epoch: u32, member: &CommitteeMember) -> Hash256 {
        let mut buf = Vec::with_capacity(4 + 4 + 1952 + 2 + member.p2p_peer_id.len());
        buf.extend_from_slice(&chain_id.to_le_bytes());
        buf.extend_from_slice(&new_epoch.to_le_bytes());
        buf.extend_from_slice(member.ml_dsa_pk.as_bytes());
        buf.extend_from_slice(&(member.p2p_peer_id.len() as u16).to_le_bytes());
        buf.extend_from_slice(&member.p2p_peer_id);
        hash::committee_possession(&buf)
    }

    /// Commitment carried by `BlockHeader::committee_update_hash`.
    pub fn hash(&self) -> Result<Hash256, DomainError> {
        let bytes = postcard::to_allocvec(self)
            .map_err(|e| DomainError::SerializationError(e.to_string()))?;
        Ok(hash::committee_update(&bytes))
    }

    /// Members of the new committee that are not in `parent` with the same key and PeerId.
    pub fn new_member_indices(&self, parent: &CommitteeEpoch) -> Vec<u16> {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, m)| !parent.members.contains(m))
            .map(|(i, _)| i as u16)
            .collect()
    }

    /// Signs and appends this approver's approval (order is normalized at inclusion).
    pub fn approve(
        &mut self,
        chain_id: u32,
        parent: &CommitteeConfig,
        seed: &crate::domain::crypto::MlDsaSecretSeed,
    ) -> Result<u16, DomainError> {
        let idx = parent.epoch().index_of(&seed.public_key()).ok_or(
            DomainError::InvalidCommitteeUpdate(
                "approver is not a member of the committee in force",
            ),
        )?;
        let digest = self.approval_digest(chain_id, &parent.committee_hash);
        self.approvals.retain(|a| a.validator_index != idx);
        self.approvals.push(CommitteeApproval {
            validator_index: idx,
            signature: seed.sign(&digest),
        });
        self.approvals.sort_by_key(|a| a.validator_index);
        Ok(idx)
    }
}

/// Counts for the D2 rules, keyed by ML-DSA key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipDelta {
    /// Members present in both committees with the same key (they keep signing).
    pub remaining: usize,
    pub added: usize,
    pub removed: usize,
    /// Continuing keys whose PeerId changed.
    pub peer_id_changes: usize,
}

impl MembershipDelta {
    pub fn between(parent: &CommitteeEpoch, members: &[CommitteeMember]) -> Self {
        let mut remaining = 0;
        let mut peer_id_changes = 0;
        for m in members {
            if let Some(p) = parent.members.iter().find(|p| p.ml_dsa_pk == m.ml_dsa_pk) {
                remaining += 1;
                if p.p2p_peer_id != m.p2p_peer_id {
                    peer_id_changes += 1;
                }
            }
        }
        Self {
            remaining,
            added: members.len() - remaining,
            removed: parent.members.len() - remaining,
            peer_id_changes,
        }
    }

    /// Changes counted against `max_member_changes_per_update`: a key swap (one out, one in)
    /// is one change, an addition or removal is one change, a PeerId move is one change.
    pub fn changes(&self) -> usize {
        self.added.max(self.removed) + self.peer_id_changes
    }
}

/// Structural, height-independent checks (also run when an update is submitted to the pool):
/// size, uniqueness, PeerIds, D2 floor and limit, possession proofs and approvals.
pub fn verify_update_authorization(
    update: &CommitteeUpdate,
    parent: &CommitteeConfig,
    params: &RotationParams,
    chain_id: u32,
    peer_verifier: &dyn PeerSignatureVerifier,
) -> Result<(), DomainError> {
    let parent_epoch = parent.epoch();
    if parent.members.len() < MIN_ROTATED_COMMITTEE_SIZE {
        return Err(DomainError::InvalidCommitteeUpdate(
            "only a BFT committee (N >= 4) can rotate",
        ));
    }
    if update.new_epoch != parent_epoch.epoch.saturating_add(1) {
        return Err(DomainError::InvalidCommitteeUpdate(
            "new_epoch must follow the committee in force",
        ));
    }
    let n = update.members.len();
    if !(MIN_ROTATED_COMMITTEE_SIZE..=MAX_COMMITTEE_SIZE).contains(&n) {
        return Err(DomainError::InvalidCommitteeUpdate(
            "new committee size must be within 4..=MAX_COMMITTEE_SIZE",
        ));
    }
    if update.members.iter().any(|m| m.p2p_peer_id.is_empty()) {
        return Err(DomainError::InvalidCommitteeUpdate(
            "every member of a rotated committee needs a PeerId",
        ));
    }
    // Uniqueness and canonical quorum (activation height is irrelevant here).
    let candidate = CommitteeEpoch::new(update.new_epoch, 0, update.members.clone())?;

    // D2 — safety floor: continuing members alone must reach the new quorum, so the chain can
    // never activate a committee unable to finalize blocks.
    let delta = MembershipDelta::between(parent_epoch, &update.members);
    if delta.remaining < candidate.quorum_threshold {
        return Err(DomainError::CommitteeContinuityViolation {
            remaining: delta.remaining,
            new_quorum: candidate.quorum_threshold,
        });
    }
    if delta.changes() == 0 {
        return Err(DomainError::InvalidCommitteeUpdate(
            "update does not change the committee",
        ));
    }
    // D2 — optional network limit, on top of the floor.
    if let Some(max) = params.max_member_changes_per_update
        && delta.changes() > max as usize
    {
        return Err(DomainError::TooManyCommitteeChanges {
            changes: delta.changes(),
            max: max as usize,
        });
    }

    // Possession proofs: exactly one per new member, ascending.
    let new_members = update.new_member_indices(parent_epoch);
    if update.possession_proofs.len() != new_members.len()
        || update
            .possession_proofs
            .iter()
            .zip(&new_members)
            .any(|(p, i)| p.member_index != *i)
    {
        return Err(DomainError::InvalidCommitteeUpdate(
            "exactly one possession proof per new member is required, in member order",
        ));
    }
    for proof in &update.possession_proofs {
        let member = &update.members[proof.member_index as usize];
        if proof.p2p_public_key.len() > MAX_P2P_PUBLIC_KEY_LEN
            || proof.p2p_signature.len() > MAX_P2P_SIGNATURE_LEN
        {
            return Err(DomainError::InvalidCommitteeUpdate(
                "oversized libp2p key or signature in possession proof",
            ));
        }
        let digest = CommitteeUpdate::possession_digest(chain_id, update.new_epoch, member);
        member
            .ml_dsa_pk
            .verify(&digest, &proof.ml_dsa_signature)
            .map_err(|_| DomainError::InvalidPossessionProof(proof.member_index))?;
        if !peer_verifier.verify(
            &member.p2p_peer_id,
            &proof.p2p_public_key,
            &digest,
            &proof.p2p_signature,
        ) {
            return Err(DomainError::InvalidPossessionProof(proof.member_index));
        }
    }

    // D1 — approvals: exactly the parent quorum, distinct, ascending, valid.
    if update.approvals.len() != parent.quorum_threshold {
        return Err(DomainError::InsufficientQuorum {
            actual: update.approvals.len(),
            required: parent.quorum_threshold,
        });
    }
    let digest = update.approval_digest(chain_id, &parent.committee_hash);
    let mut prev: Option<u16> = None;
    for a in &update.approvals {
        if prev.is_some_and(|p| a.validator_index <= p) {
            return Err(DomainError::InvalidCommitteeUpdate(
                "approvals must be distinct and in ascending validator order",
            ));
        }
        prev = Some(a.validator_index);
        let pk: &MlDsaPublicKey = parent.members.get(a.validator_index as usize).ok_or(
            DomainError::InvalidValidatorIndex {
                index: a.validator_index,
                committee_size: parent.members.len(),
            },
        )?;
        pk.verify(&digest, &a.signature)
            .map_err(|_| DomainError::InvalidValidatorSignature(a.validator_index))?;
    }
    Ok(())
}

/// Full check of an update included in the block at `block_height`; returns the epoch it
/// schedules. `schedule` is the chain's committee history up to (excluding) this block.
pub fn validate_included_update(
    update: &CommitteeUpdate,
    schedule: &CommitteeSchedule,
    params: &RotationParams,
    chain_id: u32,
    block_height: u64,
    peer_verifier: &dyn PeerSignatureVerifier,
) -> Result<CommitteeConfig, DomainError> {
    if schedule.has_pending(block_height) {
        return Err(DomainError::InvalidCommitteeUpdate(
            "another committee change is already pending",
        ));
    }
    if block_height > update.valid_until_height {
        return Err(DomainError::InvalidCommitteeUpdate(
            "committee update expired",
        ));
    }
    let expected_activation = block_height
        .checked_add(params.activation_delay)
        .ok_or(DomainError::ArithmeticOverflow)?;
    if update.activation_height != expected_activation {
        return Err(DomainError::InvalidCommitteeUpdate(
            "activation_height must be block height + activation_delay",
        ));
    }
    let parent = schedule.at(block_height);
    verify_update_authorization(update, parent, params, chain_id, peer_verifier)?;
    CommitteeConfig::from_epoch(
        chain_id,
        CommitteeEpoch::new(
            update.new_epoch,
            update.activation_height,
            update.members.clone(),
        )?,
    )
}

/// One link of an epoch chain (COMMITTEE_ROTATION.md §8): the update that created epoch
/// `N + 1` and the header of the block that included it, finalized by a quorum of epoch `N`.
///
/// The inclusion block is what makes the link trustworthy: approvals alone only show that the
/// parent committee agreed with an update, not that the chain adopted it (an approved update
/// may expire unincluded while a different one for the same epoch is included). Forging a link
/// therefore requires the parent quorum to sign a conflicting block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitteeTransition {
    pub update: CommitteeUpdate,
    pub inclusion_header: BlockHeader,
    /// Exactly a quorum of the parent committee, signing `inclusion_header`.
    pub inclusion_votes: Vec<ValidatorVote>,
}

impl CommitteeTransition {
    /// Builds the link from the block that included `block.committee_update`.
    pub fn from_inclusion_block(block: &Block) -> Result<Self, DomainError> {
        let update =
            block
                .committee_update
                .as_deref()
                .ok_or(DomainError::InvalidCommitteeUpdate(
                    "block does not include a committee update",
                ))?;
        Ok(Self {
            update: update.clone(),
            inclusion_header: block.header.clone(),
            inclusion_votes: block.committee_votes.clone(),
        })
    }

    /// Verifies this link on top of `parent` and returns the committee it creates. Replays the
    /// inclusion rules of [`validate_included_update`] from the header alone: the update is
    /// the one the header commits to, the block was finalized by the parent quorum after the
    /// parent activated (no other change pending), before the update expired, and activation
    /// is exactly `inclusion height + activation_delay`.
    pub fn verify(
        &self,
        parent: &CommitteeConfig,
        params: &RotationParams,
        chain_id: u32,
        peer_verifier: &dyn PeerSignatureVerifier,
    ) -> Result<CommitteeConfig, DomainError> {
        let header = &self.inclusion_header;
        if header.chain_id != chain_id {
            return Err(DomainError::InvalidChainId {
                expected: chain_id,
                actual: header.chain_id,
            });
        }
        if header.committee_update_hash != self.update.hash()? {
            return Err(DomainError::CommitteeUpdateHashMismatch);
        }
        let height = header.height;
        if height < parent.epoch().activation_height {
            return Err(DomainError::InvalidCommitteeUpdate(
                "update included before its parent committee activated",
            ));
        }
        if height > self.update.valid_until_height {
            return Err(DomainError::InvalidCommitteeUpdate(
                "committee update expired",
            ));
        }
        let expected_activation = height
            .checked_add(params.activation_delay)
            .ok_or(DomainError::ArithmeticOverflow)?;
        if self.update.activation_height != expected_activation {
            return Err(DomainError::InvalidCommitteeUpdate(
                "activation_height must be block height + activation_delay",
            ));
        }
        verify_update_authorization(&self.update, parent, params, chain_id, peer_verifier)?;
        let header_only = Block {
            header: header.clone(),
            transactions: Vec::new(),
            committee_votes: self.inclusion_votes.clone(),
            committee_update: None,
            vault_update: None,
        };
        StumpValidator::verify_committee_quorum(parent, &header_only)?;
        CommitteeConfig::from_epoch(
            chain_id,
            CommitteeEpoch::new(
                self.update.new_epoch,
                self.update.activation_height,
                self.update.members.clone(),
            )?,
        )
    }
}

/// Walks an epoch chain from `trusted` (an epoch the verifier already accepts, e.g. the
/// genesis committee) and returns the last committee. An empty chain returns `trusted`.
pub fn verify_epoch_chain(
    trusted: &CommitteeConfig,
    steps: &[CommitteeTransition],
    params: &RotationParams,
    chain_id: u32,
    peer_verifier: &dyn PeerSignatureVerifier,
) -> Result<CommitteeConfig, DomainError> {
    if steps.len() > MAX_EPOCH_CHAIN_STEPS {
        return Err(DomainError::EpochChainTooLong {
            steps: steps.len(),
            max: MAX_EPOCH_CHAIN_STEPS,
        });
    }
    params.validate()?;
    let mut current = trusted.clone();
    for step in steps {
        current = step.verify(&current, params, chain_id, peer_verifier)?;
    }
    Ok(current)
}

/// The chain's committee epochs, ascending by activation height (epoch 0 first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeSchedule {
    epochs: Vec<CommitteeConfig>,
}

impl CommitteeSchedule {
    pub fn new(genesis: CommitteeConfig) -> Self {
        Self {
            epochs: vec![genesis],
        }
    }

    /// Rebuilds a schedule from persisted epochs (any order).
    pub fn from_epochs(
        chain_id: u32,
        mut epochs: Vec<CommitteeEpoch>,
    ) -> Result<Option<Self>, DomainError> {
        epochs.sort_by_key(|e| e.epoch);
        let mut configs = Vec::with_capacity(epochs.len());
        for (i, e) in epochs.into_iter().enumerate() {
            if e.epoch as usize != i {
                return Err(DomainError::InvalidCommitteeConfig(
                    "persisted committee epochs are not contiguous",
                ));
            }
            if let Some(prev) = configs.last().map(|c: &CommitteeConfig| c.epoch())
                && e.activation_height <= prev.activation_height
            {
                return Err(DomainError::InvalidCommitteeConfig(
                    "persisted committee epochs are not ordered by activation",
                ));
            }
            configs.push(CommitteeConfig::from_epoch(chain_id, e)?);
        }
        Ok((!configs.is_empty()).then_some(Self { epochs: configs }))
    }

    /// Committee that signs the block at `height`.
    pub fn at(&self, height: u64) -> &CommitteeConfig {
        self.epochs
            .iter()
            .rev()
            .find(|c| c.epoch().activation_height <= height)
            .unwrap_or(&self.epochs[0])
    }

    /// Most recent epoch (possibly not active yet).
    pub fn latest(&self) -> &CommitteeConfig {
        self.epochs.last().expect("schedule is never empty")
    }

    /// Whether an epoch activates after `height` (a change is pending at that height).
    pub fn has_pending(&self, height: u64) -> bool {
        self.latest().epoch().activation_height > height
    }

    /// Epochs relevant at `height`: the one in force and any pending one.
    pub fn current_and_pending(&self, height: u64) -> impl Iterator<Item = &CommitteeConfig> {
        let from = self.at(height).epoch().activation_height;
        self.epochs
            .iter()
            .filter(move |c| c.epoch().activation_height >= from)
    }

    pub fn epochs(&self) -> &[CommitteeConfig] {
        &self.epochs
    }

    /// Appends an epoch produced by [`validate_included_update`].
    pub fn push(&mut self, next: CommitteeConfig) -> Result<(), DomainError> {
        let latest = self.latest().epoch();
        if next.epoch().epoch != latest.epoch.saturating_add(1)
            || next.epoch().activation_height <= latest.activation_height
        {
            return Err(DomainError::InvalidCommitteeConfig(
                "committee epoch does not extend the schedule",
            ));
        }
        self.epochs.push(next);
        Ok(())
    }

    /// Drops the latest epoch (rollback of the block that scheduled it).
    pub fn pop_epoch(&mut self, epoch: u32) {
        if self.epochs.len() > 1 && self.latest().epoch().epoch == epoch {
            self.epochs.pop();
        }
    }
}

/// What the P2P layer needs to judge gossiped BFT messages: the schedule, the local tip and
/// the horizon of heights whose committee is already certain (`activation_delay`).
#[derive(Clone, Debug)]
pub struct CommitteeView {
    pub schedule: CommitteeSchedule,
    pub tip_height: u64,
    pub horizon: u64,
}

impl CommitteeView {
    /// Committee for a message at `height`, or `None` beyond the known horizon: an update
    /// included after the local tip could change it, so such messages are neither trusted nor
    /// blamed on the sender (gossip `Ignore`).
    pub fn committee_for(&self, height: u64) -> Option<&CommitteeConfig> {
        (height <= self.tip_height.saturating_add(self.horizon)).then(|| self.schedule.at(height))
    }
}
