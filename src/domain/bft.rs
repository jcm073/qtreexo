use crate::domain::crypto::{Hash256, MlDsaSecretSeed, MlDsaSignature, hash};
use crate::domain::error::DomainError;
use crate::domain::model::{BlockPackage, CommitteeConfig, ValidatorVote};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Current Tendermint-style BFT phase within a consensus `(height, round)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BftStep {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VoteKind {
    Prevote,
    Precommit,
}

/// Deterministic round-robin proposer selection for `(height, round)`.
pub fn proposer_for(committee: &CommitteeConfig, height: u64, round: u32) -> Option<u16> {
    if committee.members.is_empty() {
        return None;
    }
    let n = committee.members.len() as u64;
    Some((height.wrapping_add(round as u64) % n) as u16)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftProposal {
    pub height: u64,
    pub round: u32,
    pub proposer_index: u16,
    pub valid_round: Option<u32>,
    pub package: BlockPackage,
    pub signature: MlDsaSignature,
}

impl BftProposal {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
        proposer_index: u16,
        valid_round: Option<u32>,
        package: BlockPackage,
        seed: &MlDsaSecretSeed,
    ) -> Self {
        let block_hash = package.block.hash();
        let digest = hash::bft_proposal(
            chain_id,
            committee_hash,
            height,
            round,
            &block_hash,
            valid_round,
        );
        let signature = seed.sign(&digest);
        Self {
            height,
            round,
            proposer_index,
            valid_round,
            package,
            signature,
        }
    }

    pub fn verify(&self, committee: &CommitteeConfig, chain_id: u32) -> Result<(), DomainError> {
        if self.package.block.header.chain_id != chain_id {
            return Err(DomainError::InvalidChainId {
                expected: chain_id,
                actual: self.package.block.header.chain_id,
            });
        }
        if self.package.block.header.committee_hash != committee.committee_hash {
            return Err(DomainError::CommitteeHashMismatch {
                expected: hex::encode(committee.committee_hash),
                actual: hex::encode(self.package.block.header.committee_hash),
            });
        }
        let expected = proposer_for(committee, self.height, self.round).ok_or(
            DomainError::InvalidCommitteeConfig("committee has no members"),
        )?;
        if self.proposer_index != expected {
            return Err(DomainError::InvalidValidatorIndex {
                index: self.proposer_index,
                committee_size: committee.members.len(),
            });
        }
        let pk = committee.members.get(self.proposer_index as usize).ok_or(
            DomainError::InvalidValidatorIndex {
                index: self.proposer_index,
                committee_size: committee.members.len(),
            },
        )?;
        if self.package.block.header.height != self.height {
            return Err(DomainError::InvalidHeight {
                expected: self.height,
                actual: self.package.block.header.height,
            });
        }
        let digest = hash::bft_proposal(
            chain_id,
            &committee.committee_hash,
            self.height,
            self.round,
            &self.package.block.hash(),
            self.valid_round,
        );
        pk.verify(&digest, &self.signature)
            .map_err(|_| DomainError::InvalidValidatorSignature(self.proposer_index))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVote {
    pub height: u64,
    pub round: u32,
    pub kind: VoteKind,
    pub validator_index: u16,
    pub block_hash: Option<Hash256>,
    pub signature: MlDsaSignature,
}

impl BftVote {
    /// Computes the canonical signing digest for this vote.
    ///
    /// Crucial invariant: a `Precommit` for `Some(bh)` signs `hash::block_vote(&bh)`
    /// (matching `BlockHeader::vote_digest()`), allowing `2f+1` Precommit signatures
    /// to assemble directly into `Block.committee_votes` without double-signing. The block
    /// hash covers `BlockHeader::chain_id` and `committee_hash`, so that digest is chain- and
    /// committee-scoped too.
    pub fn signing_digest(
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
        kind: VoteKind,
        block_hash: Option<&Hash256>,
    ) -> Hash256 {
        match (kind, block_hash) {
            (VoteKind::Prevote, bh) => {
                hash::bft_prevote(chain_id, committee_hash, height, round, bh)
            }
            (VoteKind::Precommit, Some(bh)) => hash::block_vote(bh),
            (VoteKind::Precommit, None) => {
                hash::bft_precommit_nil(chain_id, committee_hash, height, round)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain_id: u32,
        committee_hash: &Hash256,
        height: u64,
        round: u32,
        kind: VoteKind,
        validator_index: u16,
        block_hash: Option<Hash256>,
        seed: &MlDsaSecretSeed,
    ) -> Self {
        let digest = Self::signing_digest(
            chain_id,
            committee_hash,
            height,
            round,
            kind,
            block_hash.as_ref(),
        );
        let signature = seed.sign(&digest);
        Self {
            height,
            round,
            kind,
            validator_index,
            block_hash,
            signature,
        }
    }

    pub fn verify(&self, committee: &CommitteeConfig, chain_id: u32) -> Result<(), DomainError> {
        let pk = committee.members.get(self.validator_index as usize).ok_or(
            DomainError::InvalidValidatorIndex {
                index: self.validator_index,
                committee_size: committee.members.len(),
            },
        )?;
        let digest = Self::signing_digest(
            chain_id,
            &committee.committee_hash,
            self.height,
            self.round,
            self.kind,
            self.block_hash.as_ref(),
        );
        pk.verify(&digest, &self.signature)
            .map_err(|_| DomainError::InvalidValidatorSignature(self.validator_index))
    }
}

/// Cryptographic proof of Byzantine double-voting (equivocation) at the same `(height, round, kind)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationEvidence {
    pub height: u64,
    pub round: u32,
    pub kind: VoteKind,
    pub validator_index: u16,
    pub vote_a: BftVote,
    pub vote_b: BftVote,
}

impl EquivocationEvidence {
    pub fn verify(&self, committee: &CommitteeConfig, chain_id: u32) -> Result<(), DomainError> {
        if self.vote_a.height != self.height
            || self.vote_b.height != self.height
            || self.vote_a.round != self.round
            || self.vote_b.round != self.round
            || self.vote_a.kind != self.kind
            || self.vote_b.kind != self.kind
            || self.vote_a.validator_index != self.validator_index
            || self.vote_b.validator_index != self.validator_index
            || self.vote_a.block_hash == self.vote_b.block_hash
        {
            return Err(DomainError::InvalidValidatorSignature(self.validator_index));
        }
        self.vote_a.verify(committee, chain_id)?;
        self.vote_b.verify(committee, chain_id)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BftMessage {
    Proposal(Box<BftProposal>),
    Vote(Box<BftVote>),
    Equivocation(Box<EquivocationEvidence>),
}

/// Pure output commands emitted by [`BftEngine`] for the async driver adapter to execute.
#[derive(Clone, Debug)]
pub enum BftAction {
    Broadcast(BftMessage),
    ValidateProposal { round: u32, package: BlockPackage },
    CommitBlock(BlockPackage),
    EquivocationDetected(Box<EquivocationEvidence>),
}

/// 100% pure, I/O-free Tendermint-style BFT state machine (`Propose -> Prevote -> Precommit`).
pub struct BftEngine {
    chain_id: u32,
    committee: CommitteeConfig,
    /// This node's consensus key and its index in `committee` (`None` index = observer).
    local_seed: Option<MlDsaSecretSeed>,
    local_validator: Option<(u16, MlDsaSecretSeed)>,
    height: u64,
    round: u32,
    step: BftStep,
    locked_round: Option<u32>,
    locked_package: Option<BlockPackage>,
    valid_round: Option<u32>,
    valid_package: Option<BlockPackage>,
    proposals: HashMap<u32, BftProposal>,
    validated_proposals: HashMap<u32, bool>,
    prevotes: HashMap<u32, HashMap<u16, BftVote>>,
    precommits: HashMap<u32, HashMap<u16, BftVote>>,
    equivocations: Vec<EquivocationEvidence>,
    sent_proposal: HashSet<u32>,
    sent_prevote: HashSet<u32>,
    sent_precommit: HashSet<u32>,
    validation_requested: HashSet<u32>,
    committed_height: Option<u64>,
}

impl BftEngine {
    /// `local_validator` is this node's key; its index is re-derived from each committee
    /// (by public key), so a node votes exactly while its key is a member.
    pub fn new(
        chain_id: u32,
        committee: CommitteeConfig,
        local_validator: Option<(u16, MlDsaSecretSeed)>,
        next_height: u64,
    ) -> Self {
        let local_seed = local_validator.map(|(_, seed)| seed);
        let local_validator = Self::local_index(&committee, local_seed.as_ref());
        Self {
            chain_id,
            committee,
            local_seed,
            local_validator,
            height: next_height,
            round: 0,
            step: BftStep::Propose,
            locked_round: None,
            locked_package: None,
            valid_round: None,
            valid_package: None,
            proposals: HashMap::new(),
            validated_proposals: HashMap::new(),
            prevotes: HashMap::new(),
            precommits: HashMap::new(),
            equivocations: Vec::new(),
            sent_proposal: HashSet::new(),
            sent_prevote: HashSet::new(),
            sent_precommit: HashSet::new(),
            validation_requested: HashSet::new(),
            committed_height: None,
        }
    }

    pub fn committee(&self) -> &CommitteeConfig {
        &self.committee
    }

    fn local_index(
        committee: &CommitteeConfig,
        seed: Option<&MlDsaSecretSeed>,
    ) -> Option<(u16, MlDsaSecretSeed)> {
        let seed = seed?;
        let idx = committee
            .members
            .iter()
            .position(|pk| *pk == seed.public_key())?;
        Some((idx as u16, seed.clone()))
    }

    /// This node's validator index in the committee of the current height, if a member.
    pub fn local_validator_index(&self) -> Option<u16> {
        self.local_validator.as_ref().map(|(i, _)| *i)
    }

    /// Switches to the committee of the current height (between heights only: call right
    /// after [`Self::advance_to_height`]). Re-derives the local validator index.
    pub fn set_committee(&mut self, committee: CommitteeConfig) {
        if committee.committee_hash == self.committee.committee_hash {
            return;
        }
        self.local_validator = Self::local_index(&committee, self.local_seed.as_ref());
        self.committee = committee;
    }

    /// L2 chain id scoping every digest this engine signs and verifies.
    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn step(&self) -> BftStep {
        self.step
    }

    pub fn is_local_proposer(&self) -> bool {
        let Some((idx, _)) = &self.local_validator else {
            return false;
        };
        proposer_for(&self.committee, self.height, self.round) == Some(*idx)
    }

    pub fn has_proposed_current_round(&self) -> bool {
        self.sent_proposal.contains(&self.round)
    }

    pub fn locked_or_valid_package(&self) -> Option<BlockPackage> {
        self.valid_package
            .clone()
            .or_else(|| self.locked_package.clone())
    }

    pub fn equivocations(&self) -> &[EquivocationEvidence] {
        &self.equivocations
    }

    /// Transitions cleanly to `round` at `BftStep::Propose` and processes any early proposal.
    pub fn start_round(&mut self, round: u32) -> Vec<BftAction> {
        let mut actions = Vec::new();
        self.start_round_into(round, &mut actions);
        actions
    }

    fn start_round_into(&mut self, round: u32, actions: &mut Vec<BftAction>) {
        if self.committed_height == Some(self.height) {
            return;
        }
        self.round = round;
        self.step = BftStep::Propose;

        // If a proposal for this round arrived early while we were in an older round, process it now!
        if let Some(prop) = self.proposals.get(&round).cloned() {
            let block_hash = prop.package.block.hash();
            match self.validated_proposals.get(&round).copied() {
                Some(is_valid) => {
                    self.handle_proposal_validated_into(round, block_hash, is_valid, actions);
                }
                None if self.validation_requested.insert(round) => {
                    actions.push(BftAction::ValidateProposal {
                        round,
                        package: prop.package,
                    });
                }
                None => {}
            }
        }
    }

    /// Called by the local node when it is the current round's proposer and ready to propose.
    pub fn propose_local(&mut self, candidate: BlockPackage) -> Vec<BftAction> {
        let mut actions = Vec::new();
        if self.committed_height == Some(self.height)
            || self.step != BftStep::Propose
            || !self.is_local_proposer()
            || self.sent_proposal.contains(&self.round)
        {
            return actions;
        }
        let Some((idx, ref seed)) = self.local_validator else {
            return actions;
        };
        let seed = seed.clone();

        // Tendermint rule: if we saw a valid polka earlier in this height, re-propose `valid_package`.
        let (pkg_to_propose, valid_round) = match &self.valid_package {
            Some(vp) => (vp.clone(), self.valid_round),
            None => (candidate, None),
        };
        if pkg_to_propose.block.header.height != self.height {
            return actions;
        }

        let r = self.round;
        let proposal = BftProposal::sign(
            self.chain_id,
            &self.committee.committee_hash,
            self.height,
            r,
            idx,
            valid_round,
            pkg_to_propose,
            &seed,
        );
        let bh = proposal.package.block.hash();

        self.sent_proposal.insert(r);
        self.proposals.insert(r, proposal.clone());
        self.validated_proposals.insert(r, true);

        actions.push(BftAction::Broadcast(BftMessage::Proposal(Box::new(
            proposal,
        ))));
        self.cast_prevote(r, Some(bh), &mut actions);
        actions
    }

    /// Processes an incoming `BftProposal` from the network.
    pub fn on_proposal(&mut self, proposal: BftProposal) -> Vec<BftAction> {
        let mut actions = Vec::new();
        if proposal.height != self.height || self.committed_height == Some(self.height) {
            return actions;
        }
        if proposal.verify(&self.committee, self.chain_id).is_err() {
            return actions;
        }
        if self.proposals.contains_key(&proposal.round) {
            return actions;
        }
        let r = proposal.round;
        let pkg = proposal.package.clone();
        self.proposals.insert(r, proposal);
        if self.validation_requested.insert(r) {
            actions.push(BftAction::ValidateProposal {
                round: r,
                package: pkg,
            });
        }
        actions
    }

    /// Reports the result of `NodeHandle::validate_candidate_package` for a buffered proposal.
    pub fn on_proposal_validated(
        &mut self,
        round: u32,
        block_hash: Hash256,
        is_valid: bool,
    ) -> Vec<BftAction> {
        let mut actions = Vec::new();
        self.handle_proposal_validated_into(round, block_hash, is_valid, &mut actions);
        actions
    }

    fn handle_proposal_validated_into(
        &mut self,
        round: u32,
        block_hash: Hash256,
        is_valid: bool,
        actions: &mut Vec<BftAction>,
    ) {
        if self.committed_height == Some(self.height) {
            return;
        }
        self.validated_proposals.insert(round, is_valid);

        if round == self.round
            && self.step == BftStep::Propose
            && !self.sent_prevote.contains(&round)
        {
            let locked_hash = self.locked_package.as_ref().map(|p| p.block.hash());
            let prop_valid_round = self.proposals.get(&round).and_then(|p| p.valid_round);
            let unlocked_or_matching =
                match (&self.locked_package, self.locked_round, prop_valid_round) {
                    (None, _, _) => true,
                    (Some(_), _, _) if locked_hash == Some(block_hash) => true,
                    (Some(_), Some(lr), Some(vr)) if vr >= lr => true,
                    _ => false,
                };
            let target = if is_valid && unlocked_or_matching {
                Some(block_hash)
            } else {
                None
            };
            self.cast_prevote(round, target, actions);
        }

        // In case 2f+1 votes arrived before validation finished, check polka/commit now!
        self.check_round_progress(round, actions);
    }

    /// Processes an incoming `BftVote` (Prevote or Precommit) from the network.
    pub fn on_vote(&mut self, vote: BftVote) -> Vec<BftAction> {
        let mut actions = Vec::new();
        self.on_vote_into(vote, &mut actions);
        actions
    }

    fn on_vote_into(&mut self, vote: BftVote, actions: &mut Vec<BftAction>) {
        if vote.height != self.height || self.committed_height == Some(self.height) {
            return;
        }
        if vote.verify(&self.committee, self.chain_id).is_err() {
            return;
        }

        let vote_map = match vote.kind {
            VoteKind::Prevote => self.prevotes.entry(vote.round).or_default(),
            VoteKind::Precommit => self.precommits.entry(vote.round).or_default(),
        };

        if let Some(existing) = vote_map.get(&vote.validator_index) {
            if existing.block_hash == vote.block_hash {
                return; // Idempotent duplicate
            }
            // Conflicting vote at same (height, round, kind) -> Byzantine Equivocation!
            let evidence = EquivocationEvidence {
                height: self.height,
                round: vote.round,
                kind: vote.kind,
                validator_index: vote.validator_index,
                vote_a: existing.clone(),
                vote_b: vote,
            };
            if !self.equivocations.contains(&evidence) {
                self.equivocations.push(evidence.clone());
                actions.push(BftAction::EquivocationDetected(Box::new(evidence.clone())));
                actions.push(BftAction::Broadcast(BftMessage::Equivocation(Box::new(
                    evidence,
                ))));
            }
            return;
        }

        let vote_round = vote.round;
        vote_map.insert(vote.validator_index, vote);

        // Tendermint f+1 round catch-up rule: if >= (N - quorum + 1) distinct validators
        // have voted in a higher round `vote_round > self.round`, fast-forward immediately.
        if vote_round > self.round {
            let distinct_in_round = self.distinct_voters_in_round(vote_round);
            let f_plus_1 = self
                .committee
                .members
                .len()
                .saturating_sub(self.committee.quorum_threshold)
                .saturating_add(1);
            if distinct_in_round >= f_plus_1.max(1) {
                self.start_round_into(vote_round, actions);
            }
        }

        self.check_round_progress(vote_round, actions);
    }

    /// Handles timeout expiration for the current `(round, step)`.
    pub fn on_timeout(&mut self) -> Vec<BftAction> {
        let mut actions = Vec::new();
        if self.committed_height == Some(self.height) {
            return actions;
        }
        let r = self.round;
        match self.step {
            BftStep::Propose => {
                self.cast_prevote(r, None, &mut actions);
            }
            BftStep::Prevote => {
                self.cast_precommit(r, None, &mut actions);
            }
            BftStep::Precommit => {
                self.start_round_into(r.saturating_add(1), &mut actions);
            }
        }
        actions
    }

    /// Advances the engine to `committed_height + 1` once a block has been committed.
    pub fn advance_to_height(&mut self, committed_height: u64) {
        if committed_height < self.height {
            return;
        }
        self.height = committed_height.saturating_add(1);
        self.round = 0;
        self.step = BftStep::Propose;
        self.locked_round = None;
        self.locked_package = None;
        self.valid_round = None;
        self.valid_package = None;
        self.proposals.clear();
        self.validated_proposals.clear();
        self.prevotes.clear();
        self.precommits.clear();
        self.sent_proposal.clear();
        self.sent_prevote.clear();
        self.sent_precommit.clear();
        self.validation_requested.clear();
        self.committed_height = None;
    }

    fn distinct_voters_in_round(&self, round: u32) -> usize {
        let mut voters: HashSet<u16> = HashSet::new();
        if let Some(m) = self.prevotes.get(&round) {
            voters.extend(m.keys().copied());
        }
        if let Some(m) = self.precommits.get(&round) {
            voters.extend(m.keys().copied());
        }
        voters.len()
    }

    fn cast_prevote(
        &mut self,
        round: u32,
        block_hash: Option<Hash256>,
        actions: &mut Vec<BftAction>,
    ) {
        if self.committed_height == Some(self.height) {
            return;
        }
        if round == self.round && self.step == BftStep::Propose {
            self.step = BftStep::Prevote;
        }
        if !self.sent_prevote.insert(round) {
            return;
        }
        let Some((idx, ref seed)) = self.local_validator else {
            return;
        };
        let vote = BftVote::sign(
            self.chain_id,
            &self.committee.committee_hash,
            self.height,
            round,
            VoteKind::Prevote,
            idx,
            block_hash,
            seed,
        );
        actions.push(BftAction::Broadcast(BftMessage::Vote(Box::new(
            vote.clone(),
        ))));
        self.on_vote_into(vote, actions);
    }

    fn cast_precommit(
        &mut self,
        round: u32,
        block_hash: Option<Hash256>,
        actions: &mut Vec<BftAction>,
    ) {
        if self.committed_height == Some(self.height) {
            return;
        }
        if round == self.round && matches!(self.step, BftStep::Propose | BftStep::Prevote) {
            self.step = BftStep::Precommit;
        }
        if !self.sent_precommit.insert(round) {
            return;
        }
        let Some((idx, ref seed)) = self.local_validator else {
            return;
        };
        let vote = BftVote::sign(
            self.chain_id,
            &self.committee.committee_hash,
            self.height,
            round,
            VoteKind::Precommit,
            idx,
            block_hash,
            seed,
        );
        actions.push(BftAction::Broadcast(BftMessage::Vote(Box::new(
            vote.clone(),
        ))));
        self.on_vote_into(vote, actions);
    }

    fn check_round_progress(&mut self, round: u32, actions: &mut Vec<BftAction>) {
        if self.committed_height == Some(self.height) {
            return;
        }
        let quorum = self.committee.quorum_threshold;
        if quorum == 0 {
            return;
        }

        // 1. Check Prevote Polka (both non-nil and nil)
        let prevote_quorum_target = self.find_quorum_target(self.prevotes.get(&round), quorum);
        if let Some(target_opt) = prevote_quorum_target {
            match target_opt {
                Some(bh) => {
                    let is_valid = self.validated_proposals.get(&round).copied() == Some(true);
                    let matching_pkg = self
                        .proposals
                        .get(&round)
                        .filter(|p| p.package.block.hash() == bh)
                        .map(|p| p.package.clone());

                    if is_valid && let Some(pkg) = matching_pkg {
                        if self.valid_round.is_none_or(|vr| round > vr) {
                            self.valid_round = Some(round);
                            self.valid_package = Some(pkg.clone());
                        }
                        if round == self.round && !self.sent_precommit.contains(&round) {
                            self.locked_round = Some(round);
                            self.locked_package = Some(pkg);
                            self.cast_precommit(round, Some(bh), actions);
                        }
                    }
                }
                None => {
                    if round == self.round
                        && self.step == BftStep::Prevote
                        && !self.sent_precommit.contains(&round)
                    {
                        self.cast_precommit(round, None, actions);
                    }
                }
            }
        }

        if self.committed_height == Some(self.height) {
            return;
        }

        // 2. Check Precommit Quorum (Commit on Some(bh) OR fast round-advance on Nil / unachievable)
        if let Some(target_opt) = self.find_quorum_target(self.precommits.get(&round), quorum) {
            match target_opt {
                Some(bh) => {
                    let is_valid = self.validated_proposals.get(&round).copied() == Some(true);
                    let matching_pkg = self
                        .proposals
                        .get(&round)
                        .filter(|p| p.package.block.hash() == bh)
                        .map(|p| p.package.clone());

                    if is_valid && let Some(mut pkg) = matching_pkg {
                        let mut votes: Vec<ValidatorVote> = self
                            .precommits
                            .get(&round)
                            .into_iter()
                            .flat_map(|m| m.values())
                            .filter(|v| v.block_hash == Some(bh))
                            .map(|v| ValidatorVote {
                                validator_index: v.validator_index,
                                signature: v.signature.clone(),
                            })
                            .collect();
                        // Exactly a quorum, lowest indices first: extra signatures add no
                        // safety, only ~3.3 KB each to every block (and its CompactBlock).
                        votes.sort_by_key(|v| v.validator_index);
                        votes.truncate(self.committee.quorum_threshold);
                        pkg.block.committee_votes = votes;
                        self.committed_height = Some(self.height);
                        actions.push(BftAction::CommitBlock(pkg));
                        return;
                    }
                }
                None => {
                    // >= quorum Precommits for Nil -> fast view-change to round + 1 without waiting!
                    if round == self.round {
                        self.start_round_into(round.saturating_add(1), actions);
                        return;
                    }
                }
            }
        }

        // 3. Fast view-change if enough precommits exist that no block can possibly reach quorum anymore.
        if round == self.round
            && let Some(pc_map) = self.precommits.get(&round)
            && pc_map.len() >= quorum
        {
            let remaining = self.committee.members.len().saturating_sub(pc_map.len());
            let mut counts: HashMap<Hash256, usize> = HashMap::new();
            for v in pc_map.values() {
                if let Some(bh) = v.block_hash {
                    *counts.entry(bh).or_insert(0) += 1;
                }
            }
            let max_possible = counts.values().copied().max().unwrap_or(0) + remaining;
            if max_possible < quorum {
                self.start_round_into(round.saturating_add(1), actions);
            }
        }
    }

    fn find_quorum_target(
        &self,
        votes: Option<&HashMap<u16, BftVote>>,
        quorum: usize,
    ) -> Option<Option<Hash256>> {
        let map = votes?;
        if map.len() < quorum {
            return None;
        }
        let mut counts: HashMap<Option<Hash256>, usize> = HashMap::new();
        for v in map.values() {
            let entry = counts.entry(v.block_hash).or_insert(0);
            *entry += 1;
            if *entry >= quorum {
                return Some(v.block_hash);
            }
        }
        None
    }
}
