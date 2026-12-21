//! On-chain committee rotation rules (COMMITTEE_ROTATION.md, D1–D3).

use blockchain::adapters::committee_file::CommitteeUpdateJson;
use blockchain::adapters::peer_identity::{Libp2pPeerVerifier, sign_with_peer_identity};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{CommitteeConfig, CommitteeEpoch, CommitteeMember};
use blockchain::domain::rotation::{
    CommitteeSchedule, CommitteeUpdate, CommitteeView, MembershipDelta, PossessionProof,
    RotationParams, validate_included_update, verify_update_authorization,
};
use libp2p::identity::Keypair;

const CHAIN: u32 = 0x5154_0001;

struct Validator {
    seed: MlDsaSecretSeed,
    p2p: Keypair,
}

impl Validator {
    fn new(i: u8) -> Self {
        Self {
            seed: MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap(),
            p2p: Keypair::generate_ed25519(),
        }
    }

    fn member(&self) -> CommitteeMember {
        CommitteeMember {
            ml_dsa_pk: self.seed.public_key(),
            p2p_peer_id: self.p2p.public().to_peer_id().to_bytes(),
        }
    }
}

fn validators(range: std::ops::RangeInclusive<u8>) -> Vec<Validator> {
    range.map(Validator::new).collect()
}

fn committee(vals: &[Validator]) -> CommitteeConfig {
    let members = vals.iter().map(Validator::member).collect();
    CommitteeConfig::from_epoch(CHAIN, CommitteeEpoch::new(0, 0, members).unwrap()).unwrap()
}

/// Unsigned update replacing `parent` members by `members`.
fn proposal(parent: &CommitteeConfig, members: Vec<CommitteeMember>) -> CommitteeUpdate {
    CommitteeUpdate {
        new_epoch: parent.epoch().epoch + 1,
        activation_height: 0,
        valid_until_height: 1_000,
        members,
        possession_proofs: Vec::new(),
        approvals: Vec::new(),
    }
}

fn add_possession(update: &mut CommitteeUpdate, v: &Validator) {
    let member = v.member();
    let idx = update.members.iter().position(|m| *m == member).unwrap() as u16;
    let digest = CommitteeUpdate::possession_digest(CHAIN, update.new_epoch, &member);
    let (p2p_public_key, p2p_signature) = sign_with_peer_identity(&v.p2p, &digest).unwrap();
    update.possession_proofs.push(PossessionProof {
        member_index: idx,
        ml_dsa_signature: v.seed.sign(&digest),
        p2p_public_key,
        p2p_signature,
    });
    update.possession_proofs.sort_by_key(|p| p.member_index);
}

fn approve_by(update: &mut CommitteeUpdate, parent: &CommitteeConfig, approvers: &[&Validator]) {
    for v in approvers {
        update.approve(CHAIN, parent, &v.seed).unwrap();
    }
}

/// 1-of-4 key swap: validator 3 leaves, validator 4 joins in its slot order (appended).
fn swap_one() -> (Vec<Validator>, CommitteeConfig, CommitteeUpdate) {
    let vals = validators(0..=4);
    let parent = committee(&vals[..4]);
    let members = vec![
        vals[0].member(),
        vals[1].member(),
        vals[2].member(),
        vals[4].member(),
    ];
    let mut update = proposal(&parent, members);
    add_possession(&mut update, &vals[4]);
    approve_by(&mut update, &parent, &[&vals[0], &vals[1], &vals[2]]);
    (vals, parent, update)
}

fn authorize(update: &CommitteeUpdate, parent: &CommitteeConfig) -> Result<(), DomainError> {
    verify_update_authorization(
        update,
        parent,
        &RotationParams::default(),
        CHAIN,
        &Libp2pPeerVerifier,
    )
}

#[test]
fn one_key_swap_is_authorized_and_activates_after_the_delay() {
    let (_vals, parent, mut update) = swap_one();
    authorize(&update, &parent).unwrap();

    let params = RotationParams::default();
    let schedule = CommitteeSchedule::new(parent.clone());
    update.activation_height = 10 + params.activation_delay;
    let next =
        validate_included_update(&update, &schedule, &params, CHAIN, 10, &Libp2pPeerVerifier)
            .unwrap();
    assert_eq!(next.epoch().epoch, 1);
    assert_eq!(next.quorum_threshold, 3);
    assert_ne!(next.committee_hash, parent.committee_hash);

    let mut schedule = schedule;
    schedule.push(next.clone()).unwrap();
    let activation = 10 + params.activation_delay;
    assert_eq!(
        schedule.at(activation - 1),
        &parent,
        "parent signs until activation"
    );
    assert_eq!(
        schedule.at(activation),
        &next,
        "new committee signs from activation"
    );
    assert!(schedule.has_pending(activation - 1));
    assert!(!schedule.has_pending(activation));
    assert_eq!(schedule.current_and_pending(11).count(), 2);
    assert_eq!(schedule.current_and_pending(activation).count(), 1);

    // Rollback of the scheduling block drops the epoch again.
    schedule.pop_epoch(1);
    assert_eq!(schedule.epochs().len(), 1);
}

#[test]
fn approvals_must_be_exactly_the_parent_quorum() {
    let (vals, parent, mut update) = swap_one();
    update.approvals.pop();
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InsufficientQuorum {
            actual: 2,
            required: 3
        })
    ));
    approve_by(&mut update, &parent, &[&vals[2], &vals[3]]);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InsufficientQuorum {
            actual: 4,
            required: 3
        })
    ));
}

#[test]
fn approvals_must_be_ascending_distinct_and_signed_by_the_parent() {
    let (_, parent, mut update) = swap_one();
    update.approvals.swap(0, 1);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));

    // A duplicated approver must not count twice (2 approvers posing as a quorum of 3).
    let (_, parent, mut update) = swap_one();
    let dup = update.approvals[1].clone();
    update.approvals[2] = dup;
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));

    // An outsider cannot approve at all.
    let (vals, parent, mut update) = swap_one();
    assert!(update.approve(CHAIN, &parent, &vals[4].seed).is_err());

    // A signature from another key at a valid index is rejected.
    let digest = update.approval_digest(CHAIN, &parent.committee_hash);
    update.approvals[1].signature = vals[3].seed.sign(&digest);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidValidatorSignature(1))
    ));
}

#[test]
fn approvals_bind_body_chain_and_parent() {
    // Changing the body after approval invalidates every approval.
    let (_, parent, mut update) = swap_one();
    update.valid_until_height += 1;
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidValidatorSignature(_))
    ));

    // Approvals for one chain are not valid on another.
    let (_, parent, update) = swap_one();
    assert!(
        verify_update_authorization(
            &update,
            &parent,
            &RotationParams::default(),
            CHAIN + 1,
            &Libp2pPeerVerifier
        )
        .is_err()
    );

    // The activation height is not covered by approvals: the builder sets it at inclusion.
    let (_, parent, mut update) = swap_one();
    update.activation_height = 12_345;
    authorize(&update, &parent).unwrap();
}

#[test]
fn approvals_are_bound_to_the_parent_committee() {
    // Same members, other activation height: another committee (other hash). Approvals given
    // to one parent do not authorize the update under the other.
    let (_, parent, update) = swap_one();
    let other_parent = CommitteeConfig::from_epoch(
        CHAIN,
        CommitteeEpoch::new(0, 5, parent.epoch().members.clone()).unwrap(),
    )
    .unwrap();
    assert_ne!(other_parent.committee_hash, parent.committee_hash);
    assert!(matches!(
        authorize(&update, &other_parent),
        Err(DomainError::InvalidValidatorSignature(_))
    ));
}

#[test]
fn new_epoch_must_follow_the_parent() {
    let (vals, parent, _) = swap_one();
    let mut update = proposal(
        &parent,
        vec![
            vals[0].member(),
            vals[1].member(),
            vals[2].member(),
            vals[4].member(),
        ],
    );
    update.new_epoch = 2;
    add_possession(&mut update, &vals[4]);
    approve_by(&mut update, &parent, &[&vals[0], &vals[1], &vals[2]]);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));
}

#[test]
fn safety_floor_rejects_replacing_too_many_members_at_once() {
    // Swapping 2 of 4 leaves 2 continuing members, below the new quorum of 3.
    let vals = validators(0..=5);
    let parent = committee(&vals[..4]);
    let mut update = proposal(
        &parent,
        vec![
            vals[0].member(),
            vals[1].member(),
            vals[4].member(),
            vals[5].member(),
        ],
    );
    add_possession(&mut update, &vals[4]);
    add_possession(&mut update, &vals[5]);
    approve_by(&mut update, &parent, &[&vals[0], &vals[1], &vals[2]]);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::CommitteeContinuityViolation {
            remaining: 2,
            new_quorum: 3
        })
    ));

    // Growing 4 -> 7 in one step fails too (4 continuing < quorum 5); 4 -> 5 passes.
    let vals = validators(0..=7);
    let parent = committee(&vals[..4]);
    let mut grow = proposal(
        &parent,
        vals.iter().take(7).map(Validator::member).collect(),
    );
    for v in &vals[4..7] {
        add_possession(&mut grow, v);
    }
    approve_by(&mut grow, &parent, &[&vals[0], &vals[1], &vals[2]]);
    assert!(matches!(
        authorize(&grow, &parent),
        Err(DomainError::CommitteeContinuityViolation {
            remaining: 4,
            new_quorum: 5
        })
    ));
    let mut grow = proposal(
        &parent,
        vals.iter().take(5).map(Validator::member).collect(),
    );
    add_possession(&mut grow, &vals[4]);
    approve_by(&mut grow, &parent, &[&vals[0], &vals[1], &vals[2]]);
    authorize(&grow, &parent).unwrap();
}

#[test]
fn network_change_limit_applies_on_top_of_the_floor() {
    // 7 members (quorum 5): swapping 2 keeps 5 continuing, allowed by the floor.
    let vals = validators(0..=8);
    let parent = committee(&vals[..7]);
    let mut members: Vec<_> = vals[..5].iter().map(Validator::member).collect();
    members.push(vals[7].member());
    members.push(vals[8].member());
    let mut update = proposal(&parent, members);
    add_possession(&mut update, &vals[7]);
    add_possession(&mut update, &vals[8]);
    approve_by(&mut update, &parent, &vals[..5].iter().collect::<Vec<_>>());
    authorize(&update, &parent).unwrap();

    let strict = RotationParams {
        max_member_changes_per_update: Some(1),
        ..RotationParams::default()
    };
    assert!(matches!(
        verify_update_authorization(&update, &parent, &strict, CHAIN, &Libp2pPeerVerifier),
        Err(DomainError::TooManyCommitteeChanges { changes: 2, max: 1 })
    ));
    let loose = RotationParams {
        max_member_changes_per_update: Some(2),
        ..RotationParams::default()
    };
    verify_update_authorization(&update, &parent, &loose, CHAIN, &Libp2pPeerVerifier).unwrap();
}

#[test]
fn membership_delta_counts_swaps_additions_removals_and_peer_moves() {
    let vals = validators(0..=5);
    let parent = committee(&vals[..4]);
    let epoch = parent.epoch();

    let swap = [
        vals[0].member(),
        vals[1].member(),
        vals[2].member(),
        vals[4].member(),
    ];
    let d = MembershipDelta::between(epoch, &swap);
    assert_eq!((d.remaining, d.added, d.removed, d.changes()), (3, 1, 1, 1));

    let add: Vec<_> = vals[..5].iter().map(Validator::member).collect();
    assert_eq!(MembershipDelta::between(epoch, &add).changes(), 1);

    let mut moved: Vec<_> = vals[..4].iter().map(Validator::member).collect();
    moved[2].p2p_peer_id = Keypair::generate_ed25519().public().to_peer_id().to_bytes();
    let d = MembershipDelta::between(epoch, &moved);
    assert_eq!((d.remaining, d.peer_id_changes, d.changes()), (4, 1, 1));

    let same: Vec<_> = vals[..4].iter().map(Validator::member).collect();
    assert_eq!(MembershipDelta::between(epoch, &same).changes(), 0);
}

#[test]
fn unchanged_committee_is_rejected() {
    let vals = validators(0..=3);
    let parent = committee(&vals);
    let mut update = proposal(&parent, vals.iter().map(Validator::member).collect());
    approve_by(&mut update, &parent, &[&vals[0], &vals[1], &vals[2]]);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));
}

#[test]
fn peer_id_move_needs_a_possession_proof_for_the_new_peer_id() {
    let mut vals = validators(0..=3);
    let parent = committee(&vals);
    vals[3].p2p = Keypair::generate_ed25519();
    let mut update = proposal(&parent, vals.iter().map(Validator::member).collect());
    approve_by(&mut update, &parent, &[&vals[0], &vals[1], &vals[2]]);
    assert!(
        authorize(&update, &parent).is_err(),
        "a moved PeerId without proof is rejected"
    );
    add_possession(&mut update, &vals[3]);
    authorize(&update, &parent).unwrap();
}

#[test]
fn possession_proofs_cover_both_keys_of_every_new_member() {
    // Missing proof.
    let (_, parent, mut update) = swap_one();
    update.possession_proofs.clear();
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));

    // ML-DSA signature by another key.
    let (vals, parent, mut update) = swap_one();
    let digest = CommitteeUpdate::possession_digest(CHAIN, 1, &vals[4].member());
    update.possession_proofs[0].ml_dsa_signature = vals[0].seed.sign(&digest);
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidPossessionProof(3))
    ));

    // libp2p signature by a key that does not match the PeerId.
    let (_, parent, mut update) = swap_one();
    let other = Keypair::generate_ed25519();
    let (pk, sig) = sign_with_peer_identity(&other, &digest).unwrap();
    update.possession_proofs[0].p2p_public_key = pk;
    update.possession_proofs[0].p2p_signature = sig;
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidPossessionProof(3))
    ));

    // Right key, signature over another message.
    let (vals, parent, mut update) = swap_one();
    let (_, sig) = sign_with_peer_identity(&vals[4].p2p, b"something else").unwrap();
    update.possession_proofs[0].p2p_signature = sig;
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidPossessionProof(3))
    ));

    // Oversized libp2p material is refused before verification.
    let (_, parent, mut update) = swap_one();
    update.possession_proofs[0].p2p_signature = vec![0; 4096];
    assert!(matches!(
        authorize(&update, &parent),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));
}

#[test]
fn inclusion_checks_expiry_activation_and_pending_changes() {
    let params = RotationParams::default();
    let (vals, parent, mut update) = swap_one();
    let schedule = CommitteeSchedule::new(parent.clone());

    update.activation_height = 2_000 + params.activation_delay;
    assert!(
        validate_included_update(
            &update,
            &schedule,
            &params,
            CHAIN,
            2_000,
            &Libp2pPeerVerifier
        )
        .is_err(),
        "expired update"
    );

    update.activation_height = 10 + params.activation_delay - 1;
    assert!(
        validate_included_update(&update, &schedule, &params, CHAIN, 10, &Libp2pPeerVerifier)
            .is_err(),
        "activation must be height + delay"
    );

    update.activation_height = 10 + params.activation_delay;
    let next =
        validate_included_update(&update, &schedule, &params, CHAIN, 10, &Libp2pPeerVerifier)
            .unwrap();
    let mut schedule = schedule;
    schedule.push(next.clone()).unwrap();

    // While epoch 1 is pending, a competing, fully approved epoch-1 update is refused.
    let mut competing = proposal(
        &parent,
        vec![
            vals[0].member(),
            vals[1].member(),
            vals[3].member(),
            vals[4].member(),
        ],
    );
    add_possession(&mut competing, &vals[4]);
    approve_by(&mut competing, &parent, &[&vals[0], &vals[1], &vals[3]]);
    verify_update_authorization(&competing, &parent, &params, CHAIN, &Libp2pPeerVerifier)
        .expect("authorized on its own");
    competing.activation_height = 20 + params.activation_delay;
    assert!(
        validate_included_update(
            &competing,
            &schedule,
            &params,
            CHAIN,
            20,
            &Libp2pPeerVerifier
        )
        .is_err(),
        "pending change blocks a competing update"
    );

    // While epoch 1 is pending, no other change can be included.
    let mut second = proposal(
        &next,
        vec![
            vals[0].member(),
            vals[1].member(),
            vals[3].member(),
            vals[4].member(),
        ],
    );
    add_possession(&mut second, &vals[3]);
    second.activation_height = 20 + params.activation_delay;
    assert!(
        validate_included_update(&second, &schedule, &params, CHAIN, 20, &Libp2pPeerVerifier)
            .is_err(),
        "pending change blocks another update"
    );

    // After activation the next update is judged against epoch 1.
    let h = 10 + params.activation_delay + 1;
    second.activation_height = h + params.activation_delay;
    approve_by(&mut second, &next, &[&vals[0], &vals[1], &vals[4]]);
    let third =
        validate_included_update(&second, &schedule, &params, CHAIN, h, &Libp2pPeerVerifier)
            .unwrap();
    assert_eq!(third.epoch().epoch, 2);
}

#[test]
fn small_committees_cannot_rotate() {
    let vals = validators(0..=4);
    let single = CommitteeConfig::from_epoch(
        CHAIN,
        CommitteeEpoch::new(0, 0, vec![vals[0].member()]).unwrap(),
    )
    .unwrap();
    let mut update = proposal(&single, vals[..4].iter().map(Validator::member).collect());
    update.approve(CHAIN, &single, &vals[0].seed).unwrap();
    assert!(matches!(
        authorize(&update, &single),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));
}

#[test]
fn committee_view_ignores_heights_beyond_the_horizon() {
    let vals = validators(0..=3);
    let view = CommitteeView {
        schedule: CommitteeSchedule::new(committee(&vals)),
        tip_height: 100,
        horizon: 64,
    };
    assert!(view.committee_for(164).is_some());
    assert!(view.committee_for(165).is_none());
}

#[test]
fn schedule_rejects_epochs_that_do_not_extend_it() {
    let (_, parent, mut update) = swap_one();
    let params = RotationParams::default();
    update.activation_height = 10 + params.activation_delay;
    let schedule = CommitteeSchedule::new(parent.clone());
    let next =
        validate_included_update(&update, &schedule, &params, CHAIN, 10, &Libp2pPeerVerifier)
            .unwrap();
    let mut schedule = schedule;
    schedule.push(next.clone()).unwrap();
    assert!(schedule.push(next).is_err(), "same epoch twice");

    let rebuilt = CommitteeSchedule::from_epochs(
        CHAIN,
        schedule
            .epochs()
            .iter()
            .rev()
            .map(|c| c.epoch().clone())
            .collect(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(rebuilt, schedule);

    let gap = vec![schedule.epochs()[1].epoch().clone()];
    assert!(CommitteeSchedule::from_epochs(CHAIN, gap).is_err());
}

#[test]
fn rotation_params_are_bounded() {
    assert!(RotationParams::default().validate().is_ok());
    for (delay, limit) in [(15, None), (100_001, None), (64, Some(0))] {
        let p = RotationParams {
            activation_delay: delay,
            max_member_changes_per_update: limit,
        };
        assert!(p.validate().is_err(), "{delay} / {limit:?}");
    }
}

#[test]
fn proposal_json_round_trips_and_pins_the_parent() {
    let (_, parent, update) = swap_one();
    let json = CommitteeUpdateJson::new(CHAIN, &parent, &update);
    let text = serde_json::to_string(&json).unwrap();
    let (chain, decoded_parent, decoded) = serde_json::from_str::<CommitteeUpdateJson>(&text)
        .unwrap()
        .decode()
        .unwrap();
    assert_eq!(chain, CHAIN);
    assert_eq!(decoded_parent, parent);
    assert_eq!(decoded, update);
    authorize(&decoded, &decoded_parent).unwrap();

    // A tampered parent hash is caught when decoding.
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["parent"]["committee_hash"] = serde_json::Value::String("00".repeat(32));
    assert!(
        serde_json::from_value::<CommitteeUpdateJson>(value)
            .unwrap()
            .decode()
            .is_err()
    );
}
