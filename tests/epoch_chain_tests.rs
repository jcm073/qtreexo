//! R4: committee epoch chains in Peg-Out proofs (COMMITTEE_ROTATION.md §8). A verifier that
//! only knows the genesis committee follows signed, included transitions to the committee that
//! signed the burn block.

use blockchain::adapters::committee_file::CommitteeEpochJson;
use blockchain::adapters::genesis_file::genesis_to_json;
use blockchain::adapters::peer_identity::{Libp2pPeerVerifier, sign_with_peer_identity};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::genesis::Genesis;
use blockchain::domain::l1::PegOutBurnProof;
use blockchain::domain::model::{
    Block, BlockHeader, CommitteeConfig, CommitteeEpoch, CommitteeMember, OutPoint, Transaction,
    TxOut, UtxoEntry, compute_merkle_root,
};
use blockchain::domain::rotation::{
    CommitteeTransition, CommitteeUpdate, MAX_EPOCH_CHAIN_STEPS, PossessionProof, RotationParams,
    verify_epoch_chain,
};
use libp2p::identity::Keypair;

const CHAIN: u32 = 0x5154_0004;
const DELAY: u64 = 16;

fn params() -> RotationParams {
    RotationParams {
        activation_delay: DELAY,
        max_member_changes_per_update: None,
    }
}

struct Validator {
    seed: MlDsaSecretSeed,
    p2p: Keypair,
}

impl Validator {
    fn new(i: u8) -> Self {
        Self {
            seed: MlDsaSecretSeed::from_bytes(&[i + 40; 32]).unwrap(),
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

fn config(epoch: u32, activation: u64, vals: &[&Validator]) -> CommitteeConfig {
    let members = vals.iter().map(|v| v.member()).collect();
    CommitteeConfig::from_epoch(
        CHAIN,
        CommitteeEpoch::new(epoch, activation, members).unwrap(),
    )
    .unwrap()
}

/// Header at `height` signed by `signers` (members of `committee`), with the given update
/// commitment and Merkle root.
fn signed_block(
    committee: &CommitteeConfig,
    signers: &[&Validator],
    height: u64,
    update: Option<&CommitteeUpdate>,
    transactions: Vec<Transaction>,
) -> Block {
    let merkle_root = if transactions.is_empty() {
        [0u8; 32]
    } else {
        compute_merkle_root(&transactions).unwrap()
    };
    let mut block = Block {
        header: BlockHeader {
            chain_id: CHAIN,
            committee_hash: committee.committee_hash,
            committee_update_hash: update.map_or([0u8; 32], |u| u.hash().unwrap()),
            vault_update_hash: [0u8; 32],
            height,
            prev_block_hash: [0x11; 32],
            merkle_root,
            utreexo_root_hash: [0x22; 32],
            bitcoin_anchor_txid: [0u8; 32],
            l1_anchor_height: 0,
            timestamp: 1_700_000_000 + height,
        },
        transactions,
        committee_votes: Vec::new(),
        committee_update: update.map(|u| Box::new(u.clone())),
        vault_update: None,
    };
    let mut indices: Vec<(u16, &Validator)> = signers
        .iter()
        .map(|v| {
            (
                committee.epoch().index_of(&v.seed.public_key()).unwrap(),
                *v,
            )
        })
        .collect();
    indices.sort_by_key(|(i, _)| *i);
    for (i, v) in indices {
        block.add_validator_vote(i, &v.seed);
    }
    block
}

/// Update `parent -> members`, with possession proofs for `joiners`, approved by `approvers`,
/// to be included at `inclusion_height`.
fn update(
    parent: &CommitteeConfig,
    members: &[&Validator],
    joiners: &[&Validator],
    approvers: &[&Validator],
    inclusion_height: u64,
) -> CommitteeUpdate {
    let mut u = CommitteeUpdate {
        new_epoch: parent.epoch().epoch + 1,
        activation_height: inclusion_height + DELAY,
        valid_until_height: inclusion_height + 100,
        members: members.iter().map(|v| v.member()).collect(),
        possession_proofs: Vec::new(),
        approvals: Vec::new(),
    };
    for v in joiners {
        let member = v.member();
        let idx = u.members.iter().position(|m| *m == member).unwrap() as u16;
        let digest = CommitteeUpdate::possession_digest(CHAIN, u.new_epoch, &member);
        let (p2p_public_key, p2p_signature) = sign_with_peer_identity(&v.p2p, &digest).unwrap();
        u.possession_proofs.push(PossessionProof {
            member_index: idx,
            ml_dsa_signature: v.seed.sign(&digest),
            p2p_public_key,
            p2p_signature,
        });
    }
    u.possession_proofs.sort_by_key(|p| p.member_index);
    for v in approvers {
        u.approve(CHAIN, parent, &v.seed).unwrap();
    }
    u
}

fn step(
    parent: &CommitteeConfig,
    signers: &[&Validator],
    height: u64,
    u: &CommitteeUpdate,
) -> CommitteeTransition {
    CommitteeTransition::from_inclusion_block(&signed_block(
        parent,
        signers,
        height,
        Some(u),
        vec![],
    ))
    .unwrap()
}

/// Two rotations: epoch 0 = {v0,v1,v2,v3} (active from height 1, like a genesis committee); epoch 1 (included at 10, active at 26) swaps v3
/// for v4; epoch 2 (included at 30, active at 46) swaps v2 for v5.
struct Fixture {
    v: Vec<Validator>,
    genesis: CommitteeConfig,
    epoch1: CommitteeConfig,
    epoch2: CommitteeConfig,
    steps: Vec<CommitteeTransition>,
}

fn fixture() -> Fixture {
    let v: Vec<Validator> = (0..7).map(Validator::new).collect();
    let genesis = config(0, 1, &[&v[0], &v[1], &v[2], &v[3]]);
    let u1 = update(
        &genesis,
        &[&v[0], &v[1], &v[2], &v[4]],
        &[&v[4]],
        &[&v[0], &v[1], &v[2]],
        10,
    );
    let s1 = step(&genesis, &[&v[0], &v[1], &v[3]], 10, &u1);
    let epoch1 = config(1, 10 + DELAY, &[&v[0], &v[1], &v[2], &v[4]]);
    let u2 = update(
        &epoch1,
        &[&v[0], &v[1], &v[4], &v[5]],
        &[&v[5]],
        &[&v[0], &v[2], &v[4]],
        30,
    );
    let s2 = step(&epoch1, &[&v[1], &v[2], &v[4]], 30, &u2);
    let epoch2 = config(2, 30 + DELAY, &[&v[0], &v[1], &v[4], &v[5]]);
    Fixture {
        v,
        genesis,
        epoch1,
        epoch2,
        steps: vec![s1, s2],
    }
}

fn walk(
    trusted: &CommitteeConfig,
    steps: &[CommitteeTransition],
) -> Result<CommitteeConfig, DomainError> {
    verify_epoch_chain(trusted, steps, &params(), CHAIN, &Libp2pPeerVerifier)
}

/// Block at `height` signed by `committee` with a single 80_000-sat Peg-Out burn at tx 1.
fn burn_block(committee: &CommitteeConfig, signers: &[&Validator], height: u64) -> Block {
    let (alice, _) = MlDsaSecretSeed::generate().unwrap();
    let entry = UtxoEntry {
        value: 100_000,
        recipient_pk_hash: alice.public_key().to_pubkey_hash(),
        height: 1,
    };
    let coinbase = Transaction::coinbase(CHAIN, height, vec![TxOut::standard(50_000, [1; 32])]);
    let mut burn = Transaction::unsigned(
        CHAIN,
        vec![OutPoint {
            txid: [0x44; 32],
            vout: 0,
        }],
        vec![TxOut::pegout(80_000, vec![0x51, 0x20, 0xaa], false)],
    );
    burn.sign_all_inputs(&[(&alice, &entry)]).unwrap();
    signed_block(committee, signers, height, None, vec![coinbase, burn])
}

#[test]
fn epoch_chain_links_genesis_to_the_latest_committee() {
    let f = fixture();
    assert_eq!(walk(&f.genesis, &f.steps).unwrap(), f.epoch2);
    assert_eq!(walk(&f.genesis, &f.steps[..1]).unwrap(), f.epoch1);
    // A verifier that already trusts epoch 1 needs only the last step.
    assert_eq!(walk(&f.epoch1, &f.steps[1..]).unwrap(), f.epoch2);
    // Empty chain: the trusted committee itself.
    assert_eq!(walk(&f.epoch2, &[]).unwrap(), f.epoch2);
}

#[test]
fn approved_but_unincluded_update_cannot_fork_the_epoch_chain() {
    let f = fixture();
    let v = &f.v;
    // Proposal A for epoch 1 (v3 -> v6) got legitimate approvals from the genesis quorum, but
    // expired unincluded; the chain adopted proposal B (v3 -> v4) instead.
    let a = update(
        &f.genesis,
        &[&v[0], &v[1], &v[2], &v[6]],
        &[&v[6]],
        &[&v[0], &v[1], &v[2]],
        10,
    );

    // The real inclusion block, with A substituted for B: the header does not commit to A.
    let mut swapped = f.steps[0].clone();
    swapped.update = a.clone();
    assert!(matches!(
        walk(&f.genesis, &[swapped]),
        Err(DomainError::CommitteeUpdateHashMismatch)
    ));

    // A forged inclusion block for A. The attacker holds v3's retired key (a genesis member,
    // at most f) and v6's: two of the three quorum votes must be forged under v6's key.
    let mut b = signed_block(&f.genesis, &[], 10, Some(&a), vec![]);
    b.add_validator_vote(0, &v[6].seed);
    b.add_validator_vote(1, &v[6].seed);
    b.add_validator_vote(3, &v[3].seed);
    let forged = CommitteeTransition::from_inclusion_block(&b).unwrap();
    assert!(matches!(
        walk(&f.genesis, &[forged]),
        Err(DomainError::InvalidValidatorSignature(_))
    ));

    // Only the votes the attacker can really produce: below the quorum.
    let short = step(&f.genesis, &[&v[3]], 10, &a);
    assert!(matches!(
        walk(&f.genesis, &[short]),
        Err(DomainError::InsufficientQuorum { .. })
    ));
}

#[test]
fn epoch_chain_replays_the_inclusion_rules() {
    let f = fixture();
    let v = &f.v;
    let members = [&v[0], &v[1], &v[2], &v[4]];
    let approvers = [&v[0], &v[1], &v[2]];
    let signers = [&v[0], &v[1], &v[2]];

    // Activation must be inclusion height + activation_delay, even when the quorum signed it.
    let mut early = update(&f.genesis, &members, &[&v[4]], &approvers, 10);
    early.activation_height = 10 + DELAY - 1;
    let s = step(&f.genesis, &signers, 10, &early);
    assert!(matches!(
        walk(&f.genesis, &[s]),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));

    // Included after valid_until_height.
    let mut expired = update(&f.genesis, &members, &[&v[4]], &[], 10);
    expired.valid_until_height = 9; // approvals sign valid_until, so approve afterwards
    for a in approvers {
        expired.approve(CHAIN, &f.genesis, &a.seed).unwrap();
    }
    let s = step(&f.genesis, &signers, 10, &expired);
    assert!(matches!(
        walk(&f.genesis, &[s]),
        Err(DomainError::InvalidCommitteeUpdate(
            "committee update expired"
        ))
    ));

    // Epoch 2's update included while epoch 1 was still pending (height 20 < activation 26).
    let u2 = update(
        &f.epoch1,
        &[&v[0], &v[1], &v[4], &v[5]],
        &[&v[5]],
        &[&v[0], &v[2], &v[4]],
        20,
    );
    let s2 = step(&f.epoch1, &[&v[1], &v[2], &v[4]], 20, &u2);
    assert!(matches!(
        walk(&f.genesis, &[f.steps[0].clone(), s2]),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));

    // Another network's header.
    let mut foreign = f.steps[0].clone();
    foreign.inclusion_header.chain_id = CHAIN + 1;
    assert!(matches!(
        walk(&f.genesis, &[foreign]),
        Err(DomainError::InvalidChainId { .. })
    ));

    // Verifying with other rotation parameters than the network's.
    let other = RotationParams {
        activation_delay: DELAY + 1,
        max_member_changes_per_update: None,
    };
    assert!(verify_epoch_chain(&f.genesis, &f.steps, &other, CHAIN, &Libp2pPeerVerifier).is_err());
}

#[test]
fn epoch_chain_must_be_contiguous_and_bounded() {
    let f = fixture();
    // Skipping epoch 1.
    assert!(matches!(
        walk(&f.genesis, &f.steps[1..]),
        Err(DomainError::InvalidCommitteeUpdate(_))
            | Err(DomainError::CommitteeHashMismatch { .. })
    ));
    // Starting from the wrong trusted epoch.
    assert!(walk(&f.epoch1, &f.steps).is_err());
    // Repeating a step.
    assert!(walk(&f.genesis, &[f.steps[0].clone(), f.steps[0].clone()]).is_err());
    // Too many steps are rejected before any signature work.
    let long = vec![f.steps[0].clone(); MAX_EPOCH_CHAIN_STEPS + 1];
    assert!(matches!(
        walk(&f.genesis, &long),
        Err(DomainError::EpochChainTooLong { steps, max }) if steps == MAX_EPOCH_CHAIN_STEPS + 1
            && max == MAX_EPOCH_CHAIN_STEPS
    ));
}

#[test]
fn pegout_proof_after_rotations_verifies_from_genesis_or_a_trusted_epoch() {
    let f = fixture();
    let v = &f.v;
    let block = burn_block(&f.epoch2, &[&v[0], &v[4], &v[5]], 50);
    let base = PegOutBurnProof::build_from_block(&block, &f.epoch2, 1, 0).unwrap();
    base.verify_self_contained(CHAIN).unwrap();

    let verify = |p: &PegOutBurnProof, trusted: &CommitteeConfig| {
        p.verify(trusted, &params(), CHAIN, &Libp2pPeerVerifier)
    };

    let full = base.clone().with_epoch_chain(f.steps.clone());
    verify(&full, &f.genesis).unwrap();
    let from1 = base.clone().with_epoch_chain(f.steps[1..].to_vec());
    verify(&from1, &f.epoch1).unwrap();
    verify(&base, &f.epoch2).unwrap();

    // Without the chain the genesis verifier cannot accept the rotated committee.
    assert!(matches!(
        verify(&base, &f.genesis),
        Err(DomainError::CommitteeHashMismatch { .. })
    ));
    // A chain that stops at epoch 1 does not reach the signer.
    let partial = base.clone().with_epoch_chain(f.steps[..1].to_vec());
    assert!(matches!(
        verify(&partial, &f.genesis),
        Err(DomainError::CommitteeHashMismatch { .. })
    ));

    // The chain survives the JSON encoding served by the REST API.
    let json = serde_json::to_string(&full).unwrap();
    let decoded: PegOutBurnProof = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, full);
    verify(&decoded, &f.genesis).unwrap();

    // Proofs without the field (pre-R4 encoding) decode with an empty chain.
    let mut value: serde_json::Value = serde_json::to_value(&base).unwrap();
    value.as_object_mut().unwrap().remove("epoch_chain");
    let legacy: PegOutBurnProof = serde_json::from_value(value).unwrap();
    assert!(legacy.epoch_chain.is_empty());
}

#[test]
fn burn_block_cannot_predate_its_committee() {
    let f = fixture();
    let v = &f.v;
    // Signed by epoch 2's quorum, but at height 40 (< activation 46).
    let block = burn_block(&f.epoch2, &[&v[0], &v[4], &v[5]], 40);
    let proof = PegOutBurnProof::build_from_block(&block, &f.epoch2, 1, 0)
        .unwrap()
        .with_epoch_chain(f.steps.clone());
    assert!(matches!(
        proof.verify(&f.genesis, &params(), CHAIN, &Libp2pPeerVerifier),
        Err(DomainError::InvalidPegOutProof(_))
    ));
}

#[test]
fn quorum_signed_inclusion_does_not_replace_the_update_rules() {
    let f = fixture();
    let v = &f.v;
    let members = [&v[0], &v[1], &v[2], &v[4]];
    let signers = [&v[0], &v[1], &v[2]];

    // Included in a quorum-signed block, but approved by only two members.
    let unapproved = update(&f.genesis, &members, &[&v[4]], &[&v[0], &v[1]], 10);
    let s = step(&f.genesis, &signers, 10, &unapproved);
    assert!(matches!(
        walk(&f.genesis, &[s]),
        Err(DomainError::InsufficientQuorum { .. })
    ));

    // Missing the joining member's possession proof.
    let no_pop = update(&f.genesis, &members, &[], &[&v[0], &v[1], &v[2]], 10);
    let s = step(&f.genesis, &signers, 10, &no_pop);
    assert!(matches!(
        walk(&f.genesis, &[s]),
        Err(DomainError::InvalidCommitteeUpdate(_))
    ));

    // Replacing half the committee at once breaks the D2 safety floor.
    let floor = update(
        &f.genesis,
        &[&v[0], &v[1], &v[4], &v[5]],
        &[&v[4], &v[5]],
        &[&v[0], &v[1], &v[2]],
        10,
    );
    let s = step(&f.genesis, &signers, 10, &floor);
    assert!(matches!(
        walk(&f.genesis, &[s]),
        Err(DomainError::CommitteeContinuityViolation { .. })
    ));
}

#[test]
fn epoch_chain_rejects_invalid_rotation_params() {
    let f = fixture();
    let v = &f.v;
    // With activation_delay 0 an update would activate in its own inclusion block; such params
    // are not a valid network configuration, whatever the chain says.
    let zero = RotationParams {
        activation_delay: 0,
        max_member_changes_per_update: None,
    };
    let mut u = update(
        &f.genesis,
        &[&v[0], &v[1], &v[2], &v[4]],
        &[&v[4]],
        &[&v[0], &v[1], &v[2]],
        10,
    );
    u.activation_height = 10;
    let s = step(&f.genesis, &[&v[0], &v[1], &v[2]], 10, &u);
    assert!(matches!(
        verify_epoch_chain(&f.genesis, &[s], &zero, CHAIN, &Libp2pPeerVerifier),
        Err(DomainError::InvalidGenesis(_))
    ));
}

fn cli_verify(
    dir: &std::path::Path,
    proof: &PegOutBurnProof,
    trusted: Option<&CommitteeConfig>,
) -> std::process::Output {
    let proof_path = dir.join("proof.json");
    std::fs::write(&proof_path, serde_json::to_string(proof).unwrap()).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_blockchain"));
    cmd.arg("verify-peg-out-proof")
        .arg("--proof")
        .arg(&proof_path)
        .arg("--genesis")
        .arg(dir.join("genesis.json"));
    if let Some(c) = trusted {
        let path = dir.join("trusted.json");
        std::fs::write(
            &path,
            serde_json::to_string(&CommitteeEpochJson::from_config(c)).unwrap(),
        )
        .unwrap();
        cmd.arg("--trusted-epoch").arg(path);
    }
    cmd.output().unwrap()
}

#[test]
fn cli_verifies_pegout_proofs_against_the_genesis_file() {
    let f = fixture();
    let v = &f.v;
    let genesis = Genesis {
        chain_id: CHAIN,
        btc_network: "regtest".into(),
        timestamp: 1_700_000_000,
        committee: f.genesis.epoch().members.clone(),
        vaults: Vec::new(),
        rotation: params(),
        vault_rotation: Default::default(),
        anchoring: Default::default(),
    };
    assert_eq!(genesis.committee_config().unwrap(), f.genesis);
    let dir = std::env::temp_dir().join(format!("qtreexo_r4_cli_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("genesis.json"), genesis_to_json(&genesis).unwrap()).unwrap();

    let block = burn_block(&f.epoch2, &[&v[0], &v[4], &v[5]], 50);
    let base = PegOutBurnProof::build_from_block(&block, &f.epoch2, 1, 0).unwrap();

    let ok = cli_verify(&dir, &base.clone().with_epoch_chain(f.steps.clone()), None);
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(
        stdout.contains("signed by committee epoch 2") && stdout.contains("(2 step(s))"),
        "{stdout}"
    );

    let from1 = cli_verify(
        &dir,
        &base.clone().with_epoch_chain(f.steps[1..].to_vec()),
        Some(&f.epoch1),
    );
    assert!(
        from1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&from1.stderr)
    );

    let missing = cli_verify(&dir, &base, None);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("INVALID peg-out proof"));

    std::fs::remove_dir_all(&dir).ok();
}
