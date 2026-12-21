use blockchain::domain::crypto::{
    MLDSA65_PK_SIZE, MLDSA65_SIG_SIZE, MlDsaPublicKey, MlDsaSecretSeed, MlDsaSignature, hash,
};
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{
    BitcoinL1Origin, Block, BlockHeader, ChainTip, CommitteeConfig, DEFAULT_CHAIN_ID,
    HALVING_INTERVAL, INITIAL_BLOCK_SUBSIDY, InputWitness, MAX_INPUTS_PER_TX, MAX_OUTPUTS_PER_TX,
    MAX_TXS_PER_BLOCK, MIN_L1_CONFIRMATIONS, OutPoint, SpentUtxo, Transaction, TxOut, UtxoEntry,
    block_subsidy, compute_merkle_root, compute_stump_hash, hash_utxo,
};
use blockchain::domain::state::StumpValidator;
use proptest::prelude::*;
use rustreexo::mem_forest::MemForest;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use std::collections::HashMap;
use std::sync::OnceLock;

fn test_seeds() -> &'static [MlDsaSecretSeed] {
    static SEEDS: OnceLock<Vec<MlDsaSecretSeed>> = OnceLock::new();
    SEEDS.get_or_init(|| {
        (1u8..=8)
            .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
            .collect()
    })
}

fn test_pks() -> &'static [MlDsaPublicKey] {
    static PKS: OnceLock<Vec<MlDsaPublicKey>> = OnceLock::new();
    PKS.get_or_init(|| test_seeds().iter().map(|s| s.public_key()).collect())
}

#[test]
fn fixed_size_mldsa65_crypto_serde_and_redaction() {
    let seed = &test_seeds()[0];
    let pk = &test_pks()[0];
    assert_eq!(pk.as_bytes().len(), MLDSA65_PK_SIZE);

    let digest = hash::tx_id(b"fixed-size test");
    let sig = seed.sign(&digest);
    assert_eq!(sig.as_bytes().len(), MLDSA65_SIG_SIZE);
    pk.verify(&digest, &sig).expect("valid sig");

    // Redacted Debug
    assert_eq!(format!("{seed:?}"), "MlDsaSecretSeed([REDACTED])");

    // Both postcard (binary) and serde_json (human-readable hex) roundtrip cleanly
    let bin = postcard::to_allocvec(pk).unwrap();
    let pk_from_bin: MlDsaPublicKey = postcard::from_bytes(&bin).unwrap();
    assert_eq!(&pk_from_bin, pk);

    let json = serde_json::to_string(&sig).unwrap();
    assert!(json.starts_with('"') && json.ends_with('"'));
    let sig_from_json: MlDsaSignature = serde_json::from_str(&json).unwrap();
    assert_eq!(sig_from_json, sig);

    // Invalid lengths rejected cleanly without panics
    assert!(matches!(
        MlDsaPublicKey::from_bytes(&[0u8; 10]),
        Err(DomainError::InvalidPublicKeyLength {
            expected: 1952,
            actual: 10
        })
    ));
    assert!(matches!(
        MlDsaSignature::from_bytes(&[0u8; 10]),
        Err(DomainError::InvalidSignatureLength {
            expected: 3309,
            actual: 10
        })
    ));
}

#[test]
fn bft_committee_quorum_4_validators_and_fault_rejection() {
    let seeds = test_seeds();
    let pks = test_pks();

    // N < 4 rejected for BFT
    assert!(matches!(
        CommitteeConfig::bft(pks[0..3].to_vec()),
        Err(DomainError::InvalidCommitteeConfig(_))
    ));

    // N = 4 => quorum = floor(8/3) + 1 = 3
    let committee = CommitteeConfig::bft(pks[0..4].to_vec()).unwrap();
    assert_eq!(committee.quorum_threshold, 3);

    let stump = Stump::new();
    let tip = ChainTip::default();
    let cb = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        1,
        vec![TxOut::standard(5_000, pks[4].to_pubkey_hash())],
    );
    let base_block = StumpValidator::build_candidate_block(
        &stump,
        &tip,
        DEFAULT_CHAIN_ID,
        committee.committee_hash,
        100,
        vec![cb],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_000,
    )
    .unwrap();

    // 1. Only 2 votes -> InsufficientQuorum
    let mut two_votes = base_block.clone();
    two_votes.add_validator_vote(0, &seeds[0]);
    two_votes.add_validator_vote(1, &seeds[1]);
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &committee,
            DEFAULT_CHAIN_ID,
            100,
            &two_votes,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::InsufficientQuorum {
            actual: 2,
            required: 3
        })
    ));

    // 2. Duplicate vote from validator 0 -> DuplicateValidatorVote
    let mut dup_votes = base_block.clone();
    dup_votes.add_validator_vote(0, &seeds[0]);
    dup_votes.add_validator_vote(0, &seeds[0]);
    dup_votes.add_validator_vote(1, &seeds[1]);
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &committee,
            DEFAULT_CHAIN_ID,
            100,
            &dup_votes,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::DuplicateValidatorVote(0))
    ));

    // 3. Rogue signer pretending to be validator 2 -> InvalidValidatorSignature
    let mut rogue = base_block.clone();
    rogue.add_validator_vote(0, &seeds[0]);
    rogue.add_validator_vote(1, &seeds[1]);
    rogue.add_validator_vote(2, &seeds[7]); // seeds[7] != committee.members[2]
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &committee,
            DEFAULT_CHAIN_ID,
            100,
            &rogue,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::InvalidValidatorSignature(2))
    ));

    // 4. Out-of-bounds validator index -> InvalidValidatorIndex
    let mut oob = base_block.clone();
    oob.add_validator_vote(0, &seeds[0]);
    oob.add_validator_vote(1, &seeds[1]);
    oob.add_validator_vote(9, &seeds[2]);
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &committee,
            DEFAULT_CHAIN_ID,
            100,
            &oob,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::InvalidValidatorIndex {
            index: 9,
            committee_size: 4
        })
    ));

    // 5. Valid 3/4 quorum passes (parallel rayon verification)
    let mut valid_q3 = base_block;
    valid_q3.add_validator_vote(0, &seeds[0]);
    valid_q3.add_validator_vote(2, &seeds[2]);
    valid_q3.add_validator_vote(3, &seeds[3]);
    let transition = StumpValidator::validate_block_stateless(
        &stump,
        &tip,
        &committee,
        DEFAULT_CHAIN_ID,
        100,
        &valid_q3,
        &[],
        &Proof::default(),
    )
    .expect("3/4 BFT quorum must succeed");
    assert_eq!(transition.new_tip.height, 1);
}

/// R0 of COMMITTEE_ROTATION.md: blocks carry exactly a quorum of votes and are bound to their
/// chain id, so neither blocks nor votes can be replayed across networks.
#[test]
fn blocks_carry_exactly_a_quorum_and_are_chain_scoped() {
    let seeds = test_seeds();
    let pks = test_pks();
    let committee = CommitteeConfig::bft(pks[0..4].to_vec()).unwrap();
    let stump = Stump::new();
    let tip = ChainTip::default();
    let build = |chain_id: u32| {
        let cb = Transaction::coinbase(
            chain_id,
            1,
            vec![TxOut::standard(5_000, pks[4].to_pubkey_hash())],
        );
        StumpValidator::build_candidate_block(
            &stump,
            &tip,
            chain_id,
            committee.committee_hash,
            100,
            vec![cb],
            &[],
            &Proof::default(),
            [0u8; 32],
            1_000,
        )
        .unwrap()
    };
    let validate = |block: &Block, chain_id: u32| {
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &committee,
            chain_id,
            100,
            block,
            &[],
            &Proof::default(),
        )
    };

    // All 4 votes: one more than the quorum of 3.
    let mut all_votes = build(DEFAULT_CHAIN_ID);
    for (i, seed) in seeds.iter().take(4).enumerate() {
        all_votes.add_validator_vote(i as u16, seed);
    }
    assert!(matches!(
        validate(&all_votes, DEFAULT_CHAIN_ID),
        Err(DomainError::ExcessCommitteeVotes { actual: 4, max: 3 })
    ));
    all_votes.committee_votes.truncate(3);
    validate(&all_votes, DEFAULT_CHAIN_ID).expect("exactly a quorum is valid");

    // The header chain id is part of the hash: a valid block of another network is rejected,
    // and the same committee's votes for it say nothing about this network's blocks.
    let other_chain = 0x5154_5354;
    let mut foreign = build(other_chain);
    for (i, seed) in seeds.iter().take(3).enumerate() {
        foreign.add_validator_vote(i as u16, seed);
    }
    validate(&foreign, other_chain).expect("valid on its own network");
    assert!(matches!(
        validate(&foreign, DEFAULT_CHAIN_ID),
        Err(DomainError::InvalidChainId { .. })
    ));
    assert_ne!(foreign.hash(), all_votes.hash());

    // Only the header chain id differs (transactions are this network's): still rejected.
    let mut relabeled = build(DEFAULT_CHAIN_ID);
    relabeled.header.chain_id = other_chain;
    for (i, seed) in seeds.iter().take(3).enumerate() {
        relabeled.add_validator_vote(i as u16, seed);
    }
    assert!(matches!(
        validate(&relabeled, DEFAULT_CHAIN_ID),
        Err(DomainError::InvalidChainId {
            expected: DEFAULT_CHAIN_ID,
            actual: 0x5154_5354
        })
    ));
}

/// The header commits to the block's committee update: votes sign the header, so without this
/// binding an update could be swapped, added or dropped on a fully signed block.
#[test]
fn committee_update_is_bound_by_the_header() {
    use blockchain::domain::rotation::CommitteeUpdate;
    let seeds = test_seeds();
    let pks = test_pks();
    let committee = CommitteeConfig::bft(pks[0..4].to_vec()).unwrap();
    let stump = Stump::new();
    let tip = ChainTip::default();
    let cb = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        1,
        vec![TxOut::standard(5_000, pks[4].to_pubkey_hash())],
    );
    let base = StumpValidator::build_candidate_block(
        &stump,
        &tip,
        DEFAULT_CHAIN_ID,
        committee.committee_hash,
        100,
        vec![cb],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_000,
    )
    .unwrap();
    let update = CommitteeUpdate {
        new_epoch: 1,
        activation_height: 65,
        valid_until_height: 500,
        members: Vec::new(),
        possession_proofs: Vec::new(),
        approvals: Vec::new(),
    };
    let signed = |mut block: Block| {
        for (i, seed) in seeds.iter().take(3).enumerate() {
            block.add_validator_vote(i as u16, seed);
        }
        block
    };
    let validate = |block: &Block| {
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &committee,
            DEFAULT_CHAIN_ID,
            100,
            block,
            &[],
            &Proof::default(),
        )
    };

    let mut with_update = base.clone();
    with_update.header.committee_update_hash = update.hash().unwrap();
    with_update.committee_update = Some(Box::new(update.clone()));
    let with_update = signed(with_update);
    validate(&with_update).expect("update matching the header hash");

    // Compact relay carries the update inline: the reconstructed block is the same block.
    {
        use blockchain::adapters::mempool::{CompactBlockReconstruction, Mempool};
        use blockchain::domain::model::{BlockPackage, CompactBlock};
        let pkg = BlockPackage {
            block: with_update.clone(),
            spent_utxos: Vec::new(),
            proof_bytes: Vec::new(),
        };
        let compact = CompactBlock::from_package(&pkg).unwrap();
        match Mempool::default().reconstruct_compact_block(&compact) {
            CompactBlockReconstruction::Complete(rebuilt) => {
                assert_eq!(rebuilt.block.committee_update, with_update.committee_update);
                validate(&rebuilt.block).expect("reconstructed block keeps its update");
            }
            CompactBlockReconstruction::MissingTxs { .. } => panic!("coinbase is prefilled"),
        }
    }

    // Same signed header, different update.
    let mut swapped = with_update.clone();
    swapped.committee_update.as_mut().unwrap().activation_height += 1;
    assert!(matches!(
        validate(&swapped),
        Err(DomainError::CommitteeUpdateHashMismatch)
    ));
    // Update and header field swapped together: the votes no longer match the header.
    let mut relabeled = swapped.clone();
    relabeled.header.committee_update_hash =
        relabeled.committee_update.as_ref().unwrap().hash().unwrap();
    assert!(matches!(
        validate(&relabeled),
        Err(DomainError::InvalidValidatorSignature(_))
    ));
    // Same signed header, update dropped.
    let mut dropped = with_update.clone();
    dropped.committee_update = None;
    assert!(matches!(
        validate(&dropped),
        Err(DomainError::CommitteeUpdateHashMismatch)
    ));
    // Update smuggled into a block whose header commits to none.
    let mut smuggled = signed(base);
    validate(&smuggled).expect("plain block");
    smuggled.committee_update = Some(Box::new(update));
    assert!(matches!(
        validate(&smuggled),
        Err(DomainError::CommitteeUpdateHashMismatch)
    ));
}

#[test]
fn bitcoin_l1_pegin_maturity_6_confirmations_and_replay_protection() {
    let seeds = test_seeds();
    let pks = test_pks();
    let alice_hash = pks[0].to_pubkey_hash();
    let bob_hash = pks[1].to_pubkey_hash();

    let stump = Stump::new();
    let tip = ChainTip::default();
    let open = CommitteeConfig::open_test();

    let origin = BitcoinL1Origin {
        l1_txid: [0xAB; 32],
        l1_vout: 0,
        l1_block_height: 850_000,
    };
    let pegin_tx = Transaction::pegin(
        DEFAULT_CHAIN_ID,
        vec![TxOut::pegin(100_000, alice_hash, origin.clone())],
    );

    // Only 5 L1 confirmations (850_005 - 850_000 = 5 < 6) -> REJECTED!
    let err = StumpValidator::build_candidate_block(
        &stump,
        &tip,
        DEFAULT_CHAIN_ID,
        CommitteeConfig::open_test().committee_hash,
        850_000 + MIN_L1_CONFIRMATIONS - 1,
        vec![pegin_tx.clone()],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_000,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        DomainError::InsufficientL1Confirmations {
            tx_index: 0,
            confirmations: 5,
            required: 6
        }
    ));

    // Exactly 6 L1 confirmations -> ACCEPTED!
    let b1 = StumpValidator::build_candidate_block(
        &stump,
        &tip,
        DEFAULT_CHAIN_ID,
        CommitteeConfig::open_test().committee_hash,
        850_000 + MIN_L1_CONFIRMATIONS,
        vec![pegin_tx.clone()],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_000,
    )
    .expect("6 L1 confirmations must pass");
    let t1 = StumpValidator::validate_block_stateless(
        &stump,
        &tip,
        &open,
        DEFAULT_CHAIN_ID,
        850_006,
        &b1,
        &[],
        &Proof::default(),
    )
    .unwrap();
    assert_eq!(t1.added_utxos.len(), 1);

    // Standard transfer attempting to mint `origin_l1: Some(...)` -> UnauthorizedPegInMint!
    let (op, entry) = &t1.added_utxos[0];
    let mut bad_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![op.clone()],
        vec![TxOut::pegin(90_000, bob_hash, origin)],
    );
    bad_tx.sign_all_inputs(&[(&seeds[0], entry)]).unwrap();
    let err = StumpValidator::validate_standalone_tx(&bad_tx, DEFAULT_CHAIN_ID, |o| {
        if o == op { Some(entry.clone()) } else { None }
    })
    .unwrap_err();
    assert!(matches!(
        err,
        DomainError::UnauthorizedPegInMint { tx_index: 0 }
    ));

    // Wrong chain_id rejected!
    let wrong_chain_tx = Transaction::unsigned(
        0xDEAD_BEEF,
        vec![op.clone()],
        vec![TxOut::standard(90_000, bob_hash)],
    );
    assert!(matches!(
        StumpValidator::validate_standalone_tx(&wrong_chain_tx, DEFAULT_CHAIN_ID, |_| Some(
            entry.clone()
        )),
        Err(DomainError::InvalidChainId {
            expected: DEFAULT_CHAIN_ID,
            actual: 0xDEAD_BEEF
        })
    ));

    // Cross-block Peg-In historical replay protection (zero extra state in Stateless Validator!):
    // Attempting to replay the exact same Peg-In (`l1_block_height = 850_000`) in Block 2 fails!
    let replay_err = StumpValidator::build_candidate_block(
        &t1.new_stump,
        &t1.new_tip,
        DEFAULT_CHAIN_ID,
        CommitteeConfig::open_test().committee_hash,
        850_010,
        vec![pegin_tx],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_005,
    )
    .unwrap_err();
    assert!(matches!(
        replay_err,
        DomainError::StaleOrReplayedPegInOrigin {
            tx_index: 0,
            matured_at: 850_006,
            prev_anchor: 850_006,
        }
    ));

    // L1 anchor height regression in Block 2 fails!
    let regressed_header = BlockHeader {
        chain_id: DEFAULT_CHAIN_ID,
        committee_hash: [0; 32],
        committee_update_hash: [0; 32],
        vault_update_hash: [0u8; 32],
        height: 2,
        prev_block_hash: t1.new_tip.tip_hash,
        merkle_root: [0u8; 32],
        utreexo_root_hash: compute_stump_hash(&t1.new_stump).unwrap(),
        bitcoin_anchor_txid: [0u8; 32],
        l1_anchor_height: 850_005,
        timestamp: 1_005,
    };
    let regressed_block = Block {
        header: regressed_header,
        transactions: vec![],
        committee_votes: vec![],
        committee_update: None,
        vault_update: None,
    };
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &t1.new_stump,
            &t1.new_tip,
            &open,
            DEFAULT_CHAIN_ID,
            850_010,
            &regressed_block,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::L1AnchorHeightRegression {
            previous: 850_006,
            actual: 850_005
        })
    ));

    // Claiming a future L1 anchor height beyond observed L1 tip fails!
    let future_block = Block {
        header: BlockHeader {
            l1_anchor_height: 850_020,
            ..regressed_block.header
        },
        transactions: vec![],
        committee_votes: vec![],
        committee_update: None,
        vault_update: None,
    };
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &t1.new_stump,
            &t1.new_tip,
            &open,
            DEFAULT_CHAIN_ID,
            850_010,
            &future_block,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::FutureL1AnchorHeight {
            claimed: 850_020,
            observed: 850_010
        })
    ));

    // Freshly matured Peg-In (`l1_block_height = 850_001` at L1 anchor `850_007`) succeeds in Block 2!
    let fresh_pegin = Transaction::pegin(
        DEFAULT_CHAIN_ID,
        vec![TxOut::pegin(
            50_000,
            bob_hash,
            BitcoinL1Origin {
                l1_txid: [0xCD; 32],
                l1_vout: 1,
                l1_block_height: 850_001,
            },
        )],
    );
    let b2 = StumpValidator::build_candidate_block(
        &t1.new_stump,
        &t1.new_tip,
        DEFAULT_CHAIN_ID,
        CommitteeConfig::open_test().committee_hash,
        850_007,
        vec![fresh_pegin],
        &[],
        &Proof::default(),
        [0u8; 32],
        1_010,
    )
    .expect("freshly matured peg-in in new L1 window must pass");
    assert_eq!(b2.header.height, 2);
}

#[test]
fn consensus_resource_bounds_enforced() {
    let h = test_pks()[0].to_pubkey_hash();
    let stump = Stump::new();
    let tip = ChainTip::default();
    let open = CommitteeConfig::open_test();

    // 1. TooManyInputsInTx
    let too_many_in = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        (0..(MAX_INPUTS_PER_TX + 1))
            .map(|i| OutPoint {
                txid: [0x11; 32],
                vout: i as u32,
            })
            .collect(),
        vec![TxOut::standard(100, h)],
    );
    assert!(matches!(
        StumpValidator::validate_standalone_tx(&too_many_in, DEFAULT_CHAIN_ID, |_| None),
        Err(DomainError::TooManyInputsInTx {
            tx_index: 0,
            actual,
            max: MAX_INPUTS_PER_TX
        }) if actual == MAX_INPUTS_PER_TX + 1
    ));

    // 2. TooManyOutputsInTx
    let too_many_out = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: [0x22; 32],
            vout: 0,
        }],
        vec![TxOut::standard(10, h); MAX_OUTPUTS_PER_TX + 1],
    );
    assert!(matches!(
        StumpValidator::validate_standalone_tx(&too_many_out, DEFAULT_CHAIN_ID, |_| None),
        Err(DomainError::TooManyOutputsInTx {
            tx_index: 0,
            actual,
            max: MAX_OUTPUTS_PER_TX
        }) if actual == MAX_OUTPUTS_PER_TX + 1
    ));

    // 3. TooManyTransactionsInBlock
    let dummy_tx = Transaction::coinbase(DEFAULT_CHAIN_ID, 1, vec![TxOut::standard(10, h)]);
    let oversized_block = Block {
        header: BlockHeader {
            chain_id: DEFAULT_CHAIN_ID,
            committee_hash: [0; 32],
            committee_update_hash: [0; 32],
            vault_update_hash: [0u8; 32],
            height: 1,
            prev_block_hash: [0u8; 32],
            merkle_root: [0u8; 32],
            utreexo_root_hash: [0u8; 32],
            bitcoin_anchor_txid: [0u8; 32],
            l1_anchor_height: 100,
            timestamp: 1_000,
        },
        transactions: vec![dummy_tx; MAX_TXS_PER_BLOCK + 1],
        committee_votes: vec![],
        committee_update: None,
        vault_update: None,
    };
    assert!(matches!(
        StumpValidator::validate_block_stateless(
            &stump,
            &tip,
            &open,
            DEFAULT_CHAIN_ID,
            100,
            &oversized_block,
            &[],
            &Proof::default(),
        ),
        Err(DomainError::TooManyTransactionsInBlock {
            actual,
            max: MAX_TXS_PER_BLOCK
        }) if actual == MAX_TXS_PER_BLOCK + 1
    ));
}

#[test]
fn merkle_root_resists_cve_2012_2459_tail_duplication() {
    let h = test_pks()[0].to_pubkey_hash();
    let tx_a = Transaction::coinbase(DEFAULT_CHAIN_ID, 1, vec![TxOut::standard(10, h)]);
    let tx_b = Transaction::coinbase(DEFAULT_CHAIN_ID, 2, vec![TxOut::standard(20, h)]);
    let tx_c = Transaction::coinbase(DEFAULT_CHAIN_ID, 3, vec![TxOut::standard(30, h)]);

    let root_3 = compute_merkle_root(&[tx_a.clone(), tx_b.clone(), tx_c.clone()]).unwrap();
    let root_4_dup = compute_merkle_root(&[tx_a, tx_b, tx_c.clone(), tx_c]).unwrap();
    assert_ne!(root_3, root_4_dup);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn prop_txid_invariant_to_witness_mutation(
        prev_txid in any::<[u8; 32]>(),
        prev_vout in any::<u32>(),
        out_val in 1u64..1_000_000_000,
        recipient in any::<[u8; 32]>(),
        flip_byte in 0usize..MLDSA65_SIG_SIZE,
    ) {
        let pk = test_pks()[0].clone();
        let sig1 = test_seeds()[0].sign(&prev_txid);
        let mut sig2_bytes = *sig1.as_bytes();
        sig2_bytes[flip_byte] ^= 0x01;
        let sig2 = MlDsaSignature(sig2_bytes);

        let mut tx1 = Transaction::unsigned(
            DEFAULT_CHAIN_ID,
            vec![OutPoint { txid: prev_txid, vout: prev_vout }],
            vec![TxOut::standard(out_val, recipient)],
        );
        let mut tx2 = tx1.clone();
        tx1.witnesses.push(InputWitness::single_key(pk.clone(), sig1));
        tx2.witnesses.push(InputWitness::single_key(pk, sig2));

        prop_assert_eq!(tx1.txid().unwrap(), tx2.txid().unwrap());
        prop_assert_ne!(tx1.wtxid().unwrap(), tx2.wtxid().unwrap());
    }

    #[test]
    fn prop_block_subsidy_monotonic_and_bounded(h1 in 1u64..10_000_000, delta in 0u64..1_000_000) {
        let h2 = h1.saturating_add(delta);
        prop_assert_eq!(block_subsidy(0), 0);
        prop_assert!(block_subsidy(h1) <= INITIAL_BLOCK_SUBSIDY);
        prop_assert!(block_subsidy(h2) <= block_subsidy(h1));
        if h1 == 1 {
            prop_assert_eq!(block_subsidy(1), INITIAL_BLOCK_SUBSIDY);
        }
        if h1 == HALVING_INTERVAL + 1 {
            prop_assert_eq!(block_subsidy(h1), INITIAL_BLOCK_SUBSIDY / 2);
        }
    }

    #[test]
    fn prop_stateless_chain_conserves_supply_and_utreexo_parity(
        actions in prop::collection::vec((0usize..4, 0u64..200, 0usize..4, any::<bool>()), 1..6),
    ) {
        let seeds = test_seeds();
        let pks = test_pks();
        let committee = CommitteeConfig::bft(pks[0..4].to_vec()).unwrap();

        let mut stump = Stump::new();
        let mut tip = ChainTip::default();
        let mut forest = MemForest::<BitcoinNodeHash>::new();
        let mut live: Vec<(OutPoint, UtxoEntry, usize)> = Vec::new();
        let mut live_map: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        let mut total_supply: u64 = 0;

        for (step, &(cb_owner, fee_bps, target_owner, do_spend)) in actions.iter().enumerate() {
            let next_height = (step + 1) as u64;
            let mut txs = Vec::new();
            let mut spent_utxos = Vec::new();
            let mut spend_hashes = Vec::new();
            let mut block_fees: u64 = 0;
            let mut spent_idx: Option<usize> = None;

            if do_spend && !live.is_empty() {
                let idx = step % live.len();
                let (ref op, ref entry, owner_idx) = live[idx];
                if entry.value >= 10 {
                    let fee = (entry.value * fee_bps) / 10_000;
                    let remaining = entry.value - fee;
                    let half = remaining / 2;
                    let other_half = remaining - half;

                    let mut outputs = Vec::new();
                    if half > 0 {
                        outputs.push(TxOut::standard(half, pks[target_owner].to_pubkey_hash()));
                    }
                    if other_half > 0 {
                        outputs.push(TxOut::standard(other_half, pks[owner_idx].to_pubkey_hash()));
                    }

                    let mut tx = Transaction::unsigned(DEFAULT_CHAIN_ID, vec![op.clone()], outputs);
                    tx.sign_all_inputs(&[(&seeds[owner_idx], entry)]).unwrap();
                    spend_hashes.push(hash_utxo(op, entry));
                    spent_utxos.push(SpentUtxo { outpoint: op.clone(), entry: entry.clone() });
                    block_fees += fee;
                    txs.push(tx);
                    spent_idx = Some(idx);
                }
            }

            let cb_payout = 10_000 + block_fees;
            txs.insert(
                0,
                Transaction::coinbase(
                    DEFAULT_CHAIN_ID,
                    next_height,
                    vec![TxOut::standard(cb_payout, pks[cb_owner].to_pubkey_hash())],
                ),
            );

            let proof = if spend_hashes.is_empty() {
                Proof::default()
            } else {
                forest.prove(&spend_hashes).unwrap()
            };

            let mut block = StumpValidator::build_candidate_block(
                &stump,
                &tip,
                DEFAULT_CHAIN_ID,
                committee.committee_hash,
                100,
                txs,
                &spent_utxos,
                &proof,
                [0u8; 32],
                1_700_000_000 + next_height,
            )
            .unwrap();
            // 3-of-4 BFT quorum signs block
            block.add_validator_vote(0, &seeds[0]);
            block.add_validator_vote(1, &seeds[1]);
            block.add_validator_vote(2, &seeds[2]);

            let transition = StumpValidator::validate_block_stateless(
                &stump,
                &tip,
                &committee,
                DEFAULT_CHAIN_ID,
                100,
                &block,
                &spent_utxos,
                &proof,
            )
            .unwrap();

            forest
                .modify(&transition.utreexo_adds, &transition.utreexo_spends)
                .unwrap();

            stump = transition.new_stump;
            tip = transition.new_tip;

            let forest_roots: Vec<BitcoinNodeHash> =
                forest.get_roots().iter().map(|n| n.get_data()).collect();
            prop_assert_eq!(&stump.roots, &forest_roots);

            if let Some(idx) = spent_idx {
                let (removed_op, _, _) = live.remove(idx);
                live_map.remove(&removed_op);
            }
            total_supply += 10_000;

            for (op, entry) in transition.added_utxos {
                let owner = pks
                    .iter()
                    .position(|pk| pk.to_pubkey_hash() == entry.recipient_pk_hash)
                    .unwrap();
                live.push((op.clone(), entry.clone(), owner));
                live_map.insert(op, entry);
            }

            let sum: u64 = live_map.values().map(|e| e.value).sum();
            prop_assert_eq!(sum, total_supply);
            prop_assert_eq!(tip.height, next_height);
        }
    }
}
