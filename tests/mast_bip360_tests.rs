use bitcoin::hashes::Hash;
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{Sequence, Txid, Witness};
use blockchain::adapters::bitcoin_taproot::{
    BitcoinNetwork, L1FundingUtxo, L1OutputMode, P2mrControlBlock, P2mrVault, TaprootKeypair,
    build_and_sign_anchor_tx, build_and_sign_p2mr_cooperative_spend,
    build_and_sign_p2mr_forced_exit, p2mr_address, verify_p2mr_anchor_tx, verify_p2mr_script_spend,
};
use blockchain::adapters::l1_settlement::{BitcoinEsploraSettlement, EsploraConfig};
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor};
use blockchain::domain::crypto::{
    Hash256, MLDSA65_SIG_SIZE, MlDsaSecretSeed, MlDsaSignature, hash,
};
use blockchain::domain::error::DomainError;
use blockchain::domain::l1::L2AnchorCommitment;
use blockchain::domain::mast::{
    MAST_CONTROL_PARITY_BIT, MAST_LEAF_VERSION_V1, MAX_MAST_DEPTH, MAX_MAST_SCRIPT_OPS,
    MastControlBlock, MastOp, MastScript, MastTree, MastWitness, MastWitnessArg,
};
use blockchain::domain::model::{
    CommitteeConfig, DEFAULT_CHAIN_ID, FORCED_EXIT_TIMELOCK_L1_BLOCKS, InputWitness, OutPoint,
    Transaction, TxOut, UtxoEntry,
};
use blockchain::domain::state::StumpValidator;
use blockchain::ports::settlement::SettlementError;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static MAST_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = MAST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_mast_{name}_{pid}_{id}.redb"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[tokio::test]
async fn l2_mast_p2mr_multisig_2_of_3_stateless_and_rayon() {
    let bridge_db = TempDb::new("msig_bridge");
    let val_db = TempDb::new("msig_val");

    let committee_seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("seed").0)
        .collect();
    let committee = CommitteeConfig::bft(committee_seeds.iter().map(|s| s.public_key()).collect())
        .expect("bft");
    let voters: Vec<(u16, MlDsaSecretSeed)> = committee_seeds
        .iter()
        .take(3)
        .cloned()
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();

    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (bob_seed, _) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_seed.public_key().to_pubkey_hash();

    let (s0, pk0) = MlDsaSecretSeed::generate().expect("s0");
    let (_s1, pk1) = MlDsaSecretSeed::generate().expect("s1");
    let (s2, pk2) = MlDsaSecretSeed::generate().expect("s2");
    let (backup, backup_pk) = MlDsaSecretSeed::generate().expect("backup");
    let _ = backup;

    let mut bridge_cfg = NodeConfig::bridge(&bridge_db.path);
    bridge_cfg.committee = Some(committee.clone());
    let bridge = spawn_node_actor(bridge_cfg).expect("bridge");

    let mut val_cfg = NodeConfig::validator(&val_db.path);
    val_cfg.committee = Some(committee);
    let validator = spawn_node_actor(val_cfg).expect("validator");

    // Block 1: Mint coinbase funds to Alice, sync to stateless Validator.
    let pkg1 = bridge
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("mine block 1");
    validator
        .apply_remote_block(pkg1.clone())
        .await
        .expect("sync 1");

    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_val = pkg1.block.transactions[0].body.outputs[0].value;
    let cb1_entry = UtxoEntry {
        value: cb1_val,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    // Build 3-leaf MAST tree:
    // - Leaf 0: SingleKey Alice
    // - Leaf 1: 2-of-3 ML-DSA-65 multisig (pk0, pk1, pk2)
    // - Leaf 2: CLTV(50) + backup key recovery
    let leaf0 = MastScript::new(vec![MastOp::CheckSig {
        pubkey_hash: alice_hash,
    }]);
    let leaf1 = MastScript::new(vec![MastOp::CheckMultiSig {
        threshold: 2,
        pubkey_hashes: vec![
            pk0.to_pubkey_hash(),
            pk1.to_pubkey_hash(),
            pk2.to_pubkey_hash(),
        ],
    }]);
    let leaf2 = MastScript::new(vec![
        MastOp::CheckLockTimeVerify {
            min_block_height: 50,
        },
        MastOp::CheckSig {
            pubkey_hash: backup_pk.to_pubkey_hash(),
        },
    ]);
    let tree = MastTree::from_leaves(vec![leaf0.clone(), leaf1.clone(), leaf2]).expect("mast tree");
    let mast_commitment = tree.output_commitment();

    // Block 2: Lock 120,000 sats in P2MR MAST output (32-byte commitment, no internal key).
    let mut lock_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![
            TxOut::mast(120_000, mast_commitment),
            TxOut::standard(cb1_val - 120_500, alice_hash),
        ],
    );
    lock_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign lock");
    let lock_txid = bridge.submit_tx(lock_tx).await.expect("submit lock tx");

    let pkg2 = bridge
        .produce_block(None, vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("mine block 2");
    validator.apply_remote_block(pkg2).await.expect("sync 2");

    // Spend the MAST UTXO via Leaf 1 (2-of-3 multisig using signer 0 and signer 2).
    let mast_outpoint = OutPoint {
        txid: lock_txid,
        vout: 0,
    };
    let mast_utxo_entry = UtxoEntry {
        value: 120_000,
        recipient_pk_hash: mast_commitment,
        height: 2,
    };
    let cb1 = tree.proof_for_leaf(1).expect("proof leaf 1");
    let leaf1_hash = leaf1.leaf_hash().expect("leaf1 hash");

    let mut spend_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![mast_outpoint],
        vec![TxOut::standard(119_000, bob_hash)],
    );
    let mast_digest = spend_tx
        .mast_signing_digest(0, 120_000, &mast_commitment, &leaf1_hash)
        .expect("mast digest");
    let sig0 = s0.sign(&mast_digest);
    let sig2 = s2.sign(&mast_digest);

    // Negative checks:
    // (a) Non-increasing / duplicate multisig index rejected.
    let mut dup_idx_tx = spend_tx.clone();
    dup_idx_tx.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: leaf1.clone(),
        control_block: cb1.clone(),
        args: vec![
            MastWitnessArg::IndexedSig {
                key_index: 2,
                public_key: Box::new(pk2.clone()),
                signature: Box::new(sig2.clone()),
            },
            MastWitnessArg::IndexedSig {
                key_index: 0,
                public_key: Box::new(pk0.clone()),
                signature: Box::new(sig0.clone()),
            },
        ],
    })];
    assert!(matches!(
        StumpValidator::validate_standalone_tx_at_height(&dup_idx_tx, DEFAULT_CHAIN_ID, 3, |_| {
            Some(mast_utxo_entry.clone())
        }),
        Err(DomainError::MastScriptError { .. })
    ));

    // (b) Cross-leaf replay rejected (signature over leaf 0 hash instead of leaf 1 hash).
    let leaf0_hash = leaf0.leaf_hash().expect("leaf0 hash");
    let wrong_leaf_digest = spend_tx
        .mast_signing_digest(0, 120_000, &mast_commitment, &leaf0_hash)
        .expect("wrong leaf digest");
    let sig0_wrong_leaf = s0.sign(&wrong_leaf_digest);
    let mut cross_leaf_tx = spend_tx.clone();
    cross_leaf_tx.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: leaf1.clone(),
        control_block: cb1.clone(),
        args: vec![
            MastWitnessArg::IndexedSig {
                key_index: 0,
                public_key: Box::new(pk0.clone()),
                signature: Box::new(sig0_wrong_leaf),
            },
            MastWitnessArg::IndexedSig {
                key_index: 2,
                public_key: Box::new(pk2.clone()),
                signature: Box::new(sig2.clone()),
            },
        ],
    })];
    assert!(matches!(
        StumpValidator::validate_standalone_tx_at_height(
            &cross_leaf_tx,
            DEFAULT_CHAIN_ID,
            3,
            |_| Some(mast_utxo_entry.clone())
        ),
        Err(DomainError::SignatureVerificationFailed { .. })
    ));

    // Valid MAST multisig witness (Leaf 0 & Leaf 2 stay hidden off-chain!):
    spend_tx.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: leaf1,
        control_block: cb1,
        args: vec![
            MastWitnessArg::IndexedSig {
                key_index: 0,
                public_key: Box::new(pk0),
                signature: Box::new(sig0),
            },
            MastWitnessArg::IndexedSig {
                key_index: 2,
                public_key: Box::new(pk2),
                signature: Box::new(sig2),
            },
        ],
    })];
    bridge.submit_tx(spend_tx).await.expect("submit mast spend");

    let pkg3 = bridge
        .produce_block(None, vec![], voters, [0u8; 32], 100)
        .await
        .expect("mine block 3");
    validator.apply_remote_block(pkg3).await.expect("sync 3");

    let val_status = validator.status().await.expect("val status");
    assert_eq!(val_status.height, 3);
    assert_eq!(
        val_status.utxo_count, 0,
        "validator must stay 100% stateless"
    );

    let bob_bal = bridge.get_balance(bob_hash).await.expect("bob bal");
    assert_eq!(bob_bal.confirmed, 119_000);

    validator.shutdown().await;
    bridge.shutdown().await;
}

#[tokio::test]
async fn l2_mast_cltv_csv_timelocks_and_cross_chain_sha256_blake3_htlc() {
    let (bob_seed, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();
    let (refund_seed, refund_pk) = MlDsaSecretSeed::generate().expect("refund");
    let refund_hash = refund_pk.to_pubkey_hash();

    let preimage = b"atomic-swap-secret-preimage-32b!".to_vec();
    let sha_digest: [u8; 32] = Sha256::digest(&preimage).into();
    let b3_digest: Hash256 = hash::raw(&preimage);

    // Leaf 0 (CLTV >= 5): absolute height check + Bob key.
    // Leaf 1 (HTLC): SHA-256 + BLAKE3 dual hashlock + Bob key.
    // Leaf 2 (CSV >= 3): relative blocks check + refund key.
    let cltv_leaf = MastScript::new(vec![
        MastOp::CheckLockTimeVerify {
            min_block_height: 5,
        },
        MastOp::CheckSig {
            pubkey_hash: bob_hash,
        },
    ]);
    let htlc_leaf = MastScript::new(vec![
        MastOp::CheckHashLockSha256 {
            expected_hash: sha_digest,
        },
        MastOp::CheckHashLockBlake3 {
            expected_hash: b3_digest,
        },
        MastOp::CheckSig {
            pubkey_hash: bob_hash,
        },
    ]);
    let csv_leaf = MastScript::new(vec![
        MastOp::CheckSequenceVerify {
            min_relative_blocks: 3,
        },
        MastOp::CheckSig {
            pubkey_hash: refund_hash,
        },
    ]);
    let tree = MastTree::from_leaves(vec![cltv_leaf.clone(), htlc_leaf.clone(), csv_leaf.clone()])
        .expect("tree");
    let commitment = tree.output_commitment();

    let utxo_op = OutPoint {
        txid: [0x77; 32],
        vout: 0,
    };
    let utxo_entry = UtxoEntry {
        value: 50_000,
        recipient_pk_hash: commitment,
        height: 10,
    };

    // 1. CheckLockTimeVerify (requires >= 5): fails at height 4, passes at height 5.
    let mut cltv_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![utxo_op.clone()],
        vec![TxOut::standard(49_000, bob_hash)],
    );
    let cltv_digest = cltv_tx
        .mast_signing_digest(
            0,
            utxo_entry.value,
            &commitment,
            &cltv_leaf.leaf_hash().expect("lh"),
        )
        .expect("digest");
    cltv_tx.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: cltv_leaf,
        control_block: tree.proof_for_leaf(0).expect("cb0"),
        args: vec![MastWitnessArg::Sig {
            public_key: Box::new(bob_pk.clone()),
            signature: Box::new(bob_seed.sign(&cltv_digest)),
        }],
    })];
    assert!(matches!(
        StumpValidator::validate_standalone_tx_at_height(&cltv_tx, DEFAULT_CHAIN_ID, 4, |_| Some(
            utxo_entry.clone()
        )),
        Err(DomainError::TimelockNotSatisfied {
            required: 5,
            actual: 4,
            ..
        })
    ));
    assert_eq!(
        StumpValidator::validate_standalone_tx_at_height(&cltv_tx, DEFAULT_CHAIN_ID, 5, |_| Some(
            utxo_entry.clone()
        )),
        Ok(1_000)
    );

    // 2. CheckSequenceVerify (utxo.height 10 + relative 3 = 13): fails at 12, passes at 13.
    let mut csv_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![utxo_op.clone()],
        vec![TxOut::standard(49_000, refund_hash)],
    );
    let csv_digest = csv_tx
        .mast_signing_digest(
            0,
            utxo_entry.value,
            &commitment,
            &csv_leaf.leaf_hash().expect("lh"),
        )
        .expect("digest");
    csv_tx.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: csv_leaf,
        control_block: tree.proof_for_leaf(2).expect("cb2"),
        args: vec![MastWitnessArg::Sig {
            public_key: Box::new(refund_pk),
            signature: Box::new(refund_seed.sign(&csv_digest)),
        }],
    })];
    assert!(matches!(
        StumpValidator::validate_standalone_tx_at_height(&csv_tx, DEFAULT_CHAIN_ID, 12, |_| Some(
            utxo_entry.clone()
        )),
        Err(DomainError::TimelockNotSatisfied {
            required: 13,
            actual: 12,
            ..
        })
    ));
    assert_eq!(
        StumpValidator::validate_standalone_tx_at_height(&csv_tx, DEFAULT_CHAIN_ID, 13, |_| Some(
            utxo_entry.clone()
        )),
        Ok(1_000)
    );

    // 3. Cross-chain SHA-256 + BLAKE3 HTLC leaf.
    let mut htlc_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![utxo_op],
        vec![TxOut::standard(49_000, bob_hash)],
    );
    let htlc_digest = htlc_tx
        .mast_signing_digest(
            0,
            utxo_entry.value,
            &commitment,
            &htlc_leaf.leaf_hash().expect("lh"),
        )
        .expect("digest");
    let htlc_sig = bob_seed.sign(&htlc_digest);

    // Wrong preimage fails with HashLockMismatch.
    let mut bad_htlc = htlc_tx.clone();
    bad_htlc.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: htlc_leaf.clone(),
        control_block: tree.proof_for_leaf(1).expect("cb1"),
        args: vec![
            MastWitnessArg::Preimage(b"wrong-preimage".to_vec()),
            MastWitnessArg::Preimage(preimage.clone()),
            MastWitnessArg::Sig {
                public_key: Box::new(bob_pk.clone()),
                signature: Box::new(htlc_sig.clone()),
            },
        ],
    })];
    assert!(matches!(
        StumpValidator::validate_standalone_tx_at_height(
            &bad_htlc,
            DEFAULT_CHAIN_ID,
            11,
            |_| Some(utxo_entry.clone())
        ),
        Err(DomainError::HashLockMismatch { .. })
    ));

    // Exact preimage satisfies both OP_SHA256 and BLAKE3 checks.
    htlc_tx.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: htlc_leaf,
        control_block: tree.proof_for_leaf(1).expect("cb1"),
        args: vec![
            MastWitnessArg::Preimage(preimage.clone()),
            MastWitnessArg::Preimage(preimage),
            MastWitnessArg::Sig {
                public_key: Box::new(bob_pk),
                signature: Box::new(htlc_sig),
            },
        ],
    })];
    assert_eq!(
        StumpValidator::validate_standalone_tx_at_height(&htlc_tx, DEFAULT_CHAIN_ID, 11, |_| Some(
            utxo_entry.clone()
        )),
        Ok(1_000)
    );
}

#[test]
fn l2_mast_control_block_bip360_encoding_and_dos_bounds() {
    let (_, pk0) = MlDsaSecretSeed::generate().expect("pk0");
    let (_, pk1) = MlDsaSecretSeed::generate().expect("pk1");

    let l0 = MastScript::new(vec![MastOp::CheckSig {
        pubkey_hash: pk0.to_pubkey_hash(),
    }]);
    let l1 = MastScript::new(vec![MastOp::CheckSig {
        pubkey_hash: pk1.to_pubkey_hash(),
    }]);
    let l2 = MastScript::new(vec![MastOp::CheckLockTimeVerify {
        min_block_height: 10,
    }]);
    let tree2 = MastTree::from_leaves(vec![l0.clone(), l1.clone()]).expect("tree2");
    let cb2_bytes = tree2.proof_for_leaf(0).expect("cb0").to_bytes();
    assert_eq!(cb2_bytes.len(), 33);
    assert_eq!(cb2_bytes[0], MAST_LEAF_VERSION_V1 | MAST_CONTROL_PARITY_BIT);
    assert_eq!(
        MastControlBlock::from_bytes(&cb2_bytes).expect("decode"),
        tree2.proof_for_leaf(0).expect("cb0")
    );

    let tree3 = MastTree::from_leaves(vec![l0, l1, l2]).expect("tree3");
    assert_eq!(tree3.proof_for_leaf(0).expect("cb3").to_bytes().len(), 65);

    // Parity bit 0 (0xc0 instead of 0xc1) rejected.
    let mut bad_parity = cb2_bytes.clone();
    bad_parity[0] = MAST_LEAF_VERSION_V1;
    assert!(matches!(
        MastControlBlock::from_bytes(&bad_parity),
        Err(DomainError::InvalidMastControlBlock(_))
    ));

    // Empty / invalid length rejected.
    assert!(matches!(
        MastControlBlock::from_bytes(&[]),
        Err(DomainError::InvalidMastControlBlock(_))
    ));
    assert!(matches!(
        MastControlBlock::from_bytes(&[0xc1; 32]),
        Err(DomainError::InvalidMastControlBlock(_))
    ));

    // Depth > MAX_MAST_DEPTH rejected.
    let mut deep_bytes = vec![0xc1];
    deep_bytes.extend(std::iter::repeat_n(0xaa, (MAX_MAST_DEPTH + 1) * 32));
    assert!(matches!(
        MastControlBlock::from_bytes(&deep_bytes),
        Err(DomainError::InvalidMastControlBlock(_))
    ));

    // Script > MAX_MAST_SCRIPT_OPS rejected.
    let huge_script = MastScript::new(
        (0..=MAX_MAST_SCRIPT_OPS)
            .map(|i| MastOp::CheckLockTimeVerify {
                min_block_height: i as u64,
            })
            .collect(),
    );
    assert!(matches!(
        MastTree::from_leaves(vec![huge_script]),
        Err(DomainError::InvalidMastControlBlock(_))
    ));

    // Strict domain separation between SingleKey, P2MR MAST, and Peg-Out burn hashes.
    let root = tree3.merkle_root();
    assert_ne!(hash::address(&root), hash::mast_p2mr_output(&root));
    assert_ne!(
        hash::mast_p2mr_output(&root),
        hash::pegout_burn(&root, false)
    );

    // Global block CPU cap TooManySignaturesInBlock (16 sigs/input * 251 inputs = 4016 > 4000).
    let (s, pk) = MlDsaSecretSeed::generate().expect("sig");
    let pk_hash = pk.to_pubkey_hash();
    let multi16_script = MastScript::new(vec![MastOp::CheckMultiSig {
        threshold: 16,
        pubkey_hashes: vec![pk_hash; 16],
    }]);
    let big_tree = MastTree::from_leaves(vec![multi16_script.clone()]).expect("big tree");
    let big_commit = big_tree.output_commitment();
    let big_cb = big_tree.proof_for_leaf(0).expect("big cb");
    let _ = s;
    let dummy_sig = MlDsaSignature([0u8; MLDSA65_SIG_SIZE]);

    let args16: Vec<MastWitnessArg> = (0u8..16)
        .map(|k| MastWitnessArg::IndexedSig {
            key_index: k,
            public_key: Box::new(pk.clone()),
            signature: Box::new(dummy_sig.clone()),
        })
        .collect();
    let big_witness = InputWitness::mast_script(MastWitness {
        leaf_script: multi16_script,
        control_block: big_cb,
        args: args16,
    });

    let num_inputs = 251usize;
    let mut utxo_map = HashMap::new();
    let mut inputs = Vec::with_capacity(num_inputs);
    let mut witnesses = Vec::with_capacity(num_inputs);
    for i in 0..num_inputs {
        let op = OutPoint {
            txid: [0x55; 32],
            vout: i as u32,
        };
        utxo_map.insert(
            op.clone(),
            UtxoEntry {
                value: 100,
                recipient_pk_hash: big_commit,
                height: 1,
            },
        );
        inputs.push(op);
        witnesses.push(big_witness.clone());
    }
    let mut heavy_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        inputs,
        vec![TxOut::standard(10_000, pk_hash)],
    );
    heavy_tx.witnesses = witnesses;

    let res =
        StumpValidator::validate_standalone_tx_at_height(&heavy_tx, DEFAULT_CHAIN_ID, 2, |op| {
            utxo_map.get(op).cloned()
        });
    assert!(matches!(
        res,
        Err(DomainError::TooManySignaturesInBlock {
            actual: 4016,
            max: 4000
        })
    ));
}

#[test]
fn l1_bip360_p2mr_vault_anchor_and_mainnet_safety_guard() {
    let fed_kp = TaprootKeypair::generate().expect("fed");
    let rec_kp = TaprootKeypair::generate().expect("rec");
    let user_kp = TaprootKeypair::generate().expect("user");

    let fed_xonly = fed_kp.x_only_public_key().expect("fed xonly");
    let rec_xonly = rec_kp.x_only_public_key().expect("rec xonly");

    // 1. P2mrVault: OP_2 <32B merkle_root>, Bech32m bc1z/tb1z/bcrt1z addresses, 33B control blocks (vs 65B Taproot for the same 2-leaf tree).
    let p2mr_vault =
        P2mrVault::new(fed_xonly, rec_xonly, FORCED_EXIT_TIMELOCK_L1_BLOCKS).expect("p2mr");
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let p2tr_same_tree = TaprootBuilder::new()
        .add_leaf(1, p2mr_vault.coop_script().clone())
        .expect("leaf0")
        .add_leaf(1, p2mr_vault.escape_script().clone())
        .expect("leaf1")
        .finalize(&secp, fed_xonly)
        .expect("finalize");
    let p2tr_cb = p2tr_same_tree
        .control_block(&(p2mr_vault.escape_script().clone(), LeafVersion::TapScript))
        .expect("cb")
        .serialize();

    let spk = p2mr_vault.script_pubkey();
    assert_eq!(spk.len(), 34);
    assert_eq!(spk.as_bytes()[0], 0x52, "OP_2 opcode");
    assert_eq!(spk.as_bytes()[1], 0x20, "OP_PUSHBYTES_32");

    assert!(
        p2mr_vault
            .address(BitcoinNetwork::Mainnet)
            .expect("m")
            .to_string()
            .starts_with("bc1z")
    );
    assert!(
        p2mr_vault
            .address(BitcoinNetwork::Signet)
            .expect("s")
            .to_string()
            .starts_with("tb1z")
    );
    assert!(
        p2mr_vault
            .address(BitcoinNetwork::Regtest)
            .expect("r")
            .to_string()
            .starts_with("bcrt1z")
    );
    assert!(
        p2mr_address(p2mr_vault.merkle_root(), BitcoinNetwork::Testnet)
            .expect("t")
            .to_string()
            .starts_with("tb1z")
    );

    let p2mr_cb = p2mr_vault.escape_control_block().serialize();
    assert_eq!(
        p2tr_cb.len(),
        65,
        "BIP-341 Taproot 2-leaf control block is 33 + 32*1 bytes"
    );
    assert_eq!(
        p2mr_cb.len(),
        33,
        "BIP-360 P2MR 2-leaf control block is 1 + 32*1 bytes (no internal key)"
    );
    assert_eq!(p2tr_cb.len() - p2mr_cb.len(), 32);
    assert_eq!(
        p2mr_cb[0], 0xc1,
        "P2MR control byte must set parity bit 0x01"
    );
    assert_eq!(
        P2mrControlBlock::decode(&p2mr_cb).expect("decode cb"),
        *p2mr_vault.escape_control_block()
    );

    let vault_utxo = L1FundingUtxo {
        txid: Txid::from_byte_array([0x42; 32]),
        vout: 0,
        value_sats: 100_000,
        script_pubkey: spk.clone(),
    };
    let user_spk = user_kp.p2tr_script_pubkey().expect("user spk");

    // 2. Cooperative Leaf 0 spend & verification.
    let coop_tx = build_and_sign_p2mr_cooperative_spend(
        &p2mr_vault,
        &fed_kp,
        &vault_utxo,
        &[(user_spk.clone(), 80_000)],
        1_000,
        spk,
    )
    .expect("p2mr coop spend");
    verify_p2mr_script_spend(&coop_tx, 0, &[vault_utxo.to_prevout()], fed_xonly, None)
        .expect("verify p2mr coop leaf 0");

    // 3. Forced Exit CSV Leaf 1 spend & verification + tamper checks.
    let mut forced_tx =
        build_and_sign_p2mr_forced_exit(&p2mr_vault, &rec_kp, &vault_utxo, user_spk, 1_000)
            .expect("p2mr forced exit");
    let prevouts = [vault_utxo.to_prevout()];
    verify_p2mr_script_spend(
        &forced_tx,
        0,
        &prevouts,
        rec_xonly,
        Some(FORCED_EXIT_TIMELOCK_L1_BLOCKS),
    )
    .expect("verify p2mr forced exit leaf 1");

    // Negative checks on Forced Exit witness:
    let orig_items: Vec<Vec<u8>> = forced_tx.input[0]
        .witness
        .iter()
        .map(|s| s.to_vec())
        .collect();

    // (a) Parity bit 0xc0 rejected.
    let mut bad_parity = orig_items.clone();
    bad_parity[2][0] = 0xc0;
    forced_tx.input[0].witness = Witness::from_slice(&bad_parity);
    assert!(verify_p2mr_script_spend(&forced_tx, 0, &prevouts, rec_xonly, Some(144)).is_err());

    // (b) Tampered Merkle sibling in control block rejected.
    let mut bad_sibling = orig_items.clone();
    bad_sibling[2][5] ^= 0xff;
    forced_tx.input[0].witness = Witness::from_slice(&bad_sibling);
    assert!(verify_p2mr_script_spend(&forced_tx, 0, &prevouts, rec_xonly, Some(144)).is_err());

    // (c) Tampered Schnorr signature rejected.
    let mut bad_sig = orig_items.clone();
    bad_sig[0][0] ^= 0x01;
    forced_tx.input[0].witness = Witness::from_slice(&bad_sig);
    assert!(verify_p2mr_script_spend(&forced_tx, 0, &prevouts, rec_xonly, Some(144)).is_err());

    // (d) Insufficient nSequence (143 < 144) rejected.
    forced_tx.input[0].witness = Witness::from_slice(&orig_items);
    forced_tx.input[0].sequence = Sequence::from_height(143);
    assert!(verify_p2mr_script_spend(&forced_tx, 0, &prevouts, rec_xonly, Some(144)).is_err());

    // 4. BIP-360 P2MR Anchor transaction.
    let commitment = L2AnchorCommitment {
        chain_id: DEFAULT_CHAIN_ID,
        l2_height: 77,
        l2_block_hash: [0xde; 32],
        utreexo_root_hash: [0xad; 32],
        pegout_merkle_root: [0xbe; 32],
        zk_anchor: None,
    };
    let signers = blockchain::domain::anchor::SignerPolicy::new(
        vec![fed_kp.x_only_public_key().unwrap().serialize()],
        1,
    );
    let anchor_funding = L1FundingUtxo {
        txid: Txid::from_byte_array([0x19; 32]),
        vout: 0,
        value_sats: 30_000,
        script_pubkey: signers.script_pubkey().expect("spk"),
    };
    let (p2mr_anchor_tx, p2mr_anchor_spk) = build_and_sign_anchor_tx(
        L1OutputMode::Bip360P2mr,
        &signers,
        &[&fed_kp],
        &anchor_funding,
        &commitment,
        1_000,
    )
    .expect("p2mr anchor tx");
    assert_eq!(p2mr_anchor_spk.len(), 34);
    assert_eq!(&p2mr_anchor_spk.as_bytes()[..2], &[0x52, 0x20]);
    verify_p2mr_anchor_tx(&p2mr_anchor_tx, &commitment).expect("verify p2mr anchor");
    blockchain::adapters::threshold_spend::verify_input(
        &p2mr_anchor_tx,
        0,
        &[anchor_funding.to_prevout()],
        &signers,
    )
    .expect("verify funding script-path spend");

    // 5. Safety guard: BIP-360 P2MR blocked on Bitcoin Mainnet, allowed on Regtest.
    let mut mainnet_cfg = EsploraConfig::new(
        "https://mempool.space/api",
        BitcoinNetwork::Mainnet,
        DEFAULT_CHAIN_ID,
    );
    mainnet_cfg.output_mode = L1OutputMode::Bip360P2mr;
    assert!(matches!(
        BitcoinEsploraSettlement::new(mainnet_cfg),
        Err(SettlementError::Taproot(_))
    ));

    let mut regtest_cfg = EsploraConfig::new(
        "http://127.0.0.1:3002",
        BitcoinNetwork::Regtest,
        DEFAULT_CHAIN_ID,
    );
    regtest_cfg.output_mode = L1OutputMode::Bip360P2mr;
    assert!(BitcoinEsploraSettlement::new(regtest_cfg).is_ok());
}
